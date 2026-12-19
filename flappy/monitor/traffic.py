"""Watches every telegram that crosses the proxy.

Measures send confirmation and actuator feedback times, and detects
duplicates, loops and bus overload. It never creates telegrams. All state is
bounded, and feed() is cheap enough to run on the relay path.
"""
import collections
import threading
import time

from flappy.knxip.cemi import L_DATA_CON, L_DATA_REQ, decode, group, individual

LOOP_COUNT, LOOP_WINDOW = 10, 2.0     # identical telegrams within the window
LOOP_CLEAR = 10.0                     # quiet time before a loop alarm clears
DUPLICATE_WINDOW = 0.2
ECHO_WINDOW = 1.0                     # one tunnel's send, heard by another tunnel
REPLY_TIMEOUT = 3.0
STORM_RATE = 40                       # telegrams/s; one TP line tops out near 50
MAX_KEYS = 4096


def percentile(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(len(ordered) * fraction))], 1)


def address(telegram):
    return group(telegram.destination) if telegram.group else individual(telegram.destination)


class TrafficMonitor:
    def __init__(self, suppress_loops=False, clock=time.monotonic, writer=None):
        self.suppress_loops = suppress_loops
        self.clock = clock
        self.writer = writer
        self.lock = threading.Lock()
        self.counts = collections.Counter()
        self.alerts = collections.deque(maxlen=100)
        self.buckets = collections.deque(maxlen=60)       # [second, count]
        self.seen = collections.OrderedDict()             # fingerprint -> deque[(time, hops)]
        self.loops = {}                                   # fingerprint -> alarm
        self.sent_by = collections.OrderedDict()          # (dst, kind, data) -> (time, channel)
        self.awaiting_confirm = collections.OrderedDict()  # (dst, kind, data) -> time
        self.awaiting_status = {}                         # status GA -> (time, command GA, source)
        self.confirm_ms = collections.deque(maxlen=500)
        self.status_ms = collections.deque(maxlen=500)
        self.commands = {}                                # command GA -> stats
        self.sources = collections.Counter()
        self.pairs = {}                                   # command GA -> status GA
        self.storm = False

    def set_pairs(self, pairs: dict):
        with self.lock:
            self.pairs = dict(pairs)

    def alert(self, kind: str, message: str, target: str = ''):
        self.alerts.appendleft(dict(time=time.time(), kind=kind, message=message, address=target))

    def confirm(self, cemi: bytes):
        """An L_Data.con from the interface: did our send reach the bus?"""
        telegram = decode(cemi)
        if telegram is None or telegram.code != L_DATA_CON:
            return
        with self.lock:
            sent = self.awaiting_confirm.pop((telegram.destination, telegram.kind, telegram.data), None)
            if telegram.error:
                self.counts['bus_errors'] += 1
                self.alert('bus_error', f'Interface could not send to {address(telegram)} on the bus',
                           address(telegram))
            elif sent is not None:
                self.confirm_ms.append((self.clock() - sent) * 1000)

    def is_looping(self, cemi: bytes) -> bool:
        """For tunnels that only forward: should this copy be dropped?"""
        telegram = decode(cemi)
        if telegram is None or not self.suppress_loops:
            return False
        with self.lock:
            return (telegram.source, telegram.destination, telegram.kind, telegram.data) in self.loops

    def feed(self, cemi: bytes, channel: int = 0) -> bool:
        """Record one frame. False means: a looping copy, do not forward it."""
        telegram = decode(cemi)
        if telegram is None:
            return True
        if telegram.code == L_DATA_CON:
            self.confirm(cemi)
            return True
        sent = telegram.code == L_DATA_REQ
        now = self.clock()
        with self.lock:
            self._expire(now)
            key = (telegram.destination, telegram.kind, telegram.data)
            if sent:
                self.sent_by[key] = (now, channel)
                self.awaiting_confirm[key] = now
                for table in (self.sent_by, self.awaiting_confirm):
                    while len(table) > MAX_KEYS:
                        table.popitem(last=False)
            else:
                origin = self.sent_by.get(key)
                if origin and origin[1] != channel and now - origin[0] < ECHO_WINDOW:
                    del self.sent_by[key]
                    return True         # already recorded when the other tunnel sent it
            self._record(telegram, sent, now)
            looping = not sent and self._check_loop(telegram, now)
            if not looping:
                self._track_feedback(telegram, now)
            if looping and self.suppress_loops:
                self.counts['suppressed'] += 1
                return False
            return True

    def _record(self, telegram, sent, now):
        self.counts['total'] += 1
        self.counts['sent' if sent else 'received'] += 1
        self.counts['repeated'] += int(telegram.repeated)
        second = int(now)
        if self.buckets and self.buckets[-1][0] == second:
            self.buckets[-1][1] += 1
        else:
            self._check_storm(second)
            self.buckets.append([second, 1])
        if not sent and (len(self.sources) < MAX_KEYS or telegram.source in self.sources):
            self.sources[telegram.source] += 1
        if self.writer:
            self.writer.add((time.time(), int(sent), telegram.source, telegram.destination,
                             int(telegram.group), telegram.kind, telegram.data, telegram.hops,
                             int(telegram.repeated)))

    def _check_storm(self, second):
        storm = sum(count for stamp, count in self.buckets if second - 3 <= stamp < second) / 3 > STORM_RATE
        if storm and not self.storm:
            self.alert('storm', f'Bus traffic above {STORM_RATE} telegrams per second')
        self.storm = storm

    def _check_loop(self, telegram, now):
        key = (telegram.source, telegram.destination, telegram.kind, telegram.data)
        history = self.seen.get(key)
        if history is None:
            history = self.seen[key] = collections.deque(maxlen=LOOP_COUNT)
            while len(self.seen) > MAX_KEYS:
                self.seen.popitem(last=False)
        else:
            self.seen.move_to_end(key)
            if now - history[-1][0] < DUPLICATE_WINDOW:
                self.counts['duplicates'] += 1
        history.append((now, telegram.hops))
        alarm = self.loops.get(key)
        if alarm is None and len(history) == LOOP_COUNT and now - history[0][0] <= LOOP_WINDOW:
            hops = sorted({h for _, h in history})
            source, destination = individual(telegram.source), address(telegram)
            alarm = self.loops[key] = dict(source=source, destination=destination, hops=hops,
                                           count=LOOP_COUNT, since=time.time(), last=now)
            self.alert('loop', f'Loop: {source} → {destination} repeated {LOOP_COUNT} times in '
                               f'{LOOP_WINDOW:g}s (hop counts {hops}). Check couplers and IP routers.',
                       destination)
        elif alarm:
            alarm['count'] += 1
            alarm['last'] = now
        return alarm is not None

    def _track_feedback(self, telegram, now):
        if not telegram.group or telegram.kind not in ('write', 'response'):
            return
        target = group(telegram.destination)
        waiting = self.awaiting_status.pop(target, None)
        if waiting:
            started, command, _ = waiting
            elapsed = round((now - started) * 1000, 1)
            self.status_ms.append(elapsed)
            stats = self.commands[command]
            stats['replies'] += 1
            stats['last_ms'] = elapsed
            stats['max_ms'] = max(stats['max_ms'], elapsed)
        status = self.pairs.get(target)
        if status and telegram.kind == 'write' and status != target:
            stats = self.commands.setdefault(target, dict(command=target, status=status, sent=0, replies=0,
                                                          missed=0, last_ms=None, max_ms=0, last_source=''))
            stats['sent'] += 1
            stats['last_source'] = individual(telegram.source)
            self.awaiting_status[status] = (now, target, stats['last_source'])

    def _expire(self, now):
        while self.awaiting_confirm:
            key, started = next(iter(self.awaiting_confirm.items()))
            if now - started < REPLY_TIMEOUT:
                break
            del self.awaiting_confirm[key]
            self.counts['unconfirmed'] += 1
        for status, (started, command, source) in list(self.awaiting_status.items()):
            if now - started >= REPLY_TIMEOUT:
                del self.awaiting_status[status]
                self.commands[command]['missed'] += 1
                self.alert('no_reply', f'{command} from {source}: no status on {status} '
                                       f'within {REPLY_TIMEOUT:g}s', command)

    def snapshot(self) -> dict:
        now = self.clock()
        with self.lock:
            self._expire(now)
            self._check_storm(int(now))
            for key, alarm in list(self.loops.items()):
                if now - alarm['last'] > LOOP_CLEAR:
                    del self.loops[key]
                    self.seen.pop(key, None)
            seconds = dict(self.buckets)
            slow = sorted(self.commands.values(), key=lambda s: (-s['missed'], -s['max_ms']))[:20]
            return dict(
                timestamp=time.time(), counts=dict(self.counts), storm=self.storm,
                rate=[seconds.get(int(now) - age, 0) for age in range(59, -1, -1)],
                loops=[{k: v for k, v in alarm.items() if k != 'last'} for alarm in self.loops.values()],
                confirm_ms=dict(p50=percentile(self.confirm_ms, .5), p95=percentile(self.confirm_ms, .95),
                                samples=len(self.confirm_ms)),
                status_ms=dict(p50=percentile(self.status_ms, .5), p95=percentile(self.status_ms, .95),
                               samples=len(self.status_ms)),
                commands=[dict(s) for s in slow],
                sources=[(individual(s), n) for s, n in self.sources.most_common(10)],
                history_dropped=self.writer.overflow if self.writer else 0,
                alerts=list(self.alerts))
