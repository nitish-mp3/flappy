"""Rules that run next to the bus: when a telegram arrives, send others.

They need neither MQTT nor Home Assistant. A rule is data, never code:

    {"id", "name", "enabled",
     "when": {"address", "value": "" (any), "dpt", "source": "" (any device)},
     "if":   [{"address", "value", "dpt"}],                 all must match
     "then": [{"address", "value" or "toggle", "dpt", "delay": seconds}]}

Firing a rule again cancels its delayed actions that have not run yet, so
"on now, off after 60 s" restarts its timer. Nothing is queued across a restart
or a bus outage. A rule that fires too often is paused.
"""
import collections
import logging
import os
import time

from xknx.dpt import DPTBinary

from flappy import store_file
from flappy.engine.bridge import payload_bytes, to_payload
from flappy.knxip.cemi import canonical, parse_individual

log = logging.getLogger('knx_rules')

RULES_FILE = os.environ.get('FLAPPY_RULES', '/data/flappy-rules.json')
MAX_RULES, MAX_ITEMS, MAX_DELAY = 500, 20, 86400
BURST, BURST_WINDOW, PAUSE = 10, 10.0, 60.0


def load(path=None):
    return store_file.load(path or RULES_FILE, 'rules') or dict(revision=0, rules=[])


def save(data, path=None):
    store_file.save(path or RULES_FILE, 'rules', data)


def _step(raw, what, toggle=False, optional=False):
    address = str(raw.get('address', '')).strip()
    address = canonical(address)
    value = str(raw.get('value', '')).strip().lower()
    dpt = str(raw.get('dpt') or '1.001').strip()
    if value == 'toggle' and toggle:
        if int(dpt.split('.')[0]) != 1:
            raise ValueError('Toggle only works on on/off addresses')
    elif value or not optional:
        if not value:
            raise ValueError(f'Enter a value for {what} {address}')
        to_payload(dpt, value)          # raises if it cannot be sent
    return dict(address=address, value=value, dpt=dpt)


def validate(rules):
    """Clean copies of the rules, or ValueError naming the rule that is wrong."""
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise ValueError(f'At most {MAX_RULES} rules')
    result, seen = [], set()
    for raw in rules:
        name = str(raw.get('name', '')).strip()[:80]
        try:
            ident = str(raw.get('id', ''))[:40]
            if not ident or ident in seen:
                raise ValueError('Rule needs its own id')
            seen.add(ident)
            if not name:
                raise ValueError('Enter a name')
            when = _step(raw.get('when') or {}, 'the trigger', optional=True)
            source = str(raw['when'].get('source', '')).strip()
            if source:
                parse_individual(source)
            conditions, actions = raw.get('if') or [], raw.get('then') or []
            if not actions or len(actions) > MAX_ITEMS or len(conditions) > MAX_ITEMS:
                raise ValueError(f'Add between 1 and {MAX_ITEMS} actions')
            then = []
            for action in actions:
                delay = float(action.get('delay') or 0)
                if not 0 <= delay <= MAX_DELAY:
                    raise ValueError('Delay must be 0 to 86400 seconds')
                then.append(dict(_step(action, 'the action', toggle=True), delay=delay))
            result.append({'id': ident, 'name': name, 'enabled': bool(raw.get('enabled', True)),
                           'when': dict(when, source=source),
                           'if': [_step(c, 'the condition') for c in conditions], 'then': then})
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ValueError(f'{name or "Unnamed rule"}: {exc}') from None
    return result


class Rules:
    def __init__(self, send, schedule, clock=time.monotonic):
        self.send = send                # send(address, payload)
        self.schedule = schedule        # schedule(delay, function) -> object with cancel()
        self.clock = clock
        self.by_trigger = {}
        self.values = {}                # address -> last payload seen
        self.pending = {}               # rule id -> [handles]
        self.fired = {}                 # rule id -> deque of fire times
        self.stats = {}                 # rule id -> dict(count, last, source, paused_until)
        self.watched = set()

    def load(self, rules):
        self.cancel_all()
        self.by_trigger, self.watched = {}, set()
        for rule in rules:
            try:
                rule = validate([rule])[0]
            except ValueError as exc:       # one bad rule must not stop the others
                log.warning('Skipping rule: %s', exc)
                continue
            if not rule['enabled']:
                continue
            when = rule['when']
            expected = payload_bytes(to_payload(when['dpt'], when['value'])) if when['value'] else None
            conditions = [(c['address'], payload_bytes(to_payload(c['dpt'], c['value']))) for c in rule['if']]
            actions = [(a['address'], None if a['value'] == 'toggle' else to_payload(a['dpt'], a['value']),
                        a['delay']) for a in rule['then']]
            self.by_trigger.setdefault(when['address'], []).append(
                (rule['id'], rule['name'], when['source'], expected, conditions, actions))
            self.watched.update(address for address, _ in conditions)
            self.watched.update(address for address, payload, _ in actions if payload is None)

    def read_addresses(self):
        """Conditions and toggles need the current value after a start."""
        return self.watched

    def observe(self, address, payload):
        if address in self.watched:
            self.values[address] = payload

    def on_write(self, address, source, payload):
        self.observe(address, payload)
        for ident, name, only_from, expected, conditions, actions in self.by_trigger.get(address, ()):
            if only_from and only_from != source:
                continue
            if expected is not None and payload_bytes(payload) != expected:
                continue
            if any(a not in self.values or payload_bytes(self.values[a]) != v for a, v in conditions):
                continue
            self._fire(ident, name, source, actions)

    def _fire(self, ident, name, source, actions):
        now = self.clock()
        stats = self.stats.setdefault(ident, dict(count=0, last=None, source='', paused_until=0))
        if now < stats['paused_until']:
            return
        times = self.fired.setdefault(ident, collections.deque(maxlen=BURST))
        if len(times) == BURST and now - times[0] < BURST_WINDOW:
            stats['paused_until'] = now + PAUSE
            times.clear()
            self._cancel(ident)
            log.warning('Rule "%s" fired %d times in %ds; paused for %ds. Check for a loop.',
                        name, BURST, BURST_WINDOW, PAUSE)
            return
        times.append(now)
        stats.update(count=stats['count'] + 1, last=time.time(), source=source)
        self._cancel(ident)
        for address, payload, delay in actions:
            if delay:
                self.pending.setdefault(ident, []).append(
                    self.schedule(delay, lambda a=address, p=payload: self._act(name, a, p)))
            else:
                self._act(name, address, payload)

    def _act(self, name, address, payload):
        try:
            if payload is None:             # toggle
                current = self.values.get(address)
                if current is None:
                    log.warning('Rule "%s": %s not toggled, its state is unknown', name, address)
                    return
                payload = DPTBinary(0 if current.value else 1)
            self.send(address, payload)
            self.observe(address, payload)
        except Exception as exc:            # a full queue must not stop the other actions
            log.warning('Rule "%s" could not send to %s: %s', name, address, exc)

    def _cancel(self, ident):
        for handle in self.pending.pop(ident, []):
            handle.cancel()

    def cancel_all(self):
        for ident in list(self.pending):
            self._cancel(ident)

    def status(self):
        now = self.clock()
        return {ident: dict(count=s['count'], last=s['last'], source=s['source'], paused=now < s['paused_until'])
                for ident, s in self.stats.items()}
