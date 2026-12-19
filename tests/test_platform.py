import asyncio
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from flappy import store_file
from flappy.ets import importer
from flappy.ets.infer import infer
from flappy.ets.importer import merge
from flappy.knxip import cemi as cemi_mod
from flappy.knxip.frames import (CONNECT_REQ, CONNECT_RESP, CONNSTATE_REQ, CONNSTATE_RESP,
                                 DISCONNECT_REQ, DISCONNECT_RESP, TUNNELLING_ACK, TUNNELLING_REQ,
                                 make_frame, make_hpai, parse_frame)
from flappy.manager import config, events
from flappy.monitor import store
from flappy.monitor.traffic import TrafficMonitor

try:
    from flappy.engine.bridge import Bridge
    from flappy.engine.rules import Rules, validate
    from flappy.engine.service import Engine
    from xknx.dpt import DPTBinary
except ImportError:         # xknx is only needed by the engine
    Bridge = Engine = Rules = None


def frame(code, source, destination, value=1, hops=6):
    """A 1-bit group write as cEMI."""
    src = cemi_mod.parse_individual(source)
    dst = cemi_mod.parse_group(destination)
    return (bytes([code, 0, 0xBC, 0x80 | (hops << 4)]) + src.to_bytes(2, 'big') + dst.to_bytes(2, 'big')
            + bytes([1, 0x00, 0x80 | value]))


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.monitor = TrafficMonitor(clock=self.clock)

    def test_decode(self):
        t = cemi_mod.decode(frame(0x29, '1.1.5', '1/2/3'))
        self.assertEqual((cemi_mod.individual(t.source), cemi_mod.group(t.destination), t.kind, t.data),
                         ('1.1.5', '1/2/3', 'write', b'\x01'))
        self.assertIsNone(cemi_mod.decode(b'\x29\x00\xbc'))

    def test_feedback_time_and_missing_feedback_name_the_keypad(self):
        self.monitor.set_pairs({'1/1/1': '1/4/1'})
        self.monitor.feed(frame(0x29, '1.1.20', '1/1/1'))
        self.clock.now += 0.25
        self.monitor.feed(frame(0x29, '1.1.3', '1/4/1'))
        self.assertEqual(self.monitor.snapshot()['status_ms']['p50'], 250)
        self.monitor.feed(frame(0x29, '1.1.20', '1/1/1', 0))
        self.clock.now += 4
        snapshot = self.monitor.snapshot()
        self.assertEqual(snapshot['commands'][0]['missed'], 1)
        self.assertEqual(snapshot['commands'][0]['last_source'], '1.1.20')

    def test_loop_is_reported_and_only_suppressed_when_asked(self):
        for suppress in (False, True):
            monitor = TrafficMonitor(suppress_loops=suppress, clock=self.clock)
            delivered = []
            for n in range(15):
                self.clock.now += 0.05
                delivered.append(monitor.feed(frame(0x29, '1.1.5', '1/2/3', hops=6 - n % 3)))
            self.assertEqual(len(monitor.snapshot()['loops']), 1)
            self.assertEqual(delivered.count(False), 6 if suppress else 0)
        self.clock.now += 30
        self.assertEqual(monitor.snapshot()['loops'], [])

    def test_alternating_keypad_presses_are_not_a_loop(self):
        for n in range(30):
            self.clock.now += 0.15
            self.monitor.feed(frame(0x29, '1.1.5', '1/2/3', n % 2))
        self.assertEqual(self.monitor.snapshot()['loops'], [])

    def test_send_confirmation_and_echo_between_tunnels(self):
        self.monitor.feed(frame(0x11, '0.0.0', '1/2/3'), channel=2)
        self.clock.now += 0.04
        self.monitor.feed(frame(0x29, '1.1.250', '1/2/3'), channel=1)     # the echo
        self.monitor.confirm(frame(0x2E, '1.1.250', '1/2/3'))
        snapshot = self.monitor.snapshot()
        self.assertEqual(snapshot['counts']['total'], 1)
        self.assertEqual(snapshot['confirm_ms']['p50'], 40)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / 't.sqlite3')
        self.writer = store.TelegramWriter(self.path, interval=60)
        for n in range(300):
            self.writer.add((1000.0 + n, 0, 0x1105 + n % 2, cemi_mod.parse_group(f'1/{n % 3}/{n % 5}'), 1,
                             'write', b'\x01', 6, 0))
        self.writer.close()

    def test_filters(self):
        q = lambda **kw: store.query(self.path, **kw)
        self.assertEqual({r['destination'] for r in q(pattern='1/2/*', limit=1000)},
                         {f'1/2/{n}' for n in range(5)})
        self.assertEqual(len(q(pattern='1/*', limit=1000)), 300)
        self.assertEqual({r['destination'] for r in q(pattern='1/2/3')}, {'1/2/3'})
        self.assertEqual({r['destination'] for r in q(addresses=['1/0/0', '1/1/1'])}, {'1/0/0', '1/1/1'})
        self.assertEqual({r['source'] for r in q(source='1.1.6')}, {'1.1.6'})
        newest = q(limit=10)
        self.assertEqual([r['id'] for r in q(before=newest[-1]['id'], limit=1)], [newest[-1]['id'] - 1])
        self.assertEqual(len(q(after=newest[5]['id'])), 5)
        self.assertEqual(len(q(since=1290, until=1294)), 5)
        self.assertEqual(q(addresses=[]), [])
        with self.assertRaises(ValueError):
            q(pattern='1/*/3')

    def test_overview_and_prune(self):
        rows = store.overview(self.path)
        self.assertEqual(sum(r['count'] for r in rows), 300)
        self.writer.max_rows = 50
        db = store.connect(self.path)
        self.writer.prune(db)
        self.assertEqual(db.execute('SELECT COUNT(*) FROM telegrams').fetchone()[0], 50)
        db.close()


def ga(name, dpt=None):
    return dict(name=name, dpt=dict(main=dpt[0], sub=dpt[1]) if dpt else None, data_secure=False,
                communication_object_ids=[])


PROJECT = dict(
    group_addresses={
        '1/0/1': ga('Kitchen ceiling switch', (1, 1)), '1/1/1': ga('Kitchen ceiling dimming', (3, 7)),
        '1/2/1': ga('Kitchen ceiling brightness', (5, 1)), '1/3/1': ga('Kitchen ceiling status', (1, 1)),
        '1/4/1': ga('Kitchen ceiling brightness status', (5, 1)),
        '2/0/1': ga('Lounge blind up/down', (1, 8)), '2/1/1': ga('Lounge blind stop', (1, 7)),
        '2/2/1': ga('Lounge blind position', (5, 1)), '2/3/1': ga('Lounge blind position status', (5, 1)),
        '3/0/1': ga('Office temperature', (9, 1)), '3/1/1': ga('Office setpoint', (9, 1)),
        '3/2/1': ga('Office setpoint status', (9, 1)),
        '4/0/1': ga('Mystery thing'), '5/0/1': ga('Hall scene', (17, 1)),
    },
    functions={'f1': dict(name='Kitchen ceiling', space_id='s1', group_addresses={
        a: {} for a in ('1/0/1', '1/1/1', '1/2/1', '1/3/1', '1/4/1')})},
    locations={'House': dict(identifier='s1', name='Kitchen', devices=[], spaces={})},
    communication_objects={}, devices={}, info={})


class EtsTests(unittest.TestCase):
    def test_entities_and_nothing_dropped(self):
        result = infer(PROJECT)
        by_platform = {e['platform']: e for e in result['entities']}
        light = by_platform['light']
        self.assertEqual((light['name'], light['room'], light['confidence']),
                         ('Kitchen ceiling', 'Kitchen', 'high'))
        self.assertEqual(light['addresses'], {'switch': '1/0/1', 'switch_state': '1/3/1', 'brightness': '1/2/1',
                                              'brightness_state': '1/4/1', 'dim': '1/1/1'})
        self.assertEqual(by_platform['cover']['addresses'],
                         {'move': '2/0/1', 'stop': '2/1/1', 'position': '2/2/1', 'position_state': '2/3/1'})
        self.assertEqual(by_platform['climate']['addresses'],
                         {'temperature': '3/0/1', 'setpoint': '3/1/1', 'setpoint_state': '3/2/1'})
        mapped = {a for e in result['entities'] for a in e['addresses'].values()}
        unmapped = {u['address'] for u in result['unmapped']}
        self.assertEqual(mapped | unmapped, set(PROJECT['group_addresses']))
        self.assertFalse(mapped & unmapped)
        self.assertEqual(unmapped, {'4/0/1', '5/0/1'})

    def test_reimport_keeps_user_edits(self):
        first = infer(PROJECT)
        first['entities'][0].update(name='My name', enabled=False, edited=True)
        second = merge(infer(PROJECT), first)
        self.assertEqual((second['entities'][0]['name'], second['entities'][0]['enabled']), ('My name', False))


class AddressStyleTests(unittest.TestCase):
    def test_two_level_and_free_projects_import_as_three_level(self):
        project = dict(group_addresses={'1/515': ga('Hall switch', (1, 1)), '2564': ga('Hall temperature', (9, 1))},
                       functions={}, locations={}, communication_objects={}, devices={}, info={})
        result = infer(project)
        self.assertEqual(sorted(result['names']), ['1/2/3', '1/2/4'])
        self.assertEqual(len(result['entities']), 2)
        with self.assertRaises(ValueError):
            cemi_mod.parse_group('1/2/3/4')


class SelfHealTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / 'e.json')

    def test_damaged_file_keeps_the_previous_copy(self):
        store_file.save(self.path, 'entities', dict(revision=1, entities=[1]))
        store_file.save(self.path, 'entities', dict(revision=2, entities=[1, 2]))
        Path(self.path).write_text('{half')
        self.assertEqual(store_file.load(self.path, 'entities')['entities'], [1])

    def test_import_can_be_undone(self):
        importer.save(dict(revision=4, entities=[{'id': 'new'}]), self.path)
        self.assertFalse(importer.undo_import(self.path))
        Path(importer.before_import(self.path)).write_text('{"revision": 2, "entities": [{"id": "old"}]}')
        self.assertTrue(importer.undo_import(self.path))
        restored = importer.load(self.path)
        self.assertEqual((restored['entities'], restored['revision']), ([{'id': 'old'}], 5))

    def test_an_empty_result_keeps_working_entities(self):
        working = dict(entities=[dict(id='a', confidence='high')])
        with self.assertRaisesRegex(ValueError, 'were kept'):
            importer.refuse_wipe(dict(entities=[]), working)
        importer.refuse_wipe(dict(entities=[]), dict(entities=[dict(id='m', confidence='manual')]))

    def test_damaged_event_history_is_replaced(self):
        Path(self.path).write_bytes(b'not a database' * 100)
        with patch.object(events, 'DB', self.path):
            events.record('a', 'up', 'ok')
            self.assertEqual(len(events.recent()), 1)
        self.assertTrue(Path(self.path + '.damaged').exists())


class ConfigFallbackTests(unittest.TestCase):
    def test_damaged_file_runs_last_good(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(config, 'CONFIG_FILE', str(Path(tmp) / 'c.json')), \
                    patch.object(config, 'OPTIONS_FILE', str(Path(tmp) / 'o.json')):
                saved = config.load_config()
                saved['interfaces'] = [dict(id='a', name='A', role='fallback', type='ip', host='10.0.0.1')]
                config.save_config(saved)
                self.assertEqual(config.load_runtime_config()[1], '')
                Path(config.CONFIG_FILE).write_text('{broken')
                cfg, warning = config.load_runtime_config()
                self.assertEqual(cfg['interfaces'][0]['host'], '10.0.0.1')
                self.assertIn('last working', warning)


def rule(**changes):
    base = {'id': 'r', 'name': 'Hall', 'when': {'address': '1/0/1', 'value': 'on'},
            'then': [{'address': '2/0/1', 'value': 'toggle'},
                     {'address': '2/0/2', 'value': 'off', 'delay': 60}]}
    return {**base, **changes}


@unittest.skipIf(Rules is None, 'xknx not installed')
class RuleTests(unittest.TestCase):
    def setUp(self):
        self.clock, self.sent, self.timers = Clock(), [], []

        class Timer:
            def __init__(timer, run):
                timer.run, timer.cancelled = run, False

            def cancel(timer):
                timer.cancelled = True

        def schedule(_delay, run):
            self.timers.append(Timer(run))
            return self.timers[-1]

        self.rules = Rules(lambda a, p: self.sent.append((a, p.value)), schedule, clock=self.clock)

    def press(self, value=1, source='1.1.5', gap=1):
        self.clock.now += gap
        self.rules.on_write('1/0/1', source, DPTBinary(value))

    def test_trigger_toggle_and_restarting_timer(self):
        self.rules.load([rule()])
        self.press(0)                               # wrong value
        self.press()                                # toggle target still unknown
        self.assertEqual(self.sent, [])
        self.rules.observe('2/0/1', DPTBinary(0))
        self.press()
        self.press()
        self.assertEqual(self.sent, [('2/0/1', 1), ('2/0/1', 0)])
        self.assertEqual([t.cancelled for t in self.timers], [True, True, False])
        self.timers[-1].run()
        self.assertEqual(self.sent[-1], ('2/0/2', 0))

    def test_source_and_condition(self):
        self.rules.load([rule(**{'when': {'address': '1/0/1', 'source': '1.1.5'},
                                 'if': [{'address': '3/0/1', 'value': 'off'}],
                                 'then': [{'address': '2/0/1', 'value': 'on'}]})])
        self.press()                                # condition unknown
        self.rules.observe('3/0/1', DPTBinary(0))
        self.press(source='1.1.9')
        self.assertEqual(self.sent, [])
        self.press()
        self.assertEqual(self.sent, [('2/0/1', 1)])

    def test_runaway_rule_is_paused(self):
        self.rules.load([rule(then=[{'address': '2/0/1', 'value': 'on'}])])
        for _ in range(25):
            self.press(gap=0.1)
        self.assertEqual(len(self.sent), 10)
        self.assertTrue(self.rules.status()['r']['paused'])

    def test_validation_names_the_rule(self):
        for bad in (rule(then=[]), rule(then=[{'address': '99/0/0', 'value': 'on'}]),
                    rule(then=[{'address': '2/0/1', 'value': 'warm', 'dpt': '9.001'}]), rule(name='')):
            with self.assertRaises(ValueError):
                validate([bad])
        with self.assertRaisesRegex(ValueError, '^Hall:'):
            validate([rule(then=[])])


class Gateway:
    """A KNX/IP interface with one UDP tunnel."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.settimeout(.2)
        self.address = self.sock.getsockname()
        self.peer, self.requests, self.acks, self.seq, self.running = None, [], 0, 0, True
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def send(self, service, body):
        self.sock.sendto(make_frame(service, body), self.peer)

    def run(self):
        while self.running:
            try:
                raw, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                if self.running:
                    continue
                return
            service, body = parse_frame(raw)
            if service == CONNECT_REQ:
                self.peer = addr
                self.send(CONNECT_RESP, bytes([9, 0]) + make_hpai(*self.address) + b'\x04\x04\x11\xfa')
            elif service == CONNSTATE_REQ:
                self.send(CONNSTATE_RESP, bytes([9, 0]))
            elif service == DISCONNECT_REQ:
                self.send(DISCONNECT_RESP, bytes([9, 0]))
            elif service == TUNNELLING_REQ:
                self.requests.append(body)
                self.send(TUNNELLING_ACK, bytes([4, 9, body[2], 0]))
            elif service == TUNNELLING_ACK:
                self.acks += 1

    def telegram(self, data, seq=None):
        self.send(TUNNELLING_REQ, bytes([4, 9, self.seq if seq is None else seq, 0]) + data)
        if seq is None:
            self.seq += 1

    def close(self):
        self.running = False
        self.sock.close()
        self.thread.join(1)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@unittest.skipIf(Engine is None, 'xknx not installed')
class EndToEndTests(unittest.TestCase):
    """Real engine (xknx) -> real proxy -> simulated gateway, and back."""

    def run_through(self, protocol):
        from flappy.proxy import server, session
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        backend = Path(tmp.name) / 'backend'
        gateway = Gateway()
        self.addCleanup(gateway.close)
        backend.write_text(f'127.0.0.1:{gateway.address[1]}:udp')
        for target, name, value in [(session, 'BACKEND_FILE', str(backend)),
                                    (session, 'BACKEND_REJECT_FILE', str(Path(tmp.name) / 'reject')),
                                    (store, 'DB', str(Path(tmp.name) / 'telegrams.sqlite3'))]:
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        port = free_port()
        with patch.object(server.signal, 'signal'):
            proxy = server.KNXProxy(port)
        proxy.udp.start()
        proxy.tcp.start()

        def stop_proxy():
            proxy.running = False
            proxy.udp.stop()
            proxy.tcp.stop()
            for sess in proxy.sessions.get_all():
                sess.close()
            proxy.writer.close()
        self.addCleanup(stop_proxy)

        published = {}
        entity = dict(id='abc', platform='switch', name='Fan', room='', enabled=True,
                      addresses=dict(switch='1/0/1', switch_state='1/3/1'),
                      dpt=dict(switch='1.001', switch_state='1.001'))

        async def scenario():
            engine = Engine(dict(frontend_protocol=protocol, listen_port=port))
            engine.loop, engine.stop, engine.outbox = asyncio.get_running_loop(), asyncio.Event(), asyncio.Queue()
            engine.bridge = Bridge(published.__setitem__, engine.send)
            engine.bridge.load([entity])
            engine.publish = published.__setitem__
            engine.rules.load([{'id': 'r', 'name': 'Keypad', 'when': {'address': '5/0/1'},
                                'then': [{'address': '5/0/2', 'value': 'on'}]}])
            sender = asyncio.create_task(engine.sender())
            await engine.connect_bus()

            async def until(condition):
                for _ in range(100):
                    if condition():
                        return
                    await asyncio.sleep(0.05)
                self.fail(f'timed out; published={published} requests={gateway.requests}')

            # After connecting, the engine reads the status address.
            await until(lambda: len(gateway.requests) == 1)
            # Bus -> Home Assistant, with a retransmission that must not repeat.
            status = frame(0x29, '1.1.3', '1/3/1')
            gateway.telegram(status)
            gateway.telegram(status, seq=0)
            await until(lambda: published.get('flappy/abc/switch_state') == 'ON')
            # Home Assistant -> bus.
            engine.on_message('flappy/abc/switch/set', 'ON', False)
            await until(lambda: len(gateway.requests) == 2)
            engine.on_message('flappy/abc/switch/set', 'ON', True)      # retained: ignored
            engine.on_message('flappy/abc/switch/set', 'OFF', False)
            await until(lambda: len(gateway.requests) == 3)
            await asyncio.sleep(0.3)
            # A keypad press is answered by a rule, with no MQTT involved.
            gateway.seq = 1
            gateway.telegram(frame(0x29, '1.1.9', '5/0/1'))
            await until(lambda: len(gateway.requests) == 4)
            sender.cancel()
            await engine.xknx.stop()
            return engine

        engine = asyncio.run(scenario())
        self.assertEqual([r[2] for r in gateway.requests], [0, 1, 2, 3])      # ordered, none repeated
        self.assertEqual(engine.received, 2)
        self.assertEqual(gateway.acks, 3)       # both copies acknowledged to the gateway
        counts = proxy.monitor.snapshot()['counts']
        self.assertEqual((counts['received'], counts['sent']), (2, 4))

    def test_udp_frontend(self):
        self.run_through('udp')

    def test_tcp_frontend(self):
        self.run_through('tcp')

    def test_heartbeat_for_unknown_session_is_refused(self):
        from flappy.proxy import server
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
                patch.object(store, 'DB', str(Path(tmp) / 't.db')), patch.object(server.signal, 'signal'):
            proxy = server.KNXProxy(free_port())
            self.assertEqual(parse_frame(proxy._heartbeat_reply(42)), (CONNSTATE_RESP, bytes([42, 0x21])))
            proxy.writer.close()


if __name__ == '__main__':
    unittest.main()
