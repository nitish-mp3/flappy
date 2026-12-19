import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from flappy.ha import export

try:
    from websockets.sync.server import serve
except ImportError:
    serve = None


class FakeHomeAssistant:
    """Answers the calls the KNX panel makes."""

    def __init__(self):
        self.entities, self.areas, self.assigned, self.by_group = {}, [], {}, {}
        self.server = serve(self.handle, '127.0.0.1', 0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f'ws://127.0.0.1:{self.server.socket.getsockname()[1]}'

    def handle(self, ws):
        ws.send(json.dumps(dict(type='auth_required')))
        ok = json.loads(ws.recv())['access_token'] == 'secret'
        ws.send(json.dumps(dict(type='auth_ok' if ok else 'auth_invalid')))
        for raw in ws:
            msg = json.loads(raw)
            try:
                result, success = self.answer(msg), True
            except KeyError:
                result, success = None, False
            ws.send(json.dumps(dict(id=msg['id'], type='result', success=success, result=result,
                                    error=dict(message='unknown'))))

    def answer(self, msg):
        kind = msg['type']
        if kind == 'knx/get_base_data':
            return {}
        if kind == 'knx/get_entities_by_group':
            return self.by_group
        if kind == 'knx/get_entity_config':
            return self.entities[msg['entity_id']]
        if kind == 'knx/create_entity':
            name = msg['data']['entity']['name']
            if name == 'Refused':
                return dict(success=False, error_base='DPT not supported', errors=[])
            entity_id = f"{msg['platform']}.{name.lower().replace(' ', '_')}"
            self.entities[entity_id] = msg['data']
            return dict(success=True, entity_id=entity_id)
        if kind == 'config/area_registry/list':
            return self.areas
        if kind == 'config/area_registry/create':
            self.areas.append(dict(name=msg['name'], area_id=msg['name'].lower()))
            return self.areas[-1]
        if kind == 'config/entity_registry/update':
            self.assigned[msg['entity_id']] = msg['area_id']
            return {}
        raise KeyError(kind)


def entity(ident, name, platform='switch', room='', addresses=None, **extra):
    return dict(id=ident, name=name, platform=platform, room=room, enabled=True,
                addresses=addresses or dict(switch=f'1/0/{ident}', switch_state=f'1/1/{ident}'),
                dpt={}, **extra)


@unittest.skipIf(serve is None, 'websockets not installed')
class ExportTests(unittest.TestCase):
    def setUp(self):
        self.ha = FakeHomeAssistant()
        self.addCleanup(self.ha.server.shutdown)
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name) / 'export.json')
        self.client = export.HomeAssistant(self.ha.url, 'secret')
        self.addCleanup(self.client.close)

    def run_export(self, entities, **kwargs):
        return export.export(self.client, entities, path=self.path, **kwargs)

    def test_wrong_token_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'refused'):
            export.HomeAssistant(self.ha.url, 'wrong')

    def test_preview_creates_nothing(self):
        self.assertEqual(self.run_export([entity('1', 'Hall')])['counts'], {'new': 1})
        self.assertEqual(self.ha.entities, {})

    def test_created_once_and_edits_are_left_alone(self):
        items = [entity('1', 'Hall', room='Kitchen'), entity('2', 'Refused'), entity('3', 'Off') | dict(enabled=False)]
        self.assertEqual(self.run_export(items, create=True)['counts'], {'created': 1, 'failed': 1})
        self.assertEqual(self.ha.assigned, {'switch.hall': 'kitchen'})
        self.ha.entities['switch.hall']['entity']['name'] = 'Renamed in HA'
        items[0]['name'] = 'Changed in Flappy'
        counts = self.run_export(items, create=True)['counts']
        self.assertEqual(counts, {'exists': 1, 'failed': 1})
        self.assertEqual(self.ha.entities['switch.hall']['entity']['name'], 'Renamed in HA')

    def test_deleted_in_ha_stays_deleted_unless_asked(self):
        items = [entity('1', 'Hall')]
        self.run_export(items, create=True)
        self.ha.entities.clear()
        self.assertEqual(self.run_export(items, create=True)['counts'], {'removed': 1})
        self.assertEqual(self.run_export(items, create=True, recreate=True)['counts'], {'created': 1})

    def test_address_already_used_is_skipped(self):
        self.ha.by_group = {'1/0/1': [dict(entity_id='switch.mine')]}
        result = self.run_export([entity('1', 'Hall')], create=True)
        self.assertEqual(result['counts'], {'skipped': 1})
        self.assertIn('1/0/1', result['entities'][0]['detail'])

    def test_types_home_assistant_cannot_hold_say_why(self):
        climate = entity('1', 'Office', 'climate', addresses=dict(setpoint='3/1/1'))
        result = self.run_export([climate])
        self.assertEqual(result['counts'], {'failed': 1})
        self.assertIn('current temperature', result['entities'][0]['detail'])


if __name__ == '__main__':
    unittest.main()
