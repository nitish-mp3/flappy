"""Create Flappy's entities inside Home Assistant's own KNX integration.

They are made with the same calls the KNX panel uses, so afterwards they are
ordinary UI entities: edit, rename or delete them there. For that reason an
entity is created once and never written again. Re-running only adds what is new.

Schema verified against Home Assistant 2026.12.
"""
import contextlib
import json
import logging
import os

from flappy.manager.config import atomic_write

log = logging.getLogger('knx_export')

EXPORT_FILE = os.environ.get('FLAPPY_HA_EXPORT', '/data/flappy-ha-export.json')
URL = os.environ.get('HA_WS_URL', 'ws://supervisor/core/websocket')


def exported(path=None):
    """{flappy entity id: Home Assistant entity id} of everything handed over."""
    try:
        with open(path or EXPORT_FILE, encoding='utf-8') as f:
            return dict(json.load(f)['entities'])
    except (OSError, ValueError, KeyError, TypeError):
        return {}


class HomeAssistant:
    def __init__(self, url=None, token=None):
        from websockets.sync.client import connect
        self.ws = connect(url or URL, open_timeout=10, max_size=32 * 1024 * 1024)
        self.last_id = 0
        try:
            self._receive()
            self.ws.send(json.dumps(dict(type='auth', access_token=token or os.environ.get('SUPERVISOR_TOKEN', ''))))
            if self._receive().get('type') != 'auth_ok':
                raise ValueError('Home Assistant refused the add-on. Restart Flappy and try again.')
        except Exception:
            self.close()
            raise

    def _receive(self):
        return json.loads(self.ws.recv(timeout=60))

    def call(self, kind, **data):
        self.last_id += 1
        self.ws.send(json.dumps(dict(data, id=self.last_id, type=kind)))
        while True:
            reply = self._receive()
            if reply.get('id') == self.last_id and reply.get('type') == 'result':
                break
        if not reply.get('success'):
            raise ValueError(reply.get('error', {}).get('message') or f'{kind} failed')
        return reply.get('result')

    def close(self):
        self.ws.close()


def knx_data(entity):
    """(platform, knx options) as HA's KNX panel would send them. ValueError says why not."""
    a, dpt, platform = entity['addresses'], entity.get('dpt', {}), entity['platform']

    def ga(write=None, state=None):
        config = dict(write=a.get(write), state=a.get(state))
        return {key: value for key, value in config.items() if value} or None

    def need(value, what):
        if value is None:
            raise ValueError(f'Home Assistant needs {what} for this type')
        return value

    if platform == 'switch':
        need(a.get('switch'), 'a switch address')
        knx = dict(ga_switch=ga('switch', 'switch_state'))
    elif platform == 'light':
        need(a.get('switch'), 'a switch address')
        knx = dict(ga_switch=ga('switch', 'switch_state'))
        if a.get('brightness'):
            knx['ga_brightness'] = ga('brightness', 'brightness_state')
    elif platform == 'cover':
        need(a.get('move') or a.get('position'), 'an up/down or position address')
        knx = {key: value for key, value in dict(
            ga_up_down=ga('move'), ga_stop=ga('stop'), ga_position_set=ga('position'),
            ga_position_state=ga(state='position_state')).items() if value}
    elif platform == 'climate':
        current = need(ga(state='temperature'), 'a current temperature address')
        target = need(a.get('setpoint') or a.get('setpoint_state'), 'a target temperature address')
        knx = dict(ga_temperature_current=current, target_temperature=dict(
            ga_temperature_target=dict(write=target, state=a.get('setpoint_state') or target)))
    elif platform == 'binary_sensor':
        knx = dict(ga_sensor=need(ga(state='value_state'), 'a status address'))
    elif platform == 'sensor':
        sensor = need(ga(state='value_state'), 'a value address')
        knx = dict(ga_sensor=dict(sensor, dpt=need(dpt.get('value_state'), 'a datapoint type')))
    else:
        raise ValueError(f'{platform} cannot be created')
    return platform, knx


def _reason(reply):
    errors = reply.get('errors') or []
    text = '; '.join(f"{'.'.join(map(str, e.get('path', [])))}: {e.get('error_message', '')}" for e in errors)
    return reply.get('error_base') or text or 'Home Assistant rejected it'


def export(client, entities, create=False, recreate=False, path=None):
    """Plan, or with create=True perform, the hand-over. Never changes what exists."""
    path = path or EXPORT_FILE
    try:
        client.call('knx/get_base_data')
    except ValueError as exc:
        raise ValueError(f'Set up the KNX integration in Home Assistant first ({exc})') from exc
    by_group = client.call('knx/get_entities_by_group') or {}
    done, result, areas = exported(path), [], None
    for entity in entities:
        if not entity.get('enabled'):
            continue
        row = dict(id=entity['id'], name=entity['name'], status='', detail='')
        result.append(row)
        if entity['id'] in done:
            try:
                client.call('knx/get_entity_config', entity_id=done[entity['id']])
                row.update(status='exists', detail=done[entity['id']])
                continue
            except ValueError:
                if not recreate:
                    row.update(status='removed', detail='Deleted in Home Assistant, so not created again')
                    continue
        try:
            platform, knx = knx_data(entity)
            # Only addresses the entity controls or reports; a shared stop address is fine.
            taken = [address for key, address in entity['addresses'].items()
                     if key != 'stop' and by_group.get(address)]
            if taken:
                row.update(status='skipped', detail=f'{taken[0]} is already used by a KNX entity')
                continue
            if not create:
                row['status'] = 'new'
                continue
            reply = client.call('knx/create_entity', platform=platform,
                                data=dict(entity=dict(name=entity['name'], entity_category=None), knx=knx))
            if not reply.get('success'):
                row.update(status='failed', detail=_reason(reply))
                continue
            done[entity['id']] = reply['entity_id']
            # Written after each one, so an interruption cannot cause duplicates later.
            atomic_write(path, json.dumps(dict(entities=done)))
            row.update(status='created', detail=reply['entity_id'])
        except ValueError as exc:
            row.update(status='failed', detail=str(exc))
            continue
        room = entity.get('room')
        if room:
            with contextlib.suppress(ValueError, KeyError):     # the entity exists either way
                if areas is None:
                    areas = {x['name'].lower(): x['area_id'] for x in client.call('config/area_registry/list')}
                if room.lower() not in areas:
                    areas[room.lower()] = client.call('config/area_registry/create', name=room)['area_id']
                client.call('config/entity_registry/update', entity_id=reply['entity_id'],
                            area_id=areas[room.lower()])
    counts = {}
    for row in result:
        counts[row['status']] = counts.get(row['status'], 0) + 1
    log.info('KNX integration export (%s): %s', 'create' if create else 'preview', counts)
    return dict(counts=counts, entities=result)
