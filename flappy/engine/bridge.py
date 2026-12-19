"""Maps KNX group telegrams to Home Assistant MQTT entities, and commands back.

No I/O here: publish(topic, payload) and send(address, payload) are injected.
"""
import json
import logging

from xknx.dpt import DPTArray, DPTBase, DPTBinary

from flappy import VERSION
from flappy.knxip.cemi import canonical

log = logging.getLogger('knx_engine')

PREFIX = 'flappy'
DISCOVERY = 'homeassistant'
AVAILABILITY = f'{PREFIX}/status'
# For automations: every bus write is announced here, and any address can be written or read.
TELEGRAM_TOPIC = f'{PREFIX}/telegram'
SEND_TOPIC = f'{PREFIX}/send'
READ_TOPIC = f'{PREFIX}/read'
STATE_KEYS = ('switch_state', 'brightness_state', 'position_state', 'value_state', 'temperature',
              'setpoint_state')
# Entities without a status address follow their command address.
SHADOWS = dict(switch='switch_state', brightness='brightness_state', setpoint='setpoint_state',
               position='position_state')


def transcoder(dpt):
    # A subtype xknx does not know still decodes as its main type.
    return (DPTBase.parse_transcoder(dpt) or DPTBase.parse_transcoder(dpt.split('.')[0])) if dpt else None


def payload_bytes(payload):
    """A stable text form of a KNX payload for the state cache."""
    if isinstance(payload, DPTBinary):
        return f'b{payload.value}'
    return 'a' + bytes(payload.value).hex()


def cached_payload(text):
    return DPTBinary(int(text[1:])) if text[0] == 'b' else DPTArray(tuple(bytes.fromhex(text[1:])))


def decode(dpt, key, payload):
    """KNX payload -> the string Home Assistant expects, or None."""
    raw = payload.value
    if isinstance(payload, DPTBinary):
        return 'ON' if raw else 'OFF'
    if not raw:
        return None
    if key == 'brightness_state':
        return str(raw[0])
    if key == 'position_state':
        return str(100 - round(raw[0] * 100 / 255))     # KNX 0% is open, HA 100 is open
    codec = transcoder(dpt)
    if codec is None:
        return bytes(raw).hex()
    value = codec.from_knx(payload)
    value = getattr(value, 'value', value)
    return str(round(value, 2) if isinstance(value, float) else value)


def encode(dpt, key, text):
    """Home Assistant command -> KNX payload. Raises ValueError on anything odd."""
    if key in ('switch', 'move', 'stop'):
        values = dict(ON=1, OFF=0, CLOSE=1, OPEN=0, STOP=1)
        return DPTBinary(values[text])
    number = float(text)
    if key == 'brightness':
        if not 0 <= number <= 255:
            raise ValueError('brightness out of range')
        return DPTArray((int(number),))
    if key == 'position':
        if not 0 <= number <= 100:
            raise ValueError('position out of range')
        return DPTArray((round((100 - number) * 255 / 100),))
    codec = transcoder(dpt)
    if codec is None:
        raise ValueError(f'Cannot encode datapoint type {dpt}')
    return codec.to_knx(number)


def parse_send(text):
    """{"address": "1/2/3", "value": 21.5, "dpt": "9.001"} -> (address, payload)."""
    request = json.loads(text)
    address = canonical(request['address'])
    return address, to_payload(str(request.get('dpt', '1.001')), request['value'])


def to_payload(dpt, value):
    """A typed-in value ("on", 21.5, "50") -> KNX payload. Raises ValueError."""
    main = int(dpt.split('.')[0])
    if main in (1, 2, 3):
        number = {'on': 1, 'off': 0}.get(str(value).lower())
        number = int(value) if number is None else number
        if not 0 <= number < {1: 2, 2: 4, 3: 16}[main]:
            raise ValueError('value out of range')
        return DPTBinary(number)
    codec = transcoder(dpt)
    if codec is None:
        raise ValueError(f'Unknown datapoint type {dpt}')
    try:
        return codec.to_knx(float(value) if isinstance(value, str) else value)
    except Exception as exc:    # xknx raises its own conversion errors
        raise ValueError(f'{value!r} is not a valid {dpt} value') from exc


def topic(entity, key):
    return f'{PREFIX}/{entity["id"]}/{key}'


def discovery_config(entity):
    """(discovery topic, payload) for one entity."""
    a, platform, ident = entity['addresses'], entity['platform'], entity['id']
    config = dict(name=None, unique_id=f'{PREFIX}_{ident}', availability_topic=AVAILABILITY,
                  device=dict(identifiers=[f'{PREFIX}_{ident}'], name=entity['name'], manufacturer='KNX',
                              model='Flappy KNX engine', sw_version=VERSION,
                              **({'suggested_area': entity['room']} if entity.get('room') else {})))

    def state(key, field='state_topic'):
        source = key if key in a else next((c for c, s in SHADOWS.items() if s == key and c in a), None)
        if source:
            config[field] = topic(entity, key)

    def command(key, field='command_topic'):
        if key in a:
            config[field] = topic(entity, key) + '/set'

    if platform in ('switch', 'light'):
        command('switch')
        state('switch_state')
        if platform == 'light' and ('brightness' in a or 'brightness_state' in a):
            command('brightness', 'brightness_command_topic')
            state('brightness_state', 'brightness_state_topic')
            config.update(brightness_scale=255, on_command_type='first')
    elif platform == 'cover':
        command('move')
        command('position', 'set_position_topic')
        state('position_state', 'position_topic')
        if 'move' in a:
            config.update(payload_open='OPEN', payload_close='CLOSE', payload_stop=None)
        if 'stop' in a:
            config['payload_stop'] = 'STOP'
    elif platform == 'climate':
        state('temperature', 'current_temperature_topic')
        command('setpoint', 'temperature_command_topic')
        state('setpoint_state', 'temperature_state_topic')
        config.update(modes=['heat'], min_temp=7, max_temp=35, temp_step=0.5)
    elif platform in ('sensor', 'binary_sensor'):
        state('value_state')
        codec = transcoder(entity.get('dpt', {}).get('value_state'))
        unit = getattr(codec, 'unit', None)
        if platform == 'sensor' and unit:
            config['unit_of_measurement'] = unit
        if entity.get('device_class'):
            config['device_class'] = entity['device_class']
    return f'{DISCOVERY}/{platform}/{PREFIX}_{ident}/config', config


class Bridge:
    def __init__(self, publish, send):
        self.publish, self.send = publish, send
        self.entities = []
        self.states = {}        # address -> [(entity, key, dpt)]
        self.commands = {}      # topic -> (entity, key, address, dpt)
        self.cache = {}         # address -> payload text
        self.published = set()  # discovery topics

    def load(self, entities, cache=None):
        self.entities = [e for e in entities if e.get('enabled')]
        self.states, self.commands = {}, {}
        self.cache.update(cache or {})
        for item in self.entities:
            a, dpts = item['addresses'], item.get('dpt', {})
            for key, address in a.items():
                if key in STATE_KEYS:
                    self.states.setdefault(address, []).append((item, key, dpts.get(key)))
                    continue
                shadow = SHADOWS.get(key)
                if shadow and shadow not in a:      # no status address: follow the command
                    self.states.setdefault(address, []).append((item, shadow, dpts.get(key)))
                if key != 'dim':
                    self.commands[topic(item, key) + '/set'] = (item, key, address, dpts.get(key))
            if item['platform'] == 'cover' and 'stop' in a:
                # HA sends STOP to the move command topic.
                self.commands.setdefault(topic(item, 'stop') + '/set', (item, 'stop', a['stop'], None))

    def read_addresses(self):
        """Addresses worth reading after a start, so states are right again."""
        return sorted({address for item in self.entities for key, address in item['addresses'].items()
                       if key in STATE_KEYS})

    def announce(self, previously=()):
        """(Re)publish discovery and cached states; retract entities that are gone."""
        current = {}
        for item in self.entities:
            where, config = discovery_config(item)
            current[where] = config
        for stale in (set(previously) | self.published) - set(current):
            self.publish(stale, '')
        for where, config in current.items():
            self.publish(where, json.dumps(config))
        self.published = set(current)
        for address, text in self.cache.items():
            self._publish_state(address, cached_payload(text))
        return self.published

    def on_telegram(self, address, payload):
        if address in self.states:
            self.cache[address] = payload_bytes(payload)
            self._publish_state(address, payload)

    def _publish_state(self, address, payload):
        for item, key, dpt in self.states.get(address, []):
            try:
                value = decode(dpt, key, payload)
            except Exception as exc:    # one bad datapoint must not stop the rest
                log.warning('Cannot decode %s for %s: %s', address, item['name'], exc)
                continue
            if value is not None:
                self.publish(topic(item, key), value)

    def on_command(self, where, text):
        """Returns True if a telegram was sent."""
        entry = self.commands.get(where)
        if not entry:
            return False
        item, key, address, dpt = entry
        if key == 'move' and text == 'STOP':
            address = item['addresses'].get('stop')
            key = 'stop'
            if not address:
                return False
        try:
            payload = encode(dpt, key, text)
        except (KeyError, ValueError, TypeError) as exc:
            log.warning('Ignoring command %r for %s: %s', text, item['name'], exc)
            return False
        self.send(address, payload)
        self.on_telegram(address, payload)
        return True
