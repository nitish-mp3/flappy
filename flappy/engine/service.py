"""The in-add-on KNX integration.

Holds a tunnel through the local proxy (so it inherits failover) and talks to
Home Assistant over MQTT discovery. It keeps running while Home Assistant Core
restarts. After its own restart it restores cached states, then reads the bus.
Commands are never queued or replayed: one that arrives while the bus or broker
is down is dropped, so a house never acts on stale orders.
"""
import asyncio
import json
import logging
import os
import signal
import time
import urllib.request

from xknx import XKNX
from xknx.core import XknxConnectionState
from xknx.io import ConnectionConfig, ConnectionType
from xknx.telegram import GroupAddress, Telegram
from xknx.telegram.apci import GroupValueRead, GroupValueResponse, GroupValueWrite

from flappy.engine.bridge import (AVAILABILITY, READ_TOPIC, SEND_TOPIC, TELEGRAM_TOPIC, Bridge,
                                  cached_payload, parse_send)
from flappy.engine.rules import RULES_FILE, Rules, load as load_rules
from flappy.ets.importer import ENTITIES_FILE, load
from flappy.ha import export
from flappy.knxip.cemi import canonical
from flappy.manager.config import atomic_write, load_config

log = logging.getLogger('knx_engine')

CACHE_FILE = os.environ.get('FLAPPY_STATE_CACHE', '/data/flappy-state.json')
PUBLISHED_FILE = os.environ.get('FLAPPY_PUBLISHED', '/data/flappy-published.json')
STATUS_FILE = '/run/flappy-engine.json'
READ_PER_SECOND = 8     # well under what one TP line can carry
MQTT_RETRY_AFTER = 60   # then rebuild the client: the broker's credentials may have changed
HA_STATUS = 'homeassistant/status'
# Loopback only: the web page's Control screen sends its telegrams through here.
CONTROL_PORT = int(os.environ.get('FLAPPY_CONTROL_PORT', 8098))


def read_json(path, default):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def mqtt_settings():
    if os.environ.get('MQTT_HOST'):
        return dict(host=os.environ['MQTT_HOST'], port=int(os.environ.get('MQTT_PORT', 1883)),
                    username=os.environ.get('MQTT_USER'), password=os.environ.get('MQTT_PASSWORD'))
    request = urllib.request.Request('http://supervisor/services/mqtt', headers={
        'Authorization': 'Bearer ' + os.environ.get('SUPERVISOR_TOKEN', '')})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)['data']


class Control(asyncio.DatagramProtocol):
    def __init__(self, engine):
        self.engine = engine

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        self.transport.sendto(self.engine.on_control(data), address)


class Engine:
    def __init__(self, config):
        self.config = config
        self.loop = None
        self.xknx = None
        self.mqtt = None
        self.bus_up = False
        self.outbox = None
        self.stamp = None
        self.dropped = 0
        self.received = 0
        self.error = ''
        self.stop = None
        self.bridge = Bridge(self.publish, self.send)
        self.rules = Rules(self.send, lambda delay, run: self.loop.call_later(delay, run))
        self.rules_stamp = None
        self.reading = None
        self.mqtt_seen = 0.0

    # ── MQTT ──────────────────────────────────────────────────────────
    def publish(self, where, payload):
        if self.mqtt and self.mqtt.is_connected():
            self.mqtt.publish(where, payload, qos=1, retain=True)

    async def start_mqtt(self):
        import paho.mqtt.client as mqtt
        # Off the event loop: a slow Supervisor must not delay telegrams or rules.
        settings = await self.loop.run_in_executor(None, mqtt_settings)
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id='flappy-knx-engine')
        if settings.get('username'):
            client.username_pw_set(settings['username'], settings.get('password'))
        client.will_set(AVAILABILITY, 'offline', qos=1, retain=True)
        client.on_connect = lambda *_: self.loop.call_soon_threadsafe(self.on_mqtt_connect)
        client.on_message = lambda _c, _u, m: self.loop.call_soon_threadsafe(
            self.on_message, m.topic, m.payload.decode(errors='replace'), m.retain)
        client.reconnect_delay_set(1, 30)
        client.connect_async(settings['host'], int(settings.get('port', 1883)))
        client.loop_start()
        self.mqtt = client

    def on_mqtt_connect(self):
        self.mqtt.subscribe([('flappy/+/+/set', 1), (SEND_TOPIC, 1), (READ_TOPIC, 1), (HA_STATUS, 1)])
        self.announce()

    def announce(self):
        published = self.bridge.announce(read_json(PUBLISHED_FILE, []))
        atomic_write(PUBLISHED_FILE, json.dumps(sorted(published)))
        self.publish(AVAILABILITY, 'online' if self.bus_up else 'offline')

    def on_message(self, where, text, retained):
        if where == HA_STATUS:
            if text == 'online':        # Home Assistant came back: hand it everything again
                self.announce()
        elif retained:
            log.warning('Ignoring retained command on %s', where)
        elif not self.bus_up:
            self.dropped += 1
        elif where in (SEND_TOPIC, READ_TOPIC):
            try:
                if where == SEND_TOPIC:
                    address, payload = parse_send(text)
                    self.send(address, payload)
                    self.bridge.on_telegram(address, payload)
                else:
                    self.outbox.put_nowait(Telegram(destination_address=GroupAddress(canonical(text)),
                                                    payload=GroupValueRead()))
            except Exception as exc:    # anything an automation can type
                log.warning('Rejected %s %r: %s', where, text, exc)
        else:
            self.bridge.on_command(where, text)

    def on_control(self, data):
        """A command from the Control page. Answers b'ok', or why it was not sent."""
        if not self.bus_up:
            self.dropped += 1
            return b'nobus'
        try:
            request = json.loads(data)
            address, payload = canonical(request['address']), cached_payload(request['payload'])
            self.send(address, payload)
            self.bridge.on_telegram(address, payload)
        except asyncio.QueueFull:
            return b'busy'
        except Exception as exc:    # a malformed datagram must not hurt the engine
            log.warning('Rejected control request: %s', exc)
            return b'bad'
        return b'ok'

    # ── KNX ───────────────────────────────────────────────────────────
    def send(self, address, payload):
        if not self.bus_up:         # never queued for later
            self.dropped += 1
            return
        self.rules.observe(address, payload)
        self.outbox.put_nowait(Telegram(destination_address=GroupAddress(address),
                                        payload=GroupValueWrite(payload)))

    def on_telegram(self, telegram):
        self.received += 1
        # Rules first: nothing below may delay them.
        if isinstance(telegram.payload, GroupValueWrite):
            self.rules.on_write(str(telegram.destination_address), str(telegram.source_address),
                                telegram.payload.value)
        elif isinstance(telegram.payload, GroupValueResponse):
            self.rules.observe(str(telegram.destination_address), telegram.payload.value)
        if isinstance(telegram.payload, GroupValueWrite) and self.mqtt and self.mqtt.is_connected():
            raw = telegram.payload.value.value
            # Not retained: a keypad press is an event, not a state.
            self.mqtt.publish(TELEGRAM_TOPIC, json.dumps(dict(
                address=str(telegram.destination_address), source=str(telegram.source_address),
                raw=raw if isinstance(raw, int) else list(raw))), qos=0)
        if isinstance(telegram.payload, (GroupValueWrite, GroupValueResponse)):
            self.bridge.on_telegram(str(telegram.destination_address), telegram.payload.value)

    def on_connection(self, state):
        if state == XknxConnectionState.CONNECTING:
            return
        self.bus_up = state == XknxConnectionState.CONNECTED
        self.publish(AVAILABILITY, 'online' if self.bus_up else 'offline')
        if self.bus_up:
            self.error = ''
            self.start_resync()
        else:
            self.rules.cancel_all()     # delayed actions must not run late

    async def sender(self):
        while True:
            telegram = await self.outbox.get()
            if self.bus_up:
                await self.xknx.telegrams.put(telegram)
            else:
                self.dropped += 1

    def start_resync(self):
        if self.reading:
            self.reading.cancel()
        self.reading = self.loop.create_task(self.resync())

    async def resync(self):
        for address in sorted({*self.bridge.read_addresses(), *self.rules.read_addresses()}):
            if not self.bus_up:
                return
            await self.xknx.telegrams.put(Telegram(destination_address=GroupAddress(address),
                                                   payload=GroupValueRead()))
            await asyncio.sleep(1 / READ_PER_SECOND)

    async def connect_bus(self):
        """Retry until the proxy has a backend; xknx reconnects by itself afterwards."""
        tcp = self.config['frontend_protocol'] == 'tcp'
        delay = 2
        while not self.stop.is_set():
            self.xknx = XKNX(
                telegram_received_cb=self.on_telegram,
                connection_state_changed_cb=self.on_connection,
                connection_config=ConnectionConfig(
                    connection_type=ConnectionType.TUNNELING_TCP if tcp else ConnectionType.TUNNELING,
                    gateway_ip='127.0.0.1', gateway_port=self.config['listen_port'],
                    local_ip=None if tcp else '127.0.0.1', auto_reconnect=True))
            try:
                await self.xknx.start()
                return
            except Exception as exc:
                self.error = f'KNX: {exc}'
                log.warning('Bus not reachable yet: %s', exc)
                await self.xknx.stop()
                await asyncio.sleep(delay)
                delay = min(30, delay * 2)

    # ── Lifecycle ─────────────────────────────────────────────────────
    def reload(self):
        try:
            stamp = os.path.getmtime(ENTITIES_FILE)
        except OSError:
            return False
        try:
            stamp = (stamp, os.path.getmtime(export.EXPORT_FILE))
        except OSError:
            stamp = (stamp, None)
        if stamp == self.stamp:
            return False
        self.stamp = stamp
        # One owner per entity: what HA's KNX integration took over is not published twice.
        handed = export.exported()
        self.bridge.load([e for e in load()['entities'] if e['id'] not in handed])
        log.info('Loaded %d entities', len(self.bridge.entities))
        return True

    def reload_rules(self):
        try:
            stamp = os.path.getmtime(RULES_FILE)
        except OSError:
            return False
        if stamp == self.rules_stamp:
            return False
        self.rules_stamp = stamp
        self.rules.load(load_rules()['rules'])
        return True

    def save(self):
        atomic_write(CACHE_FILE, json.dumps(self.bridge.cache), durable=False)
        atomic_write(STATUS_FILE, json.dumps(dict(
            timestamp=time.time(), bus=self.bus_up,
            mqtt=bool(self.mqtt and self.mqtt.is_connected()), entities=len(self.bridge.entities),
            telegrams=self.received, dropped_commands=self.dropped, error=self.error, rules=self.rules.status())), durable=False)

    async def keep_mqtt(self):
        if not self.config.get('mqtt_publish'):
            return                  # standalone: no broker needed or wanted
        now = time.monotonic()
        if self.mqtt and self.mqtt.is_connected():
            self.mqtt_seen = now
            if self.bus_up:
                self.error = ''
        elif self.mqtt and now - self.mqtt_seen > MQTT_RETRY_AFTER:
            self.mqtt.loop_stop()
            self.mqtt = None
        if self.mqtt is None:
            try:
                await self.start_mqtt()
                self.mqtt_seen = now
            except Exception as exc:
                self.error = f'MQTT broker not available: {exc}'
                log.warning(self.error)

    async def tick(self):
        await self.keep_mqtt()
        changed = self.reload()
        if changed and self.mqtt:
            self.announce()
        if (self.reload_rules() or changed) and self.bus_up:
            self.start_resync()
        self.save()

    async def run(self):
        self.loop = asyncio.get_running_loop()
        self.stop = asyncio.Event()
        self.outbox = asyncio.Queue(maxsize=256)
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                self.loop.add_signal_handler(sig, self.stop.set)
            except NotImplementedError:
                signal.signal(sig, lambda *_: self.loop.call_soon_threadsafe(self.stop.set))
        self.bridge.cache = read_json(CACHE_FILE, {})
        self.reload()
        self.reload_rules()
        control = None
        try:
            control, _ = await self.loop.create_datagram_endpoint(
                lambda: Control(self), local_addr=('127.0.0.1', CONTROL_PORT))
        except OSError as exc:
            log.error('The Control page cannot send: port %s is in use (%s)', CONTROL_PORT, exc)
        tasks = [self.loop.create_task(self.sender()), self.loop.create_task(self.connect_bus())]
        while not self.stop.is_set():
            try:
                await self.tick()
            except Exception:       # a full disk or a bad file must not stop KNX handling
                log.exception('Engine housekeeping failed; carrying on')
            try:
                await asyncio.wait_for(self.stop.wait(), 2)
            except asyncio.TimeoutError:
                pass
        if control:
            control.close()
        self.publish(AVAILABILITY, 'offline')
        self.rules.cancel_all()
        for task in [*tasks, self.reading]:
            if task:
                task.cancel()
        if self.xknx:
            await self.xknx.stop()
        if self.mqtt:
            self.mqtt.disconnect()
            self.mqtt.loop_stop()
        self.save()


def main():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(name)s] %(levelname)s %(message)s')
    logging.getLogger('xknx').setLevel(logging.WARNING)
    asyncio.run(Engine(load_config()).run())


if __name__ == '__main__':
    main()
