import asyncio
import unittest

from flappy.engine.service import Control, Engine
from flappy.ets.importer import merge
from flappy.web.server import all_names, control_command, send_to_engine

LIGHT = dict(id='l', platform='light', addresses=dict(switch='1/0/1', brightness='1/0/3'),
             dpt=dict(switch='1.001', brightness='5.001'))


class CommandTest(unittest.TestCase):
    def test_commands_become_telegrams(self):
        self.assertEqual(control_command(LIGHT, 'switch', 'ON'), ('1/0/1', 'b1'))
        self.assertEqual(control_command(LIGHT, 'brightness', 128), ('1/0/3', 'a80'))

    def test_refuses_what_the_device_cannot_do(self):
        for key, value in (('switch', 'MAYBE'), ('brightness', 999), ('move', 'OPEN'), ('switch_state', 'ON')):
            with self.assertRaises(ValueError):
                control_command(LIGHT, key, value)


class EngineLinkTest(unittest.IsolatedAsyncioTestCase):
    async def test_round_trip(self):
        engine = Engine(dict(frontend_protocol='udp', listen_port=3671))
        engine.outbox = asyncio.Queue()
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(lambda: Control(engine), local_addr=('127.0.0.1', 0))
        port = transport.get_extra_info('sockname')[1]
        try:
            with self.assertRaisesRegex(ValueError, 'No connection'):
                await asyncio.to_thread(send_to_engine, '1/0/1', 'b1', port)
            engine.bus_up = True
            await asyncio.to_thread(send_to_engine, '1/0/1', 'b1', port)
            telegram = engine.outbox.get_nowait()
            self.assertEqual((str(telegram.destination_address), telegram.payload.value.value), ('1/0/1', 1))
        finally:
            transport.close()

    async def test_standalone_never_looks_for_a_broker(self):
        engine = Engine(dict(mqtt_publish=False))
        await engine.keep_mqtt()
        self.assertIsNone(engine.mqtt)
        self.assertEqual(engine.error, '')


class LabelTest(unittest.TestCase):
    def test_typed_names_win_and_survive_an_import(self):
        data = dict(names={'1/0/1': 'From ETS'}, labels={'1/0/1': dict(name='Hall', dpt='1.001')})
        self.assertEqual(all_names(data), {'1/0/1': 'Hall'})
        self.assertEqual(merge(dict(entities=[]), data)['labels'], data['labels'])


if __name__ == '__main__':
    unittest.main()
