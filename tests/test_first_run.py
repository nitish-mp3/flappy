import os
import tempfile
import threading
import unittest
from unittest import mock

from flappy.manager import config, first_run
USB = first_run._usb

GATEWAYS = [dict(host='10.0.0.12', port=3671, name='Upstairs', tunnelling=True),
            dict(host='10.0.0.11', port=3671, name='', tunnelling=True),
            dict(host='10.0.0.13', port=3671, name='Router only', tunnelling=False)]


class FirstRunTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for target, value in (('CONFIG_FILE', os.path.join(folder.name, 'flappy.json')),
                              ('OPTIONS_FILE', os.path.join(folder.name, 'options.json'))):
            patch = mock.patch.object(config, target, value)
            patch.start()
            self.addCleanup(patch.stop)
        for target, value in (('discover', mock.Mock(return_value=GATEWAYS)), ('_usb', mock.Mock(return_value=[])),
                              ('record', mock.Mock())):
            patch = mock.patch.object(first_run, target, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_adds_tunnelling_interfaces_once(self):
        self.assertTrue(first_run.setup())
        saved = config.validate(config.load_config())['interfaces']
        self.assertEqual([(i['host'], i['name']) for i in saved],
                         [('10.0.0.11', '10.0.0.11'), ('10.0.0.12', 'Upstairs')])
        self.assertFalse(first_run.setup())

    def test_an_unrecognised_hid_device_is_not_added(self):
        found = '{"devices": [{"vendor": "Unknown", "path": "/dev/bus/usb/001/002"}, {"vendor": "Weinzierl", "path": "/dev/bus/usb/001/003"}]}'
        with mock.patch.object(first_run.subprocess, 'run', return_value=mock.Mock(stdout=found)):
            self.assertEqual([i['device'] for i in USB()], ['/dev/bus/usb/001/003'])

    def test_leaves_a_saved_configuration_alone(self):
        config.save_config(dict(interfaces=[], revision=0))
        self.assertFalse(first_run.setup())
        self.assertEqual(config.load_config()['interfaces'], [])

    def test_nothing_found_saves_nothing_and_network_errors_are_survived(self):
        first_run.discover.side_effect = OSError('Network is unreachable')
        self.assertFalse(first_run.setup())
        self.assertFalse(os.path.exists(config.CONFIG_FILE))

    def test_later_find_asks_for_a_restart(self):
        stop = threading.Event()
        with mock.patch.object(first_run, 'RESCAN_SECONDS', 0.01):
            first_run.keep_looking(stop)
        self.assertTrue(stop.is_set())


if __name__ == '__main__':
    unittest.main()
