"""
A fresh install finds its own KNX interfaces, so there is nothing to type in.
It only ever acts before a configuration has been saved: once one exists,
including an empty one, what the user chose is left alone.
"""
import json
import logging
import os
import subprocess
import sys

from flappy.manager import config
from flappy.manager.discovery import discover
from flappy.manager.events import record

log = logging.getLogger(__name__)
RESCAN_SECONDS = 60
LIMIT = 8


def _ip():
    try:
        found = discover()
    except OSError as exc:      # the network is not up yet
        log.info('Network search failed: %s', exc)
        return []
    usable = sorted((d for d in found if d['tunnelling']), key=lambda d: (d['host'], d['port']))
    return [dict(name=(d['name'] or d['host'])[:80], type='ip', role='fallback', host=d['host'],
                 port=d['port'], protocol='auto') for d in usable]


def _usb():
    try:
        result = subprocess.run([sys.executable, '-m', 'flappy.usb.bridge', '--discover'],
                                capture_output=True, text=True, timeout=10, check=True)
        found = json.loads(result.stdout)['devices']
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        log.info('USB search failed: %s', exc)
        return []
    return [dict(name=(' '.join(filter(None, (d.get('vendor'), d.get('product')))) or 'USB interface')[:80],
                 type='usb', role='fallback', device=d['path'], serial=d.get('serial') or '',
                 vendor_id=d.get('vendor_id') or '', product_id=d.get('product_id') or '')
            # "Unknown" is any HID device, a keyboard for one. Only known KNX makers are added unasked.
            for d in found if d.get('vendor') != 'Unknown']


def needed():
    try:
        return not os.path.exists(config.CONFIG_FILE) and not config.load_config()['interfaces']
    except (ValueError, OSError):
        return False


def setup():
    """Saves what is found on the network and USB. True if something was added."""
    if not needed():
        return False
    entries = (_ip() + _usb())[:LIMIT]
    if not entries:
        return False
    for number, item in enumerate(entries, 1):
        item['id'] = f'found-{number}'
    revision = config.load_config()['revision']
    try:
        # Control and rules work straight away. Publishing to Home Assistant stays a choice.
        config.save_config(dict(interfaces=entries, engine_enabled=True, revision=revision))
    except (ValueError, RuntimeError, OSError) as exc:
        log.warning('Could not save the interfaces that were found: %s', exc)
        return False
    message = 'Found and added: ' + ', '.join(item['name'] for item in entries)
    log.info(message)
    try:
        record('', 'setup', message)
    except Exception:
        log.exception('Could not record the first-run setup')
    return True


def keep_looking(stop):
    """For an interface that was off or plugged in later. Restarts Flappy to use it."""
    while not stop.wait(RESCAN_SECONDS):
        if not needed():
            return
        if setup():
            stop.set()      # the service manager starts us again with the new configuration
            return
