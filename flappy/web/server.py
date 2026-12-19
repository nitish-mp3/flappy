"""REST API and static files for the Home Assistant ingress UI."""
import http.server
import json
import logging
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from flappy import VERSION

log = logging.getLogger('knx_webui')

APP_DIR = Path(__file__).resolve().parents[2]
WWW_DIR = str(APP_DIR / 'www')
STATE_FILE = "/run/knx-failover.state"
METRICS_FILE = "/run/knx-metrics.json"
BACKEND_FILE = "/run/knx-active-backend"
INTERFACES_FILE = '/run/flappy-interfaces.json'
TRAFFIC_FILE = '/run/flappy-traffic.json'
ENGINE_FILE = '/run/flappy-engine.json'
MAX_PROJECT = 100 * 1024 * 1024
DISCOVERY_LOCK = threading.Lock()
RESTART_LOCK = threading.Lock()
IMPORT_LOCK = threading.Lock()
EXPORT_LOCK = threading.Lock()
EDIT_LOCK = threading.Lock()
SUPERVISOR_TOKEN = os.environ.get('SUPERVISOR_TOKEN', '')
MIME = {'.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'application/javascript',
        '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon'}
PLATFORMS = ('light', 'switch', 'cover', 'climate', 'sensor', 'binary_sensor')


def manual_entity(spec):
    """An entity typed in by hand, for sites without an ETS file."""
    from flappy.ets.infer import entity_id
    from flappy.knxip.cemi import canonical
    platform = spec.get('platform')
    keys = dict(switch=('switch', 'switch_state'), light=('switch', 'switch_state', 'brightness', 'brightness_state'),
                cover=('move', 'stop', 'position', 'position_state'),
                climate=('temperature', 'setpoint', 'setpoint_state'), sensor=('value_state',),
                binary_sensor=('value_state',))
    dpts = dict(switch='1.001', switch_state='1.001', brightness='5.001', brightness_state='5.001',
                move='1.008', stop='1.007', position='5.001', position_state='5.001', temperature='9.001',
                setpoint='9.001', setpoint_state='9.001')
    if platform not in keys:
        raise ValueError('Choose an entity type')
    addresses = {}
    for key in keys[platform]:
        value = str(spec.get('addresses', {}).get(key, '')).strip()
        if value:
            addresses[key] = canonical(value)
    if not addresses:
        raise ValueError('Enter at least one group address')
    name = str(spec.get('name', '')).strip()[:80]
    if not name:
        raise ValueError('Enter a name')
    dpt = {key: dpts.get(key) for key in addresses}
    if 'value_state' in dpt:
        dpt['value_state'] = str(spec.get('dpt') or ('1.001' if platform == 'binary_sensor' else '9.001'))
    return dict(id=entity_id(platform, addresses), platform=platform, name=name,
                room=str(spec.get('room', '')).strip()[:80], addresses=addresses, dpt=dpt,
                confidence='manual', enabled=True, edited=True)


def all_names(data):
    """ETS names, overridden by the ones typed in by hand."""
    typed = {a: label['name'] for a, label in data.get('labels', {}).items() if label.get('name')}
    return {**data.get('names', {}), **typed}


def _ets_names():
    from flappy.ets.importer import load
    return all_names(load())


def control_command(entity, key, value):
    """(group address, payload text) for one button or slider of a device."""
    from flappy.engine.bridge import encode, payload_bytes
    if key not in ('switch', 'brightness', 'move', 'stop', 'position', 'setpoint'):
        raise ValueError('This cannot be controlled')
    address = entity['addresses'].get(key)
    if not address:
        raise ValueError(f'This device has no {key} address')
    try:
        return address, payload_bytes(encode(entity.get('dpt', {}).get(key), key, str(value)))
    except KeyError as exc:
        raise ValueError(f'Unknown command {value!r}') from exc


def send_to_engine(address, payload, port=None):
    """Hands a command to the engine and waits to hear that it went out."""
    from flappy.engine.service import CONTROL_PORT
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
        link.settimeout(1.5)
        try:
            link.connect(('127.0.0.1', port or CONTROL_PORT))
            link.send(json.dumps(dict(address=address, payload=payload)).encode())
            answer = link.recv(16)
        except OSError as exc:
            raise ValueError('Control is still starting. Try again in a few seconds.') from exc
    if answer == b'nobus':
        raise ValueError('No connection to the KNX bus, so nothing was sent.')
    if answer != b'ok':
        raise ValueError('The command could not be sent. Try again.')


def _rules():
    from flappy.engine.rules import load
    return load()['rules']


def read_json(path, default=None):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {} if default is None else default


def run_module(args, timeout, env=None):
    return subprocess.run([sys.executable, '-m', *args], capture_output=True, text=True, timeout=timeout,
                          cwd=APP_DIR, env=dict(os.environ, PYTHONPATH=str(APP_DIR), **(env or {})))


class APIHandler(http.server.BaseHTTPRequestHandler):
    server_version = f'Flappy/{VERSION}'

    def log_message(self, fmt, *args):
        log.debug(fmt % args)

    def _authorized(self):
        # Ingress authenticates users. Trust the socket peer, never forwarded headers.
        if self.client_address[0] not in ('172.30.32.2', '127.0.0.1', '::1'):
            self._json({'error': 'Open Flappy through Home Assistant ingress'}, 403)
            return False
        return True

    def _send(self, body, content_type, status=200, extra=()):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-cache, no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data, status=200):
        self._send(json.dumps(data).encode(), 'application/json; charset=utf-8', status)

    def _read_body(self) -> bytes:
        length = int(self.headers.get('Content-Length', 0))
        if not 0 <= length <= 1024 * 1024:
            raise ValueError('Request too large')
        self.connection.settimeout(10)
        return self.rfile.read(length) if length > 0 else b''

    # ── Routing ───────────────────────────────────────────────────────
    def do_GET(self):
        if not self._authorized():
            return
        url = urlparse(self.path)
        path = url.path.rstrip('/')
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        routes = {
            '/api/status': self._api_status,
            '/api/config': self._api_get_config,
            '/api/metrics': lambda: self._json(read_json(METRICS_FILE)),
            '/api/usb': self._api_usb_discover,
            '/api/interfaces': self._api_interfaces,
            '/api/events': self._api_events,
            '/api/traffic': lambda: self._json(read_json(TRAFFIC_FILE)),
            '/api/engine': lambda: self._json(read_json(ENGINE_FILE)),
            '/api/entities': self._api_entities,
            '/api/rules': self._api_rules,
            '/api/telegrams': lambda: self._api_telegrams(query),
            '/api/addresses': self._api_addresses,
            '/api/diagnostics': self._api_diagnostics,
            '/api/version': lambda: self._json({'version': VERSION}),
        }
        try:
            if path in routes:
                routes[path]()
            else:
                self._static(path.lstrip('/') or 'index.html')
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            log.exception('GET %s failed', path)
            self._json({'error': str(exc)}, 500)

    def _static(self, relative):
        root = os.path.realpath(WWW_DIR)
        target = os.path.realpath(os.path.join(root, relative))
        if os.path.commonpath([target, root]) != root or not os.path.isfile(target):
            self.send_error(404)
            return
        with open(target, 'rb') as f:
            self._send(f.read(), MIME.get(os.path.splitext(target)[1].lower(), 'application/octet-stream'))

    def do_POST(self):
        if not self._authorized():
            return
        path = urlparse(self.path).path.rstrip('/')
        if path == '/api/ets':
            self._api_import()
            return
        try:
            body = self._read_body()
        except (ValueError, socket.timeout):
            self._json({'error': 'Invalid or oversized request (limit 1 MiB)'}, 400)
            return
        routes = {'/api/config': lambda: self._api_set_config(body),
                  '/api/discover': lambda: self._api_discover(body),
                  '/api/select': lambda: self._api_select(body),
                  '/api/entities': lambda: self._api_set_entities(body),
                  '/api/rules': lambda: self._api_set_rules(body),
                  '/api/export': lambda: self._api_export(body),
                  '/api/control': lambda: self._api_control(body),
                  '/api/restart': self._api_restart,
                  '/api/health': lambda: self._api_health_probe(body)}
        if path in routes:
            routes[path]()
        else:
            self.send_error(404)

    # ── Status and history ────────────────────────────────────────────
    def _api_status(self):
        state = _read_state_file()
        metrics = read_json(METRICS_FILE)
        self._json({
            'state': state.get('state', 'UNKNOWN'), 'backend': _read_backend_file(), 'version': VERSION,
            'active_sessions': metrics.get('active_sessions', 0),
            'max_sessions': metrics.get('max_sessions', 8),
            'total_failovers': metrics.get('total_failovers', 0),
            'uptime_s': metrics.get('uptime_s', 0), 'sessions': metrics.get('sessions', []),
        })

    def _api_events(self):
        from flappy.manager.events import recent
        self._json({'events': recent()})

    def _api_telegrams(self, query):
        from flappy.monitor import store
        try:
            number = {k: float(query[k]) for k in ('since', 'until') if query.get(k)}
            ids = {k: int(query[k]) for k in ('before', 'after', 'limit') if query.get(k)}
            names = _ets_names()
            addresses, pattern = None, query.get('address', '').strip()
            if query.get('watch'):
                addresses = [a for a in query['watch'].split(',') if a]
            elif pattern and not re.fullmatch(r'[\d/*]+', pattern):
                # Not an address: match it against the ETS names.
                needle = pattern.lower()
                addresses, pattern = [a for a, n in names.items() if needle in n.lower()], ''
            rows = store.query(addresses=addresses, pattern=pattern or None, source=query.get('source') or None,
                               kind=query.get('kind') or None, **number, **ids)
            for row in rows:
                row['name'] = names.get(row['destination'], '')
            self._json({'telegrams': rows})
        except ValueError as exc:
            self._json({'error': f'Check the filter: {exc}'}, 400)

    def _api_addresses(self):
        from flappy.monitor import store
        names = _ets_names()
        rows = store.overview()
        for row in rows:
            row['name'] = names.get(row['address'], '')
        self._json({'addresses': rows})

    def _api_diagnostics(self):
        """One file with everything support needs. Passwords are never included."""
        from flappy.manager.config import load_config
        from flappy.manager.events import recent
        config = load_config()
        for item in [config, *config['interfaces']]:
            for key in [k for k in item if 'password' in k]:
                del item[key]
        report = dict(version=VERSION, generated=time.time(), config=config, state=_read_state_file(),
                      interfaces=read_json(INTERFACES_FILE), sessions=read_json(METRICS_FILE),
                      traffic=read_json(TRAFFIC_FILE), engine=read_json(ENGINE_FILE), events=recent(500),
                      rules=_rules())
        self._send(json.dumps(report, indent=2).encode(), 'application/json',
                   extra=[('Content-Disposition', 'attachment; filename="flappy-diagnostics.json"')])

    # ── Configuration ─────────────────────────────────────────────────
    def _api_get_config(self):
        from flappy.manager.config import load_config
        cfg = load_config()
        for key in list(cfg):
            if 'password' in key:
                del cfg[key]
        for item in cfg['interfaces']:
            for key in ('device_password', 'user_password'):
                item[key + '_set'] = bool(item.pop(key, ''))
        self._json(cfg)

    def _api_set_config(self, body):
        from flappy.manager.config import save_config, load_config
        try:
            updates = json.loads(body)
            if not isinstance(updates, dict):
                raise ValueError('Expected a JSON object')
            old = {i['id']: i for i in load_config()['interfaces']}
            for item in updates.get('interfaces', []):
                for key in ('device_password', 'user_password'):
                    if key not in item and item.get('id') in old:
                        item[key] = old[item['id']].get(key, '')
                    item.pop(key + '_set', None)
            cfg = save_config(updates)
            self._json(dict(ok=True, persisted=True, revision=cfg['revision'],
                            needs_restart=True, message='Saved. Restart to apply.'))
        except RuntimeError as exc:
            self._json({'error': str(exc)}, 409)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            self._json({'error': str(exc)}, 400)
        except OSError:
            log.exception('Configuration save failed')
            self._json({'error': 'Could not persist configuration; previous configuration retained'}, 500)

    # ── ETS project and entities ──────────────────────────────────────
    def _api_control(self, body):
        from flappy.ets.importer import load
        from flappy.manager.config import load_config
        try:
            request = json.loads(body)
            entity = next((e for e in load()['entities'] if e['id'] == request['id']), None)
            if not entity:
                raise ValueError('That device no longer exists')
            if not load_config().get('engine_enabled'):
                raise ValueError('Turn control on first')
            send_to_engine(*control_command(entity, request['key'], request['value']))
            self._json({'ok': True})
        except (ValueError, KeyError, TypeError) as exc:
            self._json({'error': str(exc)}, 400)

    def _api_entities(self):
        from flappy.ets.importer import before_import, load
        data = load()
        data['names'] = all_names(data)
        data['can_undo'] = os.path.isfile(before_import())
        self._json(data)

    def _api_set_entities(self, body):
        from flappy.ets import importer
        try:
            update = json.loads(body)
            if update.get('undo_import'):
                with EDIT_LOCK:
                    done = importer.undo_import()
                self._json({'ok': True} if done else {'error': 'There is no earlier import to go back to'},
                           200 if done else 400)
                return
            if 'label' in update:
                from flappy.knxip.cemi import canonical
                address = canonical(str(update['label']['address']))
                name = str(update['label'].get('name', '')).strip()[:80]
                dpt = str(update['label'].get('dpt', ''))
                if dpt and not re.fullmatch(r'\d{1,3}\.\d{3}', dpt):
                    raise ValueError('Choose a datapoint type from the list')
                with EDIT_LOCK:
                    data = importer.load()
                    labels = data.setdefault('labels', {})
                    if name or dpt:
                        labels[address] = dict(name=name, dpt=dpt)
                    else:
                        labels.pop(address, None)
                    importer.save(data)
                self._json({'ok': True})
                return
            changes = {c['id']: c for c in update['changes']}
            with EDIT_LOCK:
                data = importer.load()
                if update.get('revision') != data.get('revision', 0):
                    self._json({'error': 'Entities changed elsewhere. Reload and try again.'}, 409)
                    return
                if update.get('add'):
                    data['entities'].append(manual_entity(update['add']))
                for item in data['entities']:
                    change = changes.get(item['id'])
                    if not change:
                        continue
                    if 'enabled' in change:
                        item['enabled'] = bool(change['enabled'])
                    if str(change.get('name', '')).strip():
                        item['name'] = str(change['name']).strip()[:80]
                    if 'room' in change:
                        item['room'] = str(change['room']).strip()[:80]
                    if change.get('platform') in PLATFORMS:
                        item['platform'] = change['platform']
                    item['edited'] = True
                data['revision'] = data.get('revision', 0) + 1
                importer.save(data)
            self._json({'ok': True, 'revision': data['revision']})
        except (ValueError, KeyError, TypeError) as exc:
            self._json({'error': str(exc)}, 400)

    def _api_rules(self):
        from flappy.engine.rules import load
        self._json(load())

    def _api_set_rules(self, body):
        from flappy.engine import rules
        try:
            update = json.loads(body)
            cleaned = rules.validate(update['rules'])
            with EDIT_LOCK:
                revision = rules.load()['revision']
                if update.get('revision') != revision:
                    self._json({'error': 'Rules changed elsewhere. Reload and try again.'}, 409)
                    return
                rules.save(dict(revision=revision + 1, rules=cleaned))
            self._json({'ok': True, 'revision': revision + 1})
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            self._json({'error': str(exc)}, 400)

    def _api_export(self, body):
        """Preview, or create, the entities inside Home Assistant's KNX integration."""
        from flappy.ets.importer import load
        from flappy.ha import export
        if not EXPORT_LOCK.acquire(blocking=False):
            self._json({'error': 'Entities are being created right now'}, 409)
            return
        try:
            request = json.loads(body or b'{}')
            client = export.HomeAssistant()
            try:
                self.connection.settimeout(None)
                self._json(export.export(client, load()['entities'], create=request.get('create') is True,
                                         recreate=request.get('recreate') is True))
            finally:
                client.close()
        except ValueError as exc:
            self._json({'error': str(exc)}, 400)
        except Exception as exc:    # network and websocket errors
            log.exception('Export to the KNX integration failed')
            self._json({'error': f'Could not talk to Home Assistant: {exc}'}, 502)
        finally:
            EXPORT_LOCK.release()

    def _api_import(self):
        """The body is the raw .knxproj; the password travels in a header."""
        length = int(self.headers.get('Content-Length', 0) or 0)
        if not 0 < length <= MAX_PROJECT:
            self._json({'error': 'Choose a .knxproj file up to 100 MB'}, 400)
            return
        if not IMPORT_LOCK.acquire(blocking=False):
            self._json({'error': 'An import is already running'}, 409)
            return
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, 'project.knxproj')
                self.connection.settimeout(60)
                with open(path, 'wb') as f:
                    while length:
                        chunk = self.rfile.read(min(length, 1 << 20))
                        if not chunk:
                            raise ValueError('Upload was interrupted')
                        f.write(chunk)
                        length -= len(chunk)
                password = unquote(self.headers.get('X-Project-Password', ''))
                result = run_module(['flappy.ets.importer', path], 600, {'ETS_PASSWORD': password})
            if result.returncode:
                lines = result.stderr.strip().splitlines()
                self._json({'error': lines[-1] if lines else 'Import failed'}, 400)
            else:
                self._json(dict(ok=True, **json.loads(result.stdout.strip().splitlines()[-1])))
        except subprocess.TimeoutExpired:
            self._json({'error': 'Import took longer than 10 minutes'}, 400)
        except (ValueError, OSError) as exc:
            self._json({'error': str(exc)}, 400)
        finally:
            IMPORT_LOCK.release()

    # ── Hardware ──────────────────────────────────────────────────────
    def _api_usb_discover(self):
        try:
            result = run_module(['flappy.usb.bridge', '--discover'], 10)
            if result.returncode == 0:
                self._json(json.loads(result.stdout))
            else:
                self._json({'devices': [], 'count': 0, 'error': result.stderr.strip()[-200:]})
        except subprocess.TimeoutExpired:
            self._json({'devices': [], 'count': 0, 'error': 'Scan timed out'})
        except (OSError, ValueError) as exc:
            self._json({'devices': [], 'count': 0, 'error': str(exc)})

    def _api_interfaces(self):
        from flappy.manager.config import load_config, CONFIG_FILE
        data = read_json(INTERFACES_FILE, {'interfaces': [], 'revision': None})
        data['stale'] = time.time() - data.get('timestamp', 0) > 15
        cfg = load_config()
        data['saved_revision'] = cfg['revision']
        data['needs_restart'] = os.path.exists(CONFIG_FILE) and data['revision'] != cfg['revision']
        self._json(data)

    def _api_discover(self, body):
        from flappy.manager.discovery import discover
        try:
            local_ip = json.loads(body or b'{}').get('local_ip', '0.0.0.0')
            socket.inet_aton(local_ip)
            if not DISCOVERY_LOCK.acquire(blocking=False):
                self._json({'error': 'A scan is already running'}, 409)
                return
            try:
                self._json({'devices': discover(local_ip=local_ip)})
            finally:
                DISCOVERY_LOCK.release()
        except (ValueError, OSError, AttributeError) as exc:
            self._json({'error': str(exc)}, 400)

    def _api_select(self, body):
        from flappy.manager.config import atomic_write
        try:
            ident = json.loads(body)['id']
            with open(INTERFACES_FILE, encoding='utf-8') as f:
                runtime = json.load(f)
            if time.time() - runtime['timestamp'] > 15:
                raise ValueError('Runtime status is stale')
            if not any(i['id'] == ident and i['role'] == 'fallback' and i['healthy']
                       for i in runtime['interfaces']):
                raise ValueError('Select a healthy fallback interface')
            atomic_write('/run/flappy-select.json', json.dumps({'id': ident, 'timestamp': time.time()}))
            self._json({'ok': True, 'message': 'Switch requested'})
        except (ValueError, KeyError, OSError, TypeError) as exc:
            self._json({'error': str(exc)}, 400)

    def _api_restart(self):
        """Apply saved settings by restarting the service, with Supervisor as fallback."""
        controller_pid = os.environ.get('FLAPPY_CONTROL_PID', '')
        can_restart_locally = controller_pid.isdigit() and _is_service_controller(controller_pid)
        if not SUPERVISOR_TOKEN and not can_restart_locally:
            self._json({'error': 'Cannot locate Flappy’s supervised process. Save succeeded; restart Flappy from Home Assistant to apply it.'}, 503)
            return
        if not RESTART_LOCK.acquire(blocking=False):
            self._json({'ok': True, 'message': 'Flappy restart is already in progress'})
            return

        def restart_after_response():
            try:
                # Let the HTTP response reach ingress before the service stops us.
                threading.Event().wait(0.4)
                if can_restart_locally:
                    os.kill(int(controller_pid), signal.SIGTERM)
                else:
                    request = urllib.request.Request(
                        'http://supervisor/addons/self/restart', method='POST',
                        headers={'Authorization': f'Bearer {SUPERVISOR_TOKEN}'})
                    with urllib.request.urlopen(request, timeout=10):
                        pass
            except Exception:
                log.exception('Could not request the Flappy service restart')
            finally:
                RESTART_LOCK.release()

        threading.Thread(target=restart_after_response, daemon=True).start()
        self._json({'ok': True, 'message': 'Flappy restart requested; saved configuration will be applied'})

    def _api_health_probe(self, body: bytes):
        from flappy.manager.health import detect_protocol
        try:
            params = json.loads(body)
            host = str(params.get('host', '')).strip()
            port = int(params.get('port', 3671))
            if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*', host) or not 1 <= port <= 65535:
                self._json({'error': 'Enter a valid address and port'}, 400)
                return
            protocol = detect_protocol(host, port, 'tcp', 3)
            self._json({'host': host, 'port': port, 'reachable': protocol != 'none', 'protocol': protocol})
        except (ValueError, TypeError, OSError, AttributeError) as exc:
            self._json({'error': str(exc)}, 400)


def _read_state_file() -> dict:
    try:
        with open(STATE_FILE, encoding='utf-8') as f:
            return dict(line.strip().split('=', 1) for line in f if '=' in line)
    except OSError:
        return {}


def _read_backend_file():
    try:
        with open(BACKEND_FILE, encoding='utf-8') as f:
            host, port, protocol = f.read().strip().rsplit(':', 2)
        return {'host': host, 'port': int(port), 'protocol': protocol}
    except (OSError, ValueError):
        return None


def _is_service_controller(pid):
    """Accept only our supervised long-run process, never a caller-selected PID."""
    try:
        with open(f'/proc/{int(pid)}/cmdline', 'rb') as f:
            args = f.read().split(b'\0')
        return b'-m' in args and b'flappy' in args
    except (OSError, ValueError):
        return False


class ThreadedHTTPServer(http.server.HTTPServer):
    allow_reuse_address = True

    def __init__(self, *args, **kwargs):
        self._slots = threading.BoundedSemaphore(24)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        request.settimeout(10)
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(b'HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
            finally:
                self.shutdown_request(request)
            return
        threading.Thread(target=self._handle, args=(request, client_address), daemon=True).start()

    def _handle(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            self._slots.release()


def main():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(name)s] %(levelname)s %(message)s')
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    server = ThreadedHTTPServer(('0.0.0.0', port), APIHandler)
    log.info(f"Flappy web UI listening on 0.0.0.0:{port}")

    def stop(*_):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
