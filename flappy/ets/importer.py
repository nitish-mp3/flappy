"""Import a .knxproj file. Runs as its own process so a bad file cannot hurt anything else.

    python -m flappy.ets.importer PROJECT.knxproj OUTPUT.json     (password in ETS_PASSWORD)
"""
import json
import os
import sys
import time
import zipfile

from flappy import store_file
from flappy.ets.infer import infer
from flappy.manager.config import atomic_write

ENTITIES_FILE = os.environ.get('FLAPPY_ENTITIES', '/data/flappy-entities.json')
MAX_UNPACKED = 1024 * 1024 * 1024


def check_archive(path):
    try:
        with zipfile.ZipFile(path) as archive:
            if sum(i.file_size for i in archive.infolist()) > MAX_UNPACKED:
                raise ValueError('Project unpacks to more than 1 GB')
    except zipfile.BadZipFile as exc:
        raise ValueError('Not a .knxproj file') from exc


def merge(result, previous):
    """Keep what the user decided about entities that still exist."""
    old = {e['id']: e for e in previous.get('entities', [])}
    for item in result['entities']:
        saved = old.get(item['id'])
        if saved and saved.get('edited'):
            for key in ('enabled', 'name', 'room', 'platform', 'edited'):
                if key in saved:
                    item[key] = saved[key]
    ids = {e['id'] for e in result['entities']}
    result['entities'] += [e for e in previous.get('entities', [])
                           if e.get('confidence') == 'manual' and e['id'] not in ids]
    result['labels'] = previous.get('labels', {})     # names and types typed in by hand
    return result


def refuse_wipe(found, previous):
    """A project that yields nothing must not remove working entities."""
    if not found['entities'] and any(e.get('confidence') != 'manual' for e in previous.get('entities', [])):
        raise ValueError('No entities could be made from this project, so your current ones were kept. '
                         'Check that it is the right project and that its group addresses have datapoint types.')


def load(path=None):
    return store_file.load(path or ENTITIES_FILE, 'entities') or dict(
        entities=[], unmapped=[], names={}, total_addresses=0, revision=0)


def save(data, path=None):
    store_file.save(path or ENTITIES_FILE, 'entities', data)


def before_import(path=None):
    return str(path or ENTITIES_FILE) + '.before-import'


def undo_import(path=None):
    path = path or ENTITIES_FILE
    return store_file.restore(path, 'entities', before_import(path))


def import_project(path, password=None, output=None):
    from xknxproject import XKNXProj
    check_archive(path)
    try:
        project = XKNXProj(path, password=password or None).parse()
    except Exception as exc:
        if 'password' in f'{type(exc).__name__} {exc}'.lower():
            raise ValueError('This project is password protected. Enter the correct project password.') from exc
        raise
    if not project.get('group_addresses'):
        raise ValueError('The project contains no group addresses, so nothing was changed.')
    output = output or ENTITIES_FILE
    previous = load(output)
    found = infer(project)
    refuse_wipe(found, previous)
    result = merge(found, previous)
    result.update(project=project.get('info', {}).get('name', ''), imported=time.time(),
                  revision=previous.get('revision', 0) + 1)
    if previous.get('entities'):
        atomic_write(before_import(output), json.dumps(previous))
    save(result, output)
    return result


if __name__ == '__main__':
    try:
        summary = import_project(sys.argv[1], os.environ.get('ETS_PASSWORD'),
                                 sys.argv[2] if len(sys.argv) > 2 else None)
    except Exception as exc:    # reported to the UI as one line
        # Our own messages are written for people; anything else keeps its type for support.
        print(exc if type(exc) is ValueError else f'{type(exc).__name__}: {exc}', file=sys.stderr)
        sys.exit(1)
    print(json.dumps(dict(entities=len(summary['entities']), unmapped=len(summary['unmapped']),
                          addresses=summary['total_addresses'])))
