"""A JSON document that survives a damaged disk file.

save() keeps the version it replaces next to it. load() falls back to that copy,
so one bad write never empties the entities or the rules.
"""
import json
import logging

from flappy.manager.config import atomic_write

log = logging.getLogger('knx_files')


def previous(path):
    return str(path) + '.previous'


def load(path, key):
    """The document holding the list `key`, or None if there is none to be had."""
    for candidate in (str(path), previous(path)):
        try:
            with open(candidate, encoding='utf-8') as f:
                data = json.load(f)
            if not isinstance(data[key], list):
                raise ValueError(f'{key} is not a list')
        except FileNotFoundError:
            continue
        except (OSError, ValueError, KeyError, TypeError) as exc:
            log.error('%s is damaged (%s); using the previous copy', candidate, exc)
            continue
        return data
    return None


def save(path, key, data):
    old = load(path, key)
    if old is not None:
        atomic_write(previous(path), json.dumps(old))
    atomic_write(path, json.dumps(data))


def restore(path, key, source):
    """Bring back a saved copy. False if there is none."""
    try:
        with open(source, encoding='utf-8') as f:
            older = json.load(f)
        older[key]
    except (OSError, ValueError, KeyError, TypeError):
        return False
    current = load(path, key)
    # The revision must move forward, or an open page could overwrite the restore.
    older['revision'] = max(older.get('revision', 0), (current or {}).get('revision', 0)) + 1
    save(path, key, older)
    return True
