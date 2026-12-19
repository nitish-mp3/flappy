"""Bounded persistent event history, shared by manager and HTTP server."""
import os
import sqlite3
import time
from contextlib import contextmanager

DB = os.environ.get('FLAPPY_EVENTS', '/data/flappy-events.sqlite3')


def _open():
    db = sqlite3.connect(DB, timeout=5)
    try:
        db.execute('CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, timestamp REAL, '
                   'interface_id TEXT, kind TEXT, message TEXT)')
    except sqlite3.DatabaseError:
        db.close()
        raise
    return db


@contextmanager
def connection():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    try:
        db = _open()
    except sqlite3.DatabaseError as exc:
        if 'malformed' not in str(exc) and 'not a database' not in str(exc):
            raise
        os.replace(DB, DB + '.damaged')     # keep it for support and start again
        db = _open()
    try:
        with db:
            yield db
    finally:
        db.close()


def record(ident, kind, message):
    with connection() as db:
        db.execute('INSERT INTO events(timestamp,interface_id,kind,message) VALUES (?,?,?,?)',
                   (time.time(), ident, kind, message))
        db.execute('DELETE FROM events WHERE id <= (SELECT MAX(id)-5000 FROM events)')


def recent(limit=200):
    with connection() as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute('SELECT * FROM events ORDER BY id DESC LIMIT ?',
                                                (min(500, max(1, limit)),))]


def last_transitions(ident):
    with connection() as db:
        return dict(db.execute('SELECT kind, MAX(timestamp) FROM events '
                               'WHERE interface_id=? AND kind IN (\'up\',\'down\') GROUP BY kind', (ident,)))
