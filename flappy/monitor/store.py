"""Indexed telegram history that stays fast with millions of rows.

The proxy writes in batches from a background thread; the web server reads the
same database (WAL mode). Group addresses are stored as integers so a filter
such as 1/2/* is an index range, not a text scan. A second table keeps one row
per group address for the live overview.
"""
import collections
import logging
import os
import sqlite3
import threading
import time

from flappy.knxip.cemi import group, individual, parse_group, parse_individual

DB = os.environ.get('FLAPPY_TELEGRAMS', '/data/flappy-telegrams.sqlite3')
MAX_ROWS = int(os.environ.get('TELEGRAM_HISTORY', '2000000'))
# Above this many matches, walking back through time beats sorting an index range.
INDEX_LIMIT = 20000
log = logging.getLogger('knx_store')

SCHEMA = """
CREATE TABLE IF NOT EXISTS telegrams (
    id INTEGER PRIMARY KEY, ts REAL, sent INTEGER, src INTEGER, dst INTEGER,
    grp INTEGER, kind TEXT, data BLOB, hops INTEGER, repeated INTEGER);
CREATE INDEX IF NOT EXISTS ix_dst ON telegrams(dst, id);
CREATE INDEX IF NOT EXISTS ix_src ON telegrams(src, id);
CREATE INDEX IF NOT EXISTS ix_ts ON telegrams(ts);
CREATE TABLE IF NOT EXISTS addresses (
    dst INTEGER PRIMARY KEY, count INTEGER, ts REAL, src INTEGER, kind TEXT, data BLOB);
"""


def set_aside(path):
    """Keep a damaged database for support and let a new one be created."""
    log.error('%s is damaged; renaming it and starting a new one', path)
    for suffix in ('', '-wal', '-shm'):
        if os.path.exists(path + suffix):
            os.replace(path + suffix, path + '.damaged' + suffix)


def connect(path=None):
    path = path or DB
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    db = sqlite3.connect(path, timeout=5)
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('PRAGMA synchronous=NORMAL')
    db.executescript(SCHEMA)
    return db


class TelegramWriter:
    """add() never blocks the relay path; a thread does the disk work."""

    def __init__(self, path=None, max_rows=None, interval=0.5):
        self.path = path or DB
        self.max_rows = max_rows or MAX_ROWS
        self.interval = interval
        self.queue = collections.deque(maxlen=50000)
        self.overflow = 0
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True, name='telegram-writer')
        self.thread.start()

    def add(self, row: tuple):
        """row = (ts, sent, src, dst, grp, kind, data, hops, repeated)"""
        if len(self.queue) == self.queue.maxlen:
            self.overflow += 1
        self.queue.append(row)

    def close(self):
        self.stopping.set()
        self.thread.join(timeout=5)

    def flush(self, db):
        rows = [self.queue.popleft() for _ in range(len(self.queue))]
        if not rows:
            return
        latest = {}
        for row in rows:
            if row[4]:
                before = latest.get(row[3])
                # A read asks for the value; it must not erase the one already known.
                data = before[4] if before and row[5] == 'read' else row[6]
                latest[row[3]] = ((before[0] if before else 0) + 1, row[0], row[2], row[5], data)
        with db:
            db.executemany('INSERT INTO telegrams(ts,sent,src,dst,grp,kind,data,hops,repeated) '
                           'VALUES (?,?,?,?,?,?,?,?,?)', rows)
            db.executemany(
                'INSERT INTO addresses(dst,count,ts,src,kind,data) VALUES (?,?,?,?,?,?) '
                'ON CONFLICT(dst) DO UPDATE SET count=count+excluded.count, ts=excluded.ts, '
                'src=excluded.src, kind=excluded.kind, '
                "data=CASE WHEN excluded.kind='read' AND length(excluded.data)=0 THEN data ELSE excluded.data END",
                [(dst, *values) for dst, values in latest.items()])

    def prune(self, db):
        with db:
            db.execute('DELETE FROM telegrams WHERE id <= (SELECT MAX(id) FROM telegrams) - ?',
                       (self.max_rows,))

    def _run(self):
        db, flushes = None, 0
        while True:
            stopping = self.stopping.wait(self.interval)
            try:
                db = db or connect(self.path)
                self.flush(db)
                flushes += 1
                if flushes % 120 == 0:
                    self.prune(db)
            except (sqlite3.Error, OSError) as exc:
                # History is diagnostic: a full or broken disk must not stop routing.
                log.exception('Telegram history unavailable; continuing without it')
                if db:
                    db.close()
                db = None
                if 'malformed' in str(exc) or 'not a database' in str(exc):
                    try:
                        set_aside(self.path)
                    except OSError:
                        log.exception('Could not set the damaged history aside')
                self.stopping.wait(10)
            if stopping:
                break
        if db:
            db.close()


def group_range(pattern: str):
    """'1/2/3', '1/2/*', '1/*' or '1/*/*' -> inclusive raw address range."""
    parts = pattern.strip().split('/')
    if '*' not in parts:
        raw = parse_group('/'.join(parts))
        return raw, raw
    fixed = parts[:parts.index('*')]
    if any(p != '*' for p in parts[len(fixed):]):
        raise ValueError('Wildcards go at the end, for example 1/2/*')
    low = parse_group('/'.join(fixed + ['0'] * (3 - len(fixed))))
    return low, low + {0: 0xFFFF, 1: 0x7FF, 2: 0xFF}[len(fixed)]


def _row(record):
    ident, ts, sent, src, dst, grp, kind, data, hops, repeated = record
    return dict(id=ident, time=ts, sent=bool(sent), source=individual(src),
                destination=group(dst) if grp else individual(dst), kind=kind,
                data=data.hex(), hops=hops, repeated=bool(repeated))


def query(path=None, addresses=None, pattern=None, source=None, kind=None, since=None,
          until=None, before=None, after=None, limit=200):
    """Newest first. `before`/`after` are row ids for paging and live following."""
    limit = min(1000, max(1, int(limit)))
    db = connect(path)
    try:
        where, args = [], []
        index = ''
        if pattern:
            low, high = group_range(pattern)
            where.append('grp=1 AND dst BETWEEN ? AND ?')
            args += [low, high]
            matches = db.execute('SELECT COALESCE(SUM(count),0) FROM addresses WHERE dst BETWEEN ? AND ?',
                                 (low, high)).fetchone()[0]
            index = 'INDEXED BY ix_dst' if matches < INDEX_LIMIT and after is None else 'NOT INDEXED'
        if addresses is not None:
            raws = [parse_group(a) for a in addresses][:500]
            if not raws:
                return []
            marks = ','.join('?' * len(raws))
            where.append(f'grp=1 AND dst IN ({marks})')
            args += raws
            matches = db.execute(f'SELECT COALESCE(SUM(count),0) FROM addresses WHERE dst IN ({marks})',
                                 raws).fetchone()[0]
            index = 'INDEXED BY ix_dst' if matches < INDEX_LIMIT and after is None else 'NOT INDEXED'
        if source:
            where.append('src=?')
            args.append(parse_individual(source))
            index = index or 'INDEXED BY ix_src'
        if kind:
            where.append('kind=?')
            args.append(kind)
        # Times map to row ids, so a time filter combines with any index.
        if since is not None:
            row = db.execute('SELECT id FROM telegrams WHERE ts>=? ORDER BY ts LIMIT 1', (float(since),)).fetchone()
            if not row:
                return []
            where.append('id>=?')
            args.append(row[0])
        if until is not None:
            row = db.execute('SELECT id FROM telegrams WHERE ts<=? ORDER BY ts DESC LIMIT 1',
                             (float(until),)).fetchone()
            if not row:
                return []
            where.append('id<=?')
            args.append(row[0])
        if before is not None:
            where.append('id<?')
            args.append(int(before))
        if after is not None:
            where.append('id>?')
            args.append(int(after))
            index = 'NOT INDEXED'       # only the newest rows are scanned
        sql = (f'SELECT id,ts,sent,src,dst,grp,kind,data,hops,repeated FROM telegrams {index} '
               f'{"WHERE " + " AND ".join(where) if where else ""} ORDER BY id DESC LIMIT ?')
        return [_row(r) for r in db.execute(sql, (*args, limit))]
    finally:
        db.close()


def overview(path=None):
    """One row per group address seen, most recently active first."""
    db = connect(path)
    try:
        return [dict(address=group(dst), count=count, time=ts, source=individual(src), kind=kind,
                     data=data.hex(), age=round(time.time() - ts, 1))
                for dst, count, ts, src, kind, data in db.execute(
                    'SELECT dst,count,ts,src,kind,data FROM addresses ORDER BY ts DESC')]
    finally:
        db.close()
