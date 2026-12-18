"""Compact SQLite storage, seven-day details and cumulative history."""
import json
import os
import sqlite3
import time
import tempfile
import fcntl
import re
import hashlib
from collections import OrderedDict
from dataclasses import dataclass, replace
from functools import lru_cache

CONFIG_PATH = '/etc/netify-stats.json'
MIB = 1024*1024
GC_BATCH_SIZE = 256
VACUUM_PAGES_PER_TICK = 128
MAINTENANCE_BUDGET_SECONDS = .05
DETAIL_RETENTION_SECONDS = 7*24*3600
ARCHIVE_BATCH_SIZE = 256
CAPACITY_INTERVAL = 30
ARCHIVE_INTERVAL = 60
CHECKPOINT_INTERVAL = 60
GC_SCAN_ROWS = 512

# Store the path once per protocol/interface pair in the existing dictionary.
# This keeps the original device, native application, host, and minute ledger.
_ROUTE_TAG = '\x1ftunnel/'


def stored_protocol(protocol, tunnel):
    protocol = protocol.replace('\x1f', '')
    return _ROUTE_TAG + tunnel + '\x1f' + protocol if tunnel else protocol


def protocol_path(value):
    if isinstance(value, str) and value.startswith(_ROUTE_TAG):
        link, sep, protocol = value[len(_ROUTE_TAG):].partition('\x1f')
        if sep and re.fullmatch(r'[a-zA-Z0-9_.:-]{1,64}', link):
            return protocol, link
    return value, None


class ArchiveRulesError(ValueError):
    """Old detail cannot be classified for archiving."""


def read_settings_snapshot():
    """Read each setting once; invalid fields must not hide valid history."""
    try:
        with open(CONFIG_PATH, encoding='utf-8') as handle:
            values = json.load(handle)
    except FileNotFoundError:
        values = {}
    except (OSError, ValueError) as exc:
        result = settings_snapshot(None)
        result['config_error'] = result['storage_error'] = str(exc)
        return result
    return settings_snapshot(values)


class CollectorSettings:
    """One validated snapshot per config revision for both periodic consumers."""
    def __init__(self):
        self.revision = None
        self.snapshot = None

    def read(self):
        try:
            info = os.stat(CONFIG_PATH)
            revision = (CONFIG_PATH, info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size)
        except FileNotFoundError:
            revision = (CONFIG_PATH, None)
        except OSError:
            # Do not retain an earlier limit across an unreadable replacement.
            self.revision = None
            return read_settings_snapshot()
        if revision != self.revision:
            self.snapshot = read_settings_snapshot()
            self.revision = revision if not self.snapshot['config_error'] else None
        return self.snapshot


def settings_snapshot(values):
    """Validate a read or a proposed update without replacing invalid fields."""
    result = {'enabled': None, 'interface': None, 'max_storage_mib': None,
              'config_error': '', 'storage_error': ''}
    if not isinstance(values, dict):
        result['config_error'] = result['storage_error'] = 'Settings must be a JSON object.'
        return result
    errors = []
    enabled = values.get('enabled', True)
    if isinstance(enabled, bool):
        result['enabled'] = enabled
    else:
        errors.append('Invalid enabled setting')
    interface = values.get('interface', '')
    if isinstance(interface, str) and (not interface or (
            re.fullmatch(r'[A-Za-z0-9_.:-]{1,64}', interface) and interface not in ('.', '..'))):
        result['interface'] = interface
    else:
        errors.append('Invalid interface setting')
    try:
        result['max_storage_mib'] = validate_limit(values.get('max_storage_mib', 0))
    except ValueError as exc:
        result['storage_error'] = str(exc)
        errors.append(str(exc))
    result['config_error'] = '; '.join(errors)
    return result


def read_limit():
    try:
        with open(CONFIG_PATH) as handle:
            value = json.load(handle).get('max_storage_mib', 0)
        return validate_limit(value)
    except FileNotFoundError:
        return 0


def validate_limit(value):
    if isinstance(value, bool) or not isinstance(value, int) or not (value == 0 or 4 <= value <= 4096):
        raise ValueError('Capacity must be 0 (unlimited) or an integer from 4 to 4096 MiB')
    return value


def save_limit(value):
    value = validate_limit(value)
    update_settings({'max_storage_mib':value})
    return {'max_storage_mib':value}


def read_enabled():
    try:
        with open(CONFIG_PATH) as handle:
            value = json.load(handle).get('enabled', True)
        if not isinstance(value, bool):
            raise ValueError('Invalid enabled setting')
        return value
    except FileNotFoundError:
        return True


def update_settings(changes, deadline=None, validate=None):
    deadline = time.monotonic()+5 if deadline is None else deadline
    with open(CONFIG_PATH+'.lock', 'a') as lock:
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError('Settings are being saved. Please try again.')
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(min(.05, max(0, deadline-time.monotonic())))
        try:
            with open(CONFIG_PATH) as handle:
                values = json.load(handle)
        except FileNotFoundError:
            values = {}
        if not isinstance(values, dict):
            raise ValueError('Settings must be a JSON object.')
        values.update(changes)
        if validate is not None:
            validate(values)
        _save_settings(values)


def _save_settings(values):
    descriptor, temporary = tempfile.mkstemp(prefix='.netify-stats-', dir=os.path.dirname(CONFIG_PATH))
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
            json.dump(values, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, CONFIG_PATH)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def footprint(path):
    sizes = {}
    for name, suffix in (('database_bytes',''),('wal_bytes','-wal'),('shm_bytes','-shm')):
        try:
            sizes[name] = os.path.getsize(path+suffix)
        except FileNotFoundError:
            sizes[name] = 0
    sizes['used_bytes'] = sum(sizes.values())
    return sizes


def settings(path):
    result = footprint(path)
    try:
        result.update(max_storage_mib=read_limit(), error='')
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        result.update(max_storage_mib=0, error=str(exc))
    return result


def _fingerprint(db, source):
    """Verify every raw value during migration without retaining rows in RAM."""
    digest = hashlib.sha256()
    totals = [0, 0, 0, 0]
    for row in db.execute('SELECT * FROM (%s) ORDER BY bucket,mac,ip,application,protocol,host' % source):
        digest.update(json.dumps(tuple(row), separators=(',', ':')).encode())
        totals[0] += 1
        for index, value in enumerate(row[-3:], 1):
            totals[index] += value
    return tuple(totals), digest.digest()


def _hourly_view(table):
    return '''SELECT h.bucket,d.mac,d.ip,a.value application,p.value protocol,
        names.value host,h.upload,h.download,h.flows FROM %s h
        JOIN traffic_devices d ON d.id=h.device_id JOIN traffic_apps a ON a.id=h.app_id
        JOIN traffic_protocols p ON p.id=h.protocol_id JOIN traffic_hosts names ON names.id=h.host_id''' % table


def _host_key(value):
    # This is only an index bucket, never an identity: every lookup also
    # compares the complete original string, including when hashes collide.
    return hashlib.blake2b(value.encode('utf-8'), digest_size=8).digest()


def _label_references(db):
    """Count retained rows per label pair, not bytes or individual flow events.

    Two extra indexes on hourly_data would each copy its five-column primary
    key for every row. The small pair table is shared by the view and writer.
    """
    if db.execute("""SELECT COUNT(*) FROM sqlite_master
                     WHERE (type='table' AND name='hourly_label_refs')
                        OR (type='trigger' AND tbl_name='hourly_data'
                            AND name IN ('label_insert','label_delete','label_change'))""").fetchone()[0] == 4:
        db.execute('CREATE INDEX IF NOT EXISTS label_refs_protocol ON hourly_label_refs(protocol_id)')
        return
    add = '''INSERT INTO hourly_label_refs VALUES (NEW.app_id, NEW.protocol_id, 1)
             ON CONFLICT(app_id,protocol_id) DO UPDATE SET refs=refs+1;'''
    remove = '''UPDATE hourly_label_refs SET refs=refs-1
                WHERE app_id=OLD.app_id AND protocol_id=OLD.protocol_id;
                DELETE FROM hourly_label_refs WHERE app_id=OLD.app_id
                AND protocol_id=OLD.protocol_id AND refs=0;'''
    with db:
        db.execute('BEGIN IMMEDIATE')
        for name in ('label_insert', 'label_delete', 'label_change'):
            db.execute('DROP TRIGGER IF EXISTS ' + name)
        db.execute('''CREATE TABLE IF NOT EXISTS hourly_label_refs (
            app_id INTEGER NOT NULL, protocol_id INTEGER NOT NULL, refs INTEGER NOT NULL CHECK(refs>=0),
            PRIMARY KEY(app_id,protocol_id)) WITHOUT ROWID''')
        db.execute('DELETE FROM hourly_label_refs')
        # Backfill once, without sorting all retained rows in a temp B-tree.
        db.execute('''INSERT INTO hourly_label_refs SELECT app_id,protocol_id,1
                      FROM hourly_data WHERE true ON CONFLICT(app_id,protocol_id)
                      DO UPDATE SET refs=refs+1''')
        db.execute('CREATE INDEX IF NOT EXISTS label_refs_protocol ON hourly_label_refs(protocol_id)')
        db.execute(f'CREATE TRIGGER label_insert AFTER INSERT ON hourly_data BEGIN {add} END')
        db.execute(f'CREATE TRIGGER label_delete AFTER DELETE ON hourly_data BEGIN {remove} END')
        db.execute(f'''CREATE TRIGGER label_change AFTER UPDATE OF app_id,protocol_id ON hourly_data
                       WHEN OLD.app_id!=NEW.app_id OR OLD.protocol_id!=NEW.protocol_id
                       BEGIN {remove} {add} END''')


def compact_schema(db):
    # All repeated strings, including hosts, live in dictionaries. The integer
    # primary key keeps both the main table and secondary indexes compact.
    # The compatibility view still exposes the original raw nine columns.
    db.commit()
    # Each writer registers its own small cache. Read-only clients need no
    # function because the hash is an ordinary stored column, not generated.
    cached_host_key = lru_cache(maxsize=256)(_host_key)
    db.create_function('netify_host_key', 1,
                       lambda value: cached_host_key(value) if len(value) <= 253 else _host_key(value),
                       deterministic=True)
    if db.execute('PRAGMA user_version').fetchone()[0] > 5:
        raise sqlite3.DatabaseError('Unsupported statistics schema version')
    kind = db.execute("SELECT type FROM sqlite_master WHERE name='hourly'").fetchone()[0]
    columns = {row[1] for row in db.execute('PRAGMA table_info(hourly_data)')}
    changed = kind != 'view' or 'host_id' not in columns
    if changed:
        with db:
            db.execute('BEGIN IMMEDIATE')
            # A v2 view uses INNER JOINs and can hide orphan child records in
            # a damaged database. Refuse migration before fingerprinting that
            # view rather than silently discard those hidden records.
            if kind == 'view' and db.execute('PRAGMA foreign_key_check').fetchone():
                raise sqlite3.IntegrityError('Statistics foreign-key integrity check failed; original data was preserved.')
            before = _fingerprint(db, 'SELECT * FROM hourly')
            if kind != 'view':
                db.execute('CREATE TABLE traffic_devices (id INTEGER PRIMARY KEY,mac TEXT NOT NULL,ip TEXT NOT NULL,UNIQUE(mac,ip))')
                db.execute('CREATE TABLE traffic_apps (id INTEGER PRIMARY KEY,value TEXT NOT NULL UNIQUE)')
                db.execute('CREATE TABLE traffic_protocols (id INTEGER PRIMARY KEY,value TEXT NOT NULL UNIQUE)')
                db.execute('INSERT INTO traffic_devices(mac,ip) SELECT DISTINCT mac,ip FROM hourly')
                db.execute('INSERT INTO traffic_apps(value) SELECT DISTINCT application FROM hourly')
                db.execute('INSERT INTO traffic_protocols(value) SELECT DISTINCT protocol FROM hourly')
            db.execute('CREATE TABLE traffic_hosts (id INTEGER PRIMARY KEY,value TEXT NOT NULL,lookup_hash BLOB NOT NULL)')
            db.execute('CREATE INDEX traffic_host_lookup ON traffic_hosts(lookup_hash)')
            db.execute('INSERT INTO traffic_hosts(value,lookup_hash) SELECT DISTINCT host,netify_host_key(host) FROM hourly')
            db.execute('''CREATE TABLE hourly_data_v3 (
                bucket INTEGER NOT NULL,device_id INTEGER NOT NULL REFERENCES traffic_devices(id),
                app_id INTEGER NOT NULL REFERENCES traffic_apps(id),
                protocol_id INTEGER NOT NULL REFERENCES traffic_protocols(id),
                host_id INTEGER NOT NULL REFERENCES traffic_hosts(id),
                upload INTEGER NOT NULL,download INTEGER NOT NULL,flows INTEGER NOT NULL,
                PRIMARY KEY(bucket,device_id,app_id,protocol_id,host_id)) WITHOUT ROWID''')
            db.execute('''INSERT INTO hourly_data_v3 SELECT h.bucket,d.id,a.id,p.id,n.id,h.upload,h.download,h.flows
                FROM hourly h JOIN traffic_devices d ON h.mac=d.mac AND h.ip=d.ip
                JOIN traffic_apps a ON h.application=a.value JOIN traffic_protocols p ON h.protocol=p.value
                JOIN traffic_hosts n ON n.lookup_hash=netify_host_key(h.host) AND n.value=h.host''')
            if before != _fingerprint(db, _hourly_view('hourly_data_v3')):
                raise sqlite3.IntegrityError('Statistics migration verification failed; original data was preserved.')
            if kind == 'view':
                db.execute('DROP VIEW hourly')
                db.execute('DROP TABLE hourly_data')
            else:
                db.execute('DROP TABLE hourly')
            db.execute('ALTER TABLE hourly_data_v3 RENAME TO hourly_data')
            db.execute('CREATE VIEW hourly AS ' + _hourly_view('hourly_data'))
            db.execute('''CREATE TRIGGER hourly_insert INSTEAD OF INSERT ON hourly BEGIN
                INSERT OR IGNORE INTO traffic_devices(mac,ip) VALUES (NEW.mac,NEW.ip);
                INSERT OR IGNORE INTO traffic_apps(value) VALUES (NEW.application);
                INSERT OR IGNORE INTO traffic_protocols(value) VALUES (NEW.protocol);
                INSERT INTO traffic_hosts(value,lookup_hash) SELECT NEW.host,netify_host_key(NEW.host)
                    WHERE NOT EXISTS (SELECT 1 FROM traffic_hosts
                        WHERE lookup_hash=netify_host_key(NEW.host) AND value=NEW.host);
                INSERT INTO hourly_data VALUES (NEW.bucket,
                    (SELECT id FROM traffic_devices WHERE mac=NEW.mac AND ip=NEW.ip),
                    (SELECT id FROM traffic_apps WHERE value=NEW.application),
                    (SELECT id FROM traffic_protocols WHERE value=NEW.protocol),
                    (SELECT id FROM traffic_hosts WHERE lookup_hash=netify_host_key(NEW.host)
                        AND value=NEW.host),NEW.upload,NEW.download,NEW.flows)
                ON CONFLICT(bucket,device_id,app_id,protocol_id,host_id) DO UPDATE SET
                    upload=upload+excluded.upload, download=download+excluded.download, flows=flows+excluded.flows;
                END''')
            db.execute('PRAGMA user_version=3')
    # High-cardinality foreign keys need point lookups during deletion.
    db.execute('CREATE INDEX IF NOT EXISTS hourly_device_bucket ON hourly_data(device_id,bucket)')
    db.execute('CREATE INDEX IF NOT EXISTS hourly_host ON hourly_data(host_id)')
    _label_references(db)
    # Cumulative history has no host or hourly key. Keep the resolved app ID,
    # so deleting domain evidence never turns a recognized app into Unknown.
    db.execute('''CREATE TABLE IF NOT EXISTS traffic_archive (
        device_id INTEGER NOT NULL REFERENCES traffic_devices(id),
        application TEXT NOT NULL,protocol_id INTEGER NOT NULL REFERENCES traffic_protocols(id),
        upload INTEGER NOT NULL,download INTEGER NOT NULL,flows INTEGER NOT NULL,
        first_bucket INTEGER NOT NULL,last_bucket INTEGER NOT NULL,
        PRIMARY KEY(device_id,application,protocol_id)) WITHOUT ROWID''')
    db.execute('CREATE INDEX IF NOT EXISTS archive_oldest ON traffic_archive(last_bucket)')
    db.execute('CREATE INDEX IF NOT EXISTS archive_protocol ON traffic_archive(protocol_id)')
    db.execute('''CREATE TABLE IF NOT EXISTS interface_archive (
        name TEXT PRIMARY KEY,download INTEGER NOT NULL,upload INTEGER NOT NULL,
        since INTEGER NOT NULL,until INTEGER NOT NULL,resets INTEGER NOT NULL,
        first_bucket INTEGER NOT NULL,last_bucket INTEGER NOT NULL) WITHOUT ROWID''')
    from netify_wan import create_schema as create_wan_schema
    create_wan_schema(db)
    db.execute('PRAGMA user_version=5')
    db.commit()
    if changed or db.execute('PRAGMA auto_vacuum').fetchone()[0] != 2:
        db.execute('PRAGMA auto_vacuum=INCREMENTAL')
        db.execute('VACUUM')
    db.execute('PRAGMA wal_autocheckpoint=64')
    db.execute('PRAGMA journal_size_limit=262144')
    db.execute('PRAGMA cache_size=-1024')
    db.execute('PRAGMA foreign_keys=ON')


def record_hourly(db, values):
    # The view trigger resolves dimensions inside SQLite without retaining stale
    # ID caches after retention cleanup, and accumulates only this event's delta.
    db.execute('INSERT INTO hourly VALUES (?,?,?,?,?,?,?,?,?)', values)


class HourlyWriter:
    """Bounded writer-local IDs, invalidated on dictionary deletion or rollback."""
    def __init__(self, db, maxsize=1024):
        self.db = db
        self.maxsize = maxsize
        self.cache = OrderedDict()

    def clear_cache(self):
        self.cache.clear()

    def write(self, values, *, in_savepoint=False):
        """Reuse the collector's per-event rollback boundary when supplied."""
        try:
            return self._write(values, in_savepoint)
        except Exception:
            # SQLite aborts the failed statement; errors such as SQLITE_FULL
            # may roll back the transaction too. Never retain IDs from an
            # uncertain transaction, including dimensions rolled back after
            # a Python validation/encoding error. Preserve earlier valid rows.
            self.clear_cache()
            raise

    def _write(self, values, in_savepoint):
        # Hold the writer transaction before SELECT/INSERT pairs: the compact
        # host lookup is deliberately nonunique because collisions are valid.
        if not self.db.in_transaction:
            self.db.execute('BEGIN IMMEDIATE')
            in_savepoint = False
        created = False

        def before_insert():
            nonlocal created
            if not created and not in_savepoint:
                self.db.execute('SAVEPOINT hourly_dimensions')
                created = True

        try:
            dimensions = (
                self._dimension('device', tuple(values[1:3]), before_insert),
                self._dimension('app', (values[3],), before_insert),
                self._dimension('protocol', (values[4],), before_insert),
                self._dimension('host', (values[5],), before_insert),
            )
            self.db.execute('''INSERT INTO hourly_data VALUES (?,?,?,?,?,?,?,?)
                ON CONFLICT(bucket,device_id,app_id,protocol_id,host_id) DO UPDATE SET
                upload=upload+excluded.upload,download=download+excluded.download,flows=flows+excluded.flows''',
                (values[0], *dimensions, *values[6:]))
            if created:
                self.db.execute('RELEASE hourly_dimensions')
            return dimensions[0]
        except Exception:
            if created and self.db.in_transaction:
                self.db.execute('ROLLBACK TO hourly_dimensions')
                self.db.execute('RELEASE hourly_dimensions')
            raise

    def _dimension(self, kind, values, before_insert):
        # Cache each dimension independently: 100 devices and 6 domains need
        # around 108 entries, not 600 combinations that would thrash an LRU.
        key = (kind, *values)
        identity = self.cache.get(key)
        if identity is not None:
            self.cache.move_to_end(key)
            return identity
        if kind == 'device':
            table, columns, where, args = 'traffic_devices', 'mac,ip', 'mac=? AND ip=?', values
        elif kind == 'host':
            table, columns = 'traffic_hosts', 'lookup_hash,value'
            where, args = 'lookup_hash=? AND value=?', (_host_key(values[0]), values[0])
        else:
            table = 'traffic_apps' if kind == 'app' else 'traffic_protocols'
            columns, where, args = 'value', 'value=?', values
        row = self.db.execute('SELECT id FROM '+table+' WHERE '+where, args).fetchone()
        if row is None:
            before_insert()
            identity = self.db.execute('INSERT INTO '+table+'('+columns+') VALUES ('+
                                       ','.join('?' for _ in args)+')', args).lastrowid
        else:
            identity = row[0]
        # Keep unexpected oversized metadata out of this optimization cache;
        # raw records still retain their complete original values.
        if self.maxsize > 0 and all(isinstance(value, str) for value in values) and sum(map(len, values)) <= 1024:
            self.cache[key] = identity
            if len(self.cache) > self.maxsize:
                self.cache.popitem(last=False)
        return identity


def correct_hourly(db, row, upload=0, flows=0):
    """Subtract a late proxy correction only from a still-retained row.

    Unlike record_hourly, this never inserts dimensions or resurrects an hour
    deleted by retention. A present row with insufficient counters indicates a
    duplicate/invalid correction, which must not silently create negative data.
    """
    if len(row) != 6 or any(isinstance(value, bool) or not isinstance(value, int)
                           or value < 0 for value in (upload, flows)):
        raise ValueError('Invalid hourly correction')
    where = '''bucket=? AND device_id=(SELECT id FROM traffic_devices WHERE mac=? AND ip=?)
        AND app_id=(SELECT id FROM traffic_apps WHERE value=?)
        AND protocol_id=(SELECT id FROM traffic_protocols WHERE value=?)
        AND host_id=(SELECT id FROM traffic_hosts WHERE lookup_hash=netify_host_key(?) AND value=?)'''
    key = (*row, row[-1])
    changed = db.execute('UPDATE hourly_data SET upload=upload-?,flows=flows-? WHERE ' +
                         where + ' AND upload>=? AND flows>=?',
                         (upload, flows, *key, upload, flows)).rowcount
    if not changed and db.execute('SELECT 1 FROM hourly_data WHERE ' + where, key).fetchone():
        raise sqlite3.IntegrityError('Hourly correction exceeds retained counters')
    return bool(changed)


_DIMENSIONS = (('traffic_devices', 'device_id'), ('traffic_apps', 'app_id'),
               ('traffic_protocols', 'protocol_id'), ('traffic_hosts', 'host_id'))


def _unreferenced(table, column):
    children = 'hourly_label_refs' if column in ('app_id', 'protocol_id') else 'hourly_data'
    test = f'NOT EXISTS (SELECT 1 FROM {children} WHERE {column}={table}.id)'
    if column in ('device_id', 'protocol_id'):
        test += f' AND NOT EXISTS (SELECT 1 FROM traffic_archive WHERE {column}={table}.id)'
    return test


def _reclaim(db, table, column, ids):
    """During archive moves the exact parent IDs are already known."""
    if not ids:
        return 0
    sql = f'DELETE FROM {table} WHERE id=? AND {_unreferenced(table, column)}'
    return db.executemany(sql, ((identity,) for identity in ids)).rowcount


@dataclass
class DimensionSweep:
    table_index: int = 0
    last_id: int = 0

    @property
    def complete(self):
        return self.table_index == len(_DIMENSIONS)


def prune_dimensions(db, limit=GC_BATCH_SIZE, deadline=None, *, progress=None):
    """Scan a bounded page at a time, resuming after the last inspected ID."""
    resumable = progress is not None
    if progress is None:
        progress = DimensionSweep()
    removed = 0
    while not progress.complete and removed < limit:
        table, column = _DIMENSIONS[progress.table_index]
        rows = db.execute(f'SELECT id, {_unreferenced(table, column)} FROM {table} '
                          'WHERE id>? ORDER BY id LIMIT ?', (progress.last_id, GC_SCAN_ROWS)).fetchall()
        for identity, unused in rows:
            if unused:
                if removed >= limit or (removed and deadline is not None and time.monotonic() >= deadline):
                    return {'removed': removed, 'complete': False}
                db.execute(f'DELETE FROM {table} WHERE id=?', (identity,))
                removed += 1
            progress.last_id = identity
        if len(rows) < GC_SCAN_ROWS:
            progress.table_index += 1
            progress.last_id = 0
        if (resumable or removed) and deadline is not None and time.monotonic() >= deadline:
            break
    return {'removed': removed, 'complete': progress.complete}


class StoragePolicy:
    def __init__(self, db, path, archive_guard=None):
        self.db, self.path = db, path
        self.archive_guard = archive_guard
        self.error = ''
        self.last_pruned = 0
        self.pruned_hours = 0
        self.last_checkpoint = float('-inf')
        self.limit = 0
        self._pruned_buckets = set()
        self.dimension_generation = 0
        self._sweep = DimensionSweep()
        self._sizes = None
        self.last_capacity_check = float('-inf')
        self._checkpoint_changes = None
        # Revisit orphan dimensions after restart too, including leftovers
        # from an interrupted cleanup that already fell below the size cap.
        self.cleanup_pending = True
        self.archive_pending = True
        self.archive_error = ''
        self.last_archive_check = float('-inf')
        self._archive_classifier = None

    def take_pruned_buckets(self):
        """Drain committed evictions so collector dedup/correction state agrees."""
        if not self._pruned_buckets:
            return ()
        buckets = self._pruned_buckets
        self._pruned_buckets = set()
        return buckets

    def checkpoint(self):
        timeout = self.db.execute('PRAGMA busy_timeout').fetchone()[0]
        try:
            self.db.execute('PRAGMA busy_timeout=50')
            return self.db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]
        finally:
            self.db.execute('PRAGMA busy_timeout=%d' % timeout)

    def release_archive_classifier(self):
        if self._archive_classifier is not None:
            # The LRU wraps a bound method, creating a self-reference. Break
            # it so a router releases the rule dictionary immediately instead
            # of waiting for cyclic garbage collection after each hourly job.
            del self._archive_classifier._classify_domain
            self._archive_classifier = None

    def tick(self, now, settings):
        """The collector calls this after committing its three-second batch."""
        limit = settings['max_storage_mib']
        if limit is None:
            self.error = settings['storage_error']
            return
        pressure = limit and self._sizes and self._sizes['used_bytes'] >= limit*MIB*0.9
        if (self.cleanup_pending or pressure or limit != self.limit or self.error
                or now - self.last_capacity_check >= CAPACITY_INTERVAL
                or self._archive_due(now) or self._checkpoint_due(now)):
            self.maintain(limit=limit)

    def _archive_due(self, now):
        return ((self.archive_pending and not self.archive_error)
                or now - self.last_archive_check >= ARCHIVE_INTERVAL)

    def _checkpoint_due(self, now):
        return (self.db.total_changes != self._checkpoint_changes
                and now - self.last_checkpoint >= CHECKPOINT_INTERVAL)

    def archive(self, now=None):
        """Move a bounded batch atomically; a crash cannot double-count bytes.

        Caller commits collection first. A partially processed hour remains
        in hourly_data and is revisited on the next tick. Only complete hours
        notify the collector that its correction/dedup state can be discarded.
        """
        now = int(time.time()) if now is None else now
        cutoff = now//3600*3600 - DETAIL_RETENTION_SECONDS
        protected = self.archive_guard() if self.archive_guard else None
        predicate = 'bucket<?'
        bounds = (cutoff,)
        if isinstance(protected, int):
            # Legacy callers supplied a scalar lower bound on mutable history.
            bounds = (min(cutoff, protected),)
        elif protected:
            hours = tuple(hour for hour in protected if hour < cutoff)
            if hours:
                predicate += ' AND bucket NOT IN (' + ','.join('?' for _ in hours) + ')'
                bounds += hours
        deadline = time.monotonic() + MAINTENANCE_BUDGET_SECONDS
        buckets = set()
        apps, hosts = set(), set()
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            rows = self.db.execute(f'''SELECT h.bucket,h.device_id,h.app_id,h.protocol_id,h.host_id,
                h.upload,h.download,h.flows,a.value,p.value,n.value
                FROM (SELECT * FROM hourly_data WHERE {predicate} ORDER BY
                    bucket,device_id,app_id,protocol_id,host_id LIMIT ?) h
                JOIN traffic_apps a ON a.id=h.app_id
                JOIN traffic_protocols p ON p.id=h.protocol_id
                JOIN traffic_hosts n ON n.id=h.host_id''',
                (*bounds, ARCHIVE_BATCH_SIZE)).fetchall()
            if rows and self._archive_classifier is None:
                from netify_classify import Classifier
                self._archive_classifier = Classifier()
                # The collector does not need the query process's large cache.
                self._archive_classifier._classify_domain = lru_cache(maxsize=256)(
                    self._archive_classifier._classify_domain.__wrapped__)
            classifier = self._archive_classifier
            if rows and classifier.error:
                self.release_archive_classifier()  # Retry after the rules file is repaired.
                raise ArchiveRulesError('History compaction requires readable classification rules: ' + classifier.error)
            processed = 0
            for bucket, device, native, protocol, host, up, down, flows, app, proto, domain in rows:
                resolved = classifier.classify(app, domain, protocol_path(proto)[0])
                if resolved.startswith('domain:'):
                    resolved = 'archive:domain'
                self.db.execute('''INSERT INTO traffic_archive VALUES (?,?,?,?,?,?,?,?)
                    ON CONFLICT(device_id,application,protocol_id) DO UPDATE SET
                    upload=upload+excluded.upload,download=download+excluded.download,
                    flows=flows+excluded.flows,first_bucket=MIN(first_bucket,excluded.first_bucket),
                    last_bucket=MAX(last_bucket,excluded.last_bucket)''',
                    (device,resolved,protocol,up,down,flows,bucket,bucket))
                self.db.execute('''DELETE FROM hourly_data WHERE bucket=? AND device_id=?
                    AND app_id=? AND protocol_id=? AND host_id=?''',
                    (bucket,device,native,protocol,host))
                buckets.add(bucket)
                apps.add(native)
                hosts.add(host)
                processed += 1
                # Domain samples are deliberately not retained in the archive.
                classifier.app_sources.clear()
                classifier.app_evidence.clear()
                classifier.evidence_truncated.clear()
                if time.monotonic() >= deadline:
                    break
            # The archive keeps device and protocol IDs. Only these two sets
            # of IDs can lose their last reference when moving LAN rows.
            reclaimed = _reclaim(self.db, 'traffic_apps', 'app_id', apps)
            reclaimed += _reclaim(self.db, 'traffic_hosts', 'host_id', hosts)
            # Interface counters are independent from DPI counters. Bound these
            # too, and never reset the live interface sampling baseline.
            interfaces = self.db.execute('''SELECT * FROM interface_hourly
                WHERE bucket<? ORDER BY bucket,name LIMIT ?''', (cutoff, ARCHIVE_BATCH_SIZE)).fetchall()
            for bucket, name, down, up, since, until, resets in interfaces:
                self.db.execute('''INSERT INTO interface_archive VALUES (?,?,?,?,?,?,?,?)
                    ON CONFLICT(name) DO UPDATE SET download=download+excluded.download,
                    upload=upload+excluded.upload,since=MIN(since,excluded.since),
                    until=MAX(until,excluded.until),resets=resets+excluded.resets,
                    first_bucket=MIN(first_bucket,excluded.first_bucket),
                    last_bucket=MAX(last_bucket,excluded.last_bucket)''',
                    (name,down,up,since,until,resets,bucket,bucket))
                self.db.execute('DELETE FROM interface_hourly WHERE bucket=? AND name=?', (bucket,name))
                buckets.add(bucket)
                if time.monotonic() >= deadline:
                    break
            # WAN is a separate accounting layer. Compact its peer details
            # without ever merging them into LAN or kernel interface totals.
            wan_rows = self.db.execute('SELECT * FROM wan_hourly WHERE bucket<? ORDER BY bucket LIMIT ?',
                                       (cutoff, ARCHIVE_BATCH_SIZE)).fetchall()
            for bucket,interface,category,evidence,device,peer,protocol,up,down,events,_ in wan_rows:
                self.db.execute('''INSERT INTO wan_archive VALUES (?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(interface,category,evidence,device,protocol) DO UPDATE SET
                    upload=upload+excluded.upload,download=download+excluded.download,
                    events=events+excluded.events,first_bucket=MIN(first_bucket,excluded.first_bucket),
                    last_bucket=MAX(last_bucket,excluded.last_bucket)''',
                    (interface,category,evidence,device,protocol,up,down,events,bucket,bucket))
                self.db.execute('''DELETE FROM wan_hourly WHERE bucket=? AND interface=? AND category=?
                    AND evidence=? AND device=? AND peer=? AND protocol=?''',
                    (bucket,interface,category,evidence,device,peer,protocol))
                buckets.add(bucket)
                if time.monotonic() >= deadline:
                    break
            complete = {bucket for bucket in buckets if not self.db.execute(
                'SELECT 1 FROM hourly_data WHERE bucket=? LIMIT 1', (bucket,)).fetchone()}
            if complete:
                from netify_minute import prune_hour_rows
                prune_hour_rows(self.db, complete)
            pending = bool(self.db.execute(f'SELECT 1 FROM hourly_data WHERE {predicate} LIMIT 1',
                                           bounds).fetchone())
            pending |= any(self.db.execute('SELECT 1 FROM '+table+' WHERE bucket<? LIMIT 1',
                                          (cutoff,)).fetchone()
                           for table in ('interface_hourly','wan_hourly'))
        # Publish only after the transaction committed successfully.
        self._pruned_buckets.update(complete)
        if reclaimed:
            self.dimension_generation += 1
        self.archive_pending = pending
        self.last_archive_check = time.monotonic()
        if buckets:
            self.cleanup_pending = True
        if not pending:
            self.release_archive_classifier()
        return processed

    def maintain(self, *, limit=None):
        try:
            self.limit = read_limit() if limit is None else validate_limit(limit)
            if self.db.in_transaction:
                self.db.commit()
            now = time.monotonic()
            if self._archive_due(now):
                try:
                    self.archive()
                    self.archive_error = ''
                except ArchiveRulesError as exc:
                    # The archive transaction rolled back. Preserve raw history
                    # below the configured cap and keep independent GC available.
                    self.archive_error = str(exc)
                    self.archive_pending = True
                    self.last_archive_check = time.monotonic()
            self._sizes = footprint(self.path)
            self.last_capacity_check = now
            used = self._sizes['used_bytes']
            over = self.limit and used > self.limit*MIB
            # A long-lived reader can pin WAL pages. Never delete extra history
            # merely because those log bytes cannot be reclaimed yet.
            if over or self._checkpoint_due(now):
                if self.checkpoint():
                    self.error = 'Storage cleanup is waiting for active queries to finish.'
                    return
                self.last_checkpoint = time.monotonic()
                self._checkpoint_changes = self.db.total_changes
                self._sizes = footprint(self.path)
                over = bool(self.limit and self._sizes['used_bytes'] > self.limit*MIB)
            if over or self.cleanup_pending:
                deadline = time.monotonic() + MAINTENANCE_BUDGET_SECONDS
                # Progress belongs to this transaction. A rollback must revisit
                # the same IDs, including rows deleted before a failed commit.
                sweep = replace(self._sweep)
                self.db.execute('BEGIN IMMEDIATE')
                garbage = prune_dimensions(self.db, deadline=deadline, progress=sweep)
                dimensions_removed = garbage['removed']
                target = int(self.limit*MIB*0.85) - 32768
                page_size = self.db.execute('PRAGMA page_size').fetchone()[0]
                removed = 0
                removed_buckets = set()
                evicted_archive = False
                # Bound synchronous reclamation work; large reductions continue
                # on subsequent maintenance ticks after dictionary GC.
                for _ in range(16):
                    # Reclaim orphan dimensions first; their still-occupied
                    # pages must not cause unnecessary deletion of history.
                    if (self.archive_pending and not self.archive_error) or not over or not garbage['complete'] or (removed and time.monotonic() >= deadline):
                        break
                    live = (self.db.execute('PRAGMA page_count').fetchone()[0] - self.db.execute('PRAGMA freelist_count').fetchone()[0])*page_size
                    if live <= target:
                        break
                    # Cumulative entries cannot be split back into hours.
                    # Under an explicit capacity cap, evict the oldest summary
                    # first; avoid dropping recent details to keep old totals.
                    archived = self.db.execute('''SELECT last_bucket,0,device_id,application,protocol_id
                        FROM traffic_archive UNION ALL SELECT last_bucket,1,0,name,0
                        FROM interface_archive ORDER BY 1 LIMIT 1''').fetchone()
                    wan_oldest = self.db.execute('SELECT last_bucket,interface,category,evidence,device,protocol FROM wan_archive ORDER BY last_bucket LIMIT 1').fetchone()
                    if wan_oldest is not None and (archived is None or wan_oldest[0] <= archived[0]):
                        self.db.execute('DELETE FROM wan_archive WHERE interface=? AND category=? AND evidence=? AND device=? AND protocol=?', wan_oldest[1:])
                        evicted_archive = True
                        if time.monotonic() >= deadline:
                            break
                        continue
                    if archived is not None:
                        _, kind, identity, app, protocol = archived
                        if kind:
                            self.db.execute('DELETE FROM interface_archive WHERE name=?', (app,))
                        else:
                            if dimensions_removed + 2 > GC_BATCH_SIZE:
                                break
                            self.db.execute('DELETE FROM traffic_archive WHERE device_id=? AND application=? AND protocol_id=?',
                                            (identity,app,protocol))
                            dimensions_removed += _reclaim(self.db, 'traffic_devices', 'device_id', (identity,))
                            dimensions_removed += _reclaim(self.db, 'traffic_protocols', 'protocol_id', (protocol,))
                        evicted_archive = True
                        if time.monotonic() >= deadline:
                            break
                        continue
                    # Recheck file pressure after vacuuming the last summaries
                    # before moving on to the more valuable hourly details.
                    if evicted_archive:
                        break
                    oldest = self.db.execute('SELECT MIN(bucket) FROM (SELECT MIN(bucket) bucket FROM hourly_data UNION ALL SELECT MIN(bucket) FROM interface_hourly UNION ALL SELECT MIN(bucket) FROM wan_hourly)').fetchone()[0]
                    if oldest is None:
                        break
                    from netify_minute import prune_hour_rows
                    prune_hour_rows(self.db, (oldest,))
                    self.db.execute('DELETE FROM hourly_data WHERE bucket=?', (oldest,))
                    self.db.execute('DELETE FROM interface_hourly WHERE bucket=?', (oldest,))
                    self.db.execute('DELETE FROM wan_hourly WHERE bucket=?', (oldest,))
                    removed += 1
                    removed_buckets.add(oldest)
                    # Host dictionaries can occupy more space than the rows
                    # just removed. Finish reclaiming those orphan entries
                    # before deciding whether another hour really must go.
                    sweep = DimensionSweep()
                    garbage = prune_dimensions(self.db, limit=GC_BATCH_SIZE-dimensions_removed,
                                               deadline=deadline, progress=sweep)
                    dimensions_removed += garbage['removed']
                if removed or dimensions_removed:
                    # Dimensions were just pruned. Do not rejoin every retained
                    # traffic row merely to find the small set of active MACs.
                    self.db.execute('DELETE FROM device_latest WHERE mac NOT IN (SELECT mac FROM traffic_devices)')
                free = self.db.execute('PRAGMA freelist_count').fetchone()[0]
                if free:
                    self.db.execute('PRAGMA incremental_vacuum(%d)' % VACUUM_PAGES_PER_TICK).fetchall()
                    free = self.db.execute('PRAGMA freelist_count').fetchone()[0]
                self.db.commit()
                self._sweep = sweep
                self.cleanup_pending = not garbage['complete'] or free > 0
                if dimensions_removed:
                    self.dimension_generation += 1
                if removed:
                    self.last_pruned = int(time.time())
                    self.pruned_hours += removed
                    self._pruned_buckets.update(removed_buckets)
                if over:
                    self.checkpoint()
                self._sizes = footprint(self.path)
            self.error = ''
            if self.limit and self._sizes['used_bytes'] > self.limit*MIB:
                self.error = 'Storage cleanup is not finished; oldest hours will continue to be removed.'
        except (OSError, ValueError, TypeError, AttributeError, sqlite3.Error) as exc:
            self.db.rollback()
            self.error = str(exc)

    def status(self):
        return dict(self._sizes or footprint(self.path), max_storage_mib=self.limit,
                    last_pruned=self.last_pruned, pruned_hours=self.pruned_hours,
                    cleanup_pending=self.cleanup_pending, archive_pending=self.archive_pending,
                    detail_retention_seconds=DETAIL_RETENTION_SECONDS,
                    error=' '.join(filter(None, (self.archive_error, self.error))))
