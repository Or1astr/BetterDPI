"""Bounded device-minute projection of already-accounted LAN byte deltas.

This is a short-lived chart index, never another source of traffic totals. No
application/domain dimensions or second capture are retained here.
"""
from collections import Counter
import time

RETENTION_MINUTES = 120
MAX_ROWS = 32768
MAX_PENDING = 2048
MAX_COUNTER = (1 << 63) - 1
HEARTBEAT_GAP = 15
FINAL_FAULT = 1  # Includes legacy faults whose cause cannot be reconstructed.
WAITING_METADATA = 2
UNATTRIBUTED = 4
MAX_ISSUES = 2048


def prune_hour_rows(db, buckets):
    """Invalidate the chart in the transaction which removes its hourly source."""
    if not buckets:
        return
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' "
                                      "AND name IN ('device_minutes','minute_coverage')")}
    ranges = [(hour, hour + 3600) for hour in buckets]
    if 'minute_coverage' in tables:
        if 'device_minutes' in tables:
            # Losing bytes invalidates this minute. Complete, observed idle
            # minutes in the same hour retain their zero-byte coverage.
            db.executemany('''INSERT INTO minute_coverage
                SELECT DISTINCT bucket,0,1 FROM device_minutes
                WHERE bucket>=? AND bucket<? AND (upload>0 OR download>0)
                ON CONFLICT(bucket) DO UPDATE SET fault=minute_coverage.fault | excluded.fault''', ranges)
        else:
            db.executemany('UPDATE minute_coverage SET fault=1 WHERE bucket>=? AND bucket<?', ranges)
    if 'device_minutes' in tables:
        db.executemany('DELETE FROM device_minutes WHERE bucket>=? AND bucket<?', ranges)


class MinuteSeries:
    def __init__(self, db):
        self.db = db
        self.pending = {}
        self.coverage = {}
        self.waiting_by_minute = Counter()
        self.finished_waits = set()
        self.counters = Counter()
        self.error = ''
        self.sequence = 0
        self.marker = None
        self.previous = None
        self.cutoff = None
        self.last_prune = None
        self.row_upper_bound = 0
        db.execute('''CREATE TABLE IF NOT EXISTS device_minutes (
            bucket INTEGER NOT NULL,
            device_id INTEGER NOT NULL REFERENCES traffic_devices(id) ON DELETE CASCADE,
            upload INTEGER NOT NULL CHECK(upload>=0),
            download INTEGER NOT NULL CHECK(download>=0),
            PRIMARY KEY(bucket,device_id)) WITHOUT ROWID''')
        db.execute('CREATE INDEX IF NOT EXISTS device_minutes_device ON device_minutes(device_id,bucket)')
        db.execute('''CREATE TABLE IF NOT EXISTS minute_coverage (
            bucket INTEGER PRIMARY KEY, mask INTEGER NOT NULL, fault INTEGER NOT NULL)''')
        # Only scoped exceptions need a row, never a device x minute matrix.
        self.scoped_waits = Counter()
        self.scoped_finished = set()
        self.scoped_rows = 0
        db.execute('''CREATE TABLE IF NOT EXISTS minute_issues (
            bucket INTEGER, mac TEXT, ip TEXT, state INTEGER NOT NULL,
            PRIMARY KEY(bucket,mac,ip)) WITHOUT ROWID''')
        # Create the rollback marker before DML starts a transaction.
        db.execute('CREATE TEMP TABLE IF NOT EXISTS minute_transaction (id INTEGER PRIMARY KEY, token INTEGER)')
        if db.execute('SELECT 1 FROM minute_issues WHERE state=2 LIMIT 1').fetchone():
            db.execute('UPDATE minute_issues SET state=1 WHERE state=2')
        # Only the collector that queued a delta can replay it. After a restart
        # a persisted waiting flag is a real gap for that minute.
        if db.execute('SELECT 1 FROM minute_coverage WHERE fault & ? LIMIT 1', (WAITING_METADATA,)).fetchone():
            db.execute('UPDATE minute_coverage SET fault=(fault | ?) & ~? WHERE fault & ?', (FINAL_FAULT, WAITING_METADATA, WAITING_METADATA))

    def _fault(self, bucket):
        if self.cutoff is not None and bucket < self.cutoff:
            return
        mask, _fault = self.coverage.get(bucket, (0, 0))
        self.coverage[bucket] = (mask, _fault | FINAL_FAULT)

    def note_gap(self, timestamp, reason):
        self._fault(int(timestamp) // 60 * 60)
        self.counters[reason] += 1

    def unassigned(self, timestamp):
        bucket = int(timestamp)//60*60
        mask, fault = self.coverage.get(bucket, (0, 0))
        self.coverage[bucket] = (mask, fault | UNATTRIBUTED)
        self.counters['unattributed_events'] += 1

    def track_device(self, timestamp, mac, ip, change, failed=False):
        key = (int(timestamp)//60*60, mac, ip)
        self.scoped_waits[key] += change
        if not self.scoped_waits[key]:
            del self.scoped_waits[key]
        if failed:
            self.scoped_finished.add(key)

    def _flush_issues(self, current):
        existing = set(self.db.execute('SELECT bucket,mac,ip FROM minute_issues WHERE state=2'))
        # Final failures are sticky. Charge capacity only for a new key,
        # never again for another failed flow on the same device and minute.
        for k in existing - self.scoped_waits.keys() - self.scoped_finished:
            self.scoped_rows -= self.db.execute(
                'DELETE FROM minute_issues WHERE bucket=? AND mac=? AND ip=? AND state=2', k).rowcount
        for k in existing & self.scoped_finished:
            self.db.execute('UPDATE minute_issues SET state=1 WHERE bucket=? AND mac=? AND ip=?', k)
        for k in (self.scoped_waits.keys() | self.scoped_finished) - existing:
            if not self.cutoff <= k[0] <= current:
                continue
            if self.scoped_rows >= MAX_ISSUES:
                if self.db.execute('SELECT 1 FROM minute_issues WHERE bucket=? AND mac=? AND ip=?', k).fetchone():
                    continue
                self.db.execute('''INSERT INTO minute_coverage VALUES (?,0,1)
                    ON CONFLICT(bucket) DO UPDATE SET fault=fault|1''', (k[0],))
                self.counters['issue_limit'] += 1
                continue
            self.scoped_rows += self.db.execute('INSERT OR IGNORE INTO minute_issues VALUES (?,?,?,?)',
                (*k, 1 if k in self.scoped_finished else 2)).rowcount
        self.scoped_finished.clear()

    def track_metadata(self, timestamp, change):
        # One count per affected minute, regardless of the number of flows.
        bucket = int(timestamp) // 60 * 60
        self.waiting_by_minute[bucket] += change
        if not self.waiting_by_minute[bucket]:
            del self.waiting_by_minute[bucket]
            self.finished_waits.add(bucket)

    def _buffer(self, timestamp, device_id, upload, download):
        bucket = int(timestamp) // 60 * 60
        if self.cutoff is not None and bucket < self.cutoff:
            return False
        if (type(device_id) is not int or device_id <= 0 or type(upload) is not int
                or type(download) is not int or not -MAX_COUNTER <= upload <= MAX_COUNTER
                or not -MAX_COUNTER <= download <= MAX_COUNTER):
            self.counters['invalid_deltas'] += 1
            self._fault(bucket)
            return False
        if not upload and not download:
            return True
        key = bucket, device_id
        if key not in self.pending and len(self.pending) >= MAX_PENDING:
            self.counters['buffer_drops'] += 1
            self._fault(bucket)
            return False
        if not self.pending:
            self.sequence += 1
            self.marker = self.sequence
            self.db.execute('INSERT OR REPLACE INTO temp.minute_transaction VALUES (1,?)', (self.marker,))
        prior = self.pending.get(key, (0, 0))
        values = prior[0] + upload, prior[1] + download
        if not -MAX_COUNTER <= values[0] <= MAX_COUNTER or not -MAX_COUNTER <= values[1] <= MAX_COUNTER:
            self.counters['invalid_deltas'] += 1
            self._fault(bucket)
            return False
        self.pending[key] = values
        return True

    def add(self, timestamp, device_id, upload, download):
        if upload < 0 or download < 0:
            raise ValueError('Minute observations must be nonnegative')
        return self._buffer(timestamp, device_id, upload, download)

    def correct(self, timestamp, device_id, upload):
        if type(upload) is not int or upload < 0:
            raise ValueError('Minute correction must be nonnegative')
        key = int(timestamp) // 60 * 60, device_id
        if key not in self.pending and len(self.pending) >= MAX_PENDING:
            # Known duplicate bytes must not survive just because new positive
            # samples filled the buffer. Flush the bounded batch in the same
            # transaction before admitting its correction.
            self.flush(max(int(timestamp), max(bucket for bucket, _ in self.pending)))
        return self._buffer(timestamp, device_id, -upload, 0)

    def reset_pending(self, reason='transaction_rollback'):
        for bucket, _device_id in self.pending:
            self._fault(bucket)
        self.counters['discarded_batches'] += bool(self.pending)
        self.pending.clear()
        self.marker = None
        self.error = reason
        self.last_prune = None

    def heartbeat(self, now, connected):
        """Record actually observed seconds, not a fabricated zero-filled gap."""
        now = int(now)
        previous = self.previous
        self.previous = now, bool(connected)
        if previous is None:
            return
        start, was_connected = previous
        if now < start:
            self._fault(now // 60 * 60)
            self.counters['clock_gaps'] += 1
            return
        if not was_connected or not connected:
            return
        if now - start > HEARTBEAT_GAP:
            self._fault(now // 60 * 60)
            self.counters['heartbeat_gaps'] += 1
            return
        while start < now:
            bucket = start // 60 * 60
            until = min(now, bucket + 60)
            mask = ((1 << (until - start)) - 1) << (start - bucket)
            prior, fault = self.coverage.get(bucket, (0, 0))
            self.coverage[bucket] = (prior | mask, fault)
            start = until

    def prune_hours(self, buckets, *, stored_rows_pruned=False):
        """Mirror removed hourly data before a dictionary ID can be reused."""
        buckets = set(buckets)
        if not buckets:
            return
        for key in tuple(self.pending):
            if key[0] // 3600 * 3600 in buckets:
                if any(self.pending.pop(key)):
                    self._fault(key[0])
        if not stored_rows_pruned:
            prune_hour_rows(self.db, buckets)

    def flush(self, now=None):
        """Flush with the collector's current transaction, without committing it."""
        now = int(time.time()) if now is None else int(now)
        current = now // 60 * 60
        self.cutoff = (now // 60 - RETENTION_MINUTES + 1) * 60
        if self.pending:
            row = self.db.execute('SELECT token FROM temp.minute_transaction WHERE id=1').fetchone()
            if row is None or row[0] != self.marker:
                self.reset_pending()
        pending, coverage = self.pending, self.coverage
        # Keep pending ownership explicit: failed flushes never replay a
        # partially applied batch on a later iteration.
        self.pending, self.coverage, self.marker = {}, {}, None
        self.db.execute('SAVEPOINT minute_flush')
        try:
            for (bucket, device_id), (upload, download) in pending.items():
                if not self.cutoff <= bucket <= current:
                    continue
                if upload >= 0 and download >= 0:
                    # A dictionary removed after an unrelated transaction
                    # failure must never be recreated by the projection.
                    changed = self.db.execute('''INSERT INTO device_minutes
                        SELECT ?,id,?,? FROM traffic_devices WHERE id=?
                        ON CONFLICT(bucket,device_id) DO UPDATE SET
                        upload=upload+excluded.upload,download=download+excluded.download''',
                        (bucket, upload, download, device_id)).rowcount
                    gap_reason = 'missing_device_rows'
                else:
                    # Corrections never resurrect pruned rows or subtract
                    # another bucket. An insufficient surviving row is a gap.
                    changed = self.db.execute('''UPDATE device_minutes
                        SET upload=upload+?,download=download+?
                        WHERE bucket=? AND device_id=? AND upload>=? AND download>=?''',
                        (upload, download, bucket, device_id, max(0, -upload), max(0, -download))).rowcount
                    gap_reason = 'correction_gaps'
                if not changed:
                    mask, _ = coverage.get(bucket, (0, 0))
                    coverage[bucket] = mask, FINAL_FAULT
                    self.counters[gap_reason] += 1
            # Reconcile with the committed flags even after a database rollback.
            # Only the waiting bit is reversible. Update it in the transaction
            # that writes the recovered bytes, including for an earlier minute.
            persisted = {row[0] for row in self.db.execute(
                'SELECT bucket FROM minute_coverage WHERE fault & ?', (WAITING_METADATA,))}
            for bucket in persisted.symmetric_difference(self.waiting_by_minute):
                coverage.setdefault(bucket, (0, 0))
            # A rollback can restore a waiting flag after the replay and its
            # bytes were rolled back. Without a new resolution, keep this gap.
            for bucket in persisted - self.waiting_by_minute.keys() - self.finished_waits:
                coverage[bucket] = coverage[bucket][0], FINAL_FAULT
            self.db.executemany('''INSERT INTO minute_coverage VALUES (?,?,?)
                ON CONFLICT(bucket) DO UPDATE SET mask=mask|excluded.mask,
                fault=(minute_coverage.fault & ?) | excluded.fault''',
                ((bucket, mask, fault | (WAITING_METADATA if bucket in self.waiting_by_minute else 0), FINAL_FAULT | UNATTRIBUTED)
                 for bucket, (mask, fault) in coverage.items() if self.cutoff <= bucket <= current))
            # Each pending device/minute adds at most one row. Recount at
            # minute boundaries or before the hard cap could be crossed.
            recount = current != self.last_prune
            if recount:
                self.db.execute('DELETE FROM device_minutes WHERE bucket<? OR bucket>?', (self.cutoff, current))
                self.db.execute('DELETE FROM minute_coverage WHERE bucket<? OR bucket>?', (self.cutoff, current))
                self.db.execute('DELETE FROM minute_issues WHERE bucket<? OR bucket>?', (self.cutoff, current))
                self.scoped_rows = self.db.execute('SELECT COUNT(*) FROM minute_issues').fetchone()[0]
                self.last_prune = current
            self._flush_issues(current)
            count = self.row_upper_bound + len(pending)
            if recount or count > MAX_ROWS:
                count = self.db.execute('SELECT COUNT(*) FROM device_minutes').fetchone()[0]
            while count > MAX_ROWS:
                oldest = self.db.execute('SELECT MIN(bucket) FROM device_minutes').fetchone()[0]
                removed = self.db.execute('DELETE FROM device_minutes WHERE bucket=?', (oldest,)).rowcount
                self.db.execute('''INSERT INTO minute_coverage VALUES (?,0,1)
                    ON CONFLICT(bucket) DO UPDATE SET fault=1''', (oldest,))
                count -= removed
                self.counters['pruned_rows'] += removed
            self.db.execute('RELEASE minute_flush')
            self.row_upper_bound = count
            self.finished_waits.clear()
        except Exception:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK TO minute_flush')
                self.db.execute('RELEASE minute_flush')
            self.coverage = coverage
            self.last_prune = None
            for bucket, _device_id in pending:
                self._fault(bucket)
            self.counters['discarded_batches'] += bool(pending)
            self.error = 'minute_flush_failed'
            raise


def query_series(db, start, end, device=''):
    """Read at most two hours. Missing collection is distinct from zero bytes."""
    end = int(end)
    last = end // 60 * 60
    start = max(0, int(start) // 60 * 60, last - (RETENTION_MINUTES - 1) * 60)
    result = {'available': False, 'timeline': [], 'resolution_seconds': 60,
              'range_start': start, 'range_end': end}
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE name IN ('device_minutes','minute_coverage')")}
    if tables != {'device_minutes', 'minute_coverage'}:
        return result
    result['available'] = True
    where, args = 'bucket>=? AND bucket<=?', [start, last]
    if device:
        where += ' AND device_id IN (SELECT id FROM traffic_devices WHERE mac=? OR ip=?)'
        args.extend((device, device))
    totals = {bucket: (upload, download) for bucket, upload, download in db.execute(
        'SELECT bucket,SUM(upload),SUM(download) FROM device_minutes WHERE ' + where + ' GROUP BY bucket', args)}
    coverage = {bucket: (mask, fault) for bucket, mask, fault in db.execute(
        'SELECT bucket,mask,fault FROM minute_coverage WHERE bucket>=? AND bucket<=?', (start, last))}
    scoped = {}
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='minute_issues'").fetchone():
        sql = ('SELECT bucket,COUNT(DISTINCT CASE WHEN state=1 THEN mac END),MAX(state=2) '
               'FROM minute_issues WHERE bucket BETWEEN ? AND ?')
        params = [start, last]
        if device:
            sql += ' AND (mac=? OR ip=?)'
            params.extend((device, device))
        scoped = {b: (n, pending) for b, n, pending in db.execute(sql+' GROUP BY bucket', params)}
    for bucket in range(start, last + 1, 60):
        mask, fault = coverage.get(bucket, (0, 0))
        expected_seconds = min(60, max(0, end - bucket))
        expected = (1 << expected_seconds) - 1
        has_bytes = bucket in totals
        affected, pending = scoped.get(bucket, (0, False))
        # A device attribution failure does not imply any lost heartbeat
        # seconds. Report simultaneous causes, never mask a capture gap.
        observed = mask & expected
        seconds = observed.bit_count()
        # Allow a single normal flush delay at the live edge only. A gap
        # inside the minute or a completed bucket never receives this grace.
        live = (bucket == last and expected_seconds - seconds <= 4
                and observed == (1 << seconds) - 1 and not fault & FINAL_FAULT)
        issues = []
        if not live and (fault & FINAL_FAULT or not mask or observed != expected):
            issues.append('capture')
        if affected:
            issues.append('device')
        if pending or fault & WAITING_METADATA:
            issues.append('waiting')
        if fault & UNATTRIBUTED:
            issues.append('unattributed')
        if not has_bytes and (not mask or fault or bucket in scoped):
            state, upload, download = 'missing', None, None
        else:
            upload, download = totals.get(bucket, (0, 0))
            if 'capture' in issues:
                state = 'partial'
            elif affected:
                state = 'attribution'
            elif 'waiting' in issues:
                state = 'waiting'
            elif 'unattributed' in issues:
                state = 'unattributed'
            else:
                state = 'live' if live and observed != expected else 'complete'
        point = {'bucket': bucket, 'upload': upload, 'download': download,
                 'coverage': state, 'covered': state != 'missing', 'observed_seconds': seconds}
        if issues:
            point.update(issue=issues[0], issues=issues)
        if affected:
            point['affected_devices'] = affected
        if live:
            point['recording'] = True
        result['timeline'].append(point)
    return result
