"""Bounded, disposable rollup for the unfiltered seven-day LAN report."""
import json
import os
import zlib
from pathlib import Path

from betterdpi_files import runtime_file, write_snapshot

HOUR = 3600
HISTORY = 167 * HOUR
# Netify can backdate by two hours. Keep those buckets and this hour live.
LIVE = 2 * HOUR
MAX_FILE = 256 * 1024
MAX_JSON = 1024 * 1024


def install_revision(db):
    """One version marker in the same transaction as any historical change."""
    db.execute('CREATE TABLE IF NOT EXISTS report_revision ('
               'id INTEGER PRIMARY KEY CHECK(id=1), hour INTEGER NOT NULL, token TEXT NOT NULL)')
    db.execute('INSERT OR IGNORE INTO report_revision SELECT 1,'
               'COALESCE(MAX(bucket),0),hex(randomblob(16)) FROM hourly_data')
    # Normal current-hour increments do not write the marker. The first
    # change in a new hour rotates it. Archiving older data is irrelevant.
    old = f'OLD.bucket BETWEEN hour-{HISTORY} AND hour-{LIVE}-1'
    new = f'NEW.bucket > hour OR NEW.bucket BETWEEN hour-{HISTORY} AND hour-{LIVE}-1'
    for action, condition in (('INSERT', new), ('DELETE', old), ('UPDATE', old + ' OR ' + new)):
        head = 'hour' if action == 'DELETE' else 'MAX(hour, NEW.bucket)'
        db.execute(f'''CREATE TRIGGER IF NOT EXISTS report_{action} AFTER {action} ON hourly_data
            WHEN (SELECT {condition} FROM report_revision WHERE id=1)
            BEGIN UPDATE report_revision SET hour={head}, token=hex(randomblob(16)) WHERE id=1; END''')
    # Dictionaries are immutable during collection. In-place repairs must
    # still invalidate classifications even when the byte counts agree.
    for table in ('traffic_devices','traffic_apps','traffic_protocols','traffic_hosts'):
        db.execute(f'''CREATE TRIGGER IF NOT EXISTS report_{table} AFTER UPDATE ON {table}
            BEGIN UPDATE report_revision SET token=hex(randomblob(16)) WHERE id=1; END''')


def _consistent(counts, evidence, classifier, end):
    """Reject partial rollups before updating the classifier or the live totals."""
    apps, devices, total, hours, routes = counts
    sources, samples, truncated = evidence
    if not isinstance(truncated, list) or any(app not in apps for app in truncated):
        return False
    for app, names in sources.items():
        if app not in apps or not isinstance(names, list) or not all(isinstance(s, str) for s in names):
            return False
    for app, entries in samples.items():
        if app not in apps or not isinstance(entries, list):
            return False
        for key, detail in entries:
            if (not isinstance(key, list) or len(key) != 5 or not all(isinstance(s, str) for s in key)
                    or not isinstance(detail, dict) or detail.get('reason') != key[0]):
                return False
    if len(apps) > 4096 or len(devices) > 1024:
        return False
    if any(row['id'] != app or row['identification_level'] != classifier.identification_level(app)
           for app, row in apps.items()):
        return False
    if any(row['mac'] != mac or not isinstance(row['ip'], str) for mac, row in devices.items()):
        return False
    if any(not end-HISTORY <= hour < end-LIVE or len(values) != 2
           for hour, values in hours.items()):
        return False
    for index, field in enumerate(('upload', 'download', 'flows')):
        expected = total[field]
        if type(expected) is not int or expected < 0:
            return False
        if index < 2 and sum(pair[index] for pair in hours.values()) != expected:
            return False
        expected_paths = {key: entry[field] for key, entry in routes.get('tunnel_paths', {}).items()}
        for group in (apps, devices):
            counted, paths = 0, {}
            for row in group.values():
                value = row[field]
                if type(value) is not int or value < 0:
                    return False
                counted += value
                if 'tunnel_paths' in row:
                    for path, stats in row['tunnel_paths'].items():
                        amount = stats[field]
                        if type(amount) is not int or not 0 <= amount <= value:
                            return False
                        paths[path] = paths.get(path, 0) + amount
            if counted != expected or paths != expected_paths:
                return False
    return True


class HistoryCache:
    """No record payloads or per-connection keys. Always read inside the query snapshot."""
    def __init__(self, path, key):
        self.path = path
        self.key = key
        self.hit = False

    @classmethod
    def open(cls, db, path, end, rules, version):
        row = db.execute('SELECT hour,token FROM report_revision WHERE id=1').fetchone()
        if row is None or row[0] != end:
            return None
        return cls(Path(path).with_name('week.cache'), [version, rules, end, row[1]])

    def read(self, classifier):
        self.hit = False
        try:
            with os.fdopen(runtime_file(self.path), 'rb') as stream:
                blob = stream.read(MAX_FILE+1)
            if len(blob) > MAX_FILE:
                return None
            decoder = zlib.decompressobj()
            raw = decoder.decompress(blob, MAX_JSON+1)
            if not decoder.eof or decoder.unused_data or len(raw) > MAX_JSON:
                return None
            key, counts, evidence = json.loads(raw)
            if self.key != key or len(counts) != 5 or not all(isinstance(c, dict) for c in counts):
                return None
            counts[3] = {int(hour): pair for hour, pair in counts[3].items()}
            if not _consistent(counts, evidence, classifier, self.key[2]):
                return None
            classifier.restore_evidence(evidence)
            self.hit = True
            return counts
        except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError, zlib.error):
            return None

    def save(self, classifier, counts):
        # Skip oversized histories without making another unbounded copy.
        if len(counts[0]) > 4096 or len(counts[1]) > 1024:
            return
        try:
            payload = (self.key, counts, classifier.export_evidence())
            raw = bytearray()
            for part in json.JSONEncoder(separators=(',', ':')).iterencode(payload):
                raw.extend(part.encode())
                if len(raw) > MAX_JSON:
                    return
            blob = zlib.compress(raw, 1)
            if len(blob) <= MAX_FILE:
                write_snapshot(self.path, blob)
        except (OSError, ValueError, TypeError, zlib.error):
            pass  # A missing cache cannot change the underlying report.
