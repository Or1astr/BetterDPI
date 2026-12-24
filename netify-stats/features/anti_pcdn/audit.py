"""Bounded local journal for automatic connection decisions and kernel hits."""
from collections import OrderedDict, deque
import json
import os
import secrets
from betterdpi_files import runtime_file


MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_PENDING_BYTES = 64 * 1024
MAX_RECORD_BYTES = 1536
MAX_CONNECTIONS = 512
MAX_PENDING = 256
DEFAULT_DIRECTORY = '/tmp/betterdpi-anti-pcdn'

IDENTITY_FIELDS = ('id', 'ct_id', 'group', 'mac', 'ip', 'peer', 'sport', 'dport', 'proto')
EVIDENCE_FIELDS = ('score', 'upload', 'download', 'birth', 'connection_upload_bytes', 'connection_download_bytes', 'observed_seconds',
                   'evidence_source', 'detection_path', 'required_upload_bytes', 'upload_observations',
                   'initial_upload_bytes', 'baseline_source', 'threshold_basis', 'anchor_lease',
                   'continuation_refreshes', 'identity_gate_allowed', 'metrics', 'history_metrics')
COHORT_FIELDS = ('serving_peers', 'peers', 'upload', 'download', 'upload_minutes',
                 'distributed_upload', 'networks', 'active_observations', 'supporting_peers', 'socket_witnesses')


def json_line(record):
    return (json.dumps(record, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


def append_journal(path, payload, file_limit):
    """Append complete JSON lines. A short write must be safe to retry."""
    fd = runtime_file(path, append=True)
    try:
        size = os.fstat(fd).st_size
        if size and size + len(payload) > file_limit:
            os.replace(path, path + '.1')
            replacement = runtime_file(path, append=True)
            os.close(fd)
            fd = replacement
        written = os.write(fd, payload)
        if written != len(payload):
            os.ftruncate(fd, os.fstat(fd).st_size - written)
            raise OSError('short journal write')
    finally:
        os.close(fd)


class AutoJournal:
    def __init__(self, directory):
        if directory == '/var/run/betterdpi-anti-pcdn':
            directory = DEFAULT_DIRECTORY  # Older collectors can keep their status path.
        self.path = os.path.join(directory, 'auto-actions.jsonl')
        self.session = secrets.token_hex(6)
        self.pending = deque()
        self.pending_bytes = 0
        self.seen = OrderedDict()
        self.written = self.dropped = self.deferred_dropped = 0
        self.error = ''

    def _drop(self, kind):
        self.dropped += 1
        self.deferred_dropped += int(kind == 'deferred')
        return False

    def record(self, kind, wall, row, **fields):
        if kind == 'deferred' and (self.pending_bytes >= MAX_PENDING_BYTES // 2 or len(self.pending) >= MAX_PENDING // 2):
            return self._drop(kind)
        record = {key: row[key] for key in IDENTITY_FIELDS if key in row}
        record.update(schema=1, session=self.session, timestamp=round(wall, 3), kind=kind, **fields)
        if 'chain' in row:
            record['lease'] = row['chain']
        try:
            line = json_line(record)
        except (ValueError, TypeError) as exc:
            self.error = str(exc)[:200]
            return self._drop(kind)
        if (len(line) > MAX_RECORD_BYTES or self.pending_bytes + len(line) > MAX_PENDING_BYTES
                or len(self.pending) >= MAX_PENDING):
            return self._drop(kind)
        self.pending.append(line)
        self.pending_bytes += len(line)
        return True

    def decision(self, row, wall, kind, reason, **fields):
        key = row['id'], row.get('ct_id')
        previous = self.seen.get(key)
        state = kind, reason
        if (kind == 'deferred' and not fields.get('lease') and previous and previous[0] == state
                and 0 <= wall - previous[1] < 60):
            return
        evidence = {name: row[name] for name in EVIDENCE_FIELDS if name in row}
        for name in ('metrics', 'history_metrics'):
            if name in evidence:
                values = evidence[name]
                evidence[name] = {key: values[key] for key in COHORT_FIELDS if key in values}
        if self.record(kind, wall, row, reason=reason, **evidence, **fields):
            self.seen[key] = (state, wall)
            self.seen.move_to_end(key)
            if len(self.seen) > MAX_CONNECTIONS:
                self.seen.popitem(last=False)

    def flush(self):
        if not self.pending:
            return
        try:
            append_journal(self.path, b''.join(self.pending), MAX_FILE_BYTES)
            self.written += len(self.pending)
            self.pending.clear()
            self.pending_bytes = 0
            self.error = ''
        except OSError as exc:
            self.error = str(exc)[:200]

    def status(self):
        return dict(path=self.path, session=self.session, written=self.written, dropped=self.dropped,
                    deferred_dropped=self.deferred_dropped, action_dropped=self.dropped-self.deferred_dropped,
                    pending=len(self.pending), pending_bytes=self.pending_bytes, error=self.error,
                    max_file_bytes=2 * MAX_FILE_BYTES, max_pending_bytes=MAX_PENDING_BYTES)
