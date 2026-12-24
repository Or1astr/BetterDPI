#!/usr/bin/python3
import json
import ipaddress
import os
import signal
import socket
import sqlite3
import time
import glob
import select
import sys
import re
from collections import OrderedDict
from contextlib import contextmanager

sys.path.insert(0, '/usr/lib/netify-stats')
from betterdpi_files import database_files, runtime_directory, write_snapshot
from netify_accounting import InterfaceAccounting
from netify_storage import (CollectorSettings, compact_schema, correct_hourly, HourlyWriter,
                            StoragePolicy, stored_protocol)
from netify_proxy import RedirectMap, connection_tuple
from netify_classify import native_rank, normalized_domain, protocol_rank
from netify_wan import WanAccounting, checked_delta, record_skip, activity_time, MAX_REPORT_AGE
from netify_features import FeatureBridge
from netify_minute import MAX_COUNTER, MinuteSeries, RETENTION_MINUTES


SOCKET_PATH = "/var/run/netifyd/netifyd.sock"
DATA_DIR = "/tmp/netify-stats"
DB_PATH = os.path.join(DATA_DIR, "stats.db")
RUNTIME_DIR = DATA_DIR
STATUS_PATH = os.path.join(RUNTIME_DIR, "status.json")
EXPORT_PATH = '/var/run/netifyd/sink-request.json'
PENDING_LIMIT = 4096
PENDING_TTL = 60
LABEL_LIMIT = 1024
LAN_CURSOR_LIMIT = 16384
TUNNEL_PENDING_LIMIT = 512
LAN_METADATA_LIMIT = 8192  # Each index retains its most recently used identities.
MINUTE_CORRECTION_LIMIT = 16384
MAX_EXPORT_BYTES = 16 * 1024 * 1024
TRANSPORT_NAMES = {6: 'TCP', 17: 'UDP', 50: 'IPsec ESP', 51: 'IPsec AH'}


def lan_counter(value):
    if value is None or value == '':
        return 0
    if isinstance(value, str) and len(value) <= 19 and value.isascii() and value.isdecimal():
        value = int(value)
    if type(value) is not int or not 0 <= value <= MAX_COUNTER:
        raise ValueError('Invalid LAN byte counter')
    return value


def validate_flow(interface, flow):
    if (not isinstance(interface, str) or len(interface) > 64 or not isinstance(flow, dict)
            or not isinstance(flow.get('digest'), str) or not 0 < len(flow['digest']) <= 128):
        raise ValueError('Invalid flow identity')
    for key in ('local_mac', 'other_mac', 'local_ip', 'other_ip', 'other_type',
                'detected_application_name', 'detected_protocol_name', 'host_server_name', 'dns_host_name'):
        value = flow.get(key)
        if value is not None and (not isinstance(value, str) or len(value) > 512):
            raise ValueError('Invalid flow metadata')
    for key, maximum in (('ip_protocol', 255), ('local_port', 65535), ('other_port', 65535)):
        value = flow.get(key)
        if value is not None and (type(value) is not int or not 0 <= value <= maximum):
            raise ValueError('Invalid flow transport')


class Collector:
    def __init__(self):
        database_files(DB_PATH, writable=True, create=True)
        if RUNTIME_DIR != DATA_DIR:
            runtime_directory(RUNTIME_DIR, prepare=True)
        self.db = sqlite3.connect(DB_PATH, timeout=30)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS hourly (
                bucket INTEGER NOT NULL,
                mac TEXT NOT NULL,
                ip TEXT NOT NULL,
                application TEXT NOT NULL,
                protocol TEXT NOT NULL,
                host TEXT NOT NULL,
                upload INTEGER NOT NULL DEFAULT 0,
                download INTEGER NOT NULL DEFAULT 0,
                flows INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket, mac, ip, application, protocol, host)
            )
            """
        )
        self.db.commit()
        self.db.execute('CREATE TABLE IF NOT EXISTS device_latest (mac TEXT PRIMARY KEY, ip TEXT, seen INTEGER)')
        self.db.commit()
        self.flows = OrderedDict()
        self.metadata_evictions = 0
        self.excluded_evictions = 0
        self.proxy = RedirectMap()
        self.proxy_upload = 0
        self.proxy_download = 0
        self.accounting = InterfaceAccounting(self.db)
        self.accounting.refresh_tunnels(time.monotonic())
        self.settings = CollectorSettings()
        compact_schema(self.db)
        self.writer = HourlyWriter(self.db)
        # Exact hourly deduplication must retain completed flow identities, but
        # Python tuples/sets cost far more than the compact traffic records.
        # Spill the temporary B-tree with a small page cache instead. On OpenWrt
        # the backing file is still tmpfs: this is not a whole-plugin RAM cap.
        self.db.execute('PRAGMA temp_store=FILE')
        self.db.execute('PRAGMA temp.auto_vacuum=INCREMENTAL')
        self.db.execute('''CREATE TEMP TABLE seen_flows (
            bucket INTEGER NOT NULL, interface TEXT NOT NULL,
            kind INTEGER NOT NULL, identity TEXT NOT NULL,
            PRIMARY KEY(bucket,interface,kind,identity)) WITHOUT ROWID''')
        self.db.execute('PRAGMA temp.cache_size=-256')
        self.db.execute('''CREATE TEMP TABLE lan_cursors (
            interface TEXT, digest TEXT, birth INTEGER, total INTEGER, seen INTEGER, updated INTEGER,
            PRIMARY KEY(interface,digest)) WITHOUT ROWID''')
        self.db.execute('CREATE INDEX temp.lan_age ON lan_cursors(updated)')
        self.lan_count = 0
        self.lan_stats = {}
        self.tunnel_wait = OrderedDict()
        self.tunnel_wait_count = 0
        self.minutes = MinuteSeries(self.db)
        self.batch_counters = None
        self.storage = StoragePolicy(self.db, DB_PATH, self.archive_guard)
        self.dimension_generation = self.storage.dimension_generation
        self.wan = WanAccounting(self.db, self.proxy)
        self.excluded = OrderedDict()
        # Global arrival order handles bounded retention; per-flow indexes let
        # recovery touch only that flow's events, not every other queued event.
        self.pending_stats = OrderedDict()
        self.pending_by_digest = {}
        self.pending_sequence = 0
        self.waiting_metadata = OrderedDict()
        # Short-lived TCP candidates allow a late REDIRECT map to correct
        # counters already recorded for the original leg.
        self.unlabelled = OrderedDict()
        self.original_candidates = OrderedDict()
        self.correction_hours = {}
        self.minute_correction_count = 0
        self.minute_correction_bucket = None
        self.missing_metadata = 0
        self.recovered_stats = 0
        self.unattributed_upload = 0
        self.unattributed_download = 0
        self.export_error = ''
        self.export_stamp = None
        self.next_wan_recovery = float('-inf')
        self.export_checked = set()
        self.feature_export_checked = set()
        self.feature_recovery_stamp = None
        self.seen = set()
        self.dedup_entries = 0
        self.seen_needs_vacuum = False
        self.seen_generation = 0
        self.seen_latest = 0
        self.running = True
        self.events = 0
        self.upload = 0
        self.download = 0
        self.connected = False
        self.last_error = ""
        self.last_event = 0
        self.invalid_messages = 0
        self.last_commit = time.monotonic()
        self.local_macs = set()
        for path in glob.glob('/sys/class/net/*/address'):
            try:
                with open(path) as handle:
                    self.local_macs.add(handle.read().strip().lower())
            except OSError:
                pass
        self.features = FeatureBridge(self.local_macs)
        self.features.tick()

    def tunnel_probe(self, interface, flow):
        # On a routed LAN, exactly one endpoint must be the router's MAC.
        # Never use a subnet, an application name or a port as proof of a VPN.
        if (not self.accounting.tunnels or not interface or interface in self.accounting.tunnels
                or flow.get('other_type') not in ('local', 'remote')
                or flow.get('ip_protocol') not in (6, 17)):
            return None
        reverse = (flow.get('local_mac') or '').lower() in self.local_macs
        device, gateway = ('other', 'local') if reverse else ('local', 'other')
        mac = (flow.get(device+'_mac') or '').lower()
        if (mac in self.local_macs or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac)
                or mac == '00:00:00:00:00:00' or int(mac[:2], 16) & 1
                or (flow.get(gateway+'_mac') or '').lower() not in self.local_macs
                or reverse and flow.get('other_type') != 'local'):
            return None
        key = (flow['ip_protocol'], flow.get(device+'_ip'), flow.get(device+'_port'),
               flow.get(gateway+'_ip'), flow.get(gateway+'_port'))
        if not all(key) or key[1] == key[3]:
            return None
        local = flow['other_type'] == 'local'
        if local:
            try:
                for value in (key[1], key[3]):
                    addr = ipaddress.ip_address(value)
                    if addr.is_multicast or addr.is_link_local or addr.is_loopback or addr.is_unspecified:
                        return None
            except ValueError:
                return None
            self.proxy.track_tunnel_client(key[1])
        return key, reverse, local

    def normalize_metadata(self, message):
        flow = message.get("flow") or {}
        digest = flow.get("digest")
        if not digest:
            return None, None
        if not message.get("internal", False):
            return digest, None
        connection = connection_tuple(flow)
        redirect = self.proxy.lookup(connection)
        probe = None if redirect else self.tunnel_probe(message.get('interface'), flow)
        if flow.get("other_type") != "remote" and redirect is None and (
                not probe or self.proxy.is_candidate(flow, self.local_macs)):
            return digest, None
        client_side = redirect['local_client'] if redirect else not (probe and probe[1])
        mac = (flow.get("local_mac" if client_side else "other_mac") or "").lower()
        ip = flow.get("local_ip" if client_side else "other_ip") or ""
        if not mac or mac == "00:00:00:00:00:00":
            return digest, None
        application = flow.get("detected_application_name") or "Unknown"
        protocol = flow.get("detected_protocol_name") or "Unknown"
        rank = protocol_rank(protocol)
        if not rank:
            protocol = TRANSPORT_NAMES.get(flow.get('ip_protocol'), 'Unknown')
            rank = protocol_rank(protocol)
        # A server name observed on this connection outranks DNS associations
        # that may be shared by other services on the same address.
        server = flow.get('host_server_name') or ''
        dns_host = flow.get('dns_host_name') or ''
        server_domain = normalized_domain(server)
        dns_domain = '' if server_domain else normalized_domain(dns_host)
        host = server if server_domain else dns_host if dns_domain else server or dns_host
        if not host:
            host = (redirect['remote'] if redirect else flow.get('other_ip' if client_side else 'local_ip')) or 'Unknown'
        return digest, {
            "mac": mac,
            "ip": ip,
            "application": application,
            "_application_rank": native_rank(application),
            "protocol": protocol,
            "host": host.lower(),
            "_host_rank": 2 if server_domain else int(bool(dns_domain)),
            "_protocol_rank": rank,
            "redirect": redirect,
            "tunnel_probe": probe,
            # An original TCP leg can precede its conntrack REDIRECT entry.
            # Retain only its tuple so counters can re-check attribution when
            # they arrive; the first export must not permanently classify it.
            "proxy_probe": connection if (redirect is None and connection[0] == 6
                                          and not (probe and probe[2]) and None not in connection) else None,
        }

    def remember_unlabelled(self, digest, meta, row, upload, download, flows):
        # One unresolved row per live identity, not one object per packet.
        # Do not infer the contribution from aggregate totals or Netify exports.
        if (not meta.get('birth') or meta['_protocol_rank'] == 3
                or meta['_application_rank']):
            self.unlabelled.pop(digest, None)
            return
        previous = self.unlabelled.get(digest)
        if previous and previous[1] == meta['birth'] and previous[2] == row:
            expires, birth, _, up, down, count = previous
            self.unlabelled[digest] = (expires, birth, row, up+upload, down+download, count+flows)
            return
        self.unlabelled[digest] = (time.monotonic()+PENDING_TTL, meta['birth'], row, upload, download, flows)
        self.unlabelled.move_to_end(digest)
        if len(self.unlabelled) > LABEL_LIMIT:
            self.unlabelled.popitem(last=False)
            self.lan_stats['label_evictions'] = self.lan_stats.get('label_evictions', 0)+1

    def correct_label(self, digest, birth, old, metadata):
        """Move a proven contribution within one device/hour, never replay it."""
        self.check_batch()
        self.sync_retention()
        item = self.unlabelled.get(digest)
        if not item:
            return
        expires, recorded, row, up, down, count = item
        if (not old or recorded != birth or time.monotonic() >= expires
                or row[1:3] != (metadata['mac'], metadata['ip'])
                or old.get('redirect') or metadata.get('redirect')
                or old.get('proxy_probe') != metadata.get('proxy_probe')
                or (metadata.get('tunnel_probe') and metadata['tunnel_probe'][2])):
            self.unlabelled.pop(digest, None)
            return
        # Do not replace an earlier explicit server name by another one,
        # or upgrade solely on a cached DNS association.
        if old['_host_rank'] == 2 and old['host'] != metadata['host']:
            self.unlabelled.pop(digest, None)
            return
        native = metadata['application']
        specific = metadata['_application_rank'] == 2
        server = metadata['_host_rank'] == 2 and old['_host_rank'] < 2
        vpn = metadata['_protocol_rank'] == 3
        if not (specific or server or vpn):
            return
        target = (*row[:3], native if specific else row[3],
                  stored_protocol(metadata['protocol'], None), metadata['host'] if server else row[5])
        if target == row:
            return
        # A later REDIRECT correction must still subtract exactly this TCP
        # leg. Do not move a subset if its minute provenance cannot be split.
        candidate = None
        probe = old.get('proxy_probe')
        if probe:
            candidate = self.original_candidates.get((digest[0], probe))
            if (not candidate or candidate['digest'] != digest
                    or candidate['entries'].get(row) != (up, count)):
                self.unlabelled.pop(digest, None)
                return
        try:
            with self.hourly_change():
                moved = correct_hourly(self.db, row, upload=up, download=down, flows=count, remove_empty=True)
                if moved:
                    self.writer.write((*target, up, down, count), in_savepoint=True)
        except sqlite3.Error:
            if not self.db.in_transaction:
                raise
            # Failure to improve a label must not interrupt byte collection.
            self.unlabelled.pop(digest, None)
            self.lan_stats['label_write_errors'] = self.lan_stats.get('label_write_errors', 0)+1
            return
        self.unlabelled.pop(digest, None)
        if not moved:
            return
        if candidate:
            entries = candidate['entries']
            del entries[row]
            u, n = entries.get(target, (0, 0))
            entries[target] = (u+up, n+count)
            minutes = candidate.get('minutes', {})
            for key in tuple(minutes):
                if key[2] == row:
                    dest = (*key[:2], target)
                    self.minute_correction_count -= int(dest in minutes)
                    minutes[dest] = minutes.get(dest, 0)+minutes.pop(key)
        record_skip(self.lan_stats, 'label_corrected', up, down)

    def forget_flow(self, digest):
        # The hourly dedup cursor and an outstanding REDIRECT correction
        # outlive metadata, but a label may never cross a flow incarnation.
        self.flows.pop(digest, None)
        self.unlabelled.pop(digest, None)

    def update_metadata(self, message):
        if message.get('internal') is False:
            self.wan.update_metadata(message)
            return
        f = message.get('flow') or {}
        key = message.get('interface', ''), f.get('digest')
        birth = lan_counter(f.get('first_seen_at'))
        prior = self.flows.get(key)
        if prior and birth and prior.get('birth'):
            if birth < prior['birth']:
                return
            if birth > prior['birth']:
                self.forget_flow(key)
                self.expire_tunnel(key, 'tunnel_reused')
                probe = prior.get('proxy_probe')
                if probe:
                    self.drop_original_candidate((key[0], probe))
        digest, metadata = self.normalize_metadata(message)
        if not digest:
            return
        digest = (message.get('interface', ''), digest)
        if metadata is None or metadata['mac'] in self.local_macs:
            self.expire_tunnel(digest, 'tunnel_unresolved')
            self.forget_flow(digest)
            flow = message.get('flow') or {}
            if metadata is None and self.proxy.is_candidate(flow, self.local_macs):
                # Conntrack may not yet be in the cached snapshot. Let the
                # bounded pending queue retry both endpoint orientations. Keep
                # metadata so a newer conntrack snapshot can resolve it even
                # before Netify writes another export.
                self.excluded.pop(digest, None)
                first_seen = self.waiting_metadata.get(digest, (time.monotonic(),))[0]
                kept_flow = {key: flow[key] for key in (
                    'digest', 'first_seen_at', 'ip_protocol', 'local_ip', 'local_port', 'local_mac',
                    'other_ip', 'other_port', 'other_mac', 'other_type',
                    'detected_application_name', 'detected_protocol_name',
                    'host_server_name', 'dns_host_name') if key in flow}
                self.waiting_metadata[digest] = (first_seen, {
                    'interface': digest[0], 'internal': True, 'flow': kept_flow})
                while len(self.waiting_metadata) > PENDING_LIMIT:
                    self.waiting_metadata.popitem(last=False)
                return
            self.waiting_metadata.pop(digest, None)
            self.excluded[digest] = None
            self.excluded.move_to_end(digest)
            if len(self.excluded) > LAN_METADATA_LIMIT:
                self.excluded.popitem(last=False)
                self.excluded_evictions += 1
            self.replay_pending(digest)
            return
        self.waiting_metadata.pop(digest, None)
        self.excluded.pop(digest, None)
        old = self.flows.get(digest, {})
        if digest in self.tunnel_wait:
            # A refreshed flow can supply the redirect before the next socket
            # counter arrives. Only transfer the queue for the exact same leg.
            probe = old.get('tunnel_probe')
            mapping = metadata.get('redirect')
            same_leg = (probe and mapping and mapping['role'] == 'redirect'
                        and self.probe_tuple(probe) == connection_tuple(f))
            if (not old or (old['ip'], old['mac']) != (metadata['ip'], metadata['mac'])
                    or (probe != metadata.get('tunnel_probe') and not same_leg)):
                self.expire_tunnel(digest, 'tunnel_reused')
        if old:
            for field in ('host', 'protocol', 'application'):
                rank_key = '_' + field + '_rank'
                if metadata[rank_key] < old.get(rank_key, 0):
                    metadata[field], metadata[rank_key] = old[field], old[rank_key]
        if digest in self.unlabelled:
            self.correct_label(digest, birth, old, metadata)
        if birth:
            old['birth'] = birth
        for key, value in metadata.items():
            if value and value != 'Unknown':
                old[key] = value
            elif key not in old:
                old[key] = value
        self.flows[digest] = old
        old['tunnel_probe'] = metadata.get('tunnel_probe')
        self.flows.move_to_end(digest)
        if len(self.flows) > LAN_METADATA_LIMIT:
            # A later delta takes the existing bounded metadata recovery path.
            # The hourly dedup identity survives eviction independently.
            self.forget_flow(next(iter(self.flows)))
            self.metadata_evictions += 1
        if self.proxy.want_egress and not (old['tunnel_probe'] and old['tunnel_probe'][2]):
            self.proxy.observe_client(old['ip'], old['mac'])
        redirect = old.get('redirect')
        probe = old.get('proxy_probe')
        if redirect and redirect['role'] == 'original':
            probe = redirect['connection']
            old['proxy_probe'] = None
        if probe:
            key = (digest[0], probe)
            candidate = self.original_candidates.get(key)
            # A final upload may outlive its metadata while REDIRECT is still
            # resolving. Reuse only the same live object or an explicit birth.
            if candidate and (candidate['digest'] != digest or (
                    prior is not old and not (birth and candidate['birth'] == birth))):
                self.drop_original_candidate(key)
                candidate = None
            if not redirect:
                if candidate is None:
                    candidate = {'digest': digest, 'entries': {}}
                candidate['birth'] = old.get('birth')
                candidate['last'] = time.monotonic()
                self.original_candidates[key] = candidate
                self.original_candidates.move_to_end(key)
                self.expire_original_candidates()
        if old.get('redirect'):
            self.reconcile_original(digest[0], old['redirect']['connection'])
            if digest in self.tunnel_wait:
                self.retry_tunnels(time.monotonic(), digest)
        self.replay_pending(digest)

    def expire_original_candidates(self):
        cutoff = time.monotonic() - PENDING_TTL
        while self.original_candidates:
            key, candidate = next(iter(self.original_candidates.items()))
            if len(self.original_candidates) <= PENDING_LIMIT and candidate['last'] >= cutoff:
                break
            self.drop_original_candidate(key)

    def drop_original_candidate(self, key):
        candidate = self.original_candidates.pop(key, None)
        if candidate is not None:
            self.minute_correction_count -= len(candidate.get('minutes', {}))
        return candidate

    def prune_minute_corrections(self, now):
        """Keep exact correction provenance for every retained chart minute.

        Active TCP candidates refresh their idle deadline indefinitely. A four
        entry per-flow cap therefore discarded normal uploads after minute four.
        Share the previous worst-case budget across flows instead, and prune at
        most once per minute (also on a clock rollback), not once per event.
        """
        current = int(now) // 60 * 60
        if current == self.minute_correction_bucket:
            return
        self.minute_correction_bucket = current
        oldest = current - (RETENTION_MINUTES - 1) * 60
        for candidate in self.original_candidates.values():
            entries = candidate.get('minutes', {})
            for key in tuple(entries):
                if not oldest <= key[0] <= current:
                    del entries[key]
                    self.minute_correction_count -= 1

    def reconcile_original(self, interface, connection):
        self.check_batch()
        self.sync_retention()
        self.expire_original_candidates()
        key = (interface, connection)
        candidate = self.original_candidates.get(key)
        if candidate is None:
            return
        corrected_rows = set()
        removed_upload = candidate.get('pruned_upload', 0)
        if candidate['entries']:
            with self.hourly_change():
                for row, (upload, flow_inc) in candidate['entries'].items():
                    bucket = row[0]
                    duplicate = flow_inc if self.has_seen(bucket, interface, connection) else 0
                    if correct_hourly(self.db, row, upload=upload, flows=duplicate):
                        self.mark_seen(bucket, interface, connection)
                        corrected_rows.add(row)
                    # Session counters include history removed by retention.
                    removed_upload += upload
        self.drop_original_candidate(key)
        self.upload -= removed_upload
        original = self.flows.get(candidate['digest'])
        if (original and original.get('proxy_probe') == connection
                and original.get('birth') == candidate['birth']):
            # A subsequent socket delta must use the now-known mapping too.
            original['redirect'] = {'role': 'original', 'local_client': True,
                                    'connection': connection}
            original['proxy_probe'] = None
        minutes = candidate.get('minutes', {})
        try:
            for (bucket, device_id, source_row), upload in minutes.items():
                # After GC a numeric ID may refer to another device.
                if source_row in corrected_rows and self.db.execute(
                        'SELECT 1 FROM traffic_devices WHERE id=? AND mac=? AND ip=?',
                        (device_id, source_row[1], source_row[2])).fetchone():
                    self.minutes.correct(bucket, device_id, upload)
        except Exception:
            for bucket, _device_id, _row in minutes:
                self.minutes.note_gap(bucket, 'correction_write_errors')
            raise

    def archive_guard(self):
        # A wall-clock jump can prematurely age a newly received delta. The
        # grace period belongs to that hour, not to the lifetime of its TCP flow.
        now = time.monotonic()
        self.correction_hours = {hour: expiry for hour, expiry in self.correction_hours.items()
                                 if expiry > now}
        return self.correction_hours.keys()

    def sync_retention(self):
        if self.dimension_generation != self.storage.dimension_generation:
            self.writer.clear_cache()
            self.dimension_generation = self.storage.dimension_generation
        buckets = self.storage.take_pruned_buckets()
        if not buckets:
            return
        self.minutes.prune_hours(buckets, stored_rows_pruned=True)
        for key, item in tuple(self.unlabelled.items()):
            if item[2][0] in buckets:
                del self.unlabelled[key]
        affected = self.seen.intersection(buckets)
        for bucket in affected:
            self.forget_bucket(bucket)
        # Even when the temporary table has aged out, an active flow can
        # remember its last corrected hour. Invalidate that shortcut too.
        if affected or any(b + 3600 >= self.seen_latest - MAX_REPORT_AGE for b in buckets):
            self.seen_generation += 1
        for candidate in self.original_candidates.values():
            for row in tuple(candidate['entries']):
                if row[0] in buckets:
                    upload, _ = candidate['entries'].pop(row)
                    candidate['pruned_upload'] = candidate.get('pruned_upload', 0) + upload
            for key in tuple(candidate.get('minutes', {})):
                if key[0] // 3600 * 3600 in buckets:
                    candidate['minutes'].pop(key)
                    self.minute_correction_count -= 1

    @staticmethod
    def seen_identity(identity):
        # Keep native digests separate from proxy tuples without hashing or
        # truncating: deduplication must not introduce collisions.
        if not isinstance(identity, tuple):
            return 0, identity
        if identity[0] == 'lan':
            # Keep the digest compact. Kinds 0 and -1 are reserved for
            # undated flows and translated tuples, respectively.
            return identity[2], identity[1]
        return -1, json.dumps(identity, separators=(',', ':'))

    def has_seen(self, bucket, interface, identity):
        return self.db.execute('''SELECT 1 FROM temp.seen_flows
            WHERE bucket=? AND interface=? AND kind=? AND identity=?''',
            (bucket, interface, *self.seen_identity(identity))).fetchone() is not None

    def mark_seen(self, bucket, interface, identity):
        inserted = self.db.execute('INSERT OR IGNORE INTO temp.seen_flows VALUES (?,?,?,?)',
            (bucket, interface, *self.seen_identity(identity))).rowcount == 1
        self.seen.add(bucket)
        if inserted and self.dedup_entries is not None:
            self.dedup_entries += 1
        return inserted

    def forget_bucket(self, bucket):
        removed = self.db.execute('DELETE FROM temp.seen_flows WHERE bucket=?', (bucket,)).rowcount
        if self.dedup_entries is not None:
            self.dedup_entries -= removed
        self.seen.remove(bucket)
        self.seen_needs_vacuum = True

    @contextmanager
    def hourly_change(self, timestamp=None):
        """One atomic write or correction inside the normal batched commit."""
        if not self.db.in_transaction:
            self.db.execute('BEGIN IMMEDIATE')
        self.db.execute('SAVEPOINT hourly_change')
        try:
            yield
            self.db.execute('RELEASE hourly_change')
        except Exception:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK TO hourly_change')
                self.db.execute('RELEASE hourly_change')
                self.writer.clear_cache()
                self.seen_generation += 1
                self.dedup_entries = None
            else:
                # SQLite may have aborted the whole batch, including cursors.
                self.rollback_collection()
            if timestamp is not None:
                self.minutes.note_gap(timestamp, 'hourly_write_errors')
            raise

    def write_lan_delta(self, row, now, interface, identity, already_counted, upload, download, cursor=None):
        bucket, mac, ip = row[:3]
        with self.hourly_change(now):
            flow_inc = 0 if already_counted else int(self.mark_seen(bucket, interface, identity))
            device_id = self.writer.write((*row, upload, download, flow_inc), in_savepoint=True)
            self.db.execute('''INSERT INTO device_latest VALUES (?,?,?) ON CONFLICT(mac)
                DO UPDATE SET ip=excluded.ip, seen=excluded.seen
                WHERE excluded.seen > device_latest.seen
                   OR (excluded.seen = device_latest.seen AND excluded.ip IS NOT device_latest.ip)''', (mac, ip, now))
            if cursor:
                values, new = cursor
                trimmed = 0
                if new and self.lan_count >= LAN_CURSOR_LIMIT:
                    trimmed = self.db.execute('''DELETE FROM temp.lan_cursors WHERE (interface,digest) IN
                        (SELECT interface,digest FROM temp.lan_cursors ORDER BY updated LIMIT 256)''').rowcount
                self.db.execute('INSERT OR REPLACE INTO temp.lan_cursors VALUES (?,?,?,?,?,?)', values)
        if cursor:
            self.lan_count += int(new)-trimmed
            if trimmed:
                self.minutes.counters['cursor_evictions'] += trimmed
        return device_id, flow_inc

    def pop_pending(self, sequence):
        item = self.pending_stats.pop(sequence)
        key = (item[1].get('interface', ''), item[1]['flow']['digest'])
        sequences = self.pending_by_digest[key]
        sequences.pop(sequence)
        if not sequences:
            del self.pending_by_digest[key]
        flow = item[1]['flow']
        if flow['local_bytes'] or flow['other_bytes']:
            self.minutes.track_metadata(item[0], -1)
        return item

    def replay_pending(self, digest):
        # Copy just this flow's index because replay can consume a final purge.
        for sequence in tuple(self.pending_by_digest.get(digest, ())):
            if digest not in self.flows and digest not in self.excluded:
                break  # Deltas after a purge need fresh metadata of their own.
            received, pending, _ = self.pop_pending(sequence)
            try:
                self.add_stats(pending, received, retry=True)
            except Exception:
                self.minutes.note_gap(received, 'metadata_replay_errors')
                raise

    def queue_pending(self, message, now, upload, download):
        key = (message.get('interface', ''), message['flow']['digest'])
        self.pending_sequence += 1
        sequence = self.pending_sequence
        # Preserve identity and time evidence without copying application metadata.
        pending = {'type': message.get('type'), 'interface': key[0],
                   'internal': True, 'flow': {'digest': key[1],
                   'local_bytes': upload, 'other_bytes': download}}
        for field in ('first_seen_at', 'last_seen_at', 'total_bytes'):
            if message['flow'].get(field) is not None:
                pending['flow'][field] = lan_counter(message['flow'][field])
        # Keep wall-clock arrival time for hour assignment; use elapsed time
        # for expiry so NTP adjustments cannot prematurely discard or extend
        # the recovery window. Explicit old arrivals retain their existing age.
        if len(self.pending_stats) >= PENDING_LIMIT:
            oldest = next(iter(self.pending_stats))
            self.discard_pending(self.pop_pending(oldest), 'metadata_capacity')
        age = max(0, time.time() - now)
        expires = time.monotonic() + PENDING_TTL - age
        self.pending_stats[sequence] = (now, pending, expires)
        self.pending_by_digest.setdefault(key, {})[sequence] = None
        if upload or download:
            self.minutes.track_metadata(now, 1)

    def _finish_tunnel(self, digest, reason=None, *, expired_at=None):
        items = self.tunnel_wait.pop(digest, ())
        if expired_at is not None:
            # Preserve each later delta's own recovery window. New arrivals
            # should not expire with the oldest queued report on this flow.
            for i, item in enumerate(items):
                if item[2] > expired_at:
                    self.tunnel_wait[digest] = items[i:]
                    items = items[:i]
                    break
        for index, (msg, arrival, expiry, mac, ip, reverse) in enumerate(items):
            self.tunnel_wait_count -= 1
            u, d = (msg['flow'][name] for name in ('local_bytes', 'other_bytes'))
            if u or d:
                self.minutes.track_device(arrival, mac, ip, -1, failed=bool(reason))
            if reason:
                if u or d:
                    record_skip(self.lan_stats, reason, d if reverse else u, u if reverse else d)
                if msg.get('type') == 'flow_purge':
                    self.forget_flow(digest)
            else:
                try:
                    self.add_stats(msg, arrival, retry=True, routed_retry=True)
                except Exception:
                    # Rollback covers this event only. Keep the remaining
                    # entries with their original deadlines and wait counts.
                    if index + 1 < len(items):
                        self.tunnel_wait[digest] = items[index+1:]
                    if u or d:
                        self.minutes.track_device(arrival, mac, ip, 0, failed=True)
                    raise

    def expire_tunnel(self, digest, reason):
        self._finish_tunnel(digest, reason)

    def defer_tunnel(self, digest, message, now, meta, reverse):
        if self.tunnel_wait_count >= TUNNEL_PENDING_LIMIT:
            self.expire_tunnel(next(iter(self.tunnel_wait)), 'tunnel_capacity')
        f = message['flow']
        saved = {k: f[k] for k in ('digest','total_bytes','last_seen_at','first_seen_at') if k in f}
        saved.update(local_bytes=lan_counter(f.get('local_bytes')), other_bytes=lan_counter(f.get('other_bytes')))
        msg = dict(type=message['type'], internal=True, interface=digest[0], flow=saved)
        self.tunnel_wait.setdefault(digest, []).append((msg, now, time.monotonic()+40,
                                                       meta['mac'], meta['ip'], reverse))
        self.tunnel_wait_count += 1
        if saved['local_bytes'] or saved['other_bytes']:
            self.minutes.track_device(now, meta['mac'], meta['ip'], 1)

    def confirmed_local(self, interface, key, alias):
        return (not alias and self.accounting.local_destination(interface, key[1], key[3])
                and self.proxy.local_service(key))

    @staticmethod
    def probe_tuple(probe):
        key, reverse, _ = probe
        return (key[0], key[3], key[4], key[1], key[2]) if reverse else key

    def resolve_waiting_redirect(self, meta, key):
        # A proxy listener and its mapping may arrive after the first LAN
        # counter. A listener alone cannot distinguish a proxy from local I/O.
        if key[0] != 6 or key[4] not in self.proxy.ports:
            return False
        mapping = self.proxy.lookup(self.probe_tuple(meta['tunnel_probe']))
        if not mapping or mapping['role'] != 'redirect':
            return False
        meta['redirect'] = mapping
        meta['tunnel_probe'] = None
        if not meta['_host_rank']:
            meta['host'] = mapping['remote']
        return True

    def retry_tunnels(self, now, only=None):
        keys = (only,) if only else tuple(self.tunnel_wait)
        for digest in keys:
            items = self.tunnel_wait.get(digest)
            if not items:
                continue
            if now >= items[0][2]:
                self._finish_tunnel(digest, 'tunnel_unresolved', expired_at=now)
                if digest not in self.tunnel_wait:
                    continue
            meta = self.flows.get(digest)
            if meta and meta.get('redirect'):
                self._finish_tunnel(digest)
                continue
            if not meta or not meta.get('tunnel_probe'):
                self.expire_tunnel(digest, 'tunnel_unresolved')
                continue
            key = meta['tunnel_probe'][0]
            alias = self.proxy.tunnel_alias(key)
            original, _ = alias or (key, None)
            if (self.accounting.tunnel_route(digest[0], original[1], original[3])
                    or (not alias and self.resolve_waiting_redirect(meta, key))
                    or self.confirmed_local(digest[0], key, alias)):
                # Socket owners or a direct conntrack event may have arrived
                # since the first delta. Replay through the same evidence gate.
                self._finish_tunnel(digest)

    def check_batch(self):
        # SQLite can abort a transaction before the next delta. Metadata-only
        # events can also amend previous rows, so check before either path.
        if self.minutes.marker is not None and not self.db.in_transaction:
            marker = self.db.execute('SELECT token FROM temp.minute_transaction WHERE id=1').fetchone()
            if marker != (self.minutes.marker,):
                self.rollback_collection()

    def add_stats(self, message, received_at=None, retry=False, routed_retry=False):
        self.check_batch()
        if self.batch_counters is None:
            self.batch_counters = (self.upload, self.download, self.events, self.proxy_upload, self.proxy_download)
        self.sync_retention()
        flow = message.get("flow") or {}
        if message.get('internal') is False:
            self.wan.add_stats(message, received_at)
            return
        digest = (message.get('interface', ''), flow.get("digest"))
        meta = self.flows.get(digest)
        upload = lan_counter(flow.get("local_bytes"))
        download = lan_counter(flow.get("other_bytes"))
        now = int(time.time()) if received_at is None else received_at
        # Only newly received socket deltas define the live clock, including
        # those waiting for metadata. A replay retains its arrival hour but
        # must never advance this watermark after an intervening NTP rollback.
        if not retry:
            self.seen_latest = now
        # Validate the incarnation *before* processing an empty purge or
        # enqueuing a tunnel event. A stale final event must not close its successor.
        birth = meta.get('birth', 0) if meta else 0
        seen = lan_counter(flow.get('last_seen_at'))
        report_birth = lan_counter(flow.get('first_seen_at'))
        if birth and (report_birth and birth != report_birth or seen and seen < birth):
            record_skip(self.lan_stats, 'identity_mismatch', upload, download)
            if upload or download:
                self.minutes.unassigned(now)
                self.unattributed_upload += upload
                self.unattributed_download += download
            return
        if digest in self.tunnel_wait and not routed_retry and meta:
            self.defer_tunnel(digest, message, now, meta, self.tunnel_wait[digest][0][5])
            self.retry_tunnels(time.monotonic(), digest)
            return
        if digest in self.excluded:
            if retry and (upload or download):
                self.minutes.counters['metadata_excluded'] += 1
            if message.get('type') == 'flow_purge':
                self.excluded.pop(digest, None)
            else:
                self.excluded.move_to_end(digest)
            return
        if upload == 0 and download == 0:
            if message.get("type") == "flow_purge":
                if not retry and digest in self.pending_by_digest:
                    # Keep the end marker behind earlier deltas. Recovery must
                    # not leave a completed flow in the active metadata cache.
                    self.queue_pending(message, now, upload, download)
                self.forget_flow(digest)
                if retry or digest not in self.pending_by_digest:
                    self.waiting_metadata.pop(digest, None)
            return
        if not meta:
            if not retry:
                self.missing_metadata += 1
                self.minutes.counters['missing_metadata'] += 1
                self.queue_pending(message, now, upload, download)
            return
        self.flows.move_to_end(digest)
        arrival = now
        total = lan_counter(flow['total_bytes']) if flow.get('total_bytes') is not None else None
        previous = None
        cursor = None
        if total is not None:
            previous = self.db.execute('SELECT birth,total,seen FROM temp.lan_cursors WHERE interface=? AND digest=?',
                                       digest).fetchone()
        birth = birth or report_birth
        if seen and not (now-MAX_REPORT_AGE)*1000 <= seen <= (now+5)*1000:
            record_skip(self.lan_stats, 'invalid_time', upload, download)
            self.minutes.track_device(now, meta['mac'], meta['ip'], 0, failed=True)
            return
        reported_bytes = upload + download
        reason, gap = checked_delta(previous, birth, total, seen, reported_bytes)
        if reason:
            record_skip(self.lan_stats, reason, upload, download)
            if reason != 'duplicates':
                self.minutes.track_device(now, meta['mac'], meta['ip'], 0, failed=True)
            if message.get('type') == 'flow_purge' and reason == 'duplicates':
                self.forget_flow(digest)
            return
        if meta.get('proxy_probe'):
            late_redirect = self.proxy.lookup(meta['proxy_probe'])
            if late_redirect:
                meta['redirect'] = late_redirect
                meta['proxy_probe'] = None
        redirect = meta.get('redirect')
        tunnel = None
        device_mac = meta['mac']
        # A digest can be reused within an hour. Only split when an explicit
        # start time exists. NAT legs still share their conntrack identity.
        identity = ('lan', digest[1], birth) if birth else digest[1]
        host = meta['host']
        if redirect:
            if (digest[0], redirect['connection']) in self.original_candidates:
                self.reconcile_original(digest[0], redirect['connection'])
            # REDIRECT is captured before destination translation on replies
            # and after translation on requests. Use exactly one leg per
            # direction; never add the WAN tunnel or both NAT aliases.
            if not redirect['local_client']:
                upload, download = download, upload
            if redirect['role'] == 'original':
                upload = 0
            else:
                download = 0
            identity = redirect['connection']
        elif meta.get('tunnel_probe'):
            key, reverse, local = meta['tunnel_probe']
            alias = self.proxy.tunnel_alias(key) if local else None
            original, leg = alias or (key, None)
            tunnel = self.accounting.tunnel_route(digest[0], original[1], original[3])
            if local and not tunnel:
                local_reason = self.confirmed_local(digest[0], key, alias)
                if local_reason:
                    # Diagnostics are device-relative and never part of WAN totals.
                    sent, received = (download, upload) if reverse else (upload, download)
                    record_skip(self.lan_stats, local_reason, sent, received)
                    self.minutes.counters['local_service_events'] += 1
                    if message.get('type') == 'flow_purge':
                        self.forget_flow(digest)
                    return
                if not routed_retry:
                    if not alias and self.accounting.local_destination(digest[0], key[1], key[3]):
                        self.proxy.owner_requested = True
                    self.defer_tunnel(digest, message, now, meta, reverse)
                else:
                    record_skip(self.lan_stats, 'tunnel_unresolved', upload, download)
                    self.minutes.track_device(now, meta['mac'], meta['ip'], 0, failed=True)
                return
            if tunnel:
                if reverse:
                    upload, download = download, upload
                if local:
                    identity = ('tunnel',) + original
                    device_mac = self.accounting.routed_mac(digest[0], original, leg, device_mac)
                # On SNAT, count one LAN observation per direction. The
                # peer-facing and translated tuples identify the same flow.
                if leg == 'original':
                    download = 0
                elif leg == 'snat':
                    upload = 0
                    if host == key[3]:
                        host = original[3]
        if self.proxy.want_egress and not tunnel:
            self.proxy.observe_client(meta['ip'], meta['mac'])
        if gap:
            self.lan_stats['missing_delta_bytes'] = self.lan_stats.get('missing_delta_bytes', 0)+gap
            self.minutes.track_device(now, device_mac, meta['ip'], 0, failed=True)
        if total is not None:
            retained_birth = birth or (previous[0] if previous else 0)
            updated = arrival-(180 if message.get('type') == 'flow_purge' else 0)
            cursor = ((*digest, retained_birth, total, seen, updated), previous is None)
        else:
            self.minutes.counters['without_cumulative'] += 1
        now = activity_time(arrival, previous, birth, total, seen, reported_bytes, self.lan_stats)
        bucket = now - (now % 3600)
        # Recovery can interleave the previous hour with current events. Keep
        # both sets during the bounded replay window instead of clearing the
        # current set every time an older event arrives.
        oldest = (self.seen_latest - PENDING_TTL) // 3600 * 3600
        for old_bucket in tuple(self.seen):
            if old_bucket < oldest:
                self.forget_bucket(old_bucket)
        # A report can supply first_seen_at after this flow already counted
        # under its undated key. Keep that key through this hour only.
        if (birth and identity[0] == 'lan' and meta.get('_counted_bucket') == bucket
                and meta.get('_counted_key') == digest[1]):
            identity = digest[1]
        # An active flow usually produces many deltas in the same hour. Cache
        # only its last successful key on metadata that is removed at purge;
        # completed identities remain exact in the compact temporary table.
        # A certain activity timestamp may be up to two hours older than
        # arrival. Use the live identity even after the hour table expires.
        already_counted = (meta.get('_counted_bucket') == bucket
                           and meta.get('_counted_key') == identity
                           and meta.get('_counted_generation') == self.seen_generation)
        row = (bucket, device_mac, meta['ip'], meta['application'], stored_protocol(meta['protocol'], tunnel), host)
        device_id, flow_inc = self.write_lan_delta(row, now, digest[0], identity, already_counted, upload, download, cursor)
        if birth:
            meta['birth'] = birth
        if redirect:
            self.proxy_upload += upload
            self.proxy_download += download
        minute_candidate = None
        if not redirect and meta.get('proxy_probe'):
            key = (digest[0], meta['proxy_probe'])
            candidate = self.original_candidates.get(key)
            if candidate and candidate['digest'] == digest:
                minute_candidate = candidate
                candidate['birth'] = meta.get('birth')
                candidate['last'] = time.monotonic()
                self.correction_hours[bucket] = candidate['last'] + PENDING_TTL
                self.original_candidates.move_to_end(key)
                previous_upload, previous_flow = candidate['entries'].get(row, (0, 0))
                candidate['entries'][row] = (previous_upload + upload,
                                             previous_flow + flow_inc)
        if not redirect and not tunnel and message.get('type') != 'flow_purge':
            self.remember_unlabelled(digest, meta, row, upload, download, flow_inc)
        else:
            self.unlabelled.pop(digest, None)
        # The chart receives only the delta already accepted by accounting.
        # A single numeric row per device/minute is flushed with that same
        # transaction; it is never added back into the hourly traffic totals.
        minute_upload = upload
        self.prune_minute_corrections(self.seen_latest)
        if minute_candidate is not None and minute_upload:
            entries = minute_candidate.setdefault('minutes', {})
            correction_key = (int(now) // 60 * 60, device_id, row)
            if correction_key not in entries and self.minute_correction_count >= MINUTE_CORRECTION_LIMIT:
                # Omit rather than retain bytes which could not be corrected
                # if a delayed REDIRECT identity subsequently proves overlap.
                minute_upload = 0
                self.minutes.note_gap(now, 'correction_capacity')
        accepted = self.minutes.add(now, device_id, minute_upload, download)
        if accepted and minute_candidate is not None and minute_upload:
            self.minute_correction_count += int(correction_key not in entries)
            entries[correction_key] = entries.get(correction_key, 0) + minute_upload
        if not already_counted:
            meta['_counted_bucket'], meta['_counted_key'] = bucket, identity
            meta['_counted_generation'] = self.seen_generation
        if routed_retry:
            record_skip(self.lan_stats, 'proxy_recovered' if redirect else 'tunnel_recovered', upload, download)
        elif retry:
            self.recovered_stats += 1
        self.events += 1
        self.upload += upload
        self.download += download
        self.last_event = max(self.last_event, arrival)
        if message.get("type") == "flow_purge":
            self.forget_flow(digest)

    def discard_pending(self, item, reason):
        flow = item[1]['flow']
        if not (flow['local_bytes'] or flow['other_bytes']):
            return
        self.minutes.unassigned(item[0])
        self.minutes.counters[reason] += 1
        self.minutes.counters[reason + '_upload'] += flow['local_bytes']
        self.minutes.counters[reason + '_download'] += flow['other_bytes']
        self.unattributed_upload += flow['local_bytes']
        self.unattributed_download += flow['other_bytes']

    def recover_metadata(self):
        # Read metadata only: export counters overlap socket deltas and MUST NOT be added.
        now_mono = time.monotonic()
        # Expire before recovery so an old export cannot resurrect deltas after
        # their replay window. Scan once per maintenance tick, not per flow.
        for sequence, (_, _, expires) in tuple(self.pending_stats.items()):
            if now_mono >= expires:
                self.discard_pending(self.pop_pending(sequence), 'metadata_timeout')
        for key, (received, message) in tuple(self.waiting_metadata.items()):
            if now_mono - received >= PENDING_TTL:
                self.waiting_metadata.pop(key, None)
            elif key in self.pending_by_digest:
                self.update_metadata(message)
        requested, revision = self.features.metadata_requests()
        feature_needed = set(requested)
        if revision != self.feature_recovery_stamp:
            self.feature_export_checked.clear()
            self.feature_recovery_stamp = revision
        self.feature_export_checked.intersection_update(feature_needed)
        recover_wan = bool(self.wan.missing) and now_mono >= self.next_wan_recovery
        if recover_wan:
            self.next_wan_recovery = now_mono + 30
        if not self.pending_stats and not feature_needed and not recover_wan:
            self.export_error = ''
            self.features.metadata_error('')
            self.export_checked.clear()
            return
        try:
            stat = os.stat(EXPORT_PATH)
            stamp = (stat.st_mtime_ns, stat.st_size)
            if stamp != self.export_stamp:
                self.export_checked.clear()
                self.feature_export_checked.clear()
            needed = set(self.pending_by_digest)
            self.export_checked.intersection_update(needed)
            feature_unchecked = feature_needed - self.feature_export_checked
            if needed - self.export_checked or feature_unchecked or recover_wan:
                if stat.st_size > MAX_EXPORT_BYTES:
                    raise ValueError('Netify metadata export exceeds the recovery limit')
                with open(EXPORT_PATH, 'rb') as handle:
                    raw = handle.read(MAX_EXPORT_BYTES + 1)
                if len(raw) > MAX_EXPORT_BYTES:
                    raise ValueError('Netify metadata export exceeds the recovery limit')
                export = json.loads(raw)
                self.features.metadata_error('')
                feature_scanned = set(feature_unchecked)
                invalid = set()
                wall = int(time.time())
                for iface, flows in export.get('flows', {}).items():
                    role = export.get('interfaces', {}).get(iface, {}).get('role')
                    if role == 'WAN' and recover_wan:
                        for flow in flows:
                            self.wan.recover(iface, flow, wall)
                    if role != 'LAN':
                        continue
                    for flow in flows:
                        if not isinstance(flow, dict) or not isinstance(flow.get('digest'), str):
                            continue
                        key = (iface, flow.get('digest'))
                        if key in needed or key in feature_unchecked:
                            try:
                                validate_flow(iface, flow)
                            except ValueError:
                                invalid.add(key)
                                continue
                        if key in needed:
                            self.update_metadata({'interface': iface, 'internal': True, 'flow': flow})
                        if key in feature_unchecked:
                            if self.features.seed_metadata({'type': 'flow', 'interface': iface, 'internal': True, 'flow': flow}):
                                self.feature_export_checked.add(key)
                            else:
                                feature_scanned.discard(key)
                self.feature_export_checked.update(feature_scanned - invalid)
                if recover_wan:
                    self.wan.missing.clear()
                self.export_checked.update(needed - invalid)
                self.export_stamp = stamp
                if invalid:
                    raise ValueError('Invalid flow metadata in Netify export')
            self.export_error = ''
        except (OSError, ValueError, TypeError, AttributeError, RecursionError) as exc:
            self.export_error = str(exc)
            self.features.metadata_error(exc)

    def write_status(self):
        if self.dedup_entries is None:
            self.dedup_entries = self.db.execute('SELECT COUNT(*) FROM temp.seen_flows').fetchone()[0]
        status = {
            "connected": self.connected,
            "events": self.events,
            "invalid_messages": self.invalid_messages,
            "missing_metadata": self.missing_metadata,
            "recovered_stats": self.recovered_stats,
            "pending_stats": len(self.pending_stats),
            "unattributed_upload": self.unattributed_upload,
            "unattributed_download": self.unattributed_download,
            "export_error": self.export_error,
            "wan": dict(self.wan.stats, attribution_error=self.proxy.egress_error),
            "lan_meter": dict(self.lan_stats, tunnel_pending=self.tunnel_wait_count,
                              label_pending=len(self.unlabelled), label_limit=LABEL_LIMIT),
            "connection_events": dict(self.proxy.event_stats, subscribed=self.proxy.event_socket is not None),
            "interface_error": self.accounting.error,
            "tunnel_error": self.accounting.tunnel_error or getattr(self.accounting, 'tunnel_sample_error', ''),
            "tunnel_interfaces": [{'name': name, 'kind': values[0]} for name, values in sorted(self.accounting.tunnels.items())],
            "proxy_error": self.proxy.error,
            "proxy_upload": self.proxy_upload,
            "proxy_download": self.proxy_download,
            "minute": dict(self.minutes.counters, error=self.minutes.error,
                           correction_entries=self.minute_correction_count,
                           correction_limit=MINUTE_CORRECTION_LIMIT,
                           pending_entries=len(self.minutes.pending)),
            "storage": self.storage.status(),
            "upload": self.upload,
            "download": self.download,
            "active_metadata": len(self.flows),
            "metadata_limit_per_index": LAN_METADATA_LIMIT,
            "metadata_evictions": self.metadata_evictions,
            "excluded_evictions": self.excluded_evictions,
            "dedup_entries": self.dedup_entries,
            "dedup_bytes": self.db.execute('PRAGMA temp.page_count').fetchone()[0] * self.db.execute('PRAGMA temp.page_size').fetchone()[0],
            "last_event": self.last_event,
            "last_error": self.last_error,
            "database": DB_PATH,
            "timestamp": int(time.time()),
        }
        write_snapshot(STATUS_PATH, json.dumps(status, separators=(',', ':')).encode('utf-8'))

    def maintenance(self):
        now_mono = time.monotonic()
        if now_mono - self.last_commit >= 3:
            features = getattr(self, 'features', None)
            if features:
                features.tick()
            self.expire_original_candidates()
            while self.unlabelled and next(iter(self.unlabelled.values()))[0] <= now_mono:
                self.unlabelled.popitem(last=False)
            self.recover_metadata()
            self.proxy.refresh_owners(now_mono)
            if self.proxy.want_egress and now_mono-self.proxy.egress_updated >= 30:
                self.proxy.refresh()
            self.retry_tunnels(now_mono)
            settings = self.settings.read()
            self.accounting.sample(int(time.time()), settings)
            self.minutes.heartbeat(time.time(), self.connected)
            self.commit_collection()
            self.storage.tick(now_mono, settings)
            self.sync_retention()
            if self.seen_needs_vacuum:
                self.db.execute('PRAGMA temp.incremental_vacuum(64)').fetchall()
                self.seen_needs_vacuum = self.db.execute('PRAGMA temp.freelist_count').fetchone()[0] > 0
            self.write_status()
            self.last_commit = now_mono

    def commit_collection(self):
        """Minute projection and accounted hourly records share one commit."""
        try:
            self.minutes.flush()
            self.db.commit()
            self.batch_counters = None
        except Exception:
            self.rollback_collection()
            raise

    def rollback_collection(self):
        self.db.rollback()
        if self.batch_counters is not None:
            self.upload, self.download, self.events, self.proxy_upload, self.proxy_download = self.batch_counters
            self.batch_counters = None
        self.lan_count = self.db.execute('SELECT COUNT(*) FROM temp.lan_cursors').fetchone()[0]
        self.wan.cursor_count = self.db.execute('SELECT COUNT(*) FROM temp.wan_cursors').fetchone()[0]
        self.unlabelled.clear()
        self.original_candidates.clear()
        self.minute_correction_count = 0
        self.minutes.reset_pending('collection_commit_failed')
        self.writer.clear_cache()
        self.seen_generation += 1
        self.dedup_entries = None

    def handle(self, message):
        msg_type = message.get("type")
        if msg_type == "flow":
            self.update_metadata(message)
        elif msg_type in ("flow_stats", "flow_purge"):
            self.add_stats(message)
        self.maintenance()

    def connect_and_read(self):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(30)
        try:
            client.connect(SOCKET_PATH)
        except Exception:
            client.close()
            raise
        client.settimeout(None)
        self.proxy.open_events()
        self.connected = True
        self.minutes.heartbeat(time.time(), True)
        if getattr(self, 'features', None):
            self.features.connection(True)
        self.last_error = ""
        self.write_status()
        self.flows.clear()
        self.excluded.clear()
        self.export_stamp = None
        pending = b''
        with client:
            while self.running:
                listener = self.proxy.event_socket
                ready, _, _ = select.select([client, listener] if listener else [client], [], [], 1)
                if listener is not None and listener in ready:
                    self.proxy.drain_events()
                self.maintenance()
                if client not in ready:
                    continue
                chunk = client.recv(65536)
                if not chunk:
                    break
                pending += chunk
                if len(pending) > 8 * 1024 * 1024:
                    raise ValueError('Netify socket message exceeds 8 MiB')
                lines = pending.split(b'\n')
                pending = lines.pop()
                for line in lines:
                    if not self.running:
                        break
                    self.read_message(line)
        if not self.running:
            return
        raise ConnectionError("Netifyd socket closed")

    def read_message(self, line):
        features = getattr(self, 'features', None)
        try:
            message = json.loads(line)
            if not isinstance(message, dict) or set(message.keys()) == {"length"}:
                return
            if message.get('type') in ('flow', 'flow_stats', 'flow_purge'):
                validate_flow(message.get('interface', ''), message.get('flow'))
            # Forward once, before accounting transformations. Recovered file
            # snapshots and replayed pending stats never enter this subscriber.
            if features and features.active:
                features.submit(message)
            self.handle(message)
        except (ValueError, TypeError, OverflowError, RecursionError):
            self.invalid_messages += 1
            if getattr(self, 'minutes', None):
                self.minutes.note_gap(time.time(), 'invalid_messages')
            if features:
                features.gap('invalid_message')

    def run(self):
        try:
            self._run()
        finally:
            self.proxy.close_events()
            if getattr(self, 'features', None):
                self.features.close()

    def _run(self):
        self.write_status()
        while self.running:
            try:
                self.connect_and_read()
            except Exception as exc:
                self.proxy.close_events()
                self.connected = False
                self.minutes.heartbeat(time.time(), False)
                if getattr(self, 'features', None):
                    self.features.connection(False)
                self.last_error = str(exc)
                self.commit_collection()
                self.write_status()
                if self.running:
                    self.maintenance()
                    time.sleep(2)
        if self.pending_stats:
            self.recover_metadata()
        while self.pending_stats:
            self.discard_pending(self.pop_pending(next(iter(self.pending_stats))), 'metadata_shutdown')
        for digest in list(self.tunnel_wait):
            self.expire_tunnel(digest, 'tunnel_shutdown')
        self.minutes.heartbeat(time.time(), self.connected)
        self.commit_collection()
        self.connected = False
        self.write_status()
        self.db.close()


if __name__ == "__main__":
    collector = Collector()

    def stop(_signum, _frame):
        collector.running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    collector.run()
