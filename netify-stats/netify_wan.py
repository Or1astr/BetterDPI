"""Independent WAN evidence ledger. Never contributes bytes to device totals."""
from collections import OrderedDict
import ipaddress
import hashlib
import string
import time

from netify_classify import PROTOCOL_ALIASES, PROTOCOL_LOOKUP, protocol_rank

CATEGORIES = ('forwarded', 'proxy', 'tunnel', 'router', 'unattributed')
PROXY_PROCESSES = frozenset(('clash', 'mihomo', 'sing-box', 'xray', 'v2ray',
                            'trojan', 'ss-local', 'ss-redir'))
TUNNEL_PROCESSES = frozenset(('tailscaled', 'openvpn', 'charon', 'strongswan'))
METADATA_LIMIT = 1024
CURSOR_LIMIT = 32768
MAX_REPORT_AGE = 2*3600


def create_schema(db):
    db.execute('''CREATE TABLE IF NOT EXISTS wan_hourly (
        bucket INTEGER NOT NULL,interface TEXT NOT NULL,category TEXT NOT NULL,
        evidence TEXT NOT NULL,device TEXT NOT NULL,peer TEXT NOT NULL,protocol TEXT NOT NULL,
        upload INTEGER NOT NULL,download INTEGER NOT NULL,events INTEGER NOT NULL,
        reported_seen INTEGER NOT NULL,
        PRIMARY KEY(bucket,interface,category,evidence,device,peer,protocol)) WITHOUT ROWID''')
    db.execute('''CREATE TABLE IF NOT EXISTS wan_archive (
        interface TEXT NOT NULL,category TEXT NOT NULL,evidence TEXT NOT NULL,
        device TEXT NOT NULL,protocol TEXT NOT NULL,upload INTEGER NOT NULL,
        download INTEGER NOT NULL,events INTEGER NOT NULL,
        first_bucket INTEGER NOT NULL,last_bucket INTEGER NOT NULL,
        PRIMARY KEY(interface,category,evidence,device,protocol)) WITHOUT ROWID''')
    db.execute('CREATE INDEX IF NOT EXISTS wan_archive_oldest ON wan_archive(last_bucket)')


def _counter(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 2**63-1:
        raise ValueError('Invalid WAN byte counter')
    return value


def _ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ''


def record_skip(stats, reason, upload, download):
    # Rejected reports include repeats. These volumes are never added to totals.
    for suffix, value in (('', 1), ('_upload', upload), ('_download', download)):
        key = reason + suffix
        stats[key] = stats.get(key, 0) + value


def checked_delta(previous, birth, total, seen, size):
    '''One cumulative-counter contract for LAN and WAN socket deltas.'''
    if seen and birth and seen < birth:
        return 'counter_regressions', 0
    if total is not None and total < size:
        raise ValueError('Delta exceeds cumulative bytes')
    if not previous:
        return '', 0
    old_birth, old_total, old_seen = previous
    if birth and old_birth and birth != old_birth:
        return ('counter_regressions' if birth < old_birth else ''), 0
    if seen and old_seen and seen < old_seen:
        return 'counter_regressions', 0
    if total is None:
        return '', 0
    if total == old_total:
        return 'duplicates', 0
    if total < old_total:
        return 'counter_regressions', 0
    if total-old_total < size:
        return 'overlapping_events', 0
    return '', total-old_total-size


def activity_time(arrival, previous, birth, total, seen, size, stats):
    '''Backdate only when the entire increment fits one minute.'''
    if not seen or seen//60000 >= arrival//60:
        return arrival
    same = previous and birth and previous[0] == birth
    start = previous[2] if same and total is not None and total-previous[1] == size else (
        birth if birth and total == size else 0)
    certain = (start and start <= seen and start//60000 == seen//60000
               and 0 <= arrival-seen//1000 <= MAX_REPORT_AGE)
    key = 'time_corrected' if certain else 'time_uncertain'
    stats[key] = stats.get(key, 0) + 1
    stats[key+'_bytes'] = stats.get(key+'_bytes', 0) + size
    return seen//1000 if certain else arrival


class WanAccounting:
    def __init__(self, db, attribution):
        self.db, self.attribution = db, attribution
        self.metadata = OrderedDict()
        self.missing = OrderedDict()
        self.closed = OrderedDict()
        self.cursor_count = 0
        self.evicted = {}
        self.last_guard_hour = 0
        self.stats = dict(events=0, recovered_metadata=0, duplicates=0, counter_regressions=0,
                          overlapping_events=0, missing_delta_bytes=0,
                          no_cumulative_events=0, metadata_evictions=0,
                          cursor_evictions=0, capacity_omitted_events=0, stale_events=0, clock_events=0, delayed_events=0, max_report_delay_seconds=0, last_event=0)
        # The collector already uses file-backed TEMP and a 256 KiB page cache.
        db.execute('''CREATE TEMP TABLE wan_cursors (
            interface TEXT NOT NULL,digest TEXT NOT NULL,birth INTEGER NOT NULL,
            total INTEGER NOT NULL,updated INTEGER NOT NULL,seen INTEGER NOT NULL,
            PRIMARY KEY(interface,digest)) WITHOUT ROWID''')
        db.execute('CREATE INDEX temp.wan_cursor_age ON wan_cursors(updated)')

    def evicted_identity(self, interface, digest, now, birth=0, *, evicted_seen=None):
        # Four hourly Bloom filters have no false negatives for evicted guards
        # within the accepted report window. Expired reports are rejected
        # separately, so memory remains bounded without allowing old replays.
        # False positives omit traffic rather than inflate it.
        hour = max(now//3600, self.last_guard_hour)
        self.last_guard_hour = hour
        for old in tuple(self.evicted):
            if old < hour-3:
                del self.evicted[old]
        if evicted_seen is not None:
            if hour not in self.evicted:
                self.evicted[hour] = (0, bytearray(131072))
            latest, bits = self.evicted[hour]
            self.evicted[hour] = (max(latest, evicted_seen), bits)
            identities = ('any', birth)
        else:
            # A connection cannot have contributed before its own birth.
            # Keep a report-time ceiling per filter, independent of the time
            # the cursor was evicted. Undated reports still check all guards.
            guards = [bits for latest, bits in self.evicted.values() if not birth or birth <= latest]
            if not guards:
                if self.evicted:
                    self.stats['capacity_fresh_identities'] = self.stats.get('capacity_fresh_identities',0)+1
                return False
            identities = (birth, 0) if birth else ('any',)
        for generation in identities:
            raw = hashlib.blake2b((interface+'\0'+digest+'\0'+str(generation)).encode(),digest_size=12).digest()
            positions = [int.from_bytes(raw[i:i+4],'little') % (8*131072) for i in (0,4,8)]
            if evicted_seen is not None:
                for position in positions:
                    bits[position//8] |= 1 << (position%8)
            elif any(all(bits[p//8] & (1 << (p%8)) for p in positions) for bits in guards):
                return True
        return False

    def update_metadata(self, message):
        self.attribution.want_egress = True
        flow = message.get('flow') or {}
        key = message.get('interface', ''), flow.get('digest')
        if not isinstance(key[1], str) or not key[1] or len(key[1]) > 128:
            return
        # Metadata and JSON snapshots contain no new accounting event.
        kept = {}
        for field in ('local_ip','other_ip','other_type','detected_protocol_name'):
            value = flow.get(field)
            if isinstance(value, str) and len(value) <= 128:
                kept[field] = value
        for field in ('ip_protocol','local_port','other_port','first_seen_at'):
            value = flow.get(field)
            if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 2**63-1:
                kept[field] = value
        old = self.metadata.get(key, {})
        if old.get('first_seen_at') and kept.get('first_seen_at') and kept['first_seen_at'] < old['first_seen_at']:
            return
        if old.get('first_seen_at') == kept.get('first_seen_at'):
            if protocol_rank(old.get('detected_protocol_name', '')) > protocol_rank(
                    kept.get('detected_protocol_name', '')):
                kept.pop('detected_protocol_name',None)
            old.update(kept)
            kept = old
        self.metadata[key] = kept
        if kept.get('ip_protocol') == 6 and kept.get('other_type') == 'remote':
            self.attribution.owner_requested = True
        self.missing.pop(key, None)
        self.metadata.move_to_end(key)
        self.closed.pop(key, None)
        if len(self.metadata) > METADATA_LIMIT and self.closed:
            self.metadata.pop(self.closed.popitem(last=False)[0], None)
            self.stats['closed_evictions'] = self.stats.get('closed_evictions', 0)+1
        if len(self.metadata) > METADATA_LIMIT:
            self.metadata.popitem(last=False)
            self.stats['metadata_evictions'] += 1

    def recover(self, interface, flow, now):
        """Restore labels on live WAN flows after reconnect, never import bytes."""
        if not isinstance(flow, dict) or not isinstance(flow.get('digest'), str):
            return
        key = (interface, flow['digest'])
        report = self.missing.get(key)
        birth, seen = flow.get('first_seen_at'), flow.get('last_seen_at')
        if (report is None or type(birth) is not int or type(seen) is not int
                or not 0 < birth <= report or not birth <= seen <= (now+5)*1000
                or abs(seen-report) > 60000 or report < (now-90)*1000
                or flow.get('other_type') != 'remote'):
            return
        self.update_metadata(dict(interface=interface, flow=flow))
        if key in self.metadata:
            self.stats['recovered_metadata'] += 1

    def classify(self, metadata):
        if not metadata:
            return 'unattributed', 'missing_metadata', '', '', ''
        peer = _ip(metadata.get('other_ip', ''))
        protocol = metadata.get('detected_protocol_name', '')
        if metadata.get('other_type') != 'remote':
            return 'unattributed', 'direction_unconfirmed', '', peer, protocol
        owner, client = self.attribution.egress_lookup(metadata)
        if PROTOCOL_LOOKUP.get(protocol.strip().casefold()) == 'vpn' or metadata.get('ip_protocol') in (50, 51):
            return 'tunnel', 'observed_vpn_protocol', client[1] if client else '', peer, protocol
        if owner:
            category = 'proxy' if owner in PROXY_PROCESSES else 'tunnel' if owner in TUNNEL_PROCESSES else 'router'
            return category, 'socket:'+owner, '', peer, protocol
        if client:
            return 'forwarded', 'conntrack_lan_tuple', client[1], peer, protocol
        if self.attribution.router_origin(metadata):
            return 'router', 'conntrack_local_tuple', '', peer, protocol
        return 'unattributed', 'ownership_unconfirmed', '', peer, protocol

    def add_stats(self, message, now=None):
        self.attribution.want_egress = True
        flow = message.get('flow') or {}
        interface, digest = message.get('interface', ''), flow.get('digest')
        if not isinstance(interface, str) or not interface or len(interface) > 64 or not isinstance(digest, str) or not digest or len(digest) > 128:
            raise ValueError('Invalid WAN event identity')
        upload, download = _counter(flow.get('local_bytes', 0)), _counter(flow.get('other_bytes', 0))
        metadata = self.metadata.get((interface, digest), {})
        if message.get('type') == 'flow_purge' and metadata:
            birth = metadata.get('first_seen_at', 0)
            seen = _counter(flow.get('last_seen_at', 0))
            reported = _counter(flow.get('first_seen_at', 0))
            if birth and (reported and reported != birth or seen and seen < birth):
                record_skip(self.stats, 'counter_regressions', upload, download)
                return
            self.closed[(interface, digest)] = None
        if upload+download == 0:
            return
        now = int(time.time()) if now is None else now
        if metadata:
            self.metadata.move_to_end((interface,digest))
        birth = metadata.get('first_seen_at', 0)
        report_seen = flow.get('last_seen_at')
        if not isinstance(report_seen,int) or isinstance(report_seen,bool) or report_seen < 0 or report_seen > (now+5)*1000:
            record_skip(self.stats, 'clock_events', upload, download)
            return
        if report_seen < (now-MAX_REPORT_AGE)*1000:
            record_skip(self.stats, 'stale_events', upload, download)
            return
        if birth and (report_seen < birth or flow.get('first_seen_at', birth) != birth):
            record_skip(self.stats, 'counter_regressions', upload, download)
            return
        cumulative = flow.get('total_bytes')
        if cumulative is None:
            # Without a cumulative counter this event cannot be checked for replay.
            record_skip(self.stats, 'no_cumulative_events', upload, download)
            return
        cumulative = _counter(cumulative)
        if cumulative < upload+download:
            raise ValueError('WAN delta exceeds cumulative bytes')
        previous = self.db.execute('SELECT birth,total,seen FROM temp.wan_cursors WHERE interface=? AND digest=?',
                                   (interface,digest)).fetchone()
        if previous is None and self.evicted_identity(interface,digest,now,birth=birth):
            record_skip(self.stats, 'capacity_omitted_events', upload, download)
            return
        reason, gap = checked_delta(previous, birth, cumulative, report_seen, upload+download)
        if reason:
            record_skip(self.stats, reason, upload, download)
            return
        when = activity_time(now, previous, birth, cumulative, report_seen, upload+download, self.stats)
        if not metadata and message.get('type') == 'flow_stats':
            key = (interface, digest)
            self.missing[key] = report_seen
            self.missing.move_to_end(key)
            if len(self.missing) > 512:
                self.missing.popitem(last=False)
        category,evidence,device,peer,protocol = self.classify(metadata)
        seen = report_seen//1000 if report_seen <= 2**63-1 else 0
        # Atomically advance the duplicate guard only when the ledger write
        # succeeds. Do not use this table to amend or synthesize LAN counters.
        if not self.db.in_transaction:
            self.db.execute('BEGIN IMMEDIATE')
        self.db.execute('SAVEPOINT wan_delta')
        evictions = ()
        try:
            self.db.execute('''INSERT INTO wan_hourly VALUES (?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(bucket,interface,category,evidence,device,peer,protocol) DO UPDATE SET
                upload=upload+excluded.upload,download=download+excluded.download,
                events=events+1,reported_seen=MAX(reported_seen,excluded.reported_seen)''',
                (when//3600*3600,interface,category,evidence,device,peer,protocol,upload,download,1,seen))
            if previous is None and self.cursor_count >= CURSOR_LIMIT:
                evictions = self.db.execute('''SELECT interface,digest,birth,seen FROM temp.wan_cursors
                    ORDER BY updated LIMIT 256''').fetchall()
                self.db.executemany('DELETE FROM temp.wan_cursors WHERE interface=? AND digest=?',
                                    (row[:2] for row in evictions))
            self.db.execute('''INSERT INTO temp.wan_cursors VALUES (?,?,?,?,?,?)
                ON CONFLICT(interface,digest) DO UPDATE SET birth=MAX(birth,excluded.birth),
                total=excluded.total,updated=excluded.updated,seen=excluded.seen''',
                (interface,digest,birth,cumulative,now-(180 if message.get('type')=='flow_purge' else 0),report_seen))
            self.db.execute('RELEASE wan_delta')
        except Exception:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK TO wan_delta')
                self.db.execute('RELEASE wan_delta')
            self.cursor_count = self.db.execute('SELECT COUNT(*) FROM temp.wan_cursors').fetchone()[0]
            raise
        self.cursor_count += int(previous is None) - len(evictions)
        self.stats['cursor_evictions'] += len(evictions)
        for old_interface, old_digest, old_birth, old_seen in evictions:
            self.evicted_identity(old_interface, old_digest, now, old_birth, evicted_seen=old_seen)
        self.stats['missing_delta_bytes'] += gap
        delay = max(0, now-report_seen//1000)
        self.stats['max_report_delay_seconds'] = max(self.stats['max_report_delay_seconds'],delay)
        self.stats['delayed_events'] += int(delay > 30)
        self.stats['events'] += 1
        self.stats['last_event'] = max(self.stats['last_event'], now)
        # Keep bounded metadata through purge so a repeated final event keeps
        # the same incarnation. LRU eviction is reported, never hidden.


def query_wan(db, start, end, now):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='wan_hourly'").fetchone():
        return []
    where, args = 'bucket>=?', [start]
    if end is not None:
        where += ' AND bucket<=?'
        args.append(end)
    ledger = f'''SELECT interface,category,evidence,device,peer,protocol,upload,download,events,0 AS archived
                 FROM wan_hourly WHERE {where}'''
    if start == 0 and end is None:
        ledger += """ UNION ALL
            SELECT interface,category,evidence,device,'',protocol,upload,download,events,1 FROM wan_archive"""
    # Older collectors kept the raw protocol even when ownership was unknown.
    # Apply the current protocol mapping before grouping, so an endpoint split
    # across versions gets one rank without rewriting hourly or archived data.
    aliases = PROTOCOL_ALIASES['vpn']
    placeholders = ','.join('?' for _ in aliases)
    reports = db.execute(f'''
        WITH ledger AS ({ledger}), labelled AS (
            SELECT *, CASE WHEN evidence NOT IN ('missing_metadata','direction_unconfirmed','observed_vpn_protocol')
                                AND lower(trim(protocol, ?)) IN ({placeholders})
                           THEN 'observed_vpn_protocol' ELSE evidence END AS report_evidence
            FROM ledger
        )
        SELECT interface, CASE WHEN report_evidence='observed_vpn_protocol' THEN 'tunnel'
                               ELSE category END AS report_category,
               report_evidence,device,peer,protocol,SUM(upload),SUM(download),SUM(events),archived
        FROM labelled
        GROUP BY interface,report_category,report_evidence,device,peer,protocol,archived''',
        (*args, string.whitespace, *aliases))
    result = {}
    for interface, category, evidence, device, peer, protocol, up, down, events, archived in reports:
        archived = bool(archived)
        item = result.get(interface)
        if item is None:
            item = result[interface] = dict(name=interface, upload=0, download=0, events=0,
                categories={key: dict(upload=0, download=0) for key in CATEGORIES},
                details=[], archived=False, direction_unconfirmed_bytes=0)
        item['upload'] += up
        item['download'] += down
        item['events'] += events
        counts = item['categories'][category]
        if evidence == 'conntrack_local_tuple':
            local = item.setdefault('router_unidentified', dict(upload=0,download=0))
            local['upload'] += up
            local['download'] += down
        counts['upload'] += up
        counts['download'] += down
        item['archived'] |= archived
        if evidence in ('missing_metadata','direction_unconfirmed'):
            item['direction_unconfirmed_bytes'] += up+down
        # All groups contribute to totals. Only materialize a detail row
        # if it enters the top ten. Stable ties retain the first ten.
        details = item['details']
        if len(details) == 10:
            tail = details[-1]
            if (-up-down, peer, category) >= (-tail['upload']-tail['download'], tail['peer'], tail['category']):
                continue
        details.append(dict(category=category,evidence=evidence,device=device,peer=peer,
                            protocol=protocol,upload=up,download=down,archived=archived))
        details.sort(key=lambda r: (-r['upload']-r['download'], r['peer'], r['category']))
        del details[10:]
    for item in result.values():
        # Hourly evidence is useful for locating short bursts; archived history
        # is intentionally excluded because no dates can be reconstructed.
        hours = db.execute('''SELECT w.bucket,w.upload,w.download,k.upload,k.download,w.uncertain FROM (
            SELECT bucket,SUM(upload) upload,SUM(download) download,
                SUM(CASE WHEN evidence IN ('missing_metadata','direction_unconfirmed') THEN upload+download ELSE 0 END) uncertain
            FROM wan_hourly WHERE '''+where+
            ' AND interface=? GROUP BY bucket) w LEFT JOIN interface_hourly k ON k.bucket=w.bucket AND k.name=? '
            'ORDER BY w.bucket DESC LIMIT 168', args+[item['name'],item['name']])
        item['hours'] = []
        for bucket,up,down,kup,kdown,uncertain in hours:
            hour = dict(bucket=bucket,upload=up,download=down)
            if kup is not None and not uncertain:
                hour.update(interface_upload=kup,interface_download=kdown,
                            residual_upload=kup-up,residual_download=kdown-down)
            item['hours'].append(hour)
        item['hours'].reverse()
    return [result[name] for name in sorted(result)]
