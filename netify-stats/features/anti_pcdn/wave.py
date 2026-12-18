"""Live, bounded cross-port upload cohorts. No firewall or persistent state.

A connection opening schedules measurements only. Each cursor has one counter
source and its first reading is a baseline. Neither Netify bytes nor the slower
snapshot ledger are added here. Only independently verified deltas can vote.
"""
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
import math

from . import conntrack
from .history import peer_key, receiver_network
from .scoring import KIB, MIB, REVOKING_GUARDS, fast_score
from .config import domain_matches

PATH = 'wave_upload'
WINDOW = 12
EVIDENCE_WINDOW = 30
HANDOFF_WINDOW = 60
GROUP_LIMIT = 32
MEMBER_LIMIT = 48
BATCH = 8
MAX_PROBES = 16
MAX_PROBES_PER_SECOND = 128
PROBE_SECONDS = 0.05
MIN_INTERVAL = 0.010
DISCOVERY_INTERVAL = 0.050
MAX_SAMPLE_GAP = 0.6
MIN_GROWTH = 8*KIB
NETWORKS = 4
MIN_EVIDENCE = MIB
MAX_SHARE = 384*KIB
MIN_PEER = 128*KIB
MIN_RATIO = 8


def socket_key(row):
    return tuple(row.get(k) for k in ('interface', 'mac', 'ip', 'proto', 'sport'))


def scope(row):
    return row['interface'], row['mac'], row['ip'], row['proto'], row['cohort']


@dataclass
class Cursor:
    birth: int
    identity: tuple
    created: float
    ct: int = 0
    counters: tuple = ()
    last: float = -math.inf
    changed: float = -math.inf
    latest: int = 0
    retired: bool = False
    samples: deque = field(default_factory=lambda: deque(maxlen=15))

    def observe(self, record, now):
        forward = self.identity
        direction = record.get('lan_direction')
        original = forward if direction == 'original' else conntrack.reverse(forward)
        ct = record.get('id')
        totals = record.get('upload_bytes'), record.get('download_bytes')
        if (direction not in ('original', 'reply') or original != record.get('tuple')
                or type(ct) is not int or not 0 < ct < 2**32
                or any(type(v) is not int or not 0 <= v < 2**63 for v in totals)):
            raise ValueError('unverified probe')
        if self.ct and (ct != self.ct or any(v < old for v, old in zip(totals, self.counters))):
            raise ValueError('changed probe identity')
        before = self.counters
        timely = 0 < now - self.last <= MAX_SAMPLE_GAP
        self.ct, self.counters, self.last = ct, totals, now
        self.latest = 0
        if not before or not timely:
            if before:
                self.samples.clear()
            return
        du, dd = (v - old for v, old in zip(totals, before))
        if du or dd:
            self.changed = now
            # Bucket progress for bounded memory but count distinct samples.
            if not self.samples or now - self.samples[-1][0] >= 2:
                self.samples.append([now, 0, 0, ()])
            sample = self.samples[-1]
            sample[1] += du
            sample[2] += dd
            if du >= 4096 and du >= MIN_RATIO*max(dd, 1):
                self.latest = du
                # A high-rate sampler must not continually discard the first
                # growth stamp and thus fail the minimum duration check.
                ticks = sample[3]
                sample[3] = (*ticks, now) if len(ticks) < 3 else (ticks[0], ticks[-1], now)

    def totals(self, now):
        while self.samples and now - self.samples[0][0] >= EVIDENCE_WINDOW:
            self.samples.popleft()
        return (sum(s[1] for s in self.samples), sum(s[2] for s in self.samples),
                {t for s in self.samples for t in s[3]})


@dataclass
class Cohort:
    entries: dict = field(default_factory=dict)
    networks: set = field(default_factory=set)
    due: float = math.inf
    activity: float = -math.inf
    last_open: float = -math.inf
    armed_until: float = -math.inf
    evidence: tuple = ()
    confirmed: tuple = ()
    confirmed_until: float = -math.inf
    anchor: str = ''
    port: int = 0

    def active(self, now):
        return now <= max(self.activity + 1.2, self.last_open + 1.2)

    def cancel(self):
        self.confirmed = ()
        self.confirmed_until = -math.inf
        self.anchor = ''

    def expired(self, now):
        return now >= self.confirmed_until and now - max(self.activity, self.last_open) >= WINDOW

    def proof(self, now):
        peers = {}
        for cur in self.entries.values():
            sent, received, stamps = cur.totals(now)
            if not sent and not received:
                continue
            addr = peer_key(cur.identity[4])
            row = peers.setdefault(addr, [0, 0, set(), set()])
            row[0] += sent
            row[1] += received
            row[2].update(stamps)
            if stamps:
                row[3].add((cur.identity[3], cur.identity[5]))
        nets = {}
        for addr, (sent, received, ticks, ports) in peers.items():
            if sent < MIN_PEER or sent < MIN_RATIO*max(1, received) or not ticks:
                continue
            network = receiver_network(addr)
            if network not in nets or sent > nets[network][0]:
                nets[network] = sent, addr, ticks, ports
        total = sum(min(MAX_SHARE, r[0]) for r in nets.values())
        ticks = {t for r in nets.values() for t in r[2]}
        ports = {pair for r in nets.values() for pair in r[3]}
        upload = sum(v[0] for v in peers.values())
        download = sum(v[1] for v in peers.values())
        if (now >= self.confirmed_until or download >= MIN_GROWTH and upload < MIN_RATIO*download
                or any(addr in peers and peers[addr][1] >= MIN_GROWTH
                       and peers[addr][0] < MIN_RATIO*peers[addr][1]
                       for _, addr in (self.confirmed[0] if self.confirmed else ()))):
            self.cancel()
        if (len(nets) < NETWORKS or total < MIN_EVIDENCE or len(ticks) < 3 or len(ports) < 3
                or upload < MIN_RATIO*max(1, download)
                or max(ticks) - min(ticks) < 0.1 - 1e-6 or now - max(ticks) > WINDOW
                or sum(now - max(r[2]) <= EVIDENCE_WINDOW/2 for r in nets.values()) < 2):
            self.evidence = ()
            return
        self.armed_until = max(ticks) + WINDOW
        self.evidence = (tuple((net, r[1]) for net, r in nets.items()), total, len(ticks), upload, download)


class WavePlanner:
    def __init__(self, settings, clock):
        self.settings, self.clock = settings, clock
        self.groups = OrderedDict()
        self.cost = deque()
        self.counters = Counter()
        self.next = math.inf
        self.last = -math.inf

    def reset(self):
        self.groups.clear()
        self.next = math.inf
        self.last = -math.inf

    def allowed(self, row):
        return (not row['guards'] and not row.get('closed')
                and (not self.settings['allow_domains'] or bool(row.get('host'))))

    def opened(self, row, now):
        if not self.settings['enabled'] or not self.allowed(row):
            return
        key = scope(row)
        group = self.groups.get(key)
        if group is None or group.expired(now):
            if group is None and len(self.groups) >= GROUP_LIMIT:
                self.groups.popitem(last=False)
                self.counters['group_evictions'] += 1
            group = self.groups[key] = Cohort()
        self.groups.move_to_end(key)
        if row['id'] in group.entries:
            return
        if len(group.entries) >= MEMBER_LIMIT:
            group.entries = {k: c for k, c in group.entries.items()
                             if now - max(c.created, c.changed) < EVIDENCE_WINDOW}
            if len(group.entries) >= MEMBER_LIMIT:
                # Losing just one large download would bias the ratio.
                group = self.groups[key] = Cohort()
                self.counters['cohort_resets'] += 1
        ident = conntrack.flow_tuple(row)
        group.entries[row['id']] = Cursor(row['birth'], ident, now)
        group.last_open = now
        group.networks = {receiver_network(c.identity[4]) for c in group.entries.values()
                          if now - c.created <= WINDOW}
        # A second network starts measurement, never an installation. Waiting
        # until network four would lose the first three short transfers.
        if len(group.networks) >= 2 or group.evidence or group.confirmed:
            group.due = min(group.due, now)
            self.next = max(self.last + MIN_INTERVAL, min(self.next, now))

    def ready(self, now):
        return now + 1e-8 >= self.next

    def sockets(self, now):
        """Include aliases on a watched socket, even when the MAC differs."""
        return {(c.identity[2], c.identity[1], c.identity[3])
                for g in self.groups.values() if now + 1e-8 >= g.due for c in g.entries.values()}

    def _budget(self, now):
        while self.cost and self.cost[0][0] <= now - 1:
            self.cost.popleft()
        return MAX_PROBES_PER_SECOND - len(self.cost), PROBE_SECONDS - sum(t for _, t in self.cost)

    def sample(self, metadata, now, lookup):
        """Only fresh LAN identities in a developing cohort get exact GETs."""
        if not math.isfinite(now) or now < self.last:
            self.reset()
            return []
        self.last = now
        self.next = math.inf
        fresh = {r['id']:r for r in metadata}
        protected = {socket_key(r) for r in metadata if REVOKING_GUARDS.intersection(r['guards'])}
        tuples = Counter(conntrack.flow_tuple(r) for r in metadata)
        spent = 0
        rows = []
        for key, group in list(self.groups.items()):
            if group.expired(now):
                del self.groups[key]
                continue
            if not group.active(now):
                group.due = math.inf
            if now + 1e-8 < group.due:
                self.next = min(self.next, group.due)
                continue
            eligible = []
            for token, cur in list(group.entries.items()):
                row = fresh.get(token)
                if row is None:
                    cur.retired = True
                    continue
                if (row['birth'] != cur.birth or scope(row) != key or conntrack.flow_tuple(row) != cur.identity
                        or tuples[cur.identity] != 1 or socket_key(row) in protected
                        or REVOKING_GUARDS.intersection(row['guards'])
                        or self.settings['allow_domains'] and not row.get('host')):
                    del group.entries[token]
                    group.cancel()
                    continue
                if row.get('closed') or 'suppressed' in row['guards']:
                    cur.retired = True
                if not cur.retired and now - max(cur.changed, cur.created) <= 1.2:
                    eligible.append((row, cur))
            # New arrivals and the least recently visited members get a turn.
            eligible.sort(key=lambda pair:pair[1].last)
            complete = True
            remaining, budget = self._budget(now)
            prior_spent = spent
            for row, cur in eligible:
                if spent >= MAX_PROBES or remaining <= 0 or budget < 0.001:
                    self.counters['probe_limit'] += 1
                    break
                started = self.clock()
                try:
                    result = lookup(row, timeout=min(0.004, budget/2))
                    cur.observe(result, now)
                    if cur.latest:
                        group.activity = now
                except (OSError, ValueError, KeyError, TypeError):
                    group.entries.pop(row['id'], None)
                    complete = False
                    self.counters['probe_failed'] += 1
                finally:
                    t = max(0, self.clock() - started)
                    self.cost.append((now, t))
                    budget -= t
                    remaining -= 1
                    spent += 1
            observed_ids = [c.ct for c in group.entries.values() if c.ct and not c.retired]
            if spent > prior_spent:
                self.groups.move_to_end(key)
            if len(set(observed_ids)) != len(observed_ids):
                del self.groups[key]
                self.counters['ambiguous_ids'] += 1
                continue
            if not complete:
                group.evidence = ()
                group.cancel()
            else:
                group.proof(now)
            if group.evidence or group.confirmed:
                rows.extend(self.candidates(group, eligible, now))
            # Coalesce rapid opens, back off silent sockets and honour the
            # rolling query/CPU cap even if new flows keep arriving.
            opening = any(c.created == now for _, c in eligible)
            rate = sum(c.latest for _, c in eligible if c.last == now)
            interval = DISCOVERY_INTERVAL
            if (group.evidence or group.confirmed) and opening:
                interval = MIN_INTERVAL
            elif group.evidence or group.confirmed or rate >= MIN_EVIDENCE//4:
                interval = 0.025
            if not rate and not any(c.created >= now - 0.1 for _, c in eligible):
                interval = 0.20
            if remaining <= 0 or budget < 0.001:
                interval = max(interval, self.cost[0][0] + 1 - now)
            group.due = now + interval if eligible else math.inf
            self.next = min(group.due, self.next)
        self.counters['probes'] += spent
        return rows

    def candidates(self, group, eligible, now):
        handoff = not group.evidence
        witnesses, distributed, ticks, uploaded, downloaded = group.evidence or group.confirmed
        for row, cur in eligible:
            if cur.last != now or cur.latest < 4096:
                continue
            sent, received, progress = cur.totals(now)
            up, down = cur.counters
            if (sent < MIN_GROWTH or sent < MIN_RATIO*max(received, 1)
                    or up < MIN_RATIO*max(down, 1) or not progress):
                continue
            if handoff and row['sport'] != group.port and (sent < 2*MIN_GROWTH or len(progress) < 2):
                continue
            network = receiver_network(row['peer'])
            supporters = tuple(addr for net, addr in witnesses if net != network)
            if len(supporters) < NETWORKS - 1:
                continue
            score, reasons = fast_score(self.settings['weights'],
                                       domain_matches(row.get('host'), self.settings['pcdn_domains']))
            threshold = score >= self.settings['threshold']
            yield dict(row, group=row['cohort'], ct_id=cur.ct, score=score, device_score=score, reasons=reasons,
                       decision='block' if threshold and self.settings['mode'] == 'auto' else 'observe',
                       threshold_met=threshold, wait_seconds=0, last_observed=now,
                       upload=sent, download=received, latest_upload_bytes=cur.latest,
                       connection_upload_bytes=up, connection_download_bytes=down,
                       evidence_source='conntrack_fast', aggregation='cross_port', detection_path=PATH,
                       threshold_basis='wave_continuation' if handoff else 'wave_growth',
                       anchor_lease=group.anchor if handoff else None, required_upload_bytes=MIN_GROWTH,
                       upload_observations=len(progress),
                       handoff_until=group.confirmed_until if handoff else group.armed_until,
                       metrics=dict(networks=len(witnesses), serving_peers=len(witnesses), peers=len(witnesses),
                                    supporting_peers=len(supporters), distributed_upload=distributed,
                                    active_observations=ticks, upload=uploaded, download=downloaded),
                       _support=supporters, _opened=cur.created)

    def committed(self, row):
        group = self.groups.get(scope(row))
        if group and row['id'] in group.entries:
            group.entries[row['id']].retired = True

    def confirm(self, lease, now):
        """A real uplink hit may carry the existing proof, never create it.

        No derivative lease, retransmission or restored checkpoint can push the
        original expiry forward. New flows always need their own live increase.
        """
        if (not lease.get('wave') or lease.get('derived') or lease.get('retired_reason')
                or lease.get('state') != 'installed'):
            return
        key = socket_key(lease)[:4] + (lease['wave'],)
        group = self.groups.get(key)
        if not group or not group.evidence or group.confirmed_until > now:
            return
        cursor = group.entries.get(lease['id'])
        if not cursor or cursor.ct != lease['ct_id'] or not 0 <= now - cursor.last <= WINDOW:
            return
        if not lease['wave_peers'].issubset({addr for _, addr in group.evidence[0]}):
            return
        group.confirmed = group.evidence
        group.confirmed_until = cursor.last + HANDOFF_WINDOW
        group.anchor, group.port = lease['chain'], lease['sport']
        self.counters['confirmed'] += 1

    def veto(self, row):
        """Invalidate a short-lived proof even after the original lease expired."""
        if not row.get('peer'):
            return
        target = peer_key(row['peer'])
        for key, group in tuple(self.groups.items()):
            if key[:4] != socket_key(row)[:4]:
                continue
            if (any(peer_key(c.identity[4]) == target or c.identity[3] == row.get('sport')
                    for c in group.entries.values())
                    or group.confirmed and any(addr == target for _, addr in group.confirmed[0])):
                del self.groups[key]
