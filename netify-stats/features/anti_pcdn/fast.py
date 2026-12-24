"""Independent, read-only kernel byte evidence for early distribution signals.

Only Netify-attributed LAN tuples are considered. Initial counters are baselines,
not traffic. Each incarnation uses its kernel ID; neither socket replay nor late
Netify counters enter this ledger. A rolling lookback is not a waiting period.
"""
from collections import Counter, OrderedDict, deque, namedtuple
import math
import hashlib
import json
import os
import socket
import time

from . import conntrack
from .config import CONFIG_PATH, domain_matches
from .scoring import KIB, MIB, REVOKING_GUARDS, decision, fast_score
from .history import (DistributionHistory, MAX_PEER_CONTRIBUTION, MAX_WITNESS_NETWORKS, MIN_LIVE_GROWTH,
                      MIN_PEER_UPLOAD, RECENT_PEER_UPLOAD, peer_key, receiver_network, serving_peer,
                      MIN_DISTRIBUTED_UPLOAD as EARLY_GROUP_UPLOAD, MIN_NETWORKS, DISTRIBUTION_RATIO, distribution_sample)

REVISION = 12
PATCH = 4
POLL_SECONDS = 1
FRESH_SAMPLE_SECONDS = 1.5
WINDOW = 60
MAX_TRACKED = 2048
MAX_SAMPLES = 65536
MAX_POLL_GAP = 3
MIN_SERVING_PEERS = 8
MIN_GROUP_UPLOAD = 2 * MIB
MIN_OTHER_RECEIVERS = 3
ROTATION_MINIMUM = {'returning_peer': 32 * KIB, 'current_distribution': MIN_PEER_UPLOAD,
                    'rotating_peers': 512 * KIB}
CONTINUING_PATH = 'continuing_distribution'
OPEN_TOTAL = 'new_connection_total'
OPEN_AGE_SECONDS = 3
MAX_OPEN_PROBES = 4
CONFIRMED_PROBES = 4
OPEN_PROBE_BUDGET = 0.025
EARLY_POLL_SECONDS = 0.25
EARLY_POLL_COOLDOWN = 2
EARLY_PATH = 'early_distribution'
EARLY_WINDOW = 12
BALANCED = 'balanced_growth'
RESUMED = 'resumed_growth'
BALANCED_RATIO = 16
BALANCED_GROWTH = 16 * KIB
_Minimum = namedtuple('_Minimum', 'peer cap total distributed')
_BALANCED_LIMITS = {
    BALANCED: _Minimum(MIN_PEER_UPLOAD, MAX_PEER_CONTRIBUTION, MIN_GROUP_UPLOAD,
                       2 * MAX_PEER_CONTRIBUTION + MIN_PEER_UPLOAD),
    RESUMED: _Minimum(64 * KIB, 128 * KIB, 384 * KIB, 256 * KIB),
}
# Keep the packet path's well-known VPN and real-time ports out even while
# the DPI label is missing. A remote-control session is also ineligible.
_PROTECTED_PORTS = frozenset((1194, 1701, 3389, 3478, 3479, 3480, 3481, 4500, 5060, 5061, 5349, 41641, 51820))
STAGGERED = 'staggered_growth'
STAGGERED_PEER_UPLOAD = 64 * KIB
STAGGERED_FRESH_SECONDS = 30
HANDOFF_PATH = 'confirmed_group_handoff'
LIVE_PATH = 'live_distribution'
LIVE_SOCKET = 'witnessed_udp_socket'
WAITING_SOCKET = 'confirmed_waiting_socket'
LIVE_GROWTH = 'new_peer_growth'
LIVE_SECONDS = 30
LIVE_FRESH = 15
LIVE_RECEIVERS = 4
LIVE_UPLOAD = 24 * KIB
LIVE_REPLY_LIMIT = 2 * KIB
SOCKET_OPEN = 'same_socket_open'
ROTATED_OPEN = 'rotated_socket_open'
HANDOFF_SECONDS = 60
# The short evidence passed to the packet path must never be prolonged by
# the advisory window. A hint can only ask for a new, independent measurement.
INLINE_PROOF_SECONDS = 45
RESUME_WATCH_SECONDS = 180
HANDOFF_UPLOAD = 8 * KIB
SOCKET_UPLOAD = 16 * KIB
MAX_OPEN_HANDOFFS = 16
MAX_CONFIRMED_GROUPS = 64
EXCLUDED = REVOKING_GUARDS | {'suppressed'}


def policy_id(settings):
    return hashlib.sha256(json.dumps(settings, sort_keys=True, separators=(',', ':')).encode()).hexdigest()[:24]


def cohort_id(row):
    return row.get('cohort') or row['group']


def fast_candidate(settings, row, ct_id, stamp, totals, *, historical=False):
    hint = domain_matches(row.get('host'), settings['pcdn_domains'])
    score, reasons = fast_score(settings['weights'], hint, historical=historical)
    guards = list(row['guards'])
    return dict(row, group=cohort_id(row), score=score, device_score=score, reasons=reasons,
                guards=guards, wait_seconds=0, last_observed=stamp, **decision(settings, score, guards),
                evidence_source='conntrack_fast', aggregation='cross_port', ct_id=ct_id,
                connection_upload_bytes=totals[0], connection_download_bytes=totals[1])


def extended_gate(row):
    return (row.get('detection_path') == LIVE_PATH
            or row.get('detection_path') == HANDOFF_PATH and row.get('threshold_basis') == WAITING_SOCKET)


def _eligible_port(port):
    return type(port) is int and 1024 <= port <= 65535 and port not in _PROTECTED_PORTS


def _generic_udp_service(row):
    if not _eligible_port(row.get('sport')) or not _eligible_port(row.get('dport')):
        return False
    for key in ('application', 'protocol'):
        value = row.get(key, '')
        if not isinstance(value, str) or value.strip().casefold() not in ('', 'unknown', 'unclassified', 'udp'):
            return False
    return True


def unclassified_udp(row):
    """The lower-diversity gates only cover unlabelled, high-port UDP."""
    return (row.get('proto') == 17 and not row.get('closed') and not row.get('guards')
            and not row.get('host') and _generic_udp_service(row))


class SocketProtection:
    """Separate socket-wide protections from a hostname on another flow.

    A named peer is never a candidate or a witness. A name alone on a
    different service must not disable direct uploads on the entire socket.
    A recognised protocol, explicit exemption or conflicting identity still
    takes precedence across the socket, including aliases on a bridge.
    """
    def __init__(self, rows):
        self.blocked, self.named = set(), {}
        for row in rows:
            if row.get('proto') != 17:
                continue
            key = row.get('ip'), row.get('sport')
            if REVOKING_GUARDS.intersection(row.get('guards', ())):
                self.blocked.add(key)
            elif not row.get('closed'):
                if not _generic_udp_service(row):
                    self.blocked.add(key)
                elif row.get('host'):
                    if not all(row.get(k) for k in ('peer', 'mac', 'cohort')):
                        self.blocked.add(key)
                        continue
                    names = self.named.get(key)
                    if names is None:
                        names = self.named[key] = dict(mac=row['mac'], cohorts=set(), networks=set(), ports=set())
                    if names['mac'] != row['mac']:
                        self.blocked.add(key)
                    names['cohorts'].add(row['cohort'])
                    names['networks'].add(receiver_network(row['peer']))
                    names['ports'].add(row['dport'])

    def excludes(self, row, proof=None):
        proof = proof or row.get('_handoff', {})
        for sport in proof.get('sports') or (row['sport'],):
            key = row['ip'], sport
            if key in self.blocked:
                return True
            names = self.named.get(key)
            if names is not None:
                if (names['mac'] != row.get('mac')
                        or (row.get('live_cohort') or row.get('cohort')) in names['cohorts']
                        or any(p in names['ports'] for p in proof.get('dports') or (row['dport'],))
                        or any(receiver_network(p) in names['networks']
                               for p in proof.get('receivers') or (row['peer'],))):
                    return True
        return False


def metadata_index(rows):
    """Both sampling and execution rechecks reject ambiguous LAN tuples."""
    indexed = {}
    for row in rows:
        identity = conntrack.flow_tuple(row)
        indexed[identity] = None if identity in indexed else row
    return indexed


def supporting_receivers(learned, peer):
    receivers = learned.get('recent_receivers', ())
    if len(receivers) < MIN_OTHER_RECEIVERS:
        return 0
    identity = peer_key(peer)
    others = len(receivers) - (identity in receivers)
    if others >= MIN_OTHER_RECEIVERS:
        fresh = learned['fresh_receivers']
        if len(fresh) <= int(identity in fresh) or identity in learned['sole_network_receivers']:
            return 0
    return others


def distribution_witnesses(receivers):
    """Take one independently uploading receiver per network."""
    proof = distribution_sample(receivers)
    if not proof:
        return None
    networks, distributed, _ = proof
    ranked = sorted(((max(receivers[addr][2]), net, addr) for net, addr in networks.items()), reverse=True)
    latest = {net: stamp for stamp, net, _ in ranked[:MAX_WITNESS_NETWORKS]}
    # A synchronized later increment must not erase staggered arrivals.
    arrivals = {min(receivers[addr][2]) for addr in networks.values()}
    staggered = len(arrivals) >= 3 and max(arrivals) - min(arrivals) >= EARLY_WINDOW
    witnesses = tuple((net, addr) for _, net, addr in ranked[:MAX_WITNESS_NETWORKS])
    return witnesses, distributed, latest, staggered


def early_distribution(members, now):
    receivers = {}
    for _, entry in members:
        row = entry['row']
        stats = receivers.setdefault(peer_key(row['peer']), [0, 0, set(), set()])
        for stamp, sent, received in reversed(entry['samples']):
            if stamp <= now - EARLY_WINDOW:
                break
            stats[0] += sent
            stats[1] += received
            if sent >= MIN_LIVE_GROWTH and sent >= DISTRIBUTION_RATIO * max(1, received):
                stats[2].add(stamp)
                stats[3].add((row['sport'], row['dport']))
    return distribution_witnesses(receivers)


def _balanced_totals(peers, minimum):
    """Three *individual* receivers must each contribute an upload delta."""
    if len(peers) != 3:
        return None
    networks, ports = set(), set()
    sent = received = distributed = 0
    for peer, sport, dport, up, down in peers:
        if (type(up) is not int or type(down) is not int or down <= 0
                or not max(minimum.peer, BALANCED_RATIO * down) <= up < 2**63
                or not _eligible_port(sport) or not _eligible_port(dport)):
            return None
        networks.add(receiver_network(peer))
        ports.add(dport)
        sent += up
        received += down
        distributed += min(up, minimum.cap)
    if len(networks) == len(ports) == 3 and sent >= minimum.total and distributed >= minimum.distributed:
        return dict(upload=sent, download=received, distributed_upload=distributed, networks=3,
                    peers=3, serving_peers=3, supporting_peers=2)


def balanced_candidates(settings, members, now, by_tuple, veto, resume=None, *, since=-math.inf):
    """Short, memory-only proof for three individual receiver connections.

    A single strong increment can witness another receiver, but it cannot
    authorize its own lease. Count only active, directly oriented kernel IDs.
    """
    if not by_tuple or settings['allow_domains']:
        return []
    if resume is not None and (not resume.get('lease') or not resume['after'] <= now < resume['expires']
                               or len(resume['networks']) < MIN_NETWORKS):
        return []
    basis = BALANCED if resume is None else RESUMED
    minimum = _BALANCED_LIMITS[basis]
    cutoff = max(since, now - EARLY_WINDOW)
    peers, targets, ticks = [], [], set()
    incoming = 0
    for (identifier, original), entry in members:
        row = entry['row']
        start = max(cutoff, entry.get('balanced_since', cutoff))
        recent = []
        for sample in reversed(entry['samples']):
            if sample[0] <= start:
                break
            recent.append(sample)
            incoming += sample[2]
        if (not recent or not entry['present'] or entry['last'] != now or by_tuple.get(original) is not row
                or not unclassified_udp(row) or veto.excludes(row)
                or row['mac'] in settings['allow_devices']):
            continue
        if resume is not None and (entry['first'] < resume['after'] or row['sport'] != resume['sport']
                                   or row['ip'] != resume['ip'] or row['scope'] != resume['scope']
                                   or receiver_network(row['peer']) in resume['networks']):
            continue
        up, down = sum(s[1] for s in recent), sum(s[2] for s in recent)
        total_up, total_down = entry['total']
        if (up < minimum.peer or up < BALANCED_RATIO * max(1, down) or not down
                or total_up < BALANCED_RATIO * total_down
                or any(d >= MIN_LIVE_GROWTH and u < DISTRIBUTION_RATIO * d for _, u, d in recent)):
            continue
        growth = [(t, u, d) for t, u, d in recent if u >= max(BALANCED_GROWTH, BALANCED_RATIO * d)]
        if not growth:
            continue
        if len(peers) == 3:  # Do not select a favourable subset of a larger wave.
            return []
        peers.append((peer_key(row['peer']), row['sport'], row['dport'], up, down))
        ticks.update(t for t, _, _ in growth)
        if (len(growth) >= 2 and growth[0][0] == now and 0 < now - growth[1][0] <= MAX_POLL_GAP):
            targets.append((len(peers)-1, row, identifier, entry['total'], growth))
    if not targets or len(ticks) < 3 or now - min(ticks) < 1:
        return []
    metrics = _balanced_totals(peers, minimum)
    if not metrics or metrics['upload'] < DISTRIBUTION_RATIO * incoming:
        return []
    if veto.named:
        # Recheck all source ports together, as for an already installed
        # lease. One named alias may be related to a different witness.
        proof = dict(sports={p[1] for p in peers}, dports={p[2] for p in peers},
                     receivers={p[0] for p in peers})
        if resume:
            proof['receivers'].update(resume['receivers'])
        if veto.excludes(targets[0][1], proof):
            return []
    metrics['active_observations'] = len(ticks)
    rows = []
    for index, row, identifier, totals, growth in targets:
        candidate = fast_candidate(settings, row, identifier, now, totals)
        candidate.update(detection_path=EARLY_PATH, threshold_basis=basis,
                         upload=peers[index][3], download=peers[index][4],
                         required_upload_bytes=minimum.peer, upload_observations=len(growth),
                         prior_upload_observed=growth[1][0], latest_upload_bytes=growth[0][1],
                         latest_download_bytes=growth[0][2], metrics=metrics,
                         _support=tuple(peers[:index] + peers[index+1:]))
        if resume is not None:
            candidate['anchor_lease'] = resume['lease']
            candidate['_resume_until'] = resume['expires']
        rows.append(candidate)
    return rows


def strong_growth_limits(before, reverse, up, down):
    """A sparse or low-diversity sample must still earn the next uplink gate."""
    if (before < BALANCED_RATIO * max(1, reverse) or up < BALANCED_RATIO * max(1, down)
            or down - reverse > KIB and up - before < BALANCED_RATIO * (down - reverse)):
        return None
    ceiling = down + BALANCED_GROWTH // BALANCED_RATIO
    floor = max(up + BALANCED_GROWTH, before + BALANCED_RATIO * (ceiling - reverse), BALANCED_RATIO * ceiling)
    return (floor, ceiling) if floor < 2**63 else None


def balanced_growth_limits(row, resolved):
    """Recheck the three receivers and require strong new bytes after GET."""
    basis = row.get('threshold_basis')
    minimum = _BALANCED_LIMITS.get(basis)
    if (not minimum or not unclassified_udp(row) or row.get('detection_path') != EARLY_PATH
            or row.get('decision') != 'block' or row.get('threshold_met') is not True
            or row.get('evidence_source') != 'conntrack_fast' or row.get('aggregation') != 'cross_port'
            or (basis == RESUMED) != bool(row.get('anchor_lease'))
            or resolved.get('lan_direction') != 'original'):
        return None
    before, reverse = row.get('connection_upload_bytes'), row.get('connection_download_bytes')
    up, down = resolved.get('upload_bytes'), resolved.get('download_bytes')
    latest, reply = row.get('latest_upload_bytes'), row.get('latest_download_bytes')
    if (any(type(v) is not int or not 0 <= v < 2**63 for v in (before, reverse, up, down, latest, reply))
            or up < before or down < reverse
            or latest < max(BALANCED_GROWTH, BALANCED_RATIO * reply)
            or type(row.get('upload_observations')) is not int or row['upload_observations'] < 2
            or row.get('required_upload_bytes') != minimum.peer):
        return None
    try:
        peers = [(row['peer'], row['sport'], row['dport'], row['upload'], row['download']), *row['_support']]
        if basis == RESUMED and any(p[1] != row['sport'] for p in peers):
            return None
        totals = _balanced_totals(peers, minimum)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        return None
    metrics = row.get('metrics', {})
    if (not totals or not isinstance(metrics, dict) or any(metrics.get(k) != v for k, v in totals.items())
            or type(metrics.get('active_observations')) is not int or metrics['active_observations'] < 3
            or not latest <= row['upload'] <= before or not reply <= row['download'] <= reverse):
        return None
    return strong_growth_limits(before, reverse, up, down)


def staggered_distribution(history, summaries, now, live=None):
    """Preserve short, completed transfers across the last six live buckets."""
    groups = {}
    for _, bucket in history.recent:
        for (cohort, peer), (sent, received, ticks, pair) in bucket.items():
            learned = summaries.get(cohort)
            if not learned or learned['serving_peers'] < 4 or learned['active_observations'] < 3:
                continue
            key = peer_key(peer)
            if key not in learned['serving_keys']:
                continue
            stats = groups.setdefault(cohort, {}).setdefault(key, [0, 0, set(), set()])
            stats[0] += sent
            stats[1] += received
            stats[2].update(ticks)
            if pair:
                stats[3].add(pair)
    result = {}
    for cohort, receivers in groups.items():
        proof = distribution_witnesses(receivers)
        if not proof:
            continue
        witnesses, distributed, latest, staggered = proof
        last = max(latest.values())
        # Only in-memory pre-lease deltas can prepare the next connection.
        # A restored history, a score or an installation never counts as a hit.
        if (live is not None and len(live) < MAX_CONFIRMED_GROUPS
                and 0 <= now - last <= LIVE_FRESH
                and sum(now - stamp <= LIVE_SECONDS for stamp in latest.values()) >= 2):
            ports = Counter()
            for _, address in witnesses:
                local = {pair[0] for pair in receivers[address][3]}
                if len(local) == 1:
                    ports.update(local)
            live[cohort] = dict(witnesses=witnesses, distributed=distributed,
                                observed=last, ports=ports)
        if staggered and now - last <= STAGGERED_FRESH_SECONDS:
            result[cohort] = proof
    return result


def audit_incomplete(callback, cohort, key, entry, up, down, metrics, history, reason, minimum=None,
                     upload_observations=None):
    row = dict(entry['row'], group=cohort, ct_id=key[0], upload=up, download=down,
               connection_upload_bytes=entry['total'][0], metrics=metrics, history_metrics=history,
               evidence_source='conntrack_fast')
    if minimum is not None:
        row['required_upload_bytes'] = minimum
        row['upload_observations'] = upload_observations
        row['initial_upload_bytes'] = entry['initial_upload']
        row['baseline_source'] = 'flow_open' if entry['primed'] else 'poll'
    callback(row, reason)


class FastObserver:
    def __init__(self, settings, reader=None, runtime_dir=None,
                 router_macs=(), clock=time.monotonic, wall=time.time):
        self.settings, self.reader = settings, reader
        self.inline_policy = policy_id(settings)
        self.entries, self.rows, self.holds = {}, [], {}
        self.active_cohorts = set()
        self.live = {}
        self.prepared = OrderedDict()
        self.confirmed = {}
        self.resume_hints = {}
        self.witnesses = {}
        self.staggered_witnesses = {}
        self.generation = 0
        self.open_handoffs = {}
        self.handoff_queued = False
        self.openings = {}
        self.open_probes = deque()
        self.probe_costs = deque()
        self.burst_pending = False
        self.last_early_poll = -math.inf
        self.last_poll = None
        self.error = ''
        self.counters = Counter()
        self.sample_count = 0
        self.matched = self.unattributed = 0
        self.history = DistributionHistory()
        self.last_success = None
        self.read_failed = False
        self.balanced_since = -math.inf
        self.failures = Counter()
        self.last_read_ms = self.max_read_ms = 0
        self.clock, self.wall = clock, wall
        self.checkpoint_path = os.path.join(runtime_dir, 'distribution-history.json') if runtime_dir else None
        self.checkpoint_error = ''
        self.last_checkpoint = clock()
        self.restored = False
        try:
            config_stat = os.stat(CONFIG_PATH)
            config_revision = (config_stat.st_ino, config_stat.st_mtime_ns, config_stat.st_size)
        except OSError:
            config_revision = None
        # Any saved configuration change (including disable/re-enable) starts
        # fresh history. A collector restart with unchanged settings may resume.
        # R11.1 preserves the R11 history format. Live witness/lease state is
        # never restored and still requires fresh independent counter deltas.
        self.policy = hashlib.sha256(json.dumps([REVISION, 0, settings, sorted(router_macs), config_revision],
                                               sort_keys=True).encode()).hexdigest()
        try:
            with open('/proc/sys/kernel/random/boot_id', encoding='ascii') as stream:
                self.boot = stream.read(128).strip()
        except OSError:
            self.boot = ''
        if self.checkpoint_path:
            try:
                self.restored = self.history.restore(self.checkpoint_path, clock(), wall(), self.boot, self.policy)
            except FileNotFoundError:
                pass
            except (OSError, ValueError, TypeError) as exc:
                self.checkpoint_error = str(exc)[:240]

    def revoke_history(self, row):
        cohort = cohort_id(row)
        scope = row.get('scope', cohort)
        self.forget_socket(row)
        self.invalidate_witness(scope, row['peer'])
        keys = self.history.revoke_scope(scope, row['peer'])
        self.history.revoke(cohort, row['peer'])
        return keys | {(cohort, row['peer'])}

    def invalidate_witness(self, scope, peer):
        identity = peer_key(peer)
        for cohort, proof in tuple(self.confirmed.items()):
            if proof['scope'] == scope and identity in proof['receivers']:
                del self.confirmed[cohort]
        for cohort, hint in tuple(self.resume_hints.items()):
            if hint['scope'] == scope and identity in hint['receivers']:
                del self.resume_hints[cohort]

    def forget_socket(self, row):
        """A protected alias vetoes every previous hint for that UDP socket."""
        if self.resume_hints and row.get('proto') == 17:
            for cohort, hint in tuple(self.resume_hints.items()):
                if (row.get('ip'), row.get('sport')) == (hint['ip'], hint['sport']):
                    del self.resume_hints[cohort]

    def track_lease(self, row, lease):
        """Only independently earned direct-WAN actions can start a handoff."""
        if row.get('evidence_source') != 'conntrack_fast':
            return
        cohort = cohort_id(row)
        lease['scope'] = row.get('scope', cohort)
        fixed = row.get('threshold_basis') in _BALANCED_LIMITS
        if fixed or lease.get('identity_growth_gate'):
            # Keep a veto dependency. Three-member gates cannot seed/renew a
            # four-network handoff; ordinary rotation can still prove its own.
            lease['live_cohort'] = cohort
            support = row['_support'] if fixed else ()
            receivers = frozenset([peer_key(row['peer'])] + [s[0] for s in support])
            sports = frozenset([row['sport']] + [s[1] for s in support])
            revoked = False
            if row.get('threshold_basis') == RESUMED:
                hint = self.resume_hints.get(cohort)
                if hint and hint['lease'] == row.get('anchor_lease'):
                    receivers |= hint['receivers']
                else:
                    revoked = True
            lease['_handoff'] = dict(scope=lease['scope'], generation=self.generation,
                                     receivers=receivers, sports=sports, revoked=revoked,
                                     dports=frozenset([row['dport']] + [s[2] for s in support]))
            if fixed:
                return
        if row.get('detection_path') == HANDOFF_PATH:
            proof = self.confirmed.get(cohort)
            if proof and proof['lease'] == row.get('anchor_lease'):
                lease['_handoff'] = proof
                if row.get('threshold_basis') == WAITING_SOCKET:
                    lease['live_cohort'] = cohort
            return
        network = receiver_network(row['peer'])
        source = self.witnesses.get(cohort, ())
        if row.get('detection_path') == LIVE_PATH:
            source = self.live.get(cohort, {}).get('witnesses', ())
            lease['live_cohort'] = cohort
        elif row.get('threshold_basis') == STAGGERED or len(source) < MIN_OTHER_RECEIVERS + 1:
            source = self.staggered_witnesses.get(cohort, source)
        witnesses = tuple((net, addr) for net, addr in source if net != network)
        if len(witnesses) >= MIN_OTHER_RECEIVERS:
            lease['_witnessed'] = dict(cohort=cohort, scope=row.get('scope', cohort), ip=row['ip'],
                proto=row.get('proto'),
                sport=row['sport'], witnesses=witnesses, observed=row['last_observed'], generation=self.generation,
                early=row.get('detection_path') in (EARLY_PATH, LIVE_PATH),
                serving=frozenset(addr for _, addr in source),
                receivers=frozenset([peer_key(row['peer'])] + [addr for _, addr in source]))

    def confirm_upload(self, lease, now):
        proof = lease.get('_witnessed')
        if (not proof or lease.get('state') != 'installed' or lease.get('retired_reason')
                or proof['generation'] != self.generation or self.error
                or not 0 <= now - proof['observed'] <= 15):
            return
        cohort = proof['cohort']
        if cohort not in self.confirmed and len(self.confirmed) >= MAX_CONFIRMED_GROUPS:
            return
        current = self.confirmed.get(cohort)
        if current and current['observed'] > proof['observed']:
            return
        self.confirmed[cohort] = dict(proof, lease=lease['chain'], expires=proof['observed'] + HANDOFF_SECONDS,
                                      initial_receivers=proof['receivers'], renewals=0)
        # Only an independent hit backed by four networks may leave a hint.
        # It has no block authority, is never checkpointed or exported, and
        # cannot replace the normal evidence needed to share a new proof.
        self.resume_hints.pop(cohort, None)
        if (proof.get('proto') == 17 and lease.get('lan_direction') == 'original'
                and len(self.resume_hints) < MAX_CONFIRMED_GROUPS):
            networks = frozenset(receiver_network(peer) for peer in proof['receivers'])
            if len(networks) >= MIN_NETWORKS:
                self.resume_hints[cohort] = dict(
                    lease=lease['chain'], scope=proof['scope'], ip=proof['ip'], sport=proof['sport'],
                    networks=networks, receivers=proof['receivers'],
                    after=proof['observed'] + INLINE_PROOF_SECONDS,
                    expires=proof['observed'] + RESUME_WATCH_SECONDS)
        self.active_cohorts.add(cohort)
        self.counters['groups_with_upload_hit'] += 1

    def refresh_handoffs(self, history, now):
        for cohort, hint in tuple(self.resume_hints.items()):
            if now >= hint['expires'] or cohort not in history:
                del self.resume_hints[cohort]
        for cohort, proof in list(self.confirmed.items()):
            if now >= proof['expires']:
                del self.confirmed[cohort]
                continue
            if proof['expires'] - now > 20 or now - proof.get('last_review', -math.inf) < 2:
                continue
            proof['last_review'] = now
            learned = history.get(cohort, {})
            if not proof['serving'].issubset(learned.get('serving_keys', set())):
                continue
            evidence = self.history.continuation(cohort, proof['observed'], now, proof['receivers'])
            if evidence is None:
                continue
            stamp, receivers = evidence
            # Replace the evidence object. Already installed leases retain their
            # original witnesses and fixed kernel expiry.
            self.confirmed[cohort] = dict(proof, observed=stamp, expires=stamp + HANDOFF_SECONDS,
                receivers=proof['initial_receivers'] | receivers, renewals=proof['renewals'] + 1)
            self.counters['continuation_refreshes'] += 1

    def handoff_support(self, row, learned, now):
        proof = self.confirmed.get(cohort_id(row))
        if (not proof or now >= proof['expires'] or proof['ip'] != row['ip']
                or row['guards'] or row.get('closed') or self.settings['allow_domains'] and not row.get('host')):
            return 0
        if not learned.get('ready') and not (proof['early'] and learned.get('active_observations', 0) >= 3
                and proof['serving'].issubset(learned.get('serving_keys', set()))):
            return 0
        network = receiver_network(row['peer'])
        return sum(net != network and addr in learned['serving_keys'] for net, addr in proof['witnesses'])

    def checkpoint(self, now, force=False):
        if not self.checkpoint_path or not force and now - self.last_checkpoint < 30:
            return
        self.last_checkpoint = now
        if not force and not self.history.dirty and not self.checkpoint_error:
            return
        try:
            self.history.save(self.checkpoint_path, now, self.wall(), self.boot, self.policy)
            self.checkpoint_error = ''
        except (OSError, ValueError, TypeError) as exc:
            self.checkpoint_error = str(exc)[:240]

    def _invalidate_live_evidence(self):
        self.openings.clear()
        self.active_cohorts.clear()
        self.live.clear()
        self.confirmed.clear()
        self.resume_hints.clear()
        self.witnesses.clear()
        self.staggered_witnesses.clear()
        self.open_handoffs.clear()
        self.handoff_queued = False
        self.burst_pending = False
        self.generation += 1
        self.rows = []

    def reset(self, reason='source_gap'):
        self._invalidate_live_evidence()
        self.entries.clear()
        self.open_probes.clear()
        self.probe_costs.clear()
        self.last_early_poll = -math.inf
        self.history.recent.clear()
        self.sample_count = 0
        self.last_poll = None
        self.last_success = None
        self.balanced_since = -math.inf
        if reason in ('disabled', 'manual_release', 'invalid_clock'):
            self.history.clear()
        self.counters['resets'] += 1
        self.error = str(reason)[:240]

    def prime_open(self, row, now):
        """Take one exact baseline when live DPI metadata first identifies a connection."""
        if (not self.settings['enabled'] or cohort_id(row) not in self.active_cohorts
                or row['guards'] or row['closed']
                or row['id'] in self.holds or row['id'] in self.openings or self.error
                or self.last_success is None or not 0 <= now - self.last_success <= FRESH_SAMPLE_SECONDS):
            return
        while self.open_probes and self.open_probes[0] <= now - 1:
            self.open_probes.popleft()
            self.probe_costs.popleft()
        proof = self.confirmed.get(cohort_id(row))
        confirmed = bool(proof and now < proof['expires'] and row['ip'] == proof['ip'])
        limit = MAX_OPEN_PROBES + (CONFIRMED_PROBES if confirmed else 0)
        remaining = OPEN_PROBE_BUDGET - sum(self.probe_costs)
        if len(self.open_probes) >= limit or len(self.openings) >= limit or remaining < 0.001:
            self.counters['open_probe_budget'] += 1
            if confirmed:
                self.burst_pending = True
            return
        self.open_probes.append(now)
        started = self.clock()
        try:
            result = conntrack.lookup(row, timeout=min(0.01, remaining / 2))
            identity = conntrack.flow_tuple(row)
            direction = result['lan_direction']
            original = identity if direction == 'original' else conntrack.reverse(identity)
            totals = result['upload_bytes'], result['download_bytes']
            identifier = result['id']
            if (direction not in ('original', 'reply') or original != result['tuple']
                    or type(identifier) is not int or not 0 < identifier < 2**32
                    or any(type(n) is not int or not 0 <= n < 2**63 for n in totals)):
                raise ValueError('invalid opening counter')
        except (OSError, ValueError, KeyError):
            self.counters['open_probe_unavailable'] += 1
            if confirmed:
                self.burst_pending = True
            return
        finally:
            self.probe_costs.append(max(0, self.clock() - started))
        young = 0 <= self.wall() - row['birth'] / 1000 <= OPEN_AGE_SECONDS
        self.openings[row['id']] = ((identifier, original), cohort_id(row), now, totals, young)
        self.counters['open_baselines'] += 1
        if young:
            self.queue_open_handoff(row, now, identifier, totals)
            if cohort_id(row) in self.live and totals[0] and totals[1]:
                self.handoff_queued = True

    def queue_open_handoff(self, row, now, identifier, totals):
        proof = self.confirmed.get(cohort_id(row))
        if (not proof or now >= proof['expires'] or row['ip'] != proof['ip']
                or row['closed'] or row['guards'] or row['id'] in self.holds
                or self.settings['allow_domains'] and not row.get('host')):
            return
        up, down = totals
        same_socket = row['sport'] == proof['sport']
        if ((down > KIB and up < 8 * down)
                or not same_socket and (up < HANDOFF_UPLOAD or up < 8 * max(1, down))):
            return
        self.open_handoffs = {k: v for k, v in self.open_handoffs.items() if now - v[1] <= FRESH_SAMPLE_SECONDS}
        if row['id'] not in self.open_handoffs and len(self.open_handoffs) < MAX_OPEN_HANDOFFS:
            basis = SOCKET_OPEN if same_socket else ROTATED_OPEN
            self.open_handoffs[row['id']] = (row, now, identifier, totals, proof['lease'], basis)
            self.handoff_queued = True

    def early_poll_due(self, now):
        # A single snapshot covers overflow without more per-tuple lookups.
        cooldown = 0.75 if self.burst_pending else EARLY_POLL_COOLDOWN
        minimum_age = max(EARLY_POLL_SECONDS, self.last_read_ms * 0.003)
        return ((bool(self.openings) or self.burst_pending) and self.last_success is not None and not self.error
                and now - self.last_success >= minimum_age
                and now - self.last_early_poll >= cooldown and self.last_read_ms <= (150 if self.burst_pending else 100))

    def _read_counters(self, indexed):
        if self.reader is not None:
            return self.reader(), 0
        skipped = 0

        def include(identifier, original, reply):
            nonlocal skipped
            # Keep both LAN orientations and retained cursors. A new mark or
            # offload state must still revoke evidence after a metadata purge.
            if original in indexed or reply in indexed or (identifier, original) in self.entries:
                return True
            skipped += 1
            return False

        records = conntrack.counter_snapshot(include=include)
        return records, skipped

    def poll(self, metadata, now):
        if not self.settings['enabled']:
            self.reset('disabled')
            return
        if not math.isfinite(now):
            self.reset('invalid_clock')
            return
        if self.last_poll is not None and now < self.last_poll:
            self.reset('invalid_clock')
        if self.last_success is not None and now - self.last_success > MAX_POLL_GAP:
            self.reset('counter_poll_gap')
            self.counters['long_gaps'] += 1
        started = self.clock()
        try:
            if (self.reader is None and not self.entries and not self.confirmed and not self.openings
                    and all(row.get('closed') or 'suppressed' in row['guards']
                            or REVOKING_GUARDS.intersection(row['guards']) for row in metadata)):
                # No incremental counters to follow. Process late vetoes and
                # age history without opening a netlink socket.
                for row in metadata:
                    if REVOKING_GUARDS.intersection(row['guards']):
                        self.revoke_history(row)
                self.rows = []
                self.matched = self.unattributed = 0
                self.last_poll = now
                self.last_success = None
                self.history.prune(now)
                self.counters['idle_skips'] += 1
                self.checkpoint(now)
                return
            indexed = metadata_index(metadata)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            self.reset(str(exc))
            self.counters['invalid_updates'] += 1
            return
        try:
            records, skipped = self._read_counters(indexed)
        except (OSError, ValueError, AttributeError) as exc:
            # A failed dump never proposes actions. Keep the last complete
            # cursor briefly: a subsequent full cumulative snapshot can recover
            # ALL directions without losing already validated history.
            code = getattr(exc, 'code', 'read_timeout' if isinstance(exc, (TimeoutError, socket.timeout))
                           else 'unavailable' if isinstance(exc, OSError) else 'invalid_snapshot')
            self.failures[code if code in ('read_timeout', 'decode_timeout', 'unavailable', 'invalid_snapshot') else 'invalid_snapshot'] += 1
            self.counters['read_failures'] += 1
            self.read_failed = True
            self._invalidate_live_evidence()
            self.error = str(exc)[:240]
        else:
            try:
                self._update(records, metadata, now, indexed)
                self.unattributed += skipped
                self.counters['unrelated_skipped'] += skipped
            except (ValueError, KeyError, TypeError) as exc:
                self.reset(str(exc))
                self.counters['invalid_updates'] += 1
            else:
                if self.read_failed:
                    self.counters['recovered_reads'] += 1
                    self.balanced_since = now
                self.read_failed = False
                self.error = ''
                self.last_success = now
        self.last_read_ms = round(max(0, self.clock() - started) * 1000, 2)
        self.max_read_ms = max(self.max_read_ms, self.last_read_ms)
        self.last_poll = now
        self.checkpoint(now)

    def _update(self, records, metadata, now, indexed):
        revoked, protected_scopes, scopes = set(), set(), {}
        for row in metadata:
            scope = row.get('scope', cohort_id(row))
            scopes[cohort_id(row)] = scope
            if REVOKING_GUARDS.intersection(row['guards']):
                protected_scopes.add((scope, row['peer']))
                revoked.update(self.revoke_history(row))
        self.holds = {key: expiry for key, expiry in self.holds.items() if expiry > now}
        touched, matched, updates, ports = set(), 0, [], {}
        if self.last_success is None:
            self.history.recent.clear()
        historical = self.history.summaries(now)
        for record in records:
            identity = record['tuple']
            row = indexed.get(identity)
            inbound = False
            if identity not in indexed:
                row = indexed.get(record.get('reply'))
                inbound = row is not None
            key = (record['id'], identity)
            excluded = record.get('excluded')
            matched += int(row is not None)
            if excluded or (row is not None and REVOKING_GUARDS.intersection(row['guards'])):
                if excluded:
                    self.counters['kernel_exclusions'] += 1
                    if row is not None:
                        self.open_handoffs.pop(row['id'], None)
                old = self.entries.pop(key, None)
                for source in (old['row'] if old else None, row):
                    if source is not None:
                        protected_scopes.add((source.get('scope', cohort_id(source)), source['peer']))
                        revoked.update(self.revoke_history(source))
                continue
            if row is None:
                continue
            row = dict(row)
            # A lease suppresses future retries, not the bytes verified before
            # it was installed. Only a protection or identity change revokes
            # that earlier distribution evidence.
            if 'suppressed' in row['guards'] or row['id'] in self.holds:
                self.entries.pop(key, None)
                continue
            if row.get('closed') and key not in self.entries:
                continue
            # A purge may precede the last kernel sample. Keep BOTH directions
            # through the final counter, but never propose a closed connection.
            if not row.get('closed'):
                touched.add(key)
            current = (record['upload'], record['download'])
            if inbound:
                current = current[::-1]
            if any(type(value) is not int or not 0 <= value < 1 << 63 for value in current):
                raise ValueError('invalid kernel byte counter')
            entry = self.entries.get(key)
            changed_cohort = entry is not None and cohort_id(entry['row']) != cohort_id(row)
            if changed_cohort:
                self.invalidate_witness(entry['row'].get('scope', cohort_id(entry['row'])), entry['row']['peer'])
                revoked.add((cohort_id(entry['row']), entry['row']['peer']))
                self.history.revoke(cohort_id(entry['row']), entry['row']['peer'])
            if entry is None or entry['row']['birth'] != row['birth'] or entry['row']['id'] != row['id'] or changed_cohort:
                if entry is None and len(self.entries) >= MAX_TRACKED:
                    raise ValueError('fast connection capacity')
                learned = historical.get(cohort_id(row), {})
                established = learned.get('ready', False)
                returning = established and row['peer'] in learned.get('qualified', ())
                opening = self.openings.get(row['id']) if entry is None else None
                primed = (opening is not None and opening[:2] == (key, cohort_id(row))
                          and 0 < now - opening[2] <= MAX_POLL_GAP
                          and current[0] >= opening[3][0] and current[1] >= opening[3][1])
                first, initial = (opening[2], opening[3]) if primed else (now, current)
                entry = self.entries[key] = dict(
                    row=row, total=initial, samples=deque(), first=first, last=now, observed=-math.inf,
                    present=True, returning=returning, established=established, prior_receivers=0,
                    initial_upload=initial[0], primed=primed, young=primed and opening[4])
                self.counters['baselines'] += 1
                # The regular dump already verified this kernel identity. It
                # also reaches young flows missed by the limited live-open GETs.
                if self.confirmed and 0 <= self.wall() - row['birth']/1000 <= OPEN_AGE_SECONDS:
                    self.queue_open_handoff(row, now, key[0], current)
                if not primed:
                    continue
                self.counters['open_baselines_matched'] += 1
            # A group may become confirmed after a connection opened. Use
            # independent peers from the preceding dump and from this dump.
            entry['prior_receivers'] = (supporting_receivers(historical.get(cohort_id(row), {}), row['peer'])
                                        if self.last_success is not None and not self.read_failed else 0)
            previous = entry['total']
            if not entry['present']:
                # No short-wave proof across a missing kernel tuple, even
                # if a later snapshot happens to recover the previous ID.
                entry['balanced_since'] = now
            entry.update(row=row, total=current, last=now, present=True)
            if any(value < old for value, old in zip(current, previous)):
                # Counter rollback invalidates this incarnation, including
                # earlier positive evidence, rather than inventing a wrap.
                entry['samples'].clear()
                self.open_handoffs.pop(row['id'], None)
                self.invalidate_witness(row.get('scope', cohort_id(row)), row['peer'])
                revoked.add((cohort_id(row), row['peer']))
                self.history.revoke(cohort_id(row), row['peer'])
                entry['first'], entry['observed'] = now, -math.inf
                entry['returning'] = False
                entry['established'] = False
                entry['prior_receivers'] = 0
                entry['initial_upload'], entry['primed'], entry['young'] = current[0], False, False
                self.counters['counter_resets'] += 1
                continue
            up, down = (value - old for value, old in zip(current, previous))
            if up or down:
                entry['samples'].append((now, up, down))
                updates.append((cohort_id(row), row['peer'], up, down))
                if up >= MIN_LIVE_GROWTH and up >= DISTRIBUTION_RATIO * max(1, down):
                    ports[cohort_id(row), row['peer']] = (row['sport'], row['dport'])
                if up:
                    entry['observed'] = now
                self.counters['increments'] += 1
        for key, entry in list(self.entries.items()):
            identity = conntrack.flow_tuple(entry['row'])
            row = indexed.get(identity)
            if (identity in indexed and row is None
                    or row is not None and REVOKING_GUARDS.intersection(row['guards'])):
                self.forget_socket(entry['row'])
                self.history.revoke(cohort_id(entry['row']), entry['row']['peer'])
                revoked.add((cohort_id(entry['row']), entry['row']['peer']))
                del self.entries[key]
                continue
            if row is not None and ('suppressed' in row['guards'] or row['id'] in self.holds):
                del self.entries[key]
                continue
            entry['present'] = key in touched
            while entry['samples'] and entry['samples'][0][0] <= now - WINDOW:
                entry['samples'].popleft()
            if not entry['present'] and now - entry['last'] > WINDOW:
                del self.entries[key]
        self.sample_count = sum(len(entry['samples']) for entry in self.entries.values())
        if self.sample_count > MAX_SAMPLES:
            raise ValueError('fast sample capacity')
        accepted = [update for update in updates if update[:2] not in revoked
                    and (scopes.get(update[0], update[0]), update[1]) not in protected_scopes]
        self.history.record(accepted, now, scopes, ports)
        for cohort, peer, up, down in accepted:
            hint = self.resume_hints.get(cohort)
            if (hint and down >= MIN_LIVE_GROWTH and up < 8 * down
                    and peer_key(peer) in hint['receivers']):
                del self.resume_hints[cohort]
                self.counters['resume_reversals'] += 1
            proof = self.confirmed.get(cohort)
            if (proof and proof['renewals'] and down >= MIN_LIVE_GROWTH and up < 8 * down
                    and peer_key(peer) in proof['receivers']):
                proof['revoked'] = True
                del self.confirmed[cohort]
                self.counters['continuation_reversals'] += 1
        self.matched, self.unattributed = matched, len(records) - matched
        self.openings.clear()
        self.burst_pending = False
        self.counters['snapshots'] += 1
        # Candidate evaluation runs once, after pending protection updates have
        # been consumed. Sampling itself does not need to build another score.
        self.rows = []

    def settle_wave(self, rows, leases, now):
        """Close the snapshot cursor at the last *pre-install* exact GET.

        The next full dump skips a leased flow. Preserve only the suffix
        after the last matching full sample, never the sum of both ledgers.
        A whole batch contributes one timestamp, regardless of member count.
        """
        if self.error or self.read_failed:
            return
        changes, scopes, ports = [], {}, {}
        for row, lease in zip(rows, leases):
            if (lease['ct_id'] != row['ct_id'] or lease['id'] != row['id']
                    or row['id'] in self.holds or row.get('guards')):
                continue
            identity = conntrack.flow_tuple(row)
            entry = (self.entries.get((row['ct_id'], identity))
                     or self.entries.get((row['ct_id'], conntrack.reverse(identity))))
            if entry is not None:
                old = entry['row']
                if (old['id'] != row['id'] or old['birth'] != row['birth']
                        or cohort_id(old) != cohort_id(row) or not entry['present']
                        or not 0 <= now - entry['last'] <= MAX_POLL_GAP):
                    continue
                start = entry['total']
            elif self.last_success is None or row['_opened'] > self.last_success:
                start = (row['connection_upload_bytes'] - row['upload'],
                         row['connection_download_bytes'] - row['download'])
            else:
                continue
            up = lease['checked_upload'] - start[0]
            down = lease['checked_download'] - start[1]
            if min(up, down) < 0 or not (up or down):
                continue
            cohort = cohort_id(row)
            changes.append((cohort, row['peer'], up, down))
            scopes[cohort] = row['scope']
            ports[cohort, row['peer']] = (row['sport'], row['dport'])
        if changes:
            self.history.record(changes, now, scopes, ports)
            self.counters['settled_connections'] += len(changes)

    def handoff_row(self, row, key, stamp, totals, up, down, support, basis, metrics):
        proof = self.confirmed[cohort_id(row)]
        result = fast_candidate(self.settings, row, key, stamp, totals, historical=True)
        result.update(detection_path=HANDOFF_PATH, threshold_basis=basis, anchor_lease=proof['lease'],
                      handoff_until=proof['expires'], upload=up, download=down,
                      required_upload_bytes=HANDOFF_UPLOAD if basis == 'window_growth' else SOCKET_UPLOAD,
                      metrics=dict(metrics, supporting_peers=support))
        if proof['renewals']:
            result['continuation_refreshes'] = proof['renewals']
        return result

    def _live_candidates(self, at, current, indexed, earned, history):
        """Prepare exact, conditional uplink leases for independent receivers.

        Require independent live receivers. Only a proven UDP socket may use a
        small two-way handshake. A rotated port needs its own upload growth.
        """
        if not self.live and not self.confirmed:
            return
        protected = {(r['mac'], r['ip'], r['proto'], r['sport']) for r in current.values()
                     if REVOKING_GUARDS.intersection(r['guards'])}
        wall = self.wall()
        def samples():
            for token, (key, cohort, stamp, totals, young) in self.openings.items():
                row = current.get(token)
                if not young or row is None or cohort_id(row) != cohort:
                    continue
                identity = conntrack.flow_tuple(row)
                if key[1] in (identity, conntrack.reverse(identity)):
                    yield row, key[0], stamp, totals, (0, 0)
            for (identifier, _), entry in self.entries.items():
                row = entry['row']
                cohort = cohort_id(row)
                if not entry['present'] or (cohort not in self.live and cohort not in self.confirmed):
                    continue
                recent = entry['samples'][-1] if entry['samples'] else None
                if recent and recent[0] == entry['last']:
                    yield row, identifier, recent[0], entry['total'], recent[1:]
                elif (row['proto'] == 17 and (0 <= wall-row['birth']/1000 <= LIVE_FRESH
                      or cohort in self.confirmed and entry['last'] > entry['first'])
                      and entry['total'][0] < LIVE_UPLOAD and entry['total'][1] <= LIVE_REPLY_LIMIT):
                    # The first tiny exchange can precede the fourth witness.
                    # Require a new, complete sample of the same kernel ID.
                    yield row, identifier, entry['last'], entry['total'], (0, 0)

        for row, identifier, stamp, totals, delta in samples():
            cohort = cohort_id(row)
            proof = self.live.get(cohort)
            if (row['id'] in earned or row['id'] in self.holds
                    or row['guards'] or row.get('closed') or not 0 <= at-stamp <= FRESH_SAMPLE_SECONDS
                    or self.settings['allow_domains'] and not row.get('host')
                    or (row['mac'], row['ip'], row['proto'], row['sport']) in protected
                    or indexed.get(conntrack.flow_tuple(row)) is not row):
                continue
            up, down = totals
            du, dd = delta
            tiny = row['proto'] == 17 and 0 < up < LIVE_UPLOAD and 0 < down <= LIVE_REPLY_LIMIT
            if tiny and (row['id'], identifier) in self.prepared:
                continue
            # A peer can wait tens of seconds after its small handshake. Only
            # an actual upload hit on this socket can cover an older cursor.
            anchor = self.confirmed.get(cohort)
            if tiny and wall-row['birth']/1000 > OPEN_AGE_SECONDS:
                if anchor and anchor['sport'] == row['sport'] and peer_key(row['peer']) not in anchor['receivers']:
                    support = self.handoff_support(row, history.get(cohort, {}), at)
                    if support >= MIN_OTHER_RECEIVERS:
                        gate = self.handoff_row(row, identifier, stamp, totals, du, dd,
                                                support, WAITING_SOCKET, dict(serving_peers=support))
                        gate['handoff_until'] = min(anchor['expires'], stamp+LIVE_SECONDS)
                        gate['required_upload_bytes'] = LIVE_UPLOAD
                        earned.add(row['id'])
                        yield gate
                        continue
                if wall-row['birth']/1000 > LIVE_FRESH and not (du or dd):
                    continue
            if not proof or not 0 <= at-proof['observed'] <= LIVE_FRESH:
                continue
            socket_support = proof['ports'][row['sport']]
            if tiny and socket_support >= LIVE_RECEIVERS:
                basis = LIVE_SOCKET
            elif du >= HANDOFF_UPLOAD and du >= 8 * max(dd, 1) and up >= 8 * max(down, 1):
                basis = LIVE_GROWTH
            else:
                continue
            # A receiver cannot sign its own request, even through another
            # address in its network. Leave these to ordinary scored paths.
            network = receiver_network(row['peer'])
            if any(net == network for net, _ in proof['witnesses']):
                continue
            count = len(proof['witnesses'])
            candidate = fast_candidate(self.settings, row, identifier, stamp, totals, historical=False)
            candidate.update(detection_path=LIVE_PATH, threshold_basis=basis,
                             handoff_until=proof['observed'] + LIVE_SECONDS,
                             upload=du, download=dd, required_upload_bytes=LIVE_UPLOAD,
                             metrics=dict(networks=count, serving_peers=count, supporting_peers=count,
                                          socket_witnesses=socket_support, distributed_upload=proof['distributed']))
            earned.add(row['id'])
            yield candidate

    def _candidates(self, now, on_incomplete=None, *, at=None, by_tuple=None, current_rows=None):
        at = now if at is None else at
        groups, rows = {}, []
        veto = None
        history = self.history.summaries(at)
        self.live = {}
        rotations = staggered_distribution(self.history, history, now, self.live)
        self.staggered_witnesses = {k: proof[0] for k, proof in rotations.items()}
        self.refresh_handoffs(history, at)
        self.witnesses = {k: h['witnesses'] for k, h in history.items() if h['ready']}
        self.active_cohorts = self.confirmed.keys() | {k for k, h in history.items() if h['recent_receivers']}
        self.active_cohorts.update(rotations)
        self.active_cohorts.update(self.live)
        for key, entry in self.entries.items():
            if not entry['samples']:
                continue
            groups.setdefault(cohort_id(entry['row']), []).append((key, entry))
        for cohort, members in groups.items():
            peers, stamps, own = {}, set(), {}
            upload = download = 0
            for key, entry in members:
                up = sum(sample[1] for sample in entry['samples'])
                down = sum(sample[2] for sample in entry['samples'])
                peer = peers.setdefault(peer_key(entry['row']['peer']), [0, 0])
                peer[0] += up
                peer[1] += down
                own[key] = (up, down, peer)
                upload += up
                download += down
                stamps.update(sample[0] for sample in entry['samples'] if sample[1])
            serving = distributed = 0
            for up, down in peers.values():
                if serving_peer(up, down):
                    serving += 1
                    distributed += min(up, MAX_PEER_CONTRIBUTION)
            metrics = dict(peers=len(peers), serving_peers=serving, upload=upload,
                           download=download, upload_minutes=0, active_observations=len(stamps))
            # This conjunction is mandatory even if the user lowers the score
            # threshold. A single upload, fanout or handshake flood cannot pass.
            distinct = (len({receiver_network(addr) for addr, (up, down) in peers.items()
                             if serving_peer(up, down)}) if serving >= MIN_SERVING_PEERS else 0)
            # Multiple addresses within one CDN prefix must not qualify by
            # falling through from a stricter wave into the old burst path.
            burst = (serving >= MIN_SERVING_PEERS and distinct >= 2 and upload >= MIN_GROUP_UPLOAD
                     and upload >= 4 * max(download, 1) and len(stamps) >= 3)
            learned = history.get(cohort, {})
            early = None
            if (not burst and learned.get('active_observations', 0) >= 3
                    and (not learned.get('ready') or upload >= 8 * max(1, download))
                    and serving >= MIN_NETWORKS and upload >= EARLY_GROUP_UPLOAD):
                early = early_distribution(members, now)
            rotation = rotations.get(cohort)
            if early:
                self.witnesses[cohort] = early[0]
            anchored = cohort in self.confirmed
            # Old history can still be "ready" after the current witnesses
            # have gone quiet. Evaluate a new burst once per cohort, and
            # prefer any stronger independently earned path for each member.
            cold = not (burst or learned.get('ready') or early or rotation or anchored)
            hint = self.resume_hints.get(cohort)
            resume = (hint and not burst and hint['after'] <= now <= at < hint['expires']
                      and len(peers) >= 3 and upload >= _BALANCED_LIMITS[RESUMED].total)
            first = cold and serving >= 3 and upload >= MIN_GROUP_UPLOAD
            proposals = []
            if (current_rows is not None and (resume or first)
                    and learned.get('active_observations', 0) >= 3):
                if veto is None:
                    veto = SocketProtection(current_rows.values())
                if resume:
                    proposals = balanced_candidates(self.settings, members, now, by_tuple, veto,
                                                    resume=hint, since=self.balanced_since)
                if first and not proposals:
                    proposals = balanced_candidates(self.settings, members, now, by_tuple, veto,
                                                    since=self.balanced_since)
            if cold:
                if proposals:
                    rows.extend(proposals)
                    continue
                if on_incomplete is not None and upload >= MIN_GROUP_UPLOAD and len(peers) >= 3:
                    for key, entry in members:
                        up, down, _peer = own[key]
                        if entry['present'] and entry['observed'] == now and serving_peer(up, down):
                            audit_incomplete(on_incomplete, cohort, key, entry, up, down, metrics, learned,
                                             'distribution_evidence_incomplete')
                continue
            current_distribution = (not burst and serving >= MIN_SERVING_PEERS and distinct >= 2
                                    and distributed >= MIN_GROUP_UPLOAD and len(stamps) >= 3)
            if current_distribution:
                metrics['distributed_upload'] = distributed
            resumed = {r['id']: r for r in proposals}
            for key, entry in members:
                up, down, peer = own[key]
                if not entry['present'] or entry['observed'] != now or up < 4 * max(down, 1):
                    continue
                growth = [sample for sample in entry['samples'] if sample[1] > 0]
                total_up, total_down = entry['total']
                support = 0
                if (entry['prior_receivers'] >= MIN_OTHER_RECEIVERS
                        and now - entry['first'] <= WINDOW):
                    support = min(entry['prior_receivers'], supporting_receivers(learned, entry['row']['peer']))
                if burst:
                    path, minimum = 'burst', MIN_PEER_UPLOAD
                elif entry['returning'] and entry['row']['peer'] in learned.get('qualified', ()):
                    path, minimum = 'returning_peer', ROTATION_MINIMUM['returning_peer']
                elif current_distribution and entry['established'] and serving_peer(*peer):
                    # A new peer qualifies earlier only when the rotation was
                    # established before this flow and is independently active now.
                    path, minimum = 'current_distribution', ROTATION_MINIMUM['current_distribution']
                else:
                    path, minimum = 'rotating_peers', ROTATION_MINIMUM['rotating_peers']
                # Add the shortcut only while an existing path still needs
                # bytes or a second sample. Keep fully earned paths intact.
                # A live opening and the next kernel dump matched direction,
                # identity and cohort. Its lifetime total can establish size
                # only; real measured growth is still mandatory here and in GET.
                use_open_total = (support >= MIN_OTHER_RECEIVERS and entry['young']
                                  and now - entry['first'] <= OPEN_AGE_SECONDS
                                  and MIN_LIVE_GROWTH <= up < min(minimum, RECENT_PEER_UPLOAD)
                                  and total_up >= RECENT_PEER_UPLOAD and total_up >= 4 * max(1, total_down))
                if support >= MIN_OTHER_RECEIVERS and (
                        use_open_total or up < minimum and minimum > RECENT_PEER_UPLOAD
                        or len(growth) == 1 and up >= RECENT_PEER_UPLOAD):
                    path, minimum = CONTINUING_PATH, RECENT_PEER_UPLOAD
                incomplete = (not (burst or learned.get('ready')) or (up < minimum and not use_open_total)
                              or (path not in ('burst', CONTINUING_PATH) and len(growth) < 2))
                if (cohort in self.confirmed and (incomplete or path != CONTINUING_PATH and len(growth) == 1)
                        and up >= HANDOFF_UPLOAD and up >= 8 * max(down, 1)
                        and total_up >= 8 * max(total_down, 1)
                        and growth[-1][1] >= max(MIN_LIVE_GROWTH, 8 * growth[-1][2])):
                    witnesses = self.handoff_support(entry['row'], learned, at)
                    if witnesses >= MIN_OTHER_RECEIVERS:
                        row = self.handoff_row(entry['row'], key[0], now, entry['total'], up, down,
                                               witnesses, 'window_growth', metrics)
                        row.update(latest_upload_bytes=growth[-1][1], upload_observations=len(growth),
                                   observed_seconds=round(now-entry['first'], 3))
                        rows.append(row)
                        continue
                if (incomplete and (early or rotation)
                        and total_up >= 8 * max(1, total_down)
                        and growth[-1][1] >= max(MIN_LIVE_GROWTH, 8 * growth[-1][2])
                        and (not self.settings['allow_domains'] or entry['row'].get('host'))):
                    recent = [(u, d) for stamp, u, d in entry['samples'] if stamp > now - EARLY_WINDOW]
                    new_up, new_down = map(sum, zip(*recent))
                    twice = len(growth) >= 2 and now - growth[-2][0] <= MAX_POLL_GAP
                    basis, floor, evidence = 'window_growth', MIN_PEER_UPLOAD, None
                    if early and twice and new_up >= MIN_PEER_UPLOAD:
                        evidence = early
                    elif rotation and new_up >= STAGGERED_PEER_UPLOAD:
                        network = receiver_network(entry['row']['peer'])
                        others = [t for net, t in rotation[2].items() if net != network]
                        if (len(others) >= MIN_OTHER_RECEIVERS and at-max(others) <= STAGGERED_FRESH_SECONDS
                                and (twice or growth[-1][1] >= STAGGERED_PEER_UPLOAD)):
                            basis, floor, evidence = STAGGERED, STAGGERED_PEER_UPLOAD, rotation
                    if evidence and new_up >= 8 * max(new_down, 1):
                        proof_metrics = dict(metrics, networks=len(evidence[0]), distributed_upload=evidence[1],
                                             supporting_peers=len(evidence[0])-1)
                        proposal = fast_candidate(self.settings, entry['row'], key[0], now, entry['total'], historical=False)
                        proposal.update(detection_path=EARLY_PATH, threshold_basis=basis,
                                        upload=new_up, download=new_down, required_upload_bytes=floor,
                                        latest_upload_bytes=growth[-1][1], upload_observations=len(growth),
                                        metrics=proof_metrics)
                        if twice:
                            proposal['prior_upload_observed'] = growth[-2][0]
                        rows.append(proposal)
                        continue
                if incomplete:
                    if entry['row']['id'] in resumed:
                        rows.append(resumed[entry['row']['id']])
                        continue
                    if on_incomplete is not None and up >= 32 * KIB:
                        audit_incomplete(on_incomplete, cohort, key, entry, up, down,
                                         dict(metrics, supporting_peers=support), learned,
                                         'connection_evidence_incomplete', minimum, len(growth))
                    continue
                row = fast_candidate(self.settings, entry['row'], key[0], now, entry['total'], historical=not burst)
                row.update(upload=up, download=down, detection_path=path, required_upload_bytes=minimum,
                           metrics=dict(metrics, supporting_peers=support) if path == CONTINUING_PATH else metrics,
                           latest_upload_bytes=growth[-1][1], latest_download_bytes=growth[-1][2],
                           upload_observations=len(growth),
                           history_metrics={name: learned.get(name, 0) for name in (
                               'peers', 'serving_peers', 'networks', 'upload', 'download', 'serving_upload',
                               'serving_download', 'distributed_upload', 'active_observations')},
                           observed_seconds=round(now - entry['first'], 3))
                if path == CONTINUING_PATH:
                    row.update(initial_upload_bytes=entry['initial_upload'],
                               baseline_source='flow_open' if entry['primed'] else 'poll',
                               threshold_basis=OPEN_TOTAL if use_open_total else 'window_growth')
                elif path in ROTATION_MINIMUM:
                    if current_rows is not None and veto is None:
                        veto = SocketProtection(current_rows.values())
                    row['identity_gate_allowed'] = (veto is not None and not self.settings['allow_domains']
                                                    and not veto.excludes(row))
                # The two increasing counters belong to this kernel ID and
                # metadata incarnation. Gaps and regressions reset the ledger.
                if (len(growth) >= 2 and now - growth[-2][0] <= MAX_POLL_GAP
                        and (path not in ROTATION_MINIMUM
                             or all(u >= max(MIN_LIVE_GROWTH, 4 * d) for _, u, d in growth[-2:]))):
                    row['prior_upload_observed'] = growth[-2][0]
                rows.append(row)
        earned = {row['id'] for row in rows}
        for token, (opened, stamp, identifier, totals, anchor, basis) in list(self.open_handoffs.items()):
            if not 0 <= at - stamp <= FRESH_SAMPLE_SECONDS or token in self.holds:
                del self.open_handoffs[token]
                continue
            current = (by_tuple or {}).get(conntrack.flow_tuple(opened))
            if (self.confirmed.get(cohort_id(opened), {}).get('lease') != anchor
                    or not current or token in earned or current['id'] != token or current['birth'] != opened['birth']
                    or cohort_id(current) != cohort_id(opened)):
                continue
            learned = history.get(cohort_id(current), {})
            support = self.handoff_support(current, learned, at)
            if support >= MIN_OTHER_RECEIVERS:
                rows.append(self.handoff_row(current, identifier, stamp, totals, 0, 0, support, basis,
                                             dict(serving_peers=learned['serving_peers'])))
        if current_rows is not None and (self.live or self.confirmed):
            # A strong live proof can use a stricter, longer conditional rule
            # instead of the initial five-second socket probe.
            proposals = {r['id']: r for r in rows}
            earned = {token for token, r in proposals.items() if r.get('threshold_basis') != SOCKET_OPEN}
            for row in self._live_candidates(at, current_rows, by_tuple, earned, history):
                if row['id'] not in proposals or row['threshold_basis'] in (LIVE_SOCKET, WAITING_SOCKET):
                    proposals[row['id']] = row
            rows = proposals.values()
        return sorted(rows, key=lambda row: (-row['score'], -row['upload'], row['id']))

    def candidates(self, now, metadata=None, on_incomplete=None):
        if self.error or self.last_success is None or not 0 <= now - self.last_success <= FRESH_SAMPLE_SECONDS:
            return []
        by_tuple = current = None
        if metadata is not None:
            # A protection/identity update between the kernel poll and this
            # evaluation revokes both its candidate and its group contribution.
            current = {row['id']: row for row in metadata}
            by_tuple = metadata_index(metadata)
            for row in metadata:
                if REVOKING_GUARDS.intersection(row['guards']):
                    self.revoke_history(row)
            for key, entry in list(self.entries.items()):
                identity = conntrack.flow_tuple(entry['row'])
                latest = by_tuple.get(identity)
                if (identity in by_tuple and latest is None
                        or latest is not None and REVOKING_GUARDS.intersection(latest['guards'])):
                    self.revoke_history(entry['row'])
                    del self.entries[key]
                    continue
                row = current.get(entry['row']['id'])
                if row is None:
                    entry['present'] = False
                elif (conntrack.flow_tuple(row) != identity or row['birth'] != entry['row']['birth']
                      or REVOKING_GUARDS.intersection(row['guards'])):
                    self.revoke_history(entry['row'])
                    del self.entries[key]
                elif cohort_id(row) != cohort_id(entry['row']):
                    self.invalidate_witness(entry['row'].get('scope', cohort_id(entry['row'])), entry['row']['peer'])
                    self.history.revoke(cohort_id(entry['row']), entry['row']['peer'])
                    del self.entries[key]
                elif 'suppressed' in row['guards'] or row['id'] in self.holds:
                    del self.entries[key]
                else:
                    entry['row'] = row
                    if row.get('closed'):
                        entry['present'] = False
        self.rows = self._candidates(self.last_success, on_incomplete, at=now, by_tuple=by_tuple, current_rows=current)
        return self.rows

    def suppress(self, row, until):
        self.suppress_many([(row, until)])

    def suppress_many(self, pairs):
        tokens = set()
        for row, until in pairs:
            tokens.add(row['id'])
            # Discard blocked-period counters, then baseline immediately at expiry.
            # An extra full-window hold would permit another minute of real uploads
            # even though this independent ledger can prove fresh post-expiry bytes.
            self.holds[row['id']] = until
            if row.get('threshold_basis') in (LIVE_SOCKET, WAITING_SOCKET, SOCKET_OPEN):
                self.prepared[row['id'], row['ct_id']] = None
                if len(self.prepared) > MAX_TRACKED:
                    self.prepared.popitem(last=False)
            self.openings.pop(row['id'], None)
            self.open_handoffs.pop(row['id'], None)
            # Bound retry holds independently of kernel lease capacity.
            if len(self.holds) > MAX_TRACKED:
                self.holds.pop(next(iter(self.holds)))
        # Forget all affected counter baselines in a single pass, including
        # reverse-direction aliases and old kernel IDs for each token.
        for key in [key for key, entry in self.entries.items() if entry['row']['id'] in tokens]:
            del self.entries[key]
        self.rows = [entry for entry in self.rows if entry['id'] not in tokens]

    def inline_proofs(self, now):
        """Only export short, original UDP proofs backed by a kernel upload hit.

        A refreshed historical window or a derived lease cannot seed another
        group. The inline reader still requires a verified grant per member.
        """
        if (self.error or self.last_success is None or not 0 <= now-self.last_success <= FRESH_SAMPLE_SECONDS
                or self.settings.get('mode') != 'auto' or not self.settings.get('enabled')):
            return []
        rows = []
        for cohort, proof in self.confirmed.items():
            if (proof.get('proto') != 17 or proof.get('generation') != self.generation
                    or proof.get('renewals') or proof.get('revoked') or not proof.get('lease')
                    or not 0 <= now - proof['observed'] < INLINE_PROOF_SECONDS or now >= proof['expires']
                    or len({net for net, _ in proof['witnesses']}) < MIN_OTHER_RECEIVERS
                    or len({receiver_network(p) for p in proof['initial_receivers']}) < 4):
                continue
            rows.append([cohort, int(proof['observed']*1000),
                         int(min(now+4.5, proof['observed'] + INLINE_PROOF_SECONDS, proof['expires'])*1000)])
            if len(rows) >= 32:
                break
        return rows

    def status(self, now=None):
        now = (self.last_poll or 0) if now is None else now
        return dict(revision=REVISION, patch=PATCH, poll_seconds=POLL_SECONDS, window_seconds=WINDOW,
                    live_groups=len(self.live), confirmed_groups=len(self.confirmed),
                    resume_hints=len(self.resume_hints), upload_only=True,
                    min_upload_bytes=MIN_GROUP_UPLOAD, min_serving_peers=MIN_SERVING_PEERS,
                    min_peer_upload_bytes=MIN_PEER_UPLOAD, tracked=len(self.entries),
                    matched=self.matched, unattributed=self.unattributed,
                    samples=self.sample_count, candidates=len(self.rows),
                    error=self.error, counters=dict(self.counters),
                    failure_reasons=dict(self.failures), last_read_ms=self.last_read_ms,
                    max_read_ms=self.max_read_ms, history=self.history.status(now),
                    history_restored=self.restored, checkpoint_error=self.checkpoint_error,
                    evidence_source='conntrack_fast')
