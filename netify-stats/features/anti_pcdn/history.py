"""Bounded cross-port distribution evidence; never a device/IP block list."""
from collections import Counter, defaultdict, deque
from functools import lru_cache
import ipaddress
import json
import math
import os
import re
from betterdpi_files import runtime_file, write_snapshot

from .scoring import KIB, MIB

WINDOW = 1800
BUCKET = 60
MAX_PEERS = 4096
MAX_BUCKETS = 65536
MAX_COHORT_PEERS = 512
MAX_COHORT_BUCKETS = 8192
MAX_FILE_BYTES = 8 * MIB
MIN_PEER_UPLOAD = 128 * KIB
MAX_PEER_CONTRIBUTION = 512 * KIB
RECENT_BUCKET = 20
RECENT_SLOTS = 3
ROTATION_SLOTS = 6
RECENT_PEER_UPLOAD = 64 * KIB
MIN_LIVE_GROWTH = 4 * KIB
RECEIVER_FRESH_SECONDS = 15
MAX_WITNESS_NETWORKS = 8
MIN_NETWORKS = 4
MIN_DISTRIBUTED_UPLOAD = MIB
MAX_NETWORK_SHARE = 384 * KIB
DISTRIBUTION_RATIO = 8


@lru_cache(maxsize=1024)
def peer_key(peer):
    """Conservative receiver diversity, not a claim of physical host identity."""
    address = ipaddress.ip_address(peer)
    return str(ipaddress.ip_network('%s/64' % address, strict=False)) if address.version == 6 else str(address)


@lru_cache(maxsize=1024)
def receiver_network(identity):
    address = ipaddress.ip_address(identity.split('/')[0])
    return str(ipaddress.ip_network((address, 24 if address.version == 4 else 48), strict=False))


def serving_peer(upload, download):
    return upload >= MIN_PEER_UPLOAD and upload >= 4 * max(download, 1)


def distribution_sample(receivers):
    """Select one sustained receiver per network for both short-window paths."""
    networks = {}
    for addr, (up, down, ticks, _) in receivers.items():
        if up < MIN_PEER_UPLOAD or up < DISTRIBUTION_RATIO * max(1, down) or not ticks:
            continue
        network = receiver_network(addr)
        if network not in networks or up > receivers[networks[network]][0]:
            networks[network] = addr
    if len(networks) < MIN_NETWORKS:
        return None
    distributed = sum(min(receivers[addr][0], MAX_NETWORK_SHARE) for addr in networks.values())
    if distributed < MIN_DISTRIBUTED_UPLOAD:
        return None
    ticks, ports = set(), set()
    for addr in networks.values():
        ticks.update(receivers[addr][2])
        ports.update(receivers[addr][3])
    if len(ports) >= 3 and len(ticks) >= 3:
        return networks, distributed, ticks
    return None


class DistributionHistory:
    def __init__(self):
        self.peers, self.progress, self.owners = {}, {}, {}
        # Short, memory-only buckets share the admitted history identities.
        self.recent = deque(maxlen=ROTATION_SLOTS)
        self.recent_since = 0
        self.counters = Counter()
        self.error = ''
        self.last_bucket = None
        self.dirty = False

    def clear(self):
        self.dirty = True
        self.peers.clear()
        self.progress.clear()
        self.owners.clear()
        self.recent.clear()
        self.last_bucket = None

    def _recent_buckets(self, now):
        slot = math.floor(now / RECENT_BUCKET)
        while self.recent and self.recent[0][0] <= slot - ROTATION_SLOTS:
            self.recent.popleft()
        if not self.recent:
            self.recent_since = now
        if not self.recent or self.recent[-1][0] != slot:
            self.recent.append((slot, {}))
        return self.recent

    def prune(self, now):
        bucket = math.floor(now / BUCKET) * BUCKET
        if bucket == self.last_bucket:
            return
        self.last_bucket = bucket
        cutoff = bucket - WINDOW + BUCKET
        for key, samples in list(self.peers.items()):
            while samples and samples[0][0] < cutoff:
                samples.popleft()
                self.dirty = True
            if not samples:
                del self.peers[key]
        cohorts = {key[0] for key in self.peers}
        self.owners = {key: value for key, value in self.owners.items() if key in cohorts}
        self.progress = {key: deque((stamp for stamp in stamps if stamp >= cutoff), maxlen=3)
                         for key, stamps in self.progress.items() if key in cohorts}

    def record(self, updates, now, scopes=None, ports=None):
        """Commit only complete, validated snapshot increments, including downloads."""
        self.prune(now)
        bucket = math.floor(now / BUCKET) * BUCKET
        recent = self._recent_buckets(now)[-1][1]
        self.error = ''
        grouped = defaultdict(dict)
        for cohort, peer, up, down in updates:
            values = grouped[cohort].setdefault((cohort, peer), [0, 0])
            values[0] += up
            values[1] += down
        if not grouped:
            return
        self.dirty = True
        keys_by_cohort = defaultdict(set)
        for key in self.peers:
            keys_by_cohort[key[0]].add(key)
        buckets = sum(len(samples) for samples in self.peers.values())
        # Existing cohorts get their complete counter updates before new ones.
        # On exhaustion discard the affected cohort, never negative-only bytes
        # or every other client's previously verified history.
        for cohort in sorted(grouped, key=lambda value: (value not in keys_by_cohort, value)):
            changes = grouped[cohort]
            keys = keys_by_cohort.get(cohort, ())
            cohort_buckets = sum(len(self.peers[key]) for key in keys)
            extra = sum(key not in self.peers for key in changes)
            extra_buckets = sum(key not in self.peers or self.peers[key][-1][0] != bucket for key in changes)
            if (len(self.peers)+extra > MAX_PEERS or buckets+extra_buckets > MAX_BUCKETS
                    or len(keys)+extra > MAX_COHORT_PEERS or cohort_buckets+extra_buckets > MAX_COHORT_BUCKETS):
                for key in keys:
                    del self.peers[key]
                    for _, values in self.recent:
                        values.pop(key, None)
                self.progress.pop(cohort, None)
                self.owners.pop(cohort, None)
                buckets -= cohort_buckets
                self.counters['capacity_resets'] += 1
                self.error = 'distribution history cohort capacity'
                continue
            self.owners[cohort] = (scopes or {}).get(cohort, cohort)
            buckets += extra_buckets
            for key, (up, down) in changes.items():
                samples = self.peers.setdefault(key, deque())
                if not samples or samples[-1][0] != bucket:
                    samples.append([bucket, 0, 0])
                samples[-1][1] += up
                samples[-1][2] += down
                counts = recent.get(key)
                if counts is None:
                    counts = recent[key] = [0, 0, (), None]
                counts[0] += up
                counts[1] += down
                if up >= MIN_LIVE_GROWTH and up >= 4 * max(down, 1):
                    if ports and key in ports:
                        counts[3] = ports[key]
                    # Retain the first arrival across later synchronized growth,
                    # plus the last two samples for freshness and continuity.
                    ticks = counts[2]
                    if not ticks or ticks[-1] != now:
                        counts[2] = (*ticks, now) if len(ticks) < 3 else (ticks[0], ticks[-1], now)
                if up:
                    stamps = self.progress.setdefault(cohort, deque(maxlen=3))
                    if not stamps or stamps[-1] != now:
                        stamps.append(now)

    def revoke(self, cohort, peer):
        for _, values in self.recent:
            values.pop((cohort, peer), None)
        if self.peers.pop((cohort, peer), None) is not None:
            self.dirty = True
            self.progress.pop(cohort, None)
            if not any(key[0] == cohort for key in self.peers):
                self.owners.pop(cohort, None)
            self.counters['revoked_peers'] += 1

    def revoke_scope(self, scope, peer):
        """Late protection also revokes a retired flow's old classification."""
        keys = {(cohort, peer) for cohort, owner in self.owners.items() if owner == scope}
        for cohort, address in keys:
            self.revoke(cohort, address)
        return keys

    def continuation(self, cohort, after, now, excluded):
        """Find new receivers using only complete buckets begun after confirmation.

        The live history receives measured increments before suppression.
        Lease counters, opening totals and restored history cannot extend it.
        """
        receivers = {}
        for slot, values in self.recent:
            if slot * RECENT_BUCKET <= after:
                continue
            for (group, peer), (up, down, growth_times, _) in values.items():
                if group != cohort:
                    continue
                address = peer_key(peer)
                if address in excluded:
                    continue
                stats = receivers.setdefault(address, [0, 0, set()])
                stats[0] += up
                stats[1] += down
                stats[2].update(t for t in growth_times if after < t <= now)
        networks = {}
        for address, (up, down, ticks) in receivers.items():
            if up >= RECENT_PEER_UPLOAD and up >= 8 * max(1, down) and ticks:
                network = receiver_network(address)
                stamp = max(ticks)
                if network not in networks or stamp > networks[network][0]:
                    networks[network] = stamp, address
        newest = sorted(networks.values(), reverse=True)[:MAX_WITNESS_NETWORKS]
        ticks = {t for _, address in newest for t in receivers[address][2]}
        if len(newest) < 4 or len(ticks) < 3 or now - max(ticks) > RECEIVER_FRESH_SECONDS:
            return None
        return max(ticks), frozenset(address for _, address in newest)

    def summaries(self, now):
        self.prune(now)
        result, receivers = {}, {}
        buckets = self._recent_buckets(now)
        recent = [(slot, values) for slot, values in buckets if slot > buckets[-1][0] - RECENT_SLOTS]
        for (cohort, peer), samples in self.peers.items():
            up, down = sum(s[1] for s in samples), sum(s[2] for s in samples)
            if cohort not in result:
                result[cohort] = dict(peers=0, upload=0, download=0, serving_peers=0,
                                      serving_upload=0, serving_download=0, distributed_upload=0,
                                      networks=set(), qualified=set(), recent_receivers=set(),
                                      fresh_receivers=set(), recent_networks={}, serving_keys=set(), witnesses={})
            row = result[cohort]
            row['peers'] += 1
            row['upload'] += up
            row['download'] += down
            receiver = receivers.setdefault((cohort, peer_key(peer)), dict(upload=0, download=0, qualified=set(),
                                                                           recent_up=0, recent_down=0, last_growth=-math.inf))
            receiver['upload'] += up
            receiver['download'] += down
            for _, values in recent:
                counts = values.get((cohort, peer))
                if counts is not None:
                    receiver['recent_up'] += counts[0]
                    receiver['recent_down'] += counts[1]
                    if counts[2]:
                        receiver['last_growth'] = max(receiver['last_growth'], counts[2][-1])
            if serving_peer(up, down):
                receiver['qualified'].add(peer)
        for (cohort, identity), receiver in receivers.items():
            up, down = receiver['upload'], receiver['download']
            row = result[cohort]
            recent_serving = (receiver['recent_up'] >= RECENT_PEER_UPLOAD
                              and receiver['recent_up'] >= 4 * max(1, receiver['recent_down']))
            serving = serving_peer(up, down)
            if recent_serving or serving:
                network = receiver_network(identity)
            if recent_serving:
                row['recent_receivers'].add(identity)
                networks = row['recent_networks']
                networks[network] = None if network in networks else identity
                if now - receiver['last_growth'] <= RECEIVER_FRESH_SECONDS:
                    row['fresh_receivers'].add(identity)
            if serving:
                row['serving_keys'].add(identity)
                if recent_serving and now - receiver['last_growth'] <= RECENT_BUCKET * RECENT_SLOTS:
                    # One representative per network, from measured pre-lease
                    # traffic. A newly contacted address cannot witness itself.
                    witness = receiver['last_growth'], identity
                    if network not in row['witnesses'] or row['witnesses'][network] < witness:
                        row['witnesses'][network] = witness
                row['networks'].add(network)
                row['serving_peers'] += 1
                row['serving_upload'] += up
                row['serving_download'] += down
                row['distributed_upload'] += min(up, MAX_PEER_CONTRIBUTION)
                # A qualified IPv6 prefix does not make a previously unseen
                # address eligible for the returning-peer byte discount.
                row['qualified'].update(receiver['qualified'])
        for cohort, row in result.items():
            row['witnesses'] = tuple((network, witness[1]) for network, witness in
                sorted(row['witnesses'].items(), key=lambda item: item[1], reverse=True)[:MAX_WITNESS_NETWORKS])
            row['networks'] = len(row['networks'])
            networks = row['recent_networks']
            row['sole_network_receivers'] = (set(networks.values()) - {None} if len(networks) == 3 else set())
            row['recent_networks'] = len(networks)
            stamps = self.progress.get(cohort, ())
            row['active_observations'] = len(stamps)
            row['ready'] = (row['serving_peers'] >= 4 and row['networks'] >= 3
                            and row['distributed_upload'] >= 2 * MIB
                            and row['active_observations'] >= 3)
            if (not row['ready'] or row['recent_networks'] < 3 or not row['fresh_receivers']
                    or stamps[0] < max(self.recent_since, recent[0][0] * RECENT_BUCKET)):
                row['recent_receivers'].clear()
        return result

    def status(self, now):
        rows = self.summaries(now)
        return dict(window_seconds=WINDOW, peers=len(self.peers), cohorts=len(rows),
                    qualified_cohorts=sum(row['ready'] for row in rows.values()),
                    min_serving_peers=4, min_networks=3, min_distributed_upload_bytes=2 * MIB,
                    max_peer_contribution_bytes=MAX_PEER_CONTRIBUTION,
                    max_cohort_peers=MAX_COHORT_PEERS, max_cohort_buckets=MAX_COHORT_BUCKETS,
                    counters=dict(self.counters), error=self.error)

    def save(self, path, now, wall, boot, policy):
        self.prune(now)
        cohorts = {cohort for cohort, _peer in self.peers}
        payload = json.dumps(dict(schema=2, boot=boot, policy=policy, offset=wall-now,
                                  peers=[[cohort, peer, list(samples)] for (cohort, peer), samples in self.peers.items()],
                                  owners={key: value for key, value in self.owners.items() if key in cohorts},
                                  progress={key: list(stamps) for key, stamps in self.progress.items()}),
                             separators=(',', ':'), allow_nan=False).encode()
        if len(payload) > MAX_FILE_BYTES:
            raise ValueError('distribution checkpoint size limit')
        write_snapshot(path, payload)
        self.dirty = False

    def restore(self, path, now, wall, boot, policy):
        with os.fdopen(runtime_file(path), 'rb') as stream:
            payload = stream.read(MAX_FILE_BYTES + 1)
        if len(payload) > MAX_FILE_BYTES:
            raise ValueError('distribution checkpoint size limit')
        value = json.loads(payload)
        if (not isinstance(value, dict) or value.get('schema') != 2 or not boot
                or value.get('boot') != boot or value.get('policy') != policy):
            return False
        offset = value.get('offset')
        if type(offset) not in (float, int) or not math.isfinite(offset) or abs(offset - (wall-now)) > 5:
            return False
        rows, progress = value.get('peers'), value.get('progress')
        if not isinstance(rows, list) or len(rows) > MAX_PEERS or not isinstance(progress, dict) or len(progress) > MAX_PEERS:
            raise ValueError('invalid distribution checkpoint')
        peers, ticks, count = {}, {}, 0
        cohort_peers, cohort_buckets = Counter(), Counter()
        for item in rows:
            if not isinstance(item, list) or len(item) != 3:
                raise ValueError('invalid distribution peer')
            cohort, peer, samples = item
            address = ipaddress.ip_address(peer)
            if (not isinstance(cohort, str) or not re.fullmatch('[a-f0-9]{24}', cohort)
                    or not address.is_global or address.is_multicast or not isinstance(samples, list)
                    or not 1 <= len(samples) <= WINDOW // BUCKET + 1 or (cohort, peer) in peers):
                raise ValueError('invalid distribution identity')
            prior = -math.inf
            for sample in samples:
                if (not isinstance(sample, list) or len(sample) != 3
                        or any(type(v) is not int or not 0 <= v < 1 << 63 for v in sample)
                        or sample[0] <= prior or sample[0] > now or sample[0] % BUCKET):
                    raise ValueError('invalid distribution sample')
                prior = sample[0]
            count += len(samples)
            cohort_peers[cohort] += 1
            cohort_buckets[cohort] += len(samples)
            if (count > MAX_BUCKETS or cohort_peers[cohort] > MAX_COHORT_PEERS
                    or cohort_buckets[cohort] > MAX_COHORT_BUCKETS):
                raise ValueError('distribution checkpoint bucket limit')
            peers[(cohort, peer)] = deque(samples)
        for key, stamps in progress.items():
            if (not re.fullmatch('[a-f0-9]{24}', key) or not isinstance(stamps, list) or len(stamps) > 3
                    or any(type(v) not in (int, float) or not math.isfinite(v) or not 0 <= v <= now for v in stamps)
                    or stamps != sorted(set(stamps))):
                raise ValueError('invalid distribution progress')
            ticks[key] = deque(stamps, maxlen=3)
        owners = value.get('owners')
        if (not isinstance(owners, dict) or set(owners) != {cohort for cohort, _peer in peers}
                or any(not isinstance(owner, str) or not re.fullmatch('[a-f0-9]{24}', owner) for owner in owners.values())):
            raise ValueError('invalid distribution owners')
        self.peers, self.progress, self.owners = peers, ticks, owners
        self.dirty = False
        self.recent.clear()
        self.last_bucket = None
        self.prune(now)
        return True
