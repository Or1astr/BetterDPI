"""Bounded optional worker: live observations -> scores -> short kernel leases.

This module has no database or traffic-writer dependency. Only the collector's
raw socket stream may submit traffic; requested metadata recovery supplies only
identity and a cumulative baseline, never traffic samples.
"""
from collections import Counter, OrderedDict, deque
import json
import os
import queue
import re
import threading
import time
from betterdpi_files import runtime_directory, runtime_file, write_snapshot

from .engine import Engine, domain_allowed, remote_endpoint, row_identity, transport_guard
from .audit import AutoJournal
from .scoring import REVOKING_GUARDS
from .firewall import Firewall, MAX_DEVICE_LEASES, MAX_WAVE_LEASES, uses_conditional_budget
from .observation import ObservationJournal
from .fast import (EARLY_PATH, FRESH_SAMPLE_SECONDS, FastObserver, HANDOFF_PATH,
                   LIVE_PATH, LIVE_SOCKET, WAITING_SOCKET, POLL_SECONDS, SocketProtection, extended_gate)
from .history import peer_key
from . import conntrack, wave

QUEUE_LIMIT = 2048
QUEUE_DRAIN_LIMIT = 128
QUEUE_DRAIN_SECONDS = 0.02
EVALUATE_SECONDS = 1
STATUS_SECONDS = 3
MAX_LEASES = 128
MAX_ACTIONS = 4
MAX_CONDITIONAL_ACTIONS = 6
CONDITIONAL_PATHS = (EARLY_PATH, HANDOFF_PATH, LIVE_PATH)
MAX_LIVE_PER_DEVICE = 12
MAX_WAN_ENDPOINTS = 1024
WAN_ENDPOINT_AGE = 120
FLOW_FIELDS = ('digest', 'first_seen_at', 'last_seen_at', 'local_mac', 'other_mac',
               'local_ip', 'other_ip', 'local_port', 'other_port', 'ip_protocol',
               'other_type', 'local_type', 'detected_application_name',
               'detected_protocol_name', 'host_server_name', 'dns_host_name',
               'local_bytes', 'other_bytes', 'total_bytes', 'local_packets', 'other_packets',
               'proxy', 'shared_transport', 'attribution')


def project(message, interface):
    """Keep only bounded scalar fields; do not retain arbitrary Netify payloads."""
    if message.get('type') not in ('flow', 'flow_stats', 'flow_purge'):
        return None
    if message.get('internal') is not True or message.get('interface') != interface:
        return None
    source = message.get('flow')
    if not isinstance(source, dict):
        raise ValueError('invalid_flow')
    flow = {}
    for key in FLOW_FIELDS:
        value = source.get(key)
        if value is None:
            continue
        if type(value) not in (str, int, float, bool) or isinstance(value, str) and len(value) > 512:
            raise ValueError('oversized_or_invalid_flow')
        if isinstance(value, int) and value.bit_length() > 64:
            raise ValueError('oversized_counter')
        flow[key] = value
    return {'type': message['type'], 'internal': True, 'interface': interface, 'flow': flow}


def wan_veto(message, endpoints, settings, now, generation=0, limit=MAX_WAN_ENDPOINTS):
    """Producer-side cache for late classifications. Only vetoes cross into the queue."""
    kind, raw = message.get('type'), message.get('flow')
    if kind not in ('flow', 'flow_stats', 'flow_purge') or not isinstance(raw, dict):
        return None
    interface, digest = message.get('interface'), raw.get('digest')
    if (not isinstance(interface, str) or not 0 < len(interface) <= 64
            or not isinstance(digest, str) or not 0 < len(digest) <= 128):
        return None
    key = interface, digest
    birth = raw.get('first_seen_at')
    endpoint = remote_endpoint(raw)
    explicit = endpoint is not None
    cached = endpoints.get(key)
    if cached:
        prior_generation, at, previous_birth, prior = cached
        if prior_generation != generation or not 0 <= now - at <= WAN_ENDPOINT_AGE:
            endpoints.pop(key)
        elif birth is not None and previous_birth is not None and birth != previous_birth:
            if type(birth) is not int or birth < previous_birth:
                return None
            endpoints.pop(key)
        elif (raw.get('other_type', 'remote') == 'remote'
              and raw.get('ip_protocol', prior[0]) == prior[0]
              and raw.get('other_ip', prior[1]) == prior[1]
              and raw.get('other_port', prior[2]) == prior[2]):
            # Late labels can repeat only part of a tuple. Every supplied
            # field must agree. A partial update cannot extend cache lifetime.
            endpoint = prior
            if birth is None:
                birth = previous_birth
    if kind == 'flow_purge':
        endpoints.pop(key, None)
    elif explicit:
        endpoints[key] = (generation, now, birth if type(birth) is int else None, endpoint)
        endpoints.move_to_end(key)
        if len(endpoints) > limit:
            endpoints.popitem(last=False)
    if endpoint is None:
        return None
    guard = 'allowlisted' if domain_allowed(raw, settings) else transport_guard(raw)
    return (endpoint, guard) if guard else None


class Worker(threading.Thread):
    def __init__(self, settings, router_macs=(), runtime_dir='/tmp/betterdpi-anti-pcdn',
                 engine=None, firewall=None, clock=time.monotonic, wall=time.time):
        super().__init__(name='betterdpi-anti-pcdn', daemon=True)
        self.settings = settings
        self.clock, self.wall = clock, wall
        self.audit = AutoJournal(runtime_dir) if settings['mode'] == 'auto' else None
        self.engine = engine if engine is not None else Engine(settings, now=clock(), router_macs=router_macs)
        self.firewall = firewall if firewall is not None else Firewall(
            audit=self.kernel_event if self.audit is not None else None, wall=wall)
        self.runtime_dir = runtime_dir
        self.queue = queue.Queue(QUEUE_LIMIT)
        self.wan_endpoints = OrderedDict()
        self.stopping = threading.Event()
        self.connected = False
        self.generation = (0, 'startup')
        self.applied_generation = -1
        self.counters = Counter()
        self.events = deque(maxlen=50)
        self.rows = []
        self.error = ''
        self.last_evaluation = clock()
        self.last_status = 0
        self.published_anchors = {}
        self.inline_review_at = 0
        self.last_drop_sample = float('-inf')
        self.rescore_at = None
        self.retries = {}
        self.cleanup_ready = False
        self.last_cleanup_attempt = float('-inf')
        self.recovery_keys = ()
        self.recovery_revision = 0
        self.recovery_error = ''
        self.observations = ObservationJournal(runtime_dir) if settings['mode'] == 'observe' else None
        self.fast = (FastObserver(settings, runtime_dir=runtime_dir, router_macs=router_macs, clock=clock, wall=wall)
                     if hasattr(self.engine, 'fast_metadata') else None)
        self.last_fast = float('-inf')
        self.sample_waiting = False
        self.waves = wave.WavePlanner(settings, clock) if self.fast and hasattr(self.firewall, 'install_wave') else None
        self.wave_tokens = 2.0
        self.wave_refill = clock()
        self.last_wave = None
        self.execution_readiness = {}
        self.action_times = deque()
        self.last_live_arm = float('-inf')

    def kernel_event(self, kind, wall, lease, **fields):
        recorded = self.audit.record(kind, wall, lease, **fields)
        # Unlike an install attempt, a read-back lease and its first nonzero
        # per-direction counter are distinct, once-per-lease observations.
        if kind == 'lease_installed':
            self.counters['verified_leases'] += 1
        elif kind == 'first_drop' and recorded and fields.get('direction') in ('upload', 'download'):
            self.counters[fields['direction'] + '_hit_leases'] += 1
        if (recorded and kind == 'first_drop' and fields.get('direction') == 'upload'
                and self.fast is not None and self.execution_readiness.get('scope') == 'direct_wan'
                and getattr(self.firewall, 'handoff_supported', None) is not False):
            self.fast.confirm_upload(lease, self.clock())
            if self.waves:
                self.waves.confirm(lease, self.clock())
        return recorded

    def request_stop(self):
        self.stopping.set()

    def gap(self, reason):
        self.generation = (self.generation[0] + 1, reason)

    def reset_evidence(self, now, reason):
        self.rescore_at = None
        if self.waves:
            self.waves.reset()
        self.engine.gap(now, reason)
        if self.fast is not None:
            self.fast.reset(reason)
        self.rows = []

    def clear_leases(self, failure_kind, reason='worker_cleanup'):
        """Every cleanup path must confirm both the operation and empty state."""
        self.cleanup_ready = False
        self.last_cleanup_attempt = self.clock()
        try:
            if self.firewall.clear(reason) is False or self.firewall.leases:
                raise RuntimeError(self.firewall.error or 'Feature cleanup could not be confirmed.')
            self.cleanup_ready = True
        except Exception as exc:
            self.event(failure_kind, error=str(exc)[:240])
        return self.cleanup_ready

    def action_interrupted(self, generation):
        if self.stopping.is_set():
            return 'worker_stopping'
        if not self.connected:
            return 'collector_disconnected'
        current, reason = self.generation
        return reason if current != generation else ''

    def wan_guard(self, message):
        veto = wan_veto(message, self.wan_endpoints, self.settings, self.clock(), self.generation[0])
        return {'type': 'peer_guard', 'veto': veto} if veto else None

    def submit(self, message):
        if self.stopping.is_set():
            return
        try:
            if message.get('internal') is False:
                event = self.wan_guard(message)
            else:
                event = project(message, self.settings['interface'])
        except ValueError:
            self.counters['invalid_events'] += 1
            self.gap('invalid_event')
            return
        if event is None:
            return
        try:
            self.queue.put_nowait((self.generation[0], event, self.clock(), self.wall()))
        except queue.Full:
            self.counters['queue_dropped'] += 1
            self.gap('queue_overflow')

    def _sync_gap(self, now):
        generation, reason = self.generation
        if generation != self.applied_generation:
            self.reset_evidence(now, reason)
            if self.firewall.leases:
                self.clear_leases('gap_cleanup_failed', reason)
            self.applied_generation = generation

    def consume(self, item):
        generation, message, arrived, wall = item
        now = self.clock()
        self._sync_gap(now)
        if generation != self.applied_generation:
            self.counters['discarded_queue'] += 1
            return
        if not 0 <= now - arrived <= 5:
            self.counters['stale_queue'] += 1
            self.gap('stale_queue')
            self._sync_gap(now)
            return
        if message['type'] == 'peer_guard':
            endpoint, guard = message['veto']
            updates = self.engine.protect_endpoint(endpoint, guard, now)
            for lease in self.firewall.leases.values():
                if (lease.get('proto'), lease.get('peer'), lease.get('dport')) == endpoint:
                    updates.append(dict(lease, guards=[guard]))
            if updates:
                self.counters['wan_protection_updates'] += 1
                self.revoke_protected(now, updates)
            return
        # Processing and scoring share one monotonic clock. Keep source wall
        # time age accurate even if this item briefly waited in the queue.
        opened = self.engine.observe(message, now, wall + now - arrived)
        self.counters['observed_events'] += 1
        if (self.firewall.leases or self.fast and (self.fast.confirmed or self.fast.resume_hints)
                or self.waves and self.waves.groups) and hasattr(self.engine, 'protection_update'):
            key = opened.key if opened is not None else (message['interface'], message['flow'].get('digest'))
            update = self.engine.protection_update(key)
            if update is not None:
                self.revoke_protected(now, [update])
        if opened is not None and self.fast is not None and self.connected:
            row = self.engine.fast_flow(opened, now)
            if self.waves:
                self.waves.opened(row, now)
            if self.fast.active_cohorts:
                self.fast.prime_open(row, now)

    def drain_observations(self):
        """Apply pending updates in order before judging evidence or a new lease."""
        deadline = self.clock() + QUEUE_DRAIN_SECONDS
        for _ in range(QUEUE_DRAIN_LIMIT):
            if self.stopping.is_set() or self.clock() >= deadline:
                break
            try:
                item = self.queue.get_nowait()
            except queue.Empty:
                return True
            self.consume(item)
        return self.queue.empty()

    def revoke_protected(self, now, metadata):
        """Protection overrides an existing lease, not just a new proposal."""
        protected = [row for row in metadata if REVOKING_GUARDS.intersection(row.get('guards', ()))]
        if self.waves and self.waves.groups:
            for row in protected:
                self.waves.veto(row)
        signed = {l['id']:l for l in self.firewall.leases.values() if l.get('wave')}
        if signed:
            veto = {wave.socket_key(r) for r in protected}
            current = {r.get('id'):r for r in metadata}
            witnesses = {(r.get('scope'), peer_key(r['peer'])) for r in protected if r.get('peer')}
            for token, lease in signed.items():
                row = current.get(token)
                if (wave.socket_key(lease) in veto
                        or row and row.get('cohort') and row['cohort'] != lease['wave']
                        or any((lease['scope'], peer) in witnesses for peer in lease['wave_peers'])):
                    protected.append(dict(lease, guards=['identity_changed']))
        live = {lease['id']: lease for lease in self.firewall.leases.values() if lease.get('live_cohort')}
        if live:
            # A socket that is later identified as media or exempt can no
            # longer lend its evidence to a speculative peer on that socket.
            blocked = {wave.socket_key(row) for row in protected}
            # Also cover an alias that shares an address and source port,
            # including a supporting socket outside the target's tuple.
            aliases = (SocketProtection(metadata) if any(
                l.get('_handoff', {}).get('sports') for l in live.values()) else None)
            for row in metadata:
                lease = live.get(row.get('id'))
                if lease and row.get('cohort') and lease['live_cohort'] != row['cohort']:
                    protected.append(dict(lease, guards=['identity_changed']))
            for lease in live.values():
                proof = lease.get('_witnessed') or lease.get('_handoff')
                if (wave.socket_key(lease) in blocked or not proof or not self.fast
                        or proof['generation'] != self.fast.generation
                        or aliases and lease.get('_handoff', {}).get('sports') and aliases.excludes(lease)):
                    protected.append(dict(lease, guards=['identity_changed']))
        for lease in self.firewall.leases.values():
            if lease.get('_handoff', {}).get('revoked'):
                protected.append(dict(lease, guards=['identity_changed']))
        if not protected:
            return True
        witnesses = {(r['scope'], peer_key(r['peer'])): r for r in protected if r.get('scope') and r.get('peer')}
        if self.fast is not None:
            for row in protected:
                self.fast.forget_socket(row)
            for scope, address in witnesses:
                self.fast.invalidate_witness(scope, address.split('/')[0])
        tokens = {row['id']: row for row in protected}
        tuples = {row_identity(row): row for row in protected}
        for token, lease in list(self.firewall.leases.items()):
            row = tokens.get(token) or tuples.get(row_identity(lease))
            for field in ('_witnessed', '_handoff'):
                proof = lease.get(field)
                if proof:
                    changed = next((witnesses[proof['scope'], p] for p in proof['receivers']
                                    if (proof['scope'], p) in witnesses), None)
                    if changed:
                        if field == '_handoff' or proof.get('early'):
                            row = row or changed
                        else:
                            lease.pop(field)
            if row is None:
                continue
            guards = sorted(REVOKING_GUARDS.intersection(row['guards']))
            try:
                released = self.firewall.release(token, now, 'protection_updated', guards=guards)
                if released is False or token in self.firewall.leases:
                    raise RuntimeError(self.firewall.error or 'protected lease release failed')
                self.counters['protected_leases_released'] += 1
                self.event('protection_released', id=token)
            except Exception as exc:
                # An opt-out must never wait for a normal retry/TTL. If precise
                # removal fails, try removing only this feature's owned table.
                self.event('protection_release_failed', id=token, error=str(exc)[:240])
                if self.audit is not None:
                    self.audit.record('release_failed', self.wall(), lease, reason='protection_updated',
                                      guards=guards, detail=str(exc)[:200])
                self.clear_leases('protection_cleanup_failed', 'protection_cleanup')
                return False
        return True

    def seed_metadata(self, message):
        """Accept a requested export baseline without treating it as traffic."""
        if self.stopping.is_set():
            return False
        try:
            event = project(dict(message, type='flow'), self.settings['interface'])
            if event is None or (event['interface'], event['flow'].get('digest')) not in self.recovery_keys:
                return False
            event['type'] = 'flow_seed'
            self.queue.put_nowait((self.generation[0], event, self.clock(), self.wall()))
            return True
        except ValueError:
            self.counters['recovery_rejected'] += 1
            self.recovery_error = 'Recovered metadata has invalid or oversized fields.'
            return True
        except queue.Full:
            # No live increment has been lost: retry metadata next maintenance.
            self.counters['recovery_deferred'] += 1
            return False

    def event(self, kind, **fields):
        self.events.append(dict(timestamp=self.wall(), kind=kind, **fields))

    def release_requests(self, now):
        path = os.path.join(self.runtime_dir, 'release.json')
        try:
            with os.fdopen(runtime_file(path), 'rb') as handle:
                raw = handle.read(1025)
        except FileNotFoundError:
            return
        except OSError as exc:
            self.event('release_failed', error=str(exc)[:256])
            return
        request = {}
        try:
            if len(raw) > 1024:
                raise ValueError('release_request_too_large')
            request = json.loads(raw)
            if not isinstance(request, dict):
                request = {}
                raise ValueError('invalid_release_request')
            token, request_id, stamp = request.get('id'), request.get('request_id'), request.get('timestamp')
            if not isinstance(token, str) or not re.fullmatch(r'(?:[a-f0-9]{24}|[a-f0-9]{32})', token):
                raise ValueError('invalid_lease_id')
            if not isinstance(request_id, str) or not re.fullmatch(r'[a-f0-9]{32}', request_id):
                raise ValueError('invalid_request_id')
            if type(stamp) not in (int, float) or not 0 <= self.wall() - stamp <= 30:
                raise ValueError('expired_release_request')
            if token not in self.firewall.leases:
                raise ValueError('lease_no_longer_present')
            result = self.firewall.release(token, now)
            if token in self.firewall.leases or result is False:
                raise RuntimeError(self.firewall.error or 'release_failed')
            # Manual release gives every group a fresh observation window.
            self.reset_evidence(now, 'manual_release')
            self.event('released', id=token, request_id=request_id)
        except Exception as exc:
            self.event('release_failed', request_id=str(request.get('request_id', ''))[:64], error=str(exc)[:256])
            if self.audit is not None and isinstance(request.get('id'), str):
                lease = self.firewall.leases.get(request['id'])
                if lease is not None:
                    self.audit.record('release_failed', self.wall(), lease, reason='manual_release', detail=str(exc)[:200])
        finally:
            os.unlink(path)

    def review_waves(self, now):
        """Sample only groups with concurrent openings. Never replay a plan."""
        if not self.waves or not self.waves.ready(now) or not self.connected:
            return
        if not self.drain_observations():
            self.waves.next = self.clock() + wave.MIN_INTERVAL
            return
        now = self.clock()
        generation = self.applied_generation
        if self.action_interrupted(generation):
            self.waves.reset()
            return
        metadata = self.engine.fast_metadata(now, sockets=self.waves.sockets(now))
        if not self.revoke_protected(now, metadata):
            self.waves.reset()
            return
        proposals = self.waves.sample(metadata, now, conntrack.lookup)
        if not proposals:
            return
        if self.settings['mode'] == 'observe':
            if self.observations is not None:
                coverage = self.engine.coverage(now)
                coverage['execution_readiness'] = dict(self.execution_readiness)
                self.observations.record(proposals, self.settings, now, self.wall(), coverage)
            return
        if (self.settings['mode'] != 'auto' or self.execution_readiness.get('scope') != 'direct_wan'
                or not self.cleanup_ready or not self.execution_readiness.get('supported')):
            return
        # At most two immediately, then four transactions/second. The
        # device/global limits are still applied per connection.
        self.wave_tokens = min(2.0, self.wave_tokens + 4*max(0, now - self.wave_refill))
        self.wave_refill = now
        if self.wave_tokens < 1:
            self.counters['wave_budget'] += 1
            return
        eligible = [row for row in proposals if row['decision'] == 'block' and not row['guards']
                    and row['id'] not in self.firewall.leases]
        if not eligible:
            return
        # One cohort per transaction. A saturated device cannot consume
        # another group's turn simply by appearing first in each snapshot.
        batches = {}
        for row in eligible:
            batches.setdefault(wave.scope(row), []).append(row)
        if self.last_wave in batches:
            batches[self.last_wave] = batches.pop(self.last_wave)
        leases = self.firewall.leases
        devices = Counter(l['mac'] for l in leases.values())
        active = Counter(l['mac'] for l in leases.values() if 'wave' in l)
        for cohort, rows in batches.items():
            slots = min(wave.BATCH, MAX_LEASES - len(leases),
                        MAX_DEVICE_LEASES - devices[cohort[1]], MAX_WAVE_LEASES - active[cohort[1]])
            if slots > 0:
                break
        else:
            self.counters['wave_capacity'] += 1
            return
        rows.sort(key=lambda r: -r['latest_upload_bytes'])
        rows = rows[:slots]

        def current():
            return self.cleanup_ready and not self.action_interrupted(generation) and self.queue.empty()

        if not current():
            self.counters['wave_queue_deferred'] += 1
            return
        wall = self.wall()
        self.last_wave = cohort
        self.wave_tokens -= 1
        committed = self.firewall.install_wave(rows, self.settings['ban_seconds'], self.clock(), current)
        if not committed:
            self.counters['wave_deferred'] += 1
            outcome = self.firewall.install_outcome or 'wave_recheck'
            failed = getattr(self.firewall, 'failed_member', None)
            if failed and outcome in ('direct_wan_unverified', 'connection_ended', 'connection_replaced', 'candidate_stale'):
                self.counters[outcome] += 1
            for row in rows:
                if failed and row['id'] != failed:
                    self.audit_decision(row, wall, 'deferred', 'batch_member_unverified')
                else:
                    self.audit_decision(row, wall, 'deferred', outcome, kernel_outcome=outcome,
                                        detail=self.firewall.error if failed else '')
            if any(row['id'] in leases for row in rows):
                self.clear_leases('wave_rollback_failed', 'unverified_wave')
            return
        self.counters['wave_transactions'] += 1
        gaps = self.engine.counters.get('gaps', 0)
        reviewed = self.drain_observations()
        if reviewed and current():
            reviewed = self.revoke_protected(self.clock(), self.engine.fast_metadata(self.clock()))
        changed = (not reviewed or not current() or self.engine.counters.get('gaps', 0) != gaps
                   or any(l['id'] not in leases for l in committed))
        if changed:
            self.counters['wave_interruptions'] += 1
            for lease in committed:
                try:
                    if lease['id'] in leases and not self.firewall.release(lease['id'], self.clock(), 'wave_interrupted'):
                        raise RuntimeError('release not verified')
                except (OSError, ValueError, RuntimeError):
                    self.clear_leases('wave_cleanup_failed', 'wave_interrupted')
                    break
        else:
            self.fast.settle_wave(rows, committed, now)
        for row, lease in zip(rows, committed):
            self.audit_attempt(row, wall, lease, 'wave_interrupted' if changed else '')
            if not changed:
                self.counters['leases_installed'] += 1
                self.counters['wave_leases'] += 1
                self.event('lease_installed', id=lease['id'], score=row['score'], mac=row['mac'])
                self.waves.committed(row)
        if not changed:
            self.suppress_installed((row, lease['expires']) for row, lease in zip(rows, committed))

    def suppress_installed(self, pairs):
        # One batch sees one lease set after all interrupts and withdrawals.
        active = [(row, until) for row, until in pairs if row['id'] in self.firewall.leases]
        for row, until in active:
            self.engine.suppress(row, until)
        if active and self.fast is not None:
            self.fast.suppress_many(active)

    def evaluate(self, now, *, fast_only=False):
        self.rescore_at = None
        self._sync_gap(now)
        generation = self.applied_generation
        self.firewall.expire(now, cleanup=False)
        if not self.connected or self.stopping.is_set():
            self.rows = []
            return
        # An opening or retry only needs a fresh fast-path review. Never skip
        # the protection lookup or execute a row retained across queue drains.
        rows = [] if fast_only else self.engine.candidates(now)
        metadata = self.engine.fast_metadata(now) if hasattr(self.engine, 'fast_metadata') else []
        if not self.revoke_protected(now, metadata):
            self.rows = []
            return
        wall = self.wall()
        if self.fast is not None:
            # Prefer the independent fast evidence for a tuple, never add the
            # two byte ledgers or issue duplicate proposals for one connection.
            combined = {row['id']: row for row in rows}
            report = None
            if self.audit is not None and self.settings['mode'] == 'auto':
                def report(row, reason):
                    self.audit_decision(row, wall, 'deferred', reason)
            for row in self.fast.candidates(now, metadata, on_incomplete=report):
                combined[row['id']] = row
            rows = sorted(combined.values(), key=lambda row: (
                not (row['threshold_met'] and not row['guards']), -row['score'], -row['upload'], row['id']))
        self.rows = rows[:50]
        if self.settings['mode'] == 'observe':
            if self.observations is not None:
                coverage = self.engine.coverage(now) if hasattr(self.engine, 'coverage') else {}
                coverage['execution_readiness'] = dict(self.execution_readiness)
                self.observations.record(rows, self.settings, now, self.wall(), coverage)
            return
        if self.settings['mode'] != 'auto':
            return
        eligible = [row for row in rows if row.get('decision') == 'block'
                    and not row.get('guards') and row['id'] not in self.firewall.leases]
        if not self.cleanup_ready or self.execution_readiness.get('supported') is False:
            if not self.cleanup_ready:
                self.audit_deferred(eligible, wall, 'cleanup_pending')
            else:
                self.audit_deferred(eligible, wall, 'platform_unsupported',
                                    detail=self.execution_readiness.get('reason', ''))
            self.audit_watch(rows, wall)
            return
        self.counters['eligible_candidates'] += len(eligible)
        if not eligible:
            self.retries.clear()
            self.audit_watch(rows, wall)
            return
        while self.action_times and self.action_times[0][0] <= now - EVALUATE_SECONDS:
            self.action_times.popleft()
        suppressed = []
        current_ids = {row['id'] for row in eligible}
        self.retries = {key: value for key, value in self.retries.items() if key in current_ids}
        # A pending exact identity probe gets its second fresh observation on
        # the next tick. Other failures back off so later peers are not starved.
        eligible.sort(key=lambda row: (
            row.get('threshold_basis') in (LIVE_SOCKET, WAITING_SOCKET),
            row.get('detection_path') not in CONDITIONAL_PATHS,
            not self.retries.get(row['id'], (0, False))[1],
            -row['score'], -row.get('latest_upload_bytes', 0), -row.get('upload', 0)))
        per_device = Counter(lease.get('mac') for lease in self.firewall.leases.values())
        handoffs = Counter(lease.get('mac') for lease in self.firewall.leases.values()
                           if uses_conditional_budget(lease))
        live_count = Counter(lease.get('mac') for lease in self.firewall.leases.values() if lease.get('live_cohort'))
        for index, row in enumerate(eligible):
            if row.get('threshold_basis') == WAITING_SOCKET and (
                    row.get('upload', 0) < 4096 or row['upload'] < 8*max(1, row.get('download', 0))):
                self.counters['idle_watch_only'] += 1
                continue
            interrupted = self.action_interrupted(generation)
            if interrupted or not self.queue.empty():
                self.counters['actions_interrupted'] += 1
                if not interrupted:
                    self.request_rescore(now, row)
                self.audit_deferred(eligible[index:], wall, interrupted or 'pending_observations')
                break
            conditional = row.get('detection_path') in CONDITIONAL_PATHS
            if len(self.action_times) >= (MAX_CONDITIONAL_ACTIONS if conditional else MAX_ACTIONS):
                self.counters['action_budget_deferred'] += 1
                attempted = {token for _, token in self.action_times}
                self.audit_deferred((item for item in eligible[index:] if item['id'] not in attempted), wall, 'action_budget')
                break
            if len(self.firewall.leases) >= MAX_LEASES:
                self.counters['global_lease_limit'] += 1
                self.audit_deferred(eligible[index:], wall, 'global_lease_limit')
                break
            if per_device[row['mac']] >= MAX_DEVICE_LEASES:
                self.counters['action_limit'] += 1
                self.audit_decision(row, wall, 'deferred', 'device_lease_limit')
                continue
            if conditional and handoffs[row['mac']] >= MAX_DEVICE_LEASES // 2:
                self.audit_decision(row, wall, 'deferred', 'handoff_capacity')
                continue
            action_now = self.clock()
            if self.retries.get(row['id'], (0, False))[0] > action_now:
                continue
            if extended_gate(row):
                if live_count[row['mac']] >= MAX_LIVE_PER_DEVICE or action_now - self.last_live_arm < 1:
                    self.counters['live_arm_budget'] += 1
                    continue
                self.last_live_arm = action_now
            self.action_times.append((action_now, row['id']))
            self.counters['action_attempts'] += 1
            lease = self.firewall.install(row, self.settings['ban_seconds'], action_now)
            if (lease and self.fast is not None and self.execution_readiness.get('scope') == 'direct_wan'
                    and getattr(self.firewall, 'handoff_supported', None) is not False):
                self.fast.track_lease(row, lease)
            elif self.fast is not None and getattr(self.firewall, 'handoff_supported', None) is False:
                self.fast.confirmed.clear()
                self.fast.resume_hints.clear()
            interrupted = self.action_interrupted(generation)
            pending = not self.queue.empty()
            if not interrupted and pending:
                gaps = self.engine.counters.get('gaps', 0)
                reviewed = self.drain_observations()
                interrupted = self.action_interrupted(generation)
                if not interrupted and not reviewed:
                    interrupted = 'observation_backlog'
                if not interrupted and (not self.cleanup_ready or lease and row['id'] not in self.firewall.leases):
                    interrupted = 'protection_review'
                if not interrupted and self.engine.counters.get('gaps', 0) != gaps:
                    interrupted = 'observation_gap'
            if interrupted:
                if lease:
                    self.counters['interrupted_installs'] += 1
                active = self.firewall.leases.get(row['id'])
                if active is not None:
                    try:
                        released = self.firewall.release(row['id'], self.clock(), interrupted)
                        if released is False or row['id'] in self.firewall.leases:
                            raise RuntimeError(self.firewall.error or 'Interrupted lease could not be released.')
                    except Exception as exc:
                        self.event('interrupted_release_failed', id=row['id'], error=str(exc)[:240])
                        if self.audit is not None:
                            self.audit.record('release_failed', self.wall(), active, reason=interrupted,
                                              detail=str(exc)[:200])
                        self.clear_leases('interrupted_cleanup_failed', 'interrupted_cleanup')
                self.audit_attempt(row, wall, lease, interrupted)
                self.audit_deferred(eligible[index+1:], wall, interrupted)
                if interrupted == 'observation_backlog':
                    self.request_rescore(now, row)
                break
            self.audit_attempt(row, wall, lease)
            if lease:
                per_device[row['mac']] += 1
                if uses_conditional_budget(lease):
                    handoffs[row['mac']] += 1
                if lease.get('live_cohort'):
                    live_count[row['mac']] += 1
                self.counters['leases_installed'] += 1
                if pending:
                    self.counters['leases_kept_after_queue_drain'] += 1
                if row.get('evidence_source') == 'conntrack_fast':
                    self.counters['fast_leases_installed'] += 1
                self.event('lease_installed', id=lease['id'], score=row['score'], mac=row['mac'])
                suppressed.append((row, lease['expires']))
                self.retries.pop(row['id'], None)
            else:
                self.counters['actions_deferred'] += 1
                uncertain = self.firewall.leases.get(row['id'])
                if uncertain:
                    # A timed-out write may have reached the kernel even when
                    # readback and rollback failed. Its retries are not evidence.
                    suppressed.append((row, uncertain['expires']))
                    self.event('verification_failed', id=row['id'], error=self.firewall.error)
                waiting = bool(getattr(self.firewall, 'pending_identity', False))
                outcome = getattr(self.firewall, 'install_outcome', None)
                if outcome in ('connection_ended', 'connection_replaced', 'candidate_stale'):
                    self.counters[outcome] += 1
                else:
                    # pending_identity controls short retries for several
                    # safety checks. Only one of them is waiting for an ID.
                    if waiting:
                        self.counters['identity_wait' if outcome in (None, 'identity_wait')
                                      else 'evidence_deferred'] += 1
                    else:
                        self.counters['action_errors'] += 1
                    if outcome == 'direct_wan_unverified':
                        self.counters['direct_wan_unverified'] += 1
                    row['execution_error'] = self.firewall.error
                self.retries[row['id']] = (action_now + (EVALUATE_SECONDS if waiting else 60), waiting)
            if pending:
                # New evidence may change the remaining candidates or group score.
                # Keep the reviewed lease and score again before another install.
                if index + 1 < len(eligible):
                    self.request_rescore(now, eligible[index+1])
                self.audit_deferred(eligible[index+1:], wall, 'observations_updated')
                break
        # Plans in this one bounded batch share the same pre-action evidence.
        # Subsequent retries cannot prolong a lease or raise the group score.
        self.suppress_installed(suppressed)
        self.audit_watch(rows, wall)

    def request_rescore(self, now, row):
        # Rebuild from the latest metadata after the queue drains. Never
        # execute a plan retained across an intervening protection update.
        if (self.fast and row.get('evidence_source') == 'conntrack_fast'
                and self.fast.last_success is not None
                and 0 <= now - self.fast.last_success < FRESH_SAMPLE_SECONDS):
            self.rescore_at = self.clock() + 0.1
            self.counters['queue_rescores'] += 1

    def sample_pending_anchors(self, now):
        if (self.fast is None or self.audit is None or now - self.last_drop_sample < 0.75
                or not self.firewall.leases or not hasattr(self.firewall, 'sample_drops')):
            return
        self.last_drop_sample = now
        for lease in self.firewall.leases.values():
            proof = lease.get('_witnessed')
            # A derived or expired confirmation cannot be sent to the packet
            # path. Let a new independent lease prove a real hit promptly.
            if (proof and proof['cohort'] not in self.published_anchors
                    and 0 <= now - proof['observed'] < 5 and 'upload' not in lease.get('drop_first', ())):
                self.firewall.sample_drops()
                break

    def audit_decision(self, row, wall, kind, reason, **fields):
        if self.audit is not None:
            self.audit.decision(row, wall, kind, reason, threshold=self.settings['threshold'], **fields)

    def audit_deferred(self, rows, wall, reason, **fields):
        for row in rows:
            self.audit_decision(row, wall, 'deferred', reason, **fields)

    def audit_attempt(self, row, wall, lease, interrupted=''):
        if self.audit is None:
            return
        kernel_outcome = getattr(self.firewall, 'install_outcome', None)
        checked_upload = (lease or {}).get('checked_upload', getattr(self.firewall, 'checked_upload', None))
        finished = round(self.wall(), 3)
        if lease:
            reason = 'armed_for_upload_growth' if lease.get('packet_growth') else 'rule_verified'
            self.audit_decision(row, wall, 'decision', interrupted or reason,
                                lease=lease.get('chain'), connection_upload_bytes_at_check=checked_upload,
                                action_result='withdrawal_required' if interrupted else 'installed',
                                action_finished_at=finished)
        else:
            reason = kernel_outcome or ('identity_wait' if getattr(self.firewall, 'pending_identity', False) else 'install_failed')
            self.audit_decision(row, wall, 'deferred', interrupted or reason, kernel_outcome=reason,
                                detail=self.firewall.error,
                                connection_upload_bytes_at_check=checked_upload, action_finished_at=finished,
                                lease=getattr(self.firewall, 'attempt_chain', None))

    def audit_watch(self, rows, wall):
        if self.audit is None:
            return
        for row in rows:
            guards = row.get('guards', ())
            if REVOKING_GUARDS.intersection(guards) or 'suppressed' in guards or 'not_uploading' in guards:
                continue
            threshold_met = row.get('threshold_met')
            if ((threshold_met and guards) or
                    (threshold_met is False and row.get('upload', 0) >= 128 * 1024
                     and row.get('metrics', {}).get('peers', 0) >= 8)):
                reason = 'evidence_incomplete' if guards else 'below_score'
                self.audit_decision(row, wall, 'deferred', reason, guards=guards)

    def check_platform(self, now):
        if hasattr(self.firewall, 'inspect'):
            self.execution_readiness = self.firewall.inspect(now)
            if self.execution_readiness.get('supported') is False and self.firewall.leases:
                self.clear_leases('capability_cleanup_failed', 'platform_unsupported')

    def inline_rows(self, now, stopped=False):
        """Only an independent upload hit with up-to-date protection can be shared."""
        if (not self.fast or not self.audit or stopped or self.stopping.is_set()
                or not self.connected or not self.cleanup_ready or self.error
                or not self.execution_readiness.get('supported')
                or self.execution_readiness.get('scope') != 'direct_wan'
                or self.applied_generation != self.generation[0]):
            return [], 'not_ready'
        if not self.queue.empty():
            return [], 'pending_observations'
        if self.fast.last_success is None or not 0 <= now-self.fast.last_success <= FRESH_SAMPLE_SECONDS:
            return [], 'stale_sample'
        rows = self.fast.inline_proofs(now)
        return rows, 'proof_changed' if rows else 'no_current_proof'

    def refresh_inline(self, now):
        # A drop sample may arrive immediately after the three-second status
        # tick. Share a changed anchor once, not on every packet or every
        # calculation of a moving deadline. Never postpone the normal tick.
        if (not self.fast or not self.audit or not (self.published_anchors or self.fast.confirmed)
                or now < self.inline_review_at or not self.queue.empty()):
            return
        self.inline_review_at = now + 0.4
        rows, _ = self.inline_rows(now)
        if {key: stamp for key, stamp, _ in rows} != self.published_anchors:
            self.counters['inline_change_reviews'] += 1
            self.publish(now)

    def record_support(self, rows, reason):
        """Record changes, not each valid heartbeat. Sharing is not a hit."""
        shared = {key: stamp for key, stamp, _ in rows}
        if self.audit is not None and self.published_anchors != shared:
            wall = self.wall()
            for key in self.published_anchors.keys() - shared.keys():
                self.audit.record('support_withdrawn', wall, {'group': key}, reason=reason)
                self.counters['inline_withdrawals'] += 1
            for key, stamp, expiry in rows:
                if self.published_anchors.get(key) != stamp:
                    self.audit.record('support_published', wall, {'group': key},
                                      observed_ms=stamp, expires_ms=expiry)
                    self.counters['inline_publications'] += 1
        self.published_anchors = shared

    def publish(self, now, stopped=False):
        leases = []
        for lease in self.firewall.leases.values():
            leases.append({key: lease[key] for key in ('id', 'mac', 'ip', 'peer', 'sport', 'dport',
                                                      'proto', 'protocol', 'score', 'state') if key in lease})
            remaining = max(0, lease['expires'] - now)
            leases[-1].update(remaining=round(remaining, 1), expires_at=self.wall() + remaining)
            leases[-1].update(conditional=bool(lease.get('packet_growth')),
                              upload_hit='upload' in lease.get('drop_first', ()))
        # Supporting tuples and counters are installation inputs. The UI
        # only needs their aggregate metrics, never a second copy of peers.
        candidates = [{k: v for k, v in row.items() if not k.startswith('_')}
                      if '_support' in row else row for row in self.rows[:50]]
        state = dict(timestamp=self.wall(), enabled=not stopped,
                     mode=self.settings['mode'], connected=self.connected and not stopped,
                     interface=self.settings['interface'], candidates=candidates, leases=leases,
                     counters=dict(self.counters), engine_counters=dict(self.engine.counters),
                     error=self.error, executor_error=self.firewall.error,
                     execution_readiness=dict(self.execution_readiness),
                     metadata_error=self.recovery_error,
                     events=list(self.events), queue_depth=self.queue.qsize())
        if hasattr(self.firewall, 'drop_status'):
            state['drop_counters'] = self.firewall.drop_status()
        if self.observations is not None:
            state['observations'] = self.observations.status()
        if self.audit is not None:
            self.audit.flush()
            state['auto_audit'] = self.audit.status()
        if self.fast is not None:
            state['fast_path'] = self.fast.status(now)
            if self.waves:
                state['fast_path']['wave'] = dict(groups=len(self.waves.groups), **self.waves.counters)
        if hasattr(self.engine, 'coverage'):
            state['coverage'] = self.engine.coverage(now)
            state['devices'] = self.engine.device_rows if self.connected and not stopped else []
            self.recovery_keys = tuple(self.engine.missing)
            self.recovery_revision = self.engine.counters['gaps']
        rows, reason = self.inline_rows(now, stopped)
        if rows:
            state['inline_support'] = dict(policy=self.fast.inline_policy, rows=rows)
        payload = json.dumps(state, separators=(',', ':'), allow_nan=False).encode('utf-8')
        if len(payload) > 256 * 1024:
            state.pop('inline_support', None)
            rows, reason = [], 'status_size_limit'
            state.update(candidates=[], events=[], error='status_size_limit')
            if 'observations' in state:
                state['observations']['recent'] = []
            payload = json.dumps(state, separators=(',', ':'), allow_nan=False).encode('utf-8')
        write_snapshot(os.path.join(self.runtime_dir, 'status.json'), payload)
        self.record_support(rows, reason)
        if stopped and self.audit is not None:
            self.audit.flush()

    def fresh_review_due(self, now):
        """Use a delayed complete snapshot once, only after protection events drain."""
        return (self.sample_waiting and self.fast is not None and self.connected
                and not self.fast.error and self.fast.last_success == self.last_fast
                and 0 <= now - self.last_fast < FRESH_SAMPLE_SECONDS)

    def run(self):
        try:
            runtime_directory(self.runtime_dir, prepare=True)
            if self.audit is not None:
                self.audit.record('session_started', self.wall(), {}, threshold=self.settings['threshold'],
                                  duration_seconds=self.settings['ban_seconds'])
            # Clean only the feature-owned table after restart, before scoring.
            self.clear_leases('startup_cleanup_failed')
            while not self.stopping.is_set():
                try:
                    delay = 0.2
                    if self.waves and self.connected:
                        delay = max(0.001, min(delay, self.waves.next - self.clock()))
                    self.consume(self.queue.get(timeout=delay))
                except queue.Empty:
                    pass
                now = self.clock()
                self._sync_gap(now)
                self.review_waves(now)
                if now - self.last_status >= STATUS_SECONDS:
                    if not self.cleanup_ready and now - self.last_cleanup_attempt >= 30:
                        self.clear_leases('startup_cleanup_failed')
                        self.reset_evidence(self.clock(), 'startup_cleanup')
                    self.release_requests(now)
                    self.firewall.expire(now, cleanup=False)
                    self.check_platform(now)
                    if hasattr(self.firewall, 'sample_drops'):
                        self.firewall.sample_drops()
                        self.last_drop_sample = now
                    self.firewall.expire(now)
                    # Apply late vetoes before sharing. An undrained queue
                    # must still withhold the proof, even on a busy uplink.
                    if self.fast and self.fast.confirmed and not self.queue.empty():
                        self.drain_observations()
                    self.publish(self.clock())
                    self.last_status = now
                now = self.clock()
                self.sample_pending_anchors(now)
                regular = now - self.last_evaluation >= EVALUATE_SECONDS
                early = not regular and self.fast is not None and self.connected and self.fast.early_poll_due(now)
                urgent = self.fast is not None and self.connected and self.fast.handoff_queued
                if regular or early or urgent or self.sample_waiting or self.rescore_at is not None and now >= self.rescore_at:
                    if not self.drain_observations():
                        self.counters['evaluation_queue_deferred'] += 1
                        continue
                    now = self.clock()
                    review = self.fresh_review_due(now)
                    self.sample_waiting = False
                    if review:
                        self.counters['delayed_snapshot_reviews'] += 1
                    elif self.fast is not None and self.connected and (early or now - self.last_fast >= POLL_SECONDS):
                        if early:
                            self.fast.last_early_poll = now
                            self.fast.counters['early_polls'] += 1
                        self.fast.poll(self.engine.fast_metadata(now), now)
                        self.last_fast = now
                        # A kernel read can overlap incoming protection updates.
                        if not self.drain_observations():
                            self.counters['evaluation_queue_deferred'] += 1
                            self.sample_waiting = self.fast.last_success == now
                            continue
                    if self.fast is not None:
                        self.fast.handoff_queued = False
                    evaluated = self.clock()
                    if regular:
                        self.last_evaluation = evaluated
                        self.evaluate(evaluated)
                    else:
                        self.evaluate(evaluated, fast_only=True)
                self.refresh_inline(self.clock())
        except Exception as exc:
            self.error = str(exc)[:512]
        finally:
            self.stopping.set()
            self.rows = []
            if self.fast is not None:
                self.fast.checkpoint(self.clock(), force=True)
            if not self.clear_leases('shutdown_cleanup_failed', 'worker_stopping'):
                self.error = self.error or self.firewall.error or 'Feature cleanup could not be confirmed.'
            try:
                self.publish(self.clock(), stopped=True)
            except Exception:
                pass
