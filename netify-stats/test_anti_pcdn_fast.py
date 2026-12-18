"""Synthetic early-detection, counter provenance and protection regressions."""
import copy
import os
import socket
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'features'))
from anti_pcdn import conntrack as ct, fast
from anti_pcdn.config import validate
from anti_pcdn.fast import FastObserver
from anti_pcdn.runtime import Worker
from anti_pcdn.scoring import KIB, MIB
from test_anti_pcdn_engine import BASE, Stream
import test_anti_pcdn_firewall as firewall_tests
from test_anti_pcdn_firewall import conntrack_payload, ROW
from test_anti_pcdn_runtime import FakeFirewall


class Scenario:
    def __init__(self, count=8, **settings):
        self.stream = Stream(**settings)
        for i in range(count):
            # Exercise the burst path alone, without qualifying for the
            # independent three-network rotation test.
            self.stream.metadata(i, other_ip='11.0.%d.%d' % (i % 2, i % 250+1))
        self.settings = self.stream.engine.settings
        self.metadata = self.stream.engine.fast_metadata(0)
        self.records = [dict(id=i + 1, tuple=ct.flow_tuple(row), upload=0, download=0)
                        for i, row in enumerate(self.metadata)]
        self.observer = FastObserver(self.settings, reader=lambda: copy.deepcopy(self.records))

    def poll(self, now, up=0, down=0):
        for record in self.records:
            record['upload'] += up
            record['download'] += down
        self.observer.poll(self.metadata, now)
        return self.observer.candidates(now)

    def burst(self, up=96 * 1024, down=1024):
        self.poll(0)
        for now in (1, 2, 3):
            rows = self.poll(now, up, down)
        return rows

    @classmethod
    def continuing_wave(cls):
        scenario = cls()
        for i, row in enumerate(scenario.metadata):
            row.update(peer='11.%d.0.1' % (i+1), sport=22000+i, dport=32000+i)
            scenario.records[i]['tuple'] = ct.flow_tuple(row)
        for row in scenario.burst():
            scenario.observer.suppress(row, 100)
        newcomer = dict(scenario.metadata[0], id='new-flow', peer='11.20.0.1',
                        sport=24000, dport=34000, birth=scenario.metadata[0]['birth']+1)
        scenario.metadata.append(newcomer)
        scenario.records.append(dict(id=100, tuple=ct.flow_tuple(newcomer), upload=0, download=0))
        scenario.poll(4)
        return scenario


class FastTests(unittest.TestCase):
    def early_wave(self, **settings):
        s = Scenario(4, **settings)
        for n, row in enumerate(s.metadata):
            row.update(peer='11.%d.0.1' % (n+1), dport=44000+n)
            s.records[n]['tuple'] = ct.flow_tuple(row)
        return s

    def test_early_distribution_requires_three_growing_snapshots_and_arms_only_after_a_hit(self):
        s = self.early_wave()
        s.poll(0)
        self.assertFalse(s.poll(1, 160*KIB, KIB))
        self.assertFalse(s.poll(2, 96*KIB, KIB))
        rows = s.poll(3, 32*KIB, KIB)
        self.assertEqual(len(rows), 4)
        first = rows[0]
        self.assertEqual((first['detection_path'], first['metrics']['distributed_upload']),
                         (fast.EARLY_PATH, 1152*KIB))
        self.assertEqual(first['metrics']['networks'], 4)
        lease = dict(id=first['id'], chain='early', state='installed')
        s.observer.track_lease(first, lease)
        for row in rows:
            s.observer.suppress(row, 17)
        self.assertFalse(s.observer.confirmed)
        s.observer.confirm_upload(lease, 3.4)
        newcomer = dict(first, id='new', sport=41001, dport=51001, peer='12.3.0.1')
        s.metadata.append(newcomer)
        s.records.append(dict(id=90, tuple=ct.flow_tuple(newcomer), upload=0, download=0))
        s.poll(4)
        s.records[-1]['upload'] = 8*KIB
        handoff, = s.poll(5)
        self.assertEqual((handoff['detection_path'], handoff['anchor_lease']), (fast.HANDOFF_PATH, 'early'))
        s.metadata[1]['guards'] = ['allowlisted']
        self.assertFalse(s.observer.candidates(5.1, s.metadata))
        self.assertFalse(s.observer.confirmed)

    def test_early_distribution_rejects_concentrated_single_port_and_mixed_direction_traffic(self):
        for case in ('one_network', 'single_port', 'one_upload', 'guarded', 'weak_ratio', 'stale', 'download'):
            with self.subTest(case=case):
                s = self.early_wave(threshold=1)
                for n, row in enumerate(s.metadata):
                    if case == 'one_network':
                        row.update(peer='11.2.1.%d' % (n+1))
                    if case == 'single_port':
                        row.update(dport=45000)
                    if case == 'guarded' and n == 0:
                        row['guards'] = ['protected_transport']
                    s.records[n]['tuple'] = ct.flow_tuple(row)
                s.poll(0)
                for stamp in range(1, 16):
                    if case == 'stale' and 3 <= stamp < 15:
                        self.assertFalse(s.poll(stamp))
                        continue
                    if case == 'one_upload':
                        s.records[0]['upload'] += 2*MIB
                    if case == 'download':
                        s.records[2]['download'] += MIB
                    rows = s.poll(stamp, 8*KIB if case == 'one_upload' else 96*KIB,
                                  16*KIB if case == 'weak_ratio' else KIB)
                    self.assertFalse(rows)
                    if case != 'stale' and stamp == 3:
                        break

    def test_early_path_honours_configured_threshold_and_observation_only(self):
        for settings in ({'mode': 'observe'}, {'threshold': 81}):
            s = self.early_wave(**settings)
            rows = s.burst()
            self.assertEqual(len(rows), 4)
            self.assertTrue(all(r['decision'] == 'observe' for r in rows))

    def test_passing_two_mib_does_not_disable_conditional_opening(self):
        for up in (128, 144):
            s = Scenario(5)
            for n, row in enumerate(s.metadata):
                row.update(peer='11.%d.0.1' % (n+1), dport=44000+n)
                s.records[n]['tuple'] = ct.flow_tuple(row)
            rows = s.burst(up=up*KIB)
            self.assertEqual(len(rows), 5)
            self.assertTrue(all(r['detection_path'] == fast.EARLY_PATH for r in rows))

    def staggered_wave(self, case='normal'):
        s = Scenario(5)
        for n, row in enumerate(s.metadata):
            row.update(peer='11.%d.0.1' % (n+1), dport=42000+n)
            if case == 'same_network':
                row.update(peer='11.8.0.%d' % (n+1))
            if case == 'same_ports':
                row.update(dport=42000)
            s.records[n]['tuple'] = ct.flow_tuple(row)
        s.poll(0)
        for stamp in range(1, 78):
            if stamp in (1, 21, 49, 72):
                index = (1, 21, 49, 72).index(stamp)
                s.records[index]['upload'] += 272*KIB
                s.records[index]['download'] += KIB
            if stamp == 75:
                if case == 'opt_out':
                    s.metadata[0]['guards'] = ['allowlisted']
                if case == 'gap':
                    s.observer.reset()
                if case == 'reverse':
                    s.records[1]['download'] += 2*MIB
            if stamp == 77:
                s.records[4]['upload'] += 64*KIB
                if case == 'call':
                    s.metadata[4]['guards'] = ['protected_transport']
                if case == 'bidirectional':
                    s.records[4]['download'] += 32*KIB
            rows = s.poll(stamp)
        return s, rows

    def test_staggered_receivers_keep_their_independent_network_evidence(self):
        scenario, rows = self.staggered_wave()
        row, = rows
        self.assertEqual((row['detection_path'], row['threshold_basis']), (fast.EARLY_PATH, fast.STAGGERED))
        self.assertEqual(row['upload'], 64*KIB)
        self.assertEqual(row['metrics']['distributed_upload'], 1088*KIB)
        self.assertNotIn('prior_upload_observed', row)
        lease = dict(chain='test-anchor', state='installed')
        scenario.observer.track_lease(row, lease)
        scenario.observer.confirm_upload(lease, 77.1)
        self.assertTrue(scenario.observer.confirmed)
        self.assertGreaterEqual(scenario.observer.handoff_support(
            scenario.metadata[0], scenario.observer.history.summaries(77)[row['cohort']], 77.2), 3)

    def test_staggered_shortcut_fails_open_on_negative_or_ambiguous_evidence(self):
        for case in ('same_network', 'same_ports', 'opt_out', 'gap', 'reverse', 'call', 'bidirectional'):
            with self.subTest(case=case):
                s, rows = self.staggered_wave(case)
                self.assertFalse(rows)
        s, _ = self.staggered_wave()
        for stamp in range(78, 112):
            s.poll(stamp)
        s.records[-1]['upload'] += 96*KIB
        self.assertFalse(s.poll(112))

    def test_parallel_early_evidence_does_not_hide_an_independent_staggered_connection(self):
        for rate in (85, 86):
            with self.subTest(rate=rate):
                s = Scenario(8)
                for n, row in enumerate(s.metadata):
                    row.update(peer='11.%d.0.1' % (n+1), dport=42000+n)
                    s.records[n]['tuple'] = ct.flow_tuple(row)
                s.poll(0)
                for stamp in range(1, 73):
                    if stamp in (1, 15, 53):
                        s.records[(1, 15, 53).index(stamp)]['upload'] += 260*KIB
                    if stamp >= 70:
                        for item in s.records[3:7]:
                            item['upload'] += rate*KIB
                    if stamp == 72:
                        s.records[-1]['upload'] += 64*KIB
                    rows = s.poll(stamp)
                target, = [r for r in rows if r['id'] == s.metadata[-1]['id']]
                self.assertEqual(target['threshold_basis'], fast.STAGGERED)
                lease = {}
                s.observer.track_lease(target, lease)
                self.assertEqual(len(lease['_witnessed']['witnesses']), 7)

    def test_synchronized_updates_preserve_staggered_arrivals_in_a_single_bucket(self):
        s = Scenario(5)
        for n, row in enumerate(s.metadata):
            row.update(peer='11.%d.0.1' % (n+1), dport=43000+n)
            s.records[n]['tuple'] = ct.flow_tuple(row)
        s.poll(0)
        for stamp in range(1, 20):
            if stamp in (1, 5, 9, 13):
                s.records[(stamp-1)//4]['upload'] += 256*KIB
            if stamp in (14, 15, 16):
                for item in s.records[:4]:
                    item['upload'] += 4*KIB
            if stamp == 19:
                s.records[-1]['upload'] += 64*KIB
            rows = s.poll(stamp)
        self.assertEqual([r['threshold_basis'] for r in rows], [fast.STAGGERED])

    def test_confirmed_group_has_bounded_reserved_lookups_and_a_coalesced_dump(self):
        s, anchor, _ = self.hit_wave()
        obs = s.observer
        obs.wall = lambda: BASE + 24.1
        obs.clock = lambda: 24.1
        def lookup(row, timeout):
            return dict(id=850, tuple=ct.flow_tuple(row), lan_direction='original',
                        upload_bytes=8192, download_bytes=0)
        with patch.object(ct, 'lookup', side_effect=lookup) as probe:
            obs.active_cohorts.add('other')
            for n in range(10):
                obs.prime_open(dict(anchor, cohort='other', id='other%d' % n), 24.1)
            self.assertEqual(probe.call_count, fast.MAX_OPEN_PROBES)
            for n in range(100):
                obs.prime_open(dict(anchor, id='new%d' % n, birth=(BASE+24)*1000), 24.1)
            self.assertEqual(probe.call_count, fast.MAX_OPEN_PROBES + fast.CONFIRMED_PROBES)
        obs.last_read_ms = 120
        self.assertFalse(obs.early_poll_due(24.15))
        self.assertTrue(obs.early_poll_due(24.5))
        obs.last_early_poll = 24.5
        s.poll(24.5)
        self.assertFalse(obs.burst_pending or obs.early_poll_due(24.7))

    def test_failed_open_lookup_in_confirmed_group_still_requests_a_snapshot(self):
        s, anchor, _ = self.hit_wave()
        with patch.object(ct, 'lookup', side_effect=ct.IdentityError('unavailable')):
            s.observer.prime_open(dict(anchor, id='next'), 24.1)
        self.assertFalse(s.observer.openings)
        self.assertTrue(s.observer.early_poll_due(24.5))

    def test_handoff_continuity_requires_new_unblocked_receivers_and_expires_when_idle(self):
        for case in ('growing', 'one_tick', 'one_net', 'original', 'veto', 'reverse', 'late_download', 'no_delta'):
            with self.subTest(case=case):
                s, anchor, _ = self.hit_wave()
                obs = s.observer
                cohort = anchor['cohort']
                initial = obs.confirmed[cohort]
                for n in range(4):
                    peer = '12.%d.2.1' % (n+1)
                    if case == 'one_net':
                        peer = '12.1.2.%d' % (n+1)
                    if case == 'original':
                        peer = s.metadata[n]['peer']
                    row = dict(anchor, peer=peer, id='support-%d' % n, dport=31000+n)
                    s.metadata.append(row)
                    s.records.append(dict(id=100+n, tuple=ct.flow_tuple(row), upload=0, download=0))
                for stamp in range(25, 66):
                    for n, item in enumerate(s.records[-4:]):
                        if case != 'no_delta' and stamp == (40 if case == 'one_tick' else 38+n):
                            item['upload'] += 80*KIB
                            if case == 'reverse':
                                item['download'] += 32*KIB
                    if stamp == 46 and case == 'veto':
                        s.metadata[-1]['guards'] = ['protected_transport']
                    if stamp == 45 and case == 'late_download':
                        self.assertEqual(obs.confirmed[cohort]['renewals'], 1)
                        for item in s.records[-4:]:
                            item['download'] += 2*MIB
                    s.poll(stamp)
                self.assertEqual(cohort in obs.confirmed, case == 'growing')
                if case == 'growing':
                    self.assertEqual(initial['expires'], 63)
                    self.assertEqual(obs.confirmed[cohort]['renewals'], 1)
                    s.records[-5]['upload'] += 16*KIB
                    row, = s.poll(66)
                    self.assertEqual(row['detection_path'], fast.HANDOFF_PATH)
                    for stamp in range(67, 104):
                        s.poll(stamp)
                    self.assertFalse(obs.confirmed)

    def hit_wave(self, hit=True):
        scenario = Scenario()
        for index, meta in enumerate(scenario.metadata):
            meta.update(peer='11.%d.0.1' % (index+1), sport=27000+index, dport=48000+index)
            scenario.records[index]['tuple'] = ct.flow_tuple(meta)
        earned = scenario.burst()
        anchor = earned[0]
        lease = dict(id=anchor['id'], ct_id=anchor['ct_id'], chain='lease_original', state='installed')
        scenario.observer.track_lease(anchor, lease)
        self.assertIn('_witnessed', lease)
        if hit:
            scenario.observer.confirm_upload(lease, 3.2)
        for row in earned:
            scenario.observer.suppress(row, 100)
        for stamp in range(4, 24):
            scenario.poll(stamp)
        new = dict(anchor, id='new-identity', peer='12.50.1.2', sport=30009, dport=42009, guards=[])
        scenario.metadata.append(new)
        scenario.records.append(dict(id=90, tuple=ct.flow_tuple(new), upload=0, download=0))
        scenario.poll(24)
        return scenario, anchor, lease

    def test_verified_handoff_covers_rotating_both_ports_without_512_kib(self):
        s, _, _ = self.hit_wave()
        s.records[-1]['upload'] = 16*KIB
        row, = s.poll(25)
        self.assertEqual((row['detection_path'], row['anchor_lease'], row['upload']), (fast.HANDOFF_PATH, 'lease_original', 16*KIB))
        self.assertGreaterEqual(row['metrics']['supporting_peers'], 3)
        derivative = dict(chain='lease_new', state='installed')
        s.observer.track_lease(row, derivative)
        self.assertNotIn('_witnessed', derivative)
        s.observer.confirm_upload(derivative, 25)
        self.assertEqual(s.observer.confirmed[row['group']]['expires'], 63)
        for stamp in range(26, 65):
            s.poll(stamp)
        s.records[-1]['upload'] += 32*KIB
        self.assertFalse(s.poll(65))

    def test_handoff_rejects_install_without_hit_download_and_changed_witness(self):
        for case in ('no_hit', 'download', 'protected', 'gap', 'missing_allowed_host', 'stale_hit'):
            with self.subTest(case=case):
                s, anchor, lease = self.hit_wave(hit=case not in ('no_hit', 'stale_hit'))
                if case == 'stale_hit':
                    s.observer.confirm_upload(lease, 24)
                if case == 'gap':
                    s.observer.reset('counter_poll_gap')
                if case == 'protected':
                    s.metadata[1]['guards'] = ['protected_transport']
                if case == 'missing_allowed_host':
                    s.settings['allow_domains'] = ['allowed.example']
                    s.metadata[-1]['host'] = ''
                s.records[-1]['upload'] = 32*KIB
                s.records[-1]['download'] = 24*KIB if case == 'download' else 0
                self.assertFalse(s.poll(25))

    def test_same_socket_can_arm_before_next_poll_and_other_sockets_need_own_evidence(self):
        for same, guarded in ((True, False), (False, False), (True, True)):
            with self.subTest(same=same, guarded=guarded):
                s, anchor, _ = self.hit_wave()
                row = s.metadata[-1]
                row.update(sport=anchor['sport'] if same else 26300, birth=int(s.observer.wall()*1000))
                s.records[-1]['tuple'] = ct.flow_tuple(row)
                with patch.object(ct, 'lookup', return_value=dict(id=90, tuple=ct.flow_tuple(row),
                        lan_direction='original', upload_bytes=1200, download_bytes=300)):
                    s.observer.prime_open(row, 24.2)
                if guarded:
                    row['guards'] = ['allowlisted']
                rows = s.observer.candidates(24.21, s.metadata)
                self.assertEqual(bool(rows), same and not guarded)
                if rows:
                    self.assertEqual((rows[0]['threshold_basis'], rows[0]['upload'], rows[0]['last_observed']),
                                     (fast.SOCKET_OPEN, 0, 24.2))

    def test_older_udp_peer_waiting_on_confirmed_socket_needs_live_anchor_and_cannot_rearm(self):
        for case in ('valid','different_port','no_hit','protected','reverse','gap','one_way','wrong_ip'):
            with self.subTest(case=case):
                s, anchor, _ = self.hit_wave(hit=case!='no_hit')
                obs = s.observer
                obs.wall = lambda: BASE+70
                row = s.metadata[-1]
                row.update(birth=BASE*1000, sport=anchor['sport'] if case!='different_port' else 10444)
                if case=='protected':
                    row['guards'] = ['protected_transport']
                if case=='wrong_ip':
                    row['ip'] = '192.168.1.101'
                if case=='gap':
                    obs.reset('counter_poll_gap')
                s.records[-1].update(tuple=ct.flow_tuple(row), upload=720,
                                     download=0 if case=='one_way' else 7000 if case=='reverse' else 620)
                s.poll(25)
                s.poll(26)
                proposals = obs.candidates(26,s.metadata)
                self.assertEqual(bool(proposals),case=='valid')
                if proposals:
                    gate, = proposals
                    self.assertEqual((gate['threshold_basis'],gate['anchor_lease'],gate['required_upload_bytes']),
                                     (fast.WAITING_SOCKET,'lease_original',24*KIB))
                    lease = dict(id=gate['id'],chain='derived',state='installed')
                    obs.track_lease(gate,lease)
                    self.assertIn('_handoff',lease)
                    self.assertNotIn('_witnessed',lease)
                    obs.suppress(gate,28)
                    for t in range(27,31):
                        s.poll(t)
                        self.assertFalse(obs.candidates(t,s.metadata))

    def test_regular_dump_can_arm_confirmed_young_rotation_without_an_opening_probe(self):
        for case in ('rotation', 'same', 'below_minimum', 'download', 'old', 'other_ip', 'protected', 'closed', 'no_hit'):
            with self.subTest(case=case):
                s, anchor, _ = self.hit_wave(hit=case != 'no_hit')
                row = s.metadata[-1]
                s.observer.wall = lambda: BASE + 25
                row.update(id='fresh', birth=(BASE + (20 if case == 'old' else 25))*1000)
                if case == 'same':
                    row['sport'] = anchor['sport']
                if case == 'other_ip':
                    row['ip'] = '192.168.1.3'
                if case == 'protected':
                    row['guards'] = ['unsupported_proxy']
                if case == 'closed':
                    row['closed'] = True
                s.records[-1].update(tuple=ct.flow_tuple(row), id=99,
                    upload=800 if case in ('same','below_minimum') else 8192,
                    download=2048 if case == 'download' else 128)
                s.poll(25)
                actual = s.observer.candidates(25, s.metadata)
                self.assertEqual(bool(actual), case in ('rotation','same'))
                if actual:
                    self.assertEqual(actual[0]['threshold_basis'], fast.SOCKET_OPEN if case == 'same' else fast.ROTATED_OPEN)
                    self.assertEqual(actual[0]['upload'], 0)
                    row['guards'] = ['allowlisted']
                    self.assertFalse(s.observer.candidates(25.1, s.metadata))

    def test_only_audited_upstream_hit_can_anchor_and_late_witness_veto_withdraws_descendant(self):
        s, anchor, lease = self.hit_wave(hit=False)
        with tempfile.TemporaryDirectory() as directory:
            fw = FakeFirewall()
            worker = Worker(dict(s.settings, mode='auto'), runtime_dir=directory, engine=s.stream.engine,
                            firewall=fw, clock=lambda: 3.3)
            worker.fast = s.observer
            worker.execution_readiness = {'scope':'direct_wan','supported':True}
            worker.kernel_event('first_drop', BASE, lease, direction='download', packets=1)
            self.assertFalse(s.observer.confirmed)
            worker.kernel_event('first_drop', BASE, lease, direction='upload', packets=1)
            s.records[-1]['upload'] = 24*KIB
            row, = s.poll(25)
            descendant = fw.install(row, 15, 25)
            s.observer.track_lease(row, descendant)
            witness = dict(anchor, guards=['protected_transport'])
            self.assertTrue(worker.revoke_protected(25.1, [witness]))
            self.assertFalse(s.observer.confirmed or fw.leases)

    def test_staggered_receivers_promote_a_connection_open_before_distribution_was_confirmed(self):
        scenario = Scenario(4)
        for i, row in enumerate(scenario.metadata):
            row.update(peer='11.%d.0.1' % i, sport=41000+i, dport=22000+i)
            scenario.records[i]['tuple'] = ct.flow_tuple(row)
        cohort = scenario.metadata[0]['cohort']
        for stamp in (1, 2, 3):
            scenario.observer.history.record([(cohort, '12.%d.0.1' % i, 192*KIB, 100)
                                              for i in range(4)], stamp)
        scenario.poll(60)
        for stamp in range(61, 100):
            if stamp in (65, 80, 92):
                index = (65, 80, 92).index(stamp)
                scenario.records[index]['upload'] += 96*KIB
            scenario.poll(stamp)
        scenario.records[3]['upload'] += 64*KIB
        row, = scenario.poll(100)
        self.assertEqual((row['detection_path'], row['metrics']['supporting_peers'], row['threshold_basis']),
                         (fast.CONTINUING_PATH, 3, 'window_growth'))
        # Only the candidate keeps uploading after the other peers go quiet.
        for stamp in range(101, 109):
            scenario.poll(stamp)
        scenario.records[3]['upload'] += 64*KIB
        self.assertFalse(scenario.poll(109))

    def test_confirmed_wave_promotes_only_fresh_growth_on_a_new_receiver(self):
        scenario = Scenario.continuing_wave()
        self.assertFalse(scenario.poll(5, 63*KIB, KIB))
        rows = scenario.poll(6, KIB)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row['detection_path'], row['required_upload_bytes'], row['upload']),
                         (fast.CONTINUING_PATH, 64*KIB, 64*KIB))
        self.assertEqual(row['metrics']['supporting_peers'], 8)
        self.assertEqual(row['upload_observations'], 2)
        self.assertFalse(scenario.poll(7))
        scenario.records[-1]['upload'] += 512*KIB
        self.assertEqual(scenario.poll(8)[0]['detection_path'], 'rotating_peers')

    def test_inactive_or_download_dominant_wave_does_not_discount_a_new_receiver(self):
        scenario = Scenario.continuing_wave()
        for tick in range(5, 25):
            self.assertFalse(scenario.poll(tick))
        self.assertFalse(scenario.poll(25, 128*KIB))
        self.assertTrue(scenario.observer.history.summaries(25)[scenario.metadata[-1]['cohort']]['ready'])
        scenario = Scenario.continuing_wave()
        self.assertFalse(scenario.poll(5, 128*KIB, 128*KIB))

    def test_short_connection_rechecks_protected_targets_and_witnesses(self):
        for guard in fast.REVOKING_GUARDS:
            with self.subTest(guard=guard):
                scenario = Scenario.continuing_wave()
                self.assertTrue(scenario.poll(5, 64*KIB))
                scenario.metadata[-1]['guards'] = [guard]
                self.assertFalse(scenario.observer.candidates(5.1, scenario.metadata))
        scenario = Scenario.continuing_wave()
        self.assertTrue(scenario.poll(5, 64*KIB))
        for row in scenario.metadata[:-3]:
            row['guards'] = ['unsupported_proxy']
        self.assertFalse(scenario.observer.candidates(5.1, scenario.metadata))

    def test_two_mib_distribution_triggers_in_seconds_without_netify_stats(self):
        scenario = Scenario()
        rows = scenario.burst()
        self.assertEqual(len(rows), 8)
        self.assertTrue(all(row['decision'] == 'block' for row in rows))
        self.assertEqual(rows[0]['score'], 80)
        self.assertEqual(rows[0]['observed_seconds'], 3)
        self.assertEqual(rows[0]['metrics']['upload'], 2359296)
        self.assertEqual(rows[0]['connection_upload_bytes'], 294912)
        self.assertFalse(scenario.stream.engine.candidates(3))  # No delayed Netify stats needed.

    def test_initial_totals_replays_and_one_burst_are_not_new_evidence(self):
        scenario = Scenario()
        self.assertFalse(scenario.poll(0, up=20 * 1024 ** 3))
        for now in (1, 2, 3):
            self.assertFalse(scenario.poll(now))
        self.assertFalse(scenario.poll(4, up=2 * 1024 ** 2))
        self.assertFalse(scenario.poll(5))

    def test_normal_upload_download_and_handshake_fanout_do_not_qualify(self):
        for count, up, down in ((1, 8 * 1024 ** 2, 1024), (80, 1024, 0),
                                (8, 96 * 1024, 1024 ** 2), (7, 1024 ** 2, 0)):
            with self.subTest(count=count, up=up, down=down):
                self.assertFalse(Scenario(count, threshold=1).burst(up, down))

    def test_audit_samples_incomplete_distribution_without_single_upload_or_exemptions(self):
        scenario = Scenario(count=6)
        scenario.metadata[0]['guards'] = ['allowlisted']
        scenario.metadata[1]['guards'] = ['protected_transport']
        scenario.burst(up=200 * 1024)
        reports = []
        self.assertFalse(scenario.observer.candidates(3, scenario.metadata,
                                                    lambda row, reason: reports.append((row, reason))))
        self.assertEqual(len(reports), 4)
        self.assertEqual({reason for _, reason in reports}, {'distribution_evidence_incomplete'})
        self.assertTrue(all(row['connection_upload_bytes'] == 600 * 1024 for row, _ in reports))
        self.assertEqual({row['id'] for row, _ in reports}, {row['id'] for row in scenario.metadata[2:]})

    def test_peers_are_distinct_not_parallel_connections(self):
        scenario = Scenario()
        for i, row in enumerate(scenario.metadata):
            row['peer'], row['dport'] = '11.1.1.1', 4000 + i
            scenario.records[i]['tuple'] = ct.flow_tuple(row)
        self.assertFalse(scenario.burst())

    def test_inbound_direction_uses_lan_upload_not_original_peer_bytes(self):
        scenario = Scenario()
        for record in scenario.records:
            record['reply'] = record['tuple']
            record['tuple'] = ct.reverse(record['tuple'])
        self.assertTrue(scenario.burst(up=1024, down=96 * 1024))
        self.assertEqual(scenario.observer.rows[0]['upload'], 294912)

    def test_separate_behavior_cohorts_do_not_inherit_evidence(self):
        scenario = Scenario()
        for i, row in enumerate(scenario.metadata):
            row['cohort'] = 'separate-%s' % i
        self.assertFalse(scenario.burst())

    def mixed_distribution(self, established=True, distinct=8, per_poll=96*KIB, extra_upload=0):
        scenario = Scenario(9)
        for i, row in enumerate(scenario.metadata):
            row.update(peer='11.%d.1.1' % (i % distinct if i < 8 else i), dport=4000+i)
            scenario.records[i]['tuple'] = ct.flow_tuple(row)
        if established:
            cohort = scenario.metadata[0]['cohort']
            for stamp in (1, 2, 3):
                scenario.observer.history.record([(cohort, '11.%d.0.2' % n, 192*KIB, KIB)
                                                  for n in range(16, 20)], stamp)
        scenario.poll(4)
        for stamp in (5, 6, 7):
            scenario.records[-1]['download'] += 4*MIB
            scenario.records[0]['upload'] += extra_upload
            rows = scenario.poll(stamp, up=per_poll, down=KIB)
        return scenario, rows

    def test_established_distribution_promotes_new_peers_in_mixed_group(self):
        scenario, rows = self.mixed_distribution()
        self.assertEqual({row['id'] for row in rows}, {row['id'] for row in scenario.metadata[:-1]})
        self.assertEqual({row['detection_path'] for row in rows}, {'current_distribution'})
        self.assertTrue(all(r['required_upload_bytes'] == 128*KIB and r['upload'] == 288*KIB for r in rows))
        self.assertTrue(all(r['metrics']['download'] > r['metrics']['upload'] for r in rows))
        self.assertTrue(all(r['metrics']['distributed_upload'] == 2304*KIB for r in rows))
        scenario.metadata[0]['guards'] = ['protected_transport']
        self.assertFalse(scenario.observer.candidates(7.1, scenario.metadata))

    def test_new_peers_cannot_borrow_current_evidence_as_preexisting_history(self):
        scenario, rows = self.mixed_distribution(established=False)
        cohort = scenario.metadata[0]['cohort']
        self.assertTrue(scenario.observer.history.summaries(7)[cohort]['ready'])
        self.assertFalse(rows)
        reports = []
        scenario.observer.candidates(7, on_incomplete=lambda row, reason: reports.append((row, reason)))
        self.assertEqual(len(reports), 8)
        self.assertTrue(all(reason == 'connection_evidence_incomplete' and r['required_upload_bytes'] == 512*KIB
                            and r['upload_observations'] == 3 for r, reason in reports))

    def test_more_ports_or_one_large_receiver_cannot_unlock_the_lower_byte_floor(self):
        self.assertFalse(self.mixed_distribution(distinct=4)[1])
        scenario, rows = self.mixed_distribution(per_poll=48*KIB, extra_upload=256*KIB)
        self.assertEqual([row['id'] for row in rows], [scenario.metadata[0]['id']])
        self.assertEqual(rows[0]['detection_path'], 'rotating_peers')

    def test_rotating_peers_keep_past_evidence_but_only_live_upload_is_proposed(self):
        scenario = Scenario()
        scenario.poll(0)
        for i in range(8):
            if i:
                scenario.metadata[i - 1]['closed'] = True
            scenario.records[i]['upload'] += 300 * 1024
            rows = scenario.poll(i + 1)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['peer'], scenario.metadata[7]['peer'])
        self.assertEqual(rows[0]['metrics']['serving_peers'], 8)
        self.assertEqual(rows[0]['metrics']['upload'], 2400 * 1024)
        self.assertEqual(len(scenario.observer.candidates(8, scenario.metadata)), 1)

    def test_vpn_proxy_allowlist_and_identity_guards_exclude_group_evidence(self):
        for guard in fast.EXCLUDED:
            with self.subTest(guard=guard):
                scenario = Scenario()
                scenario.metadata[0]['guards'] = [guard]
                self.assertFalse(scenario.burst())

    def test_late_protection_revokes_already_scored_group_before_action(self):
        scenario = Scenario()
        self.assertTrue(scenario.burst())
        scenario.metadata[0]['guards'] = ['protected_transport']
        self.assertFalse(scenario.observer.candidates(3.2, scenario.metadata))

    def test_new_kernel_mark_revokes_previous_group_contribution(self):
        scenario = Scenario()
        self.assertTrue(scenario.burst())
        scenario.records[0]['excluded'] = True
        self.assertFalse(scenario.poll(4, 96 * 1024, 1024))

    def test_protected_reused_tuple_revokes_prior_incarnation_evidence_immediately(self):
        scenario = Scenario()
        self.assertTrue(scenario.burst())
        changed = copy.deepcopy(scenario.metadata)
        changed[0].update(id='new-incarnation', birth=changed[0]['birth'] + 1,
                          guards=['protected_transport'])
        self.assertFalse(scenario.observer.candidates(3.1, changed))

    def test_disabled_observer_does_not_read_kernel_or_score(self):
        scenario = Scenario(enabled=False)
        scenario.observer.reader = lambda: self.fail('disabled observer read counters')
        self.assertFalse(scenario.burst())

    def test_stat_update_can_add_vpn_and_allowlist_protection(self):
        scenario = Scenario(allow_domains=['safe.example'])
        scenario.stream.event(0, 1, up=1, down=0, detected_protocol_name='WireGuard',
                              dns_host_name='safe.example')
        row = next(row for row in scenario.stream.engine.fast_metadata(1) if row['peer'] == '11.0.0.1')
        self.assertIn('protected_transport', row['guards'])
        self.assertIn('allowlisted', row['guards'])

    def test_kernel_id_and_metadata_incarnation_changes_start_new_baselines(self):
        scenario = Scenario()
        self.assertTrue(scenario.burst())
        for record in scenario.records:
            record['id'] += 100
            record['upload'] += 20 * 1024 ** 3
        self.assertFalse(scenario.poll(4))
        for row in scenario.metadata:
            row['birth'] += 1
        self.assertFalse(scenario.poll(5, up=1024 ** 2))

    def test_counter_regression_poll_gaps_and_errors_invalidate_fast_evidence(self):
        scenario = Scenario()
        self.assertTrue(scenario.burst())
        scenario.records[0]['upload'] = 1
        self.assertFalse(scenario.poll(4, up=1))
        self.assertFalse(scenario.poll(20, up=1024 ** 2))
        scenario.observer.reader = lambda: (_ for _ in ()).throw(OSError('denied'))
        self.assertFalse(scenario.poll(21))
        self.assertEqual(scenario.observer.error, 'denied')
        self.assertTrue(scenario.observer.entries)
        self.assertFalse(scenario.poll(24))
        self.assertFalse(scenario.observer.entries)

    def test_threshold_and_weight_caps_are_still_respected(self):
        scenario = Scenario(threshold=81)
        rows = scenario.burst()
        self.assertTrue(rows)
        self.assertTrue(all(row['score'] == 80 and row['decision'] == 'observe' for row in rows))

    def test_aging_and_suppression_remove_proposals(self):
        scenario = Scenario()
        rows = scenario.burst()
        self.assertFalse(scenario.observer.candidates(5))
        scenario.observer.suppress(rows[0], 30)
        self.assertFalse(scenario.poll(4, 96 * 1024, 1024))
        for now in range(5, 70):
            self.assertFalse(scenario.poll(now))
        self.assertEqual(scenario.observer.sample_count, 0)

    def test_resource_limits_reject_whole_partial_sample(self):
        for name, limit in (('MAX_TRACKED', 7), ('MAX_SAMPLES', 7)):
            with self.subTest(name=name), patch.object(fast, name, limit):
                scenario = Scenario()
                self.assertFalse(scenario.burst())
                self.assertTrue(scenario.observer.error)

    def test_observe_mode_logs_early_timing_without_installing_rules(self):
        scenario = Scenario(mode='observe')
        scenario.burst()
        firewall = FakeFirewall()
        with tempfile.TemporaryDirectory() as directory:
            worker = Worker(scenario.settings, engine=scenario.stream.engine, firewall=firewall,
                            runtime_dir=directory, clock=lambda: 3, wall=lambda: 1800000003)
            worker.connected = True
            worker.applied_generation = 0
            worker.fast = scenario.observer
            worker.evaluate(3)
            self.assertFalse(firewall.calls)
            record = worker.observations.recent[0]
            self.assertEqual(record['outcome'], 'would_block')
            self.assertEqual(record['evidence_source'], 'conntrack_fast')
            self.assertEqual(record['observed_seconds'], 3)
            self.assertEqual(record['connection_upload_bytes'], 294912)
            self.assertFalse(record['executed'])

    def test_late_protection_during_install_revokes_lease_before_next_action(self):
        for fields, guard in (({'detected_protocol_name': 'WireGuard'}, 'protected_transport'),
                              ({'proxy': True}, 'unsupported_proxy'),
                              ({'shared_transport': True}, 'shared_transport'),
                              ({'dns_host_name': 'safe.example'}, 'allowlisted')):
            with self.subTest(guard=guard), tempfile.TemporaryDirectory() as directory:
                scenario = Scenario(allow_domains=['safe.example'])
                scenario.burst()
                engine = scenario.stream.engine
                digests = {flow.peer: key[1] for key, flow in engine.flows.items()}
                firewall = FakeFirewall()
                worker = Worker(scenario.settings, engine=engine, firewall=firewall,
                                runtime_dir=directory, clock=lambda: 3, wall=lambda: 1800000003)
                worker.connected = worker.cleanup_ready = True
                worker.applied_generation = 0
                worker.fast = scenario.observer
                install = firewall.install

                def update_during_install(row, seconds, now):
                    lease = install(row, seconds, now)
                    worker.submit(dict(type='flow_stats', internal=True, interface='br-lan',
                                       flow=dict(digest=digests[row['peer']], **fields)))
                    return lease

                firewall.install = update_during_install
                with patch.object(firewall, 'release', wraps=firewall.release) as release:
                    worker.evaluate(3)
                    release.assert_called_once_with(firewall.calls[0]['id'], 3,
                                                    'protection_updated', guards=[guard])
                self.assertEqual(len(firewall.calls), 1)
                self.assertFalse(firewall.leases)
                self.assertEqual(worker.counters['protected_leases_released'], 1)
                self.assertFalse(worker.fast.holds)


class LiveDistributionTests(unittest.TestCase):
    def wave(self, **settings):
        s = Scenario(0, **settings)
        for n in range(4):
            s.stream.metadata(n, other_ip='11.%d.0.7' % (n+1), other_port=41000+n)
        s.metadata = s.stream.engine.fast_metadata(0)
        s.records = [dict(id=i+1, tuple=ct.flow_tuple(row), upload=0, download=0)
                     for i, row in enumerate(s.metadata)]
        s.observer.wall = lambda: BASE + 4
        self.assertEqual(len(s.burst()), 4)
        self.assertFalse(s.observer.confirmed)
        return s

    def new_peer(self, s, **changes):
        fields = dict(other_ip='12.7.1.3', other_port=43000)
        fields.update(changes)
        s.stream.metadata(20, now=4, **fields)
        s.metadata = s.stream.engine.fast_metadata(4)
        row = s.metadata[-1]
        s.records.append(dict(id=101, tuple=ct.flow_tuple(row), upload=500, download=220))
        return row

    def live(self, s, now=4):
        return [r for r in s.observer.candidates(now, s.metadata) if r['detection_path'] == fast.LIVE_PATH]

    def test_live_witnesses_arm_small_handshake_before_first_upload_hit(self):
        s = self.wave()
        row = self.new_peer(s)
        s.poll(4)
        gate, = self.live(s)
        self.assertEqual((gate['id'], gate['ct_id'], gate['threshold_basis'], gate['upload']),
                         (row['id'], 101, fast.LIVE_SOCKET, 0))
        self.assertEqual(gate['metrics']['socket_witnesses'], 4)
        self.assertEqual(gate['metrics']['distributed_upload'], 1152*KIB)
        self.assertFalse(s.observer.confirmed)
        self.assertEqual(gate['required_upload_bytes'], 24*KIB)
        lease = dict(id=gate['id'], chain='test-conditional', state='installed')
        s.observer.track_lease(gate, lease)
        self.assertFalse(s.observer.confirmed)
        s.observer.confirm_upload(lease, 5)
        self.assertIn(gate['cohort'], s.observer.confirmed)

    def test_open_probe_can_arm_without_waiting_for_next_dump(self):
        s = self.wave()
        row = self.new_peer(s)
        with patch.object(ct, 'lookup', return_value=dict(id=101, tuple=ct.flow_tuple(row),
                lan_direction='original', upload_bytes=300, download_bytes=100)):
            s.observer.prime_open(row, 3.9)
        self.assertTrue(s.observer.handoff_queued)
        self.assertEqual(self.live(s)[0]['last_observed'], 3.9)
        row['guards'] = ['protected_transport']
        self.assertFalse(self.live(s))

    def test_existing_tiny_exchange_can_use_fresh_group_evidence_without_renewal(self):
        s = self.wave()
        row = self.new_peer(s)
        s.poll(4)
        s.observer.wall = lambda: BASE+12
        for stamp in range(5,13):
            s.poll(stamp)
        gate, = self.live(s,12)
        self.assertEqual((gate['threshold_basis'],gate['last_observed']),(fast.LIVE_SOCKET,12))
        self.assertFalse(s.observer.candidates(14,s.metadata))
        s.observer.suppress(gate,36)
        s.poll(13)
        self.assertFalse(self.live(s,13))
        self.assertIn(row['id'],s.observer.holds)

    def test_delayed_review_keeps_fresh_identity_and_obeys_late_protection(self):
        s = self.wave()
        row = self.new_peer(s)
        s.poll(4)
        with tempfile.TemporaryDirectory() as d:
            fw = FakeFirewall()
            w = Worker(s.settings, runtime_dir=d, engine=s.stream.engine, firewall=fw,
                       clock=lambda:5.1,wall=lambda:BASE+5.1)
            w.connected, w.fast, w.applied_generation, w.cleanup_ready = True, s.observer, 0, True
            w.sample_waiting, w.last_fast = True, 4
            self.assertTrue(w.fresh_review_due(5.1))
            self.assertFalse(w.fresh_review_due(5.6))
            s.stream.metadata(20,now=4,other_ip=row['peer'],other_port=row['dport'],detected_protocol_name='RTP')
            with patch.object(w.engine, 'candidates',side_effect=AssertionError('unexpected slow rescore')):
                w.evaluate(5.1,fast_only=True)
            self.assertFalse([x for x in fw.calls if x['id']==row['id']])
            w.fast.reset()
            self.assertFalse(w.fresh_review_due(5.1))

    def test_both_ports_changed_requires_own_fresh_directional_growth(self):
        s = self.wave()
        self.new_peer(s, local_port=25004)
        s.poll(4)
        self.assertFalse(self.live(s))
        s.records[-1]['upload'] += 8191
        s.poll(5)
        self.assertFalse(self.live(s, 5))
        s.records[-1]['upload'] += 8192
        s.poll(6)
        gate, = self.live(s, 6)
        self.assertEqual((gate['threshold_basis'],gate['upload']), (fast.LIVE_GROWTH,8192))
        s.records[-1]['download'] += 8192
        s.poll(7)
        self.assertFalse(self.live(s, 7))

    def test_no_gate_for_protected_or_unrelated_connection(self):
        for fields in (dict(detected_protocol_name='WireGuard'), dict(proxy=True),
                       dict(shared_transport=True), dict(detected_protocol_name='STUN'),
                       dict(detected_application_name='FaceTime'), dict(detected_protocol_name='WebRTC'),
                       dict(other_ip='11.1.0.45'), dict(local_ip='192.168.1.6'),
                       dict(detected_application_name='Unrelated'),dict(ip_protocol=6)):
            with self.subTest(fields=fields):
                s = self.wave()
                self.new_peer(s, **fields)
                s.poll(4)
                self.assertFalse(self.live(s))
        for guard in ('allowlisted','protected_transport','unsupported_proxy'):
            s = self.wave()
            self.new_peer(s)
            s.poll(4)
            s.metadata[1]['guards'] = [guard]
            self.assertFalse(self.live(s))
        s = self.wave()
        s.settings['allow_domains'] = ['allowed.example']
        self.new_peer(s)
        s.poll(4)
        self.assertFalse(self.live(s))

    def test_reversed_gapped_closed_stale_or_ambiguous_proof_is_insufficient(self):
        for case in ('gap','closed','reverse','ambiguous','stale','only_history','late_negative'):
            with self.subTest(case=case):
                s = self.wave()
                row = self.new_peer(s)
                if case == 'reverse':
                    s.records[-1]['download'] = 6000
                if case == 'gap':
                    s.observer.reset('source_gap')
                if case == 'only_history':
                    s.observer.history.recent.clear()
                if case == 'late_negative':
                    s.records[1]['download'] += MIB
                s.poll(4)
                if case == 'ambiguous':
                    s.metadata.append(dict(row,id='copy'))
                if case == 'closed':
                    row['closed'] = True
                if case == 'stale':
                    for t in range(5, 20):
                        s.poll(t)
                    s.records[-1]['upload'] += 100
                    s.poll(20)
                self.assertFalse(self.live(s, 20 if case=='stale' else 4))

    def test_observe_logs_arming_without_claiming_a_drop_or_touching_firewall(self):
        s = self.wave(mode='observe')
        self.new_peer(s)
        s.poll(4)
        with tempfile.TemporaryDirectory() as d:
            fw = FakeFirewall()
            worker = Worker(s.settings, runtime_dir=d, engine=s.stream.engine, firewall=fw,
                            clock=lambda:4,wall=lambda:BASE+4)
            worker.connected, worker.fast, worker.applied_generation = True, s.observer, 0
            worker.evaluate(4)
            self.assertFalse(fw.calls)
            rows = [r for r in worker.observations.recent if r.get('detection_path')==fast.LIVE_PATH]
            self.assertEqual([(r['outcome'],r['executed']) for r in rows], [('would_arm',False)])

    def test_late_media_revokes_gate_on_the_shared_socket(self):
        s = self.wave()
        self.new_peer(s)
        s.poll(4)
        row, = self.live(s)
        with tempfile.TemporaryDirectory() as d:
            fw = FakeFirewall()
            worker = Worker(s.settings, runtime_dir=d, engine=s.stream.engine, firewall=fw,clock=lambda:4)
            worker.fast = s.observer
            lease = fw.install(row,24,4)
            worker.fast.track_lease(row,lease)
            changed = dict(row,id='media',peer='12.10.3.1',dport=33000,guards=['protected_transport'])
            self.assertTrue(worker.revoke_protected(4.1,[changed]))
            self.assertFalse(fw.leases)


class CounterSnapshotTests(unittest.TestCase):
    def test_native_dump_decoder_matches_fallback_including_mark_and_malformed_input(self):
        for v,local,peer in ((4,'192.0.2.1','198.51.100.3'),(6,'2001:db8::1','2001:db8::2')):
            for proto in (6,17):
                for mark in (0,1):
                    identity = v,proto,local,43210,peer,33009
                    reply = ct.reverse(identity)
                    fields = [(0x8001,ct.tuple_attribute(identity)),(0x8002,ct.tuple_attribute(reply))]
                    fields.extend((key,struct.pack('!I',value)) for key,value in ((3,8),(8,mark),(12,678),(11,0),(7,30)))
                    if proto==6:
                        fields.append((0x8004,b'x'*44))
                    for k,b in ((9,98765),(10,345)):
                        fields.append((0x8000|k,ct.attribute(1,struct.pack('!Q',4))+ct.attribute(2,struct.pack('!Q',b))))
                    hdr = bytes([socket.AF_INET if v==4 else socket.AF_INET6,0,0,0])
                    body = hdr+b''.join(ct.attribute(k,value) for k,value in fields)
                    with patch.object(ct,'_DUMP_LAYOUTS',{}):
                        reference=ct.counter_record(body)
                    with patch.object(ct,'attributes',wraps=ct.attributes) as parse:
                        result=ct.counter_record(body)
                        parse.assert_not_called()
                    self.assertEqual(result,reference)
                    self.assertEqual((result['id'],result['upload'],result['download'],result['excluded']),
                                     (678,98765,345,bool(mark)))
                    reordered=hdr+b''.join(ct.attribute(k,value) for k,value in reversed(fields))
                    self.assertEqual(ct.counter_record(reordered),reference)
                    fields[3]=(3,struct.pack('!I',0))
                    with self.assertRaises(ct.IdentityError):
                        ct.counter_record(hdr+b''.join(ct.attribute(k,value) for k,value in fields))

    def payload(self, identity=None, upload=1000, **fields):
        identity = identity or ct.flow_tuple(ROW)
        accounting = b''.join(ct.attribute(0x8000 | key, ct.attribute(1, struct.pack('!Q', 10))
                                         + ct.attribute(2, struct.pack('!Q', amount)))
                              for key, amount in ((9, upload), (10, 200)))
        return conntrack_payload(identity, **fields) + accounting

    def test_direct_counters_and_unsafe_paths(self):
        self.assertEqual(ct.counter_record(self.payload())['upload'], 1000)
        for fields in ({'zone': 1}, {'status': 0},
                       {'reply': (4, 6, '192.168.1.1', 7890, ROW['ip'], ROW['sport'])}):
            with self.subTest(fields=fields):
                self.assertIsNone(ct.counter_record(self.payload(**fields)))
        self.assertTrue(ct.counter_record(self.payload() + ct.attribute(8, struct.pack('!I', 1)))['excluded'])
        self.assertTrue(ct.counter_record(self.payload(status=8 | 1 << 14))['excluded'])
        self.assertIsNone(ct.counter_record(conntrack_payload(ct.flow_tuple(ROW))))

    def snapshot(self, packets, **kwargs):
        class Sock:
            def __enter__(self): return self
            def __exit__(self, *_): pass
            def settimeout(self, *_): pass
            def bind(self, *_): pass
            def sendto(self, data, *_): self.sequence = struct.unpack_from('=I', data, 8)[0]
            def recvmsg(self, *_):
                body, kind, flags, sender, truncate = packets.pop(0)
                bodies = body if isinstance(body, tuple) else (body,)
                packet = b''.join(struct.pack('=IHHII', len(item) + 16, kind, flags, self.sequence, 0) + item
                                  for item in bodies)
                return packet, [], truncate, sender
        with patch.object(socket, 'AF_NETLINK', 16, create=True):
            return ct.counter_snapshot(sock_factory=lambda *_: Sock(), **kwargs)

    def test_atomic_multipart_dump_and_rejection_of_partial_output(self):
        record = (self.payload(), 0x100, 2, (0, 0), 0)
        done = (b'\0' * 4, 3, 2, (0, 0), 0)
        self.assertEqual(len(self.snapshot([record, done])), 1)
        for tail in ((b'\xff' * 4, 3, 2, (0, 0), 0),
                     (b'', 3, 0x12, (0, 0), 0),
                     (b'', 3, 2, (1, 0), 0),
                     (b'', 3, 2, (0, 0), socket.MSG_TRUNC), record):
            with self.subTest(tail=tail), self.assertRaises(ct.IdentityError):
                self.snapshot([record, tail, done])

    def test_filtered_dump_rechecks_mutable_fields_and_rejects_duplicates_even_when_skipped(self):
        done = (b'\0' * 4, 3, 2, (0, 0), 0)
        dropped = self.payload(identifier=2)
        include = lambda identifier, _forward, _reply: identifier != 2
        for identifier, upload, status, mark in ((1, 1000, 8, 0), (1, 2000, 8, 1),
                                                (3, 500, 8 | 1 << 14, 0), (3, 700, 8, 0)):
            body = self.payload(identifier=identifier, upload=upload, status=status)
            body += ct.attribute(8, struct.pack('!I', mark))
            record = ((dropped, body), 0x100, 2, (0, 0), 0)
            self.assertEqual(self.snapshot([record, done], include=include), [ct.counter_record(body)])
            row, = self.snapshot([record, done], include=include)
            self.assertEqual((row['id'], row['upload'], row['excluded']), (identifier, upload, bool(mark or status != 8)))
        duplicate = ((dropped, dropped), 0x100, 2, (0, 0), 0)
        with self.assertRaises(ct.IdentityError):
            self.snapshot([duplicate, done], include=include)

    def test_uncached_tail_is_still_validated_and_counted(self):
        done = (b'\0' * 4, 3, 2, (0, 0), 0)
        entries = (self.payload(identifier=1), self.payload(identifier=2, upload=777))
        with patch.object(ct, 'TUPLE_CACHE_SIZE', 4):
            batch = (entries, 0x100, 2, (0, 0), 0)
            rows = self.snapshot([batch, done])
            self.assertEqual([(row['id'], row['upload']) for row in rows], [(1, 1000), (2, 777)])
            invalid = ((entries[0], entries[1][:-4]), 0x100, 2, (0, 0), 0)
            with self.assertRaises(ct.IdentityError):
                self.snapshot([invalid, done])

    def test_observer_keeps_reply_and_old_cursor_for_late_exclusions(self):
        scenario = Scenario(1)
        observer = FastObserver(scenario.settings)
        reply = ct.flow_tuple(scenario.metadata[0])
        version, proto, local, sport, peer, dport = reply
        original = (version, proto, peer, dport, local, sport)
        incoming = self.payload(identity=original, reply=reply)
        unrelated = self.payload(identifier=2)
        marked = incoming + ct.attribute(8, struct.pack('!I', 1))
        batches = iter(((incoming, unrelated), (marked, unrelated)))

        def read(include):
            return [record for body in next(batches) if (record := ct.counter_record(body, include=include))]

        with patch.object(ct, 'counter_snapshot', side_effect=read) as read_snapshot:
            observer.poll([], 0)
            observer.poll([dict(scenario.metadata[0], guards=['allowlisted'])], 1)
            read_snapshot.assert_not_called()
            observer.poll(scenario.metadata, 2)
            self.assertEqual(observer.entries[123, original]['total'], (200, 1000))
            self.assertEqual((observer.matched, observer.unattributed), (1, 1))
            observer.poll([], 3)
            self.assertFalse(observer.entries)
            self.assertEqual(observer.counters['kernel_exclusions'], 1)
            self.assertEqual(observer.counters['unrelated_skipped'], 2)
            self.assertEqual(read_snapshot.call_count, 2)


class FastEnforcementTests(unittest.TestCase):
    def opened_wave(self, initial=590*KIB, age=0, fields=None, **settings):
        s = Scenario(0, **settings)
        for i in range(8):
            s.stream.metadata(i, other_ip='11.%d.0.1' % i, local_port=30000+i, other_port=45000+i)
        s.metadata = s.stream.engine.fast_metadata(0)
        s.records = [dict(id=i+1, tuple=ct.flow_tuple(row), upload=0, download=0)
                     for i, row in enumerate(s.metadata)]
        s.burst()
        wall = lambda: BASE + 3.1
        s.observer.wall = wall
        with tempfile.TemporaryDirectory() as directory:
            worker = Worker(s.settings, engine=s.stream.engine, firewall=FakeFirewall(), runtime_dir=directory,
                            clock=lambda: 3.1, wall=wall)
            worker.fast, worker.connected, worker.applied_generation = s.observer, True, 0
            event = Stream().metadata(29, now=3.1-age, other_ip='25.3.2.1', local_port=31333,
                                      other_port=14567, **(fields or {}))
            def lookup(row, timeout):
                self.assertLessEqual(timeout, .01)
                return dict(id=99, tuple=ct.flow_tuple(row), upload_bytes=initial, download_bytes=1024,
                            lan_direction='original')
            with patch.object(ct, 'lookup', side_effect=lookup) as probe:
                for _ in range(2):  # Repeated live metadata cannot reset the opening baseline.
                    worker.submit(event)
                    worker.consume(worker.queue.get_nowait())
        s.metadata = s.stream.engine.fast_metadata(3.1)
        target = next(row for row in s.metadata if row['peer'] == '25.3.2.1')
        s.records.append(dict(id=99, tuple=ct.flow_tuple(target), upload=initial, download=1024))
        return s, probe.call_count

    def test_live_open_captures_a_subsecond_delta_and_requires_growth_in_the_final_get(self):
        s, count = self.opened_wave()
        self.assertEqual(count, 1)
        self.assertFalse(s.observer.early_poll_due(3.15))
        self.assertTrue(s.observer.early_poll_due(3.35))
        s.observer.last_early_poll = 3.3
        self.assertFalse(s.observer.early_poll_due(3.4))
        old_group = s.observer.history.summaries(3)[s.metadata[-1]['cohort']]['upload']
        s.records[-1]['upload'] += 8*KIB
        row, = s.poll(3.4)
        self.assertEqual((row['threshold_basis'], row['initial_upload_bytes'], row['baseline_source']),
                         (fast.OPEN_TOTAL, 590*KIB, 'flow_open'))
        self.assertEqual((row['upload'], row['connection_upload_bytes'], row['observed_seconds']),
                         (8*KIB, 598*KIB, .3))
        self.assertEqual(row['history_metrics']['upload'] - old_group, 8*KIB)
        harness = firewall_tests.FirewallTests()
        harness.setUp()
        fw = harness.firewall
        fw.neighbours = lambda *_: row['mac']
        exact = dict(id=row['ct_id'], tuple=ct.flow_tuple(row), upload_bytes=598*KIB, download_bytes=1024)
        fw.resolver = lambda _: exact
        row['prior_upload_observed'] = 3.3  # Even two polls cannot waive this path's final growth check.
        self.assertIsNone(fw.install(row, 30, 3.45))
        self.assertEqual(fw.install_outcome, 'awaiting_upload_growth')
        exact['upload_bytes'] += 4*KIB
        self.assertEqual(fw.install(row, 30, 3.45)['ct_id'], row['ct_id'])

    def test_small_fresh_open_reaches_recheck_at_64_kib_and_observe_logs_the_measured_delta(self):
        s, _ = self.opened_wave(initial=56*KIB, mode='observe')
        s.records[-1]['upload'] += 8*KIB
        row, = s.poll(3.4)
        self.assertEqual((row['connection_upload_bytes'], row['upload'], row['decision']), (64*KIB, 8*KIB, 'observe'))
        with tempfile.TemporaryDirectory() as directory:
            worker = Worker(s.settings, engine=s.stream.engine, firewall=FakeFirewall(), runtime_dir=directory,
                            clock=lambda: 3.4, wall=lambda: BASE+3.4)
            worker.fast, worker.connected, worker.applied_generation = s.observer, True, 0
            worker.evaluate(3.4)
            self.assertEqual(worker.firewall.calls, [])
            record = worker.observations.recent[0]
            self.assertEqual((record['outcome'], record['initial_upload_bytes'], record['upload']),
                             ('would_block', 56*KIB, 8*KIB))

    def test_open_probe_budget_and_slow_dumps_fall_back_to_regular_polling(self):
        s, _ = self.opened_wave()
        row = s.metadata[-1]
        with patch.object(ct, 'lookup', side_effect=ct.IdentityError('unavailable')) as probe:
            for i in range(12):
                s.observer.prime_open(dict(row, id='other%d' % i), 3.2)
            self.assertEqual(probe.call_count, fast.MAX_OPEN_PROBES - 1)
        s.observer.last_read_ms = 150
        self.assertFalse(s.observer.early_poll_due(3.5))
        s.observer.reset('source_gap')
        self.assertFalse(s.observer.openings or s.observer.active_cohorts)

    def test_opening_cannot_lend_old_idle_reversed_or_reused_counters(self):
        for case in ('old', 'idle', 'download', 'new_kernel_id', 'regression', 'cohort', 'source_gap'):
            with self.subTest(case=case):
                s, _ = self.opened_wave(age=10 if case == 'old' else 0)
                s.records[-1]['upload'] += 0 if case == 'idle' else 8*KIB
                if case == 'download':
                    s.records[-1]['download'] += 32*KIB
                if case == 'new_kernel_id':
                    s.records[-1]['id'] += 1
                if case == 'regression':
                    s.records[-1]['upload'] = 500*KIB
                if case == 'cohort':
                    s.metadata[-1]['cohort'] = 'b'*24
                if case == 'source_gap':
                    s.observer.reset()
                self.assertFalse(s.poll(3.4))

    def test_protected_openings_do_not_probe_and_late_veto_discards_baseline(self):
        for fields in ({'detected_protocol_name': 'WireGuard'}, {'proxy': True}, {'shared_transport': True},
                       {'host_server_name': 'private.example'}, {'local_mac': '02:22:33:44:55:66'}):
            s, count = self.opened_wave(fields=fields, allow_domains=['private.example'],
                                        allow_devices=['02:22:33:44:55:66'])
            self.assertEqual(count, 0)
            s.records[-1]['upload'] += 700*KIB
            self.assertFalse(s.poll(3.4))
        s, count = self.opened_wave()
        self.assertEqual(count, 1)
        s.metadata[-1]['guards'] = ['allowlisted']
        s.records[-1]['upload'] += 64*KIB
        self.assertFalse(s.poll(3.4))
        self.assertFalse(s.observer.openings)

    def test_short_flow_can_confirm_second_growth_in_the_exact_kernel_get(self):
        scenario = Scenario.continuing_wave()
        row, = scenario.poll(5, 64*KIB, KIB)
        self.assertNotIn('prior_upload_observed', row)
        for extra_up, extra_down, reason in ((0, 0, 'awaiting_upload_growth'),
                                            (1024, 0, 'awaiting_upload_growth'),
                                            (4*KIB, 16*KIB, 'upload_direction_changed'),
                                            (-1, 0, 'counter_recheck_incomplete'),
                                            (4*KIB, KIB, 'installed')):
            with self.subTest(extra_up=extra_up, extra_down=extra_down):
                harness = firewall_tests.FirewallTests()
                harness.setUp()
                fw = harness.firewall
                fw.neighbours = lambda *_: row['mac']
                fw.resolver = lambda r: dict(id=r['ct_id'], tuple=ct.flow_tuple(r),
                    upload_bytes=r['connection_upload_bytes']+extra_up,
                    download_bytes=r['connection_download_bytes']+extra_down)
                self.assertEqual(bool(fw.install(row, 30, 5.1)), reason == 'installed')
                self.assertEqual(fw.install_outcome, reason)
                self.assertEqual(bool(fw.leases), reason == 'installed')

    def test_two_fresh_counter_increases_remove_the_extra_install_wait(self):
        scenario = Scenario()
        row = scenario.burst()[0]
        harness = firewall_tests.FirewallTests()
        harness.setUp()
        harness.identifier = row['ct_id']
        harness.firewall.neighbours = lambda *_: row['mac']
        self.assertEqual(harness.firewall.install(row, 30, 3)['ct_id'], row['ct_id'])
        self.assertFalse(harness.firewall.pending_identity)

    def test_fast_candidate_with_one_recent_increase_still_waits(self):
        scenario = Scenario()
        row = scenario.burst()[0]
        harness = firewall_tests.FirewallTests()
        harness.setUp()
        harness.identifier = row['ct_id']
        harness.firewall.neighbours = lambda *_: row['mac']
        row.pop('prior_upload_observed')
        self.assertIsNone(harness.firewall.install(row, 30, 3))
        self.assertTrue(harness.firewall.pending_identity)

    def test_kernel_id_reuse_is_rechecked_before_install(self):
        harness = firewall_tests.FirewallTests()
        harness.setUp()
        row = dict(ROW, evidence_source='conntrack_fast', ct_id=456)
        self.assertIsNone(harness.firewall.install(row, 30, 100))
        self.assertIn('identity changed', harness.firewall.error)
        self.assertFalse(harness.firewall.leases)


if __name__ == '__main__':
    unittest.main()
