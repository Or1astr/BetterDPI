"""Exact identity and conditional uplink regressions. FakeNft never alters the host."""
import unittest
from unittest.mock import Mock

import test_anti_pcdn_firewall as kernel
from test_anti_pcdn_fast import Scenario
from anti_pcdn import conntrack as ct, fast
from anti_pcdn.firewall import FirewallError, HANDOFF_LEASE_SECONDS, MAX_DEVICE_LEASES, uses_conditional_budget
from anti_pcdn.scoring import KIB, MIB


def sparse_candidate(*, returning=False, first=384*KIB, second=576*KIB, gap=5, sibling=None, **settings):
    """Real fast ledger with continuous polling but two separated transfers."""
    scenario = Scenario(1, **settings)
    row = scenario.metadata[0]
    row.update(protocol='UDP', application='', host='', dport=34000)
    peers = ['11.%d.0.1' % (i + 1) for i in range(4)]
    if returning:
        row['peer'] = peers[0]
    scenario.records[0].update(tuple=ct.flow_tuple(row), upload=768*KIB, download=8*KIB)
    for stamp in (1, 2, 3):
        scenario.observer.history.record([(row['cohort'], p, 192*KIB, KIB) for p in peers], stamp)
    scenario.poll(100)
    scenario.poll(101, first, min(first // 64, KIB))
    for stamp in range(102, 101 + gap):
        scenario.poll(stamp)
    scenario.poll(101 + gap, second, min(second // 64, KIB))
    if sibling is not None:
        named = dict(row, id='named', cohort='separate', peer='13.1.1.2', dport=34567,
                     host='sibling.example.org')
        scenario.metadata.append(dict(named, **sibling))
    candidate, = scenario.observer.candidates(101 + gap, scenario.metadata)
    return candidate


def environment(row, *, wan=True, audit=True, inbound=False):
    harness = kernel.FirewallTests()
    harness.setUp()
    if wan:
        harness.enable_scoped_forwarding()
    fw = harness.firewall
    identity = ct.flow_tuple(row)
    exact = dict(id=row['ct_id'], tuple=ct.reverse(identity) if inbound else identity,
                 lan_direction='reply' if inbound else 'original',
                 upload_bytes=row['connection_upload_bytes'], download_bytes=row['connection_download_bytes'])
    fw.resolver = Mock(return_value=exact)
    fw.neighbours = lambda *_: row['mac']
    fw.audit = Mock(return_value=True) if audit else None
    return fw, harness.nft, exact


class IdentityRecheckTests(unittest.TestCase):
    def test_same_socket_names_are_scoped_but_explicit_guards_are_not(self):
        row = sparse_candidate(sibling={})
        fw, _, _ = environment(row)
        self.assertTrue(fw.install(row, 120, 106.1)['identity_growth_gate'])
        for sibling in (dict(guards=['allowlisted']), dict(guards=['unsupported_proxy']),
                        dict(guards=['protected_transport']), dict(host='video.example.org', protocol='RTP'),
                        dict(peer='11.0.0.3'), dict(dport=34000), dict(dport=51820),
                        dict(mac='02:12:23:34:45:56'), dict(application='Cloud')):
            with self.subTest(sibling=sibling):
                row = sparse_candidate(sibling=sibling)
                self.assertFalse(row['identity_gate_allowed'])
                fw, _, _ = environment(row)
                self.assertIsNone(fw.install(row, 120, 106.1))

    def test_two_separated_transfers_arm_on_first_exact_get_only_for_new_growth(self):
        for returning in (False, True):
            for increase in (0, 128*KIB):
                with self.subTest(returning=returning, increase=increase):
                    row = sparse_candidate(returning=returning)
                    self.assertEqual(row['detection_path'], 'returning_peer' if returning else 'rotating_peers')
                    self.assertNotIn('prior_upload_observed', row)
                    fw, nft, exact = environment(row)
                    exact['upload_bytes'] += increase
                    exact['download_bytes'] += increase // 64
                    lease = fw.install(row, 120, 106.1)
                    self.assertTrue(lease, fw.error)
                    self.assertTrue(lease['identity_growth_gate'])
                    self.assertTrue(fw.audit.call_args.kwargs['identity_growth_gate'])
                    self.assertNotIn('handoff_gate', lease)
                    self.assertFalse(fw.pending_identity or fw.probes)
                    fw.resolver.assert_called_once_with(row)
                    gate = lease['packet_growth']
                    self.assertEqual(gate['seconds'], HANDOFF_LEASE_SECONDS)
                    script, = [body for args, body in nft.calls if body and '-c' not in args and ' by_id {' in body
                               and body.startswith('add chain')]
                    self.assertIn('timeout 15s : jump ' + lease['chain'], script)
                    self.assertNotIn('@pending_uploads', script)
                    self.assertNotIn('_live', script)
                    rules = [line for line in script.splitlines() if line.startswith('add rule')]
                    limits = [(gate['min_upload'], gate['max_download']), *gate['burst_limits']]
                    self.assertEqual(len(rules), 3)
                    self.assertEqual(len(limits), len(rules))
                    for line, (floor, ceiling) in zip(rules, limits):
                        self.assertGreaterEqual(floor - exact['upload_bytes'], 16*KIB)
                        self.assertGreaterEqual(floor - exact['upload_bytes'], 16*(ceiling-exact['download_bytes']))
                        self.assertGreaterEqual(floor - row['connection_upload_bytes'],
                                                16*(ceiling-row['connection_download_bytes']))
                        self.assertGreaterEqual(floor, 16*ceiling)
                        self.assertIn('ct original bytes >= %d ct reply bytes <= %d' % (floor, ceiling), line)
                        self.assertIn('ct direction original', line)
                        self.assertIn('meta iifname "br-lan" meta oif 7 meta ipsec missing rt ipsec missing', line)
                        self.assertIn('meta mark 0 ct mark 0', line)
                        self.assertIn('dropped_upload drop', line)
                    self.assertEqual(fw.install(row, 600, 106.5)['expires'], lease['expires'])
                    fw.resolver.assert_called_once_with(row)

    def test_heartbeat_never_completes_an_unconditional_lease(self):
        for gap in (1, 5):
            with self.subTest(gap=gap):
                row = sparse_candidate(first=768*KIB, second=86, gap=gap)
                fw, nft, exact = environment(row)
                self.assertIsNone(fw.install(row, 120, row['last_observed']))
                self.assertEqual(fw.install_outcome, 'awaiting_upload_growth')
                self.assertFalse(nft.elements or fw.probes)
                # A timer and another heartbeat still cannot promote it.
                row['last_observed'] += 4
                exact['upload_bytes'] += 86
                self.assertIsNone(fw.install(row, 120, row['last_observed']))
                self.assertFalse(nft.elements or fw.probes)

    def test_first_keepalive_cannot_supply_the_recent_pair(self):
        row = sparse_candidate(first=86, second=640*KIB, gap=1)
        self.assertNotIn('prior_upload_observed', row)
        fw, _, _ = environment(row)
        lease = fw.install(row, 120, row['last_observed'])
        self.assertTrue(lease and lease['identity_growth_gate'], fw.error)
        self.assertEqual(lease['packet_growth']['seconds'], HANDOFF_LEASE_SECONDS)

    def test_recent_pair_of_real_bursts_preserves_the_existing_ttl(self):
        row = sparse_candidate(gap=1)
        self.assertIn('prior_upload_observed', row)
        fw, _, _ = environment(row)
        lease = fw.install(row, 120, row['last_observed'])
        self.assertTrue(lease, fw.error)
        self.assertNotIn('packet_growth', lease)
        self.assertGreaterEqual(lease['expires'], row['last_observed']+120)

    def test_missing_proof_unsupported_paths_and_protected_transports_do_not_get_a_shortcut(self):
        base = sparse_candidate()
        for changes in (dict(proto=6), dict(protocol='RTP'), dict(application='WebRTC'), dict(dport=443),
                        dict(dport=51820), dict(sport=41641), dict(host='cloud.example'), dict(protocol='QUIC'),
                        dict(guards=['allowlisted']), dict(guards=['unsupported_proxy']), dict(closed=True),
                        dict(guards=['protected_transport']), dict(guards=['shared_transport']),
                        dict(threshold_met=False), dict(decision='observe'), dict(identity_gate_allowed=False),
                        dict(history_metrics={}), dict(upload_observations=1),
                        dict(required_upload_bytes=1), dict(evidence_source='unverified'),
                        dict(latest_upload_bytes=0), dict(latest_download_bytes=True),
                        dict(latest_download_bytes=512*KIB), dict(aggregation='per_port'),
                        *[dict(history_metrics=dict(base['history_metrics'], **update)) for update in (
                            dict(networks=3), dict(serving_peers=3), dict(active_observations=2),
                            dict(distributed_upload=2*MIB-1))]):
            with self.subTest(changes=changes):
                row = dict(base, **changes)
                fw, nft, _ = environment(row)
                self.assertIsNone(fw.install(row, 120, 106.1))
                self.assertFalse(nft.elements)
        for setup in (dict(wan=False), dict(audit=False), dict(inbound=True)):
            with self.subTest(setup=setup):
                fw, nft, _ = environment(base, **setup)
                self.assertIsNone(fw.install(base, 120, 106.1))
                self.assertFalse(nft.elements)
        row = sparse_candidate(allow_domains=['allow.example'])
        fw, nft, _ = environment(row)
        self.assertIsNone(fw.install(row, 120, 106.1))
        self.assertFalse(nft.elements)

    def test_changed_identity_staleness_and_reversed_traffic_keep_the_veto(self):
        for case in ('id', 'tuple', 'counter', 'down', 'no_up', 'stale', 'mac', 'vpn', 'marked', 'offloaded',
                     'missing_id', 'regressed_reply', 'counter_limit', 'direction', 'unsupported', 'no_hooks', 'compile'):
            with self.subTest(case=case):
                row = sparse_candidate()
                fw, nft, exact = environment(row)
                now = 106.1
                if case == 'id':
                    exact['id'] += 1
                elif case == 'tuple':
                    exact['tuple'] = ct.flow_tuple(dict(row, dport=row['dport'] + 1))
                elif case == 'counter':
                    exact['upload_bytes'] -= 1
                elif case == 'down':
                    exact['download_bytes'] += 96*KIB
                elif case == 'no_up':
                    exact.pop('upload_bytes')
                elif case == 'stale':
                    now += fast.FRESH_SAMPLE_SECONDS
                elif case == 'mac':
                    fw.neighbours = lambda *_: None
                elif case == 'vpn':
                    nft.route = [{'dev':'test-tun'}]
                elif case == 'marked':
                    nft.route = [{'dev':'wan', 'mark':1}]
                elif case == 'offloaded':
                    fw.resolver.side_effect = ct.IdentityError('offloaded')
                elif case == 'missing_id':
                    row['ct_id'] = True
                elif case == 'regressed_reply':
                    exact['download_bytes'] -= 1
                elif case == 'counter_limit':
                    exact['upload_bytes'] = (1 << 63)-1
                elif case == 'direction':
                    exact['lan_direction'] = 'reply'
                elif case == 'unsupported':
                    fw.growth_gate_supported = False
                elif case == 'no_hooks':
                    fw.handoff_supported = False
                elif case == 'compile':
                    def runner(args, body=None):
                        if '-c' in args and body.startswith('add chain'):
                            raise FirewallError('no accounting')
                        return nft(args, body)
                    fw.runner = runner
                self.assertIsNone(fw.install(row, 120, now))
                self.assertFalse(nft.elements or fw.leases)
                if case == 'compile':
                    self.assertFalse(fw.growth_gate_supported)

    def test_late_heartbeat_cannot_reuse_an_old_identity_probe(self):
        row = sparse_candidate()
        fw, nft, exact = environment(row, wan=False)
        self.assertIsNone(fw.install(row, 120, 106.1))
        self.assertIn(row['id'], fw.probes)
        row.update(last_observed=111, latest_upload_bytes=86, latest_download_bytes=0)
        exact['upload_bytes'] += 86
        self.assertIsNone(fw.install(row, 120, 111.1))
        self.assertFalse(fw.probes or nft.elements)

    def test_sparse_identity_gate_can_be_revoked_but_does_not_create_witnesses(self):
        row = sparse_candidate()
        fw, _, _ = environment(row)
        lease = fw.install(row, 120, 106.1)
        observer = Scenario(1).observer
        observer.track_lease(row, lease)
        self.assertEqual(lease['live_cohort'], row['cohort'])
        self.assertEqual(lease['_handoff']['generation'], observer.generation)
        self.assertEqual(lease['_handoff']['receivers'], {row['peer']})
        self.assertEqual(lease['_handoff']['sports'], {row['sport']})
        self.assertNotIn('_witnessed', lease)
        observer.confirm_upload(lease, 106.5)
        self.assertFalse(observer.confirmed or observer.resume_hints)

    def test_shared_budget_preserves_a_slot_for_original_reverification(self):
        row = sparse_candidate()
        fw, nft, exact = environment(row)
        fw._prepare(106)
        names = ('handoff_gate', 'fixed_growth_gate', 'identity_growth_gate')
        for i in range(MAX_DEVICE_LEASES // 2):
            fw.leases[str(i)] = dict(mac=row['mac'], ct_id=100+i, expires=200, **{names[i % 3]: True})
        self.assertTrue(all(uses_conditional_budget(l) for l in fw.leases.values()))
        self.assertFalse(uses_conditional_budget({'packet_growth': {'seconds': 5}}))
        self.assertIsNone(fw.install(row, 120, 106.1))
        self.assertEqual(fw.install_outcome, 'identity_wait')
        self.assertFalse(nft.elements)
        row.update(last_observed=110, latest_upload_bytes=128*KIB, latest_download_bytes=0)
        exact['upload_bytes'] += 128*KIB
        row['connection_upload_bytes'] = exact['upload_bytes']
        lease = fw.install(row, 120, 110.1)
        self.assertTrue(lease, fw.error)
        self.assertFalse(uses_conditional_budget(lease))
        self.assertNotIn('packet_growth', lease)

    def test_replayed_or_reversed_counters_do_not_promote_the_original_probe(self):
        for delta, reverse in ((0, 0), (-1024, 0), (86, 0), (128*KIB, 64*KIB), (128*KIB, -1)):
            with self.subTest(delta=delta, reverse=reverse):
                row = sparse_candidate()
                fw, nft, exact = environment(row)
                fw.growth_gate_supported = False
                exact['upload_bytes'] += 256*KIB
                exact['download_bytes'] += 4*KIB
                self.assertIsNone(fw.install(row, 120, 106.1))
                self.assertEqual(fw.install_outcome, 'identity_wait')
                exact['upload_bytes'] += delta
                exact['download_bytes'] += reverse
                row.update(last_observed=110, latest_upload_bytes=128*KIB, latest_download_bytes=0,
                           connection_upload_bytes=exact['upload_bytes'],
                           connection_download_bytes=exact['download_bytes'])
                self.assertIsNone(fw.install(row, 120, 110.1))
                self.assertFalse(nft.elements or fw.leases)


if __name__ == '__main__':
    unittest.main()
