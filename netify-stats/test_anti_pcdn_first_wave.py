"""Synthetic first-wave counters and mock nftables. No network traffic."""
import tempfile
import unittest
from unittest.mock import Mock, patch

from test_anti_pcdn_fast import Scenario
from test_anti_pcdn_identity_recheck import environment
from test_anti_pcdn_runtime import FakeFirewall
from anti_pcdn import conntrack, fast, firewall
from anti_pcdn.runtime import Worker
from anti_pcdn.scoring import KIB, MIB


def scenario(**settings):
    s = Scenario(3, **settings)
    for n, row in enumerate(s.metadata):
        row.update(protocol='Unknown', application='', peer='11.0.%d.1' % n,
                   dport=(2048, 42001, 42002)[n])
        s.records[n]['tuple'] = conntrack.flow_tuple(row)
    return s


def step(s, now, sent, received=None):
    for n, record in enumerate(s.records):
        record['upload'] += sent[n] * KIB
        record['download'] += (received[n] if received else int(sent[n] > 0)) * KIB
    s.observer.poll(s.metadata, now)
    return s.observer.candidates(now, s.metadata)


def hint(s, **changes):
    row = s.metadata[0]
    old = frozenset('11.1.%d.1' % i for i in range(4))
    value = dict(lease='old', sport=row['sport'], ip=row['ip'], scope=row['scope'],
                 networks=frozenset(map(fast.receiver_network, old)), receivers=old,
                 after=0, expires=20)
    value.update(changes)
    s.observer.resume_hints[row['cohort']] = value
    return value


def parallel(s, rates=(256, 256, 256), resume=None):
    s.poll(0)
    if resume is not None:
        hint(s, **resume)
    for now in range(1, 4):
        rows = step(s, now, rates)
    return rows


def exact(row):
    return dict(id=row['ct_id'], lan_direction='original', tuple=conntrack.flow_tuple(row),
                upload_bytes=row['connection_upload_bytes'], download_bytes=row['connection_download_bytes'])


class FirstWaveTests(unittest.TestCase):
    def test_three_sustained_receivers_get_only_their_own_gates(self):
        s = scenario()
        s.poll(0)
        self.assertFalse(step(s, 1, (256, 256, 256)))
        self.assertFalse(step(s, 2, (256, 256, 256)))
        rows = step(s, 3, (256, 256, 256))
        self.assertEqual(len(rows), 3)
        self.assertEqual({r['threshold_basis'] for r in rows}, {fast.BALANCED})
        self.assertEqual({r['decision'] for r in rows}, {'block'})
        self.assertEqual(rows[0]['metrics']['upload'], 2304 * KIB)
        self.assertEqual(rows[0]['metrics']['distributed_upload'], 1536 * KIB)
        self.assertFalse(s.observer.history.summaries(3)[rows[0]['cohort']]['ready'])
        self.assertFalse(s.observer.candidates(3.1))  # No fresh protection metadata.
        self.assertFalse(step(s, 4, (0, 0, 0)))

    def test_staggered_senders_do_not_authorize_a_single_burst(self):
        s = scenario()
        s.poll(0, 8 * MIB, 2 * KIB)  # Initial counters contribute nothing.
        self.assertFalse(step(s, 1, (560, 0, 0), (4, 0, 0)))
        self.assertFalse(step(s, 2, (0, 1840, 0), (0, 14, 0)))
        self.assertFalse(step(s, 3, (0, 0, 144)))
        target, = step(s, 4, (0, 0, 32))
        self.assertEqual(target['id'], s.metadata[2]['id'])
        self.assertEqual(target['upload'], 176 * KIB)
        self.assertEqual(target['metrics']['upload'], 2576 * KIB)
        self.assertEqual(target['connection_upload_bytes'], 8 * MIB + 176 * KIB)
        self.assertEqual(target['upload_observations'], 2)

    def test_no_group_if_a_receiver_is_tiny_or_only_old_or_download_dominant(self):
        for rates in ((2000, 64, 64), (1024, 512, 42), (512, 42, 512), (200, 200, 200)):
            with self.subTest(rates=rates):
                self.assertFalse(parallel(scenario(threshold=1), rates))
        for down in ((1, 1, 17), (1, 1, 0)):
            with self.subTest(down=down):
                s = scenario()
                s.poll(0)
                for t in range(1, 4):
                    self.assertFalse(step(s, t, (256, 256, 256), down))
        s = scenario()
        s.poll(0)
        self.assertFalse(step(s, 1, (2048, 0, 0)))
        for t in range(2, 16):
            self.assertFalse(step(s, t, (0, 512, 512) if t >= 13 else (0, 0, 0)))

    def test_distinct_networks_ports_and_fresh_original_ids(self):
        for case in ('prefix', 'same_port', 'guarded_port', 'low_port', 'inbound',
                     'marked', 'closed', 'warmup', 'replaced', 'counter_reset', 'other_cohort'):
            with self.subTest(case=case):
                s = scenario()
                row, record = s.metadata[1], s.records[1]
                if case == 'prefix':
                    row['peer'] = '11.0.0.99'
                if case in ('same_port', 'guarded_port', 'low_port'):
                    row['dport'] = {'same_port': 2048, 'guarded_port': 51820, 'low_port': 443}[case]
                record['tuple'] = conntrack.flow_tuple(row)
                for stamp in (0, 1, 2):
                    s.poll(stamp, 256 * KIB, KIB)
                if case == 'inbound':
                    record.update(tuple=conntrack.reverse(record['tuple']), reply=record['tuple'])
                if case == 'marked':
                    record['excluded'] = True
                if case == 'closed':
                    row['closed'] = True
                if case == 'warmup':
                    row['guards'] = ['warming_up']
                if case == 'replaced':
                    record['id'] += 30
                if case == 'counter_reset':
                    record['upload'] = 0
                if case == 'other_cohort':
                    row['cohort'] = 'unrelated'
                self.assertFalse(step(s, 3, (256, 256, 256)))

    def test_late_sibling_veto_and_opt_out(self):
        s = scenario()
        self.assertTrue(parallel(s))
        for fields in ([dict(guards=[guard]) for guard in fast.REVOKING_GUARDS] +
                       [dict(protocol='RTP'), dict(protocol='QUIC'), dict(application='Video'),
                        dict(application='Cloud'), dict(host='sync.example.net')]):
            with self.subTest(fields=fields):
                sibling = dict(s.metadata[1], id='other', peer='11.3.0.2', dport=23000, **fields)
                self.assertFalse(s.observer.candidates(3.1, [*s.metadata, sibling]))
        self.assertFalse(parallel(scenario(allow_domains=['cdn.example.org'])))
        self.assertFalse(parallel(scenario(allow_devices=[s.metadata[0]['mac']])))
        for settings in ({'mode': 'observe'}, {'threshold': 81}):
            self.assertEqual({row['decision'] for row in parallel(scenario(**settings))}, {'observe'})

    def test_unrelated_host_does_not_mask_the_socket_or_contribute_evidence(self):
        s = scenario()
        self.assertTrue(parallel(s))
        named = dict(s.metadata[1], id='named', peer='12.0.0.20', dport=27000,
                     cohort='separate', host='other.example.org')
        proposals = s.observer.candidates(3.1, [*s.metadata, named])
        self.assertEqual({r['id'] for r in proposals}, {r['id'] for r in s.metadata})
        self.assertTrue(all(r['metrics']['peers'] == 3 and not r['host'] for r in proposals))
        for change in (dict(mac='02:00:00:00:00:03'), dict(dport=42001), dict(peer='11.0.2.99'),
                       dict(guards=['protected_transport']), dict(guards=['allowlisted']),
                       dict(application='Video'), dict(protocol='STUN')):
            with self.subTest(change=change):
                self.assertFalse(s.observer.candidates(3.1, [*s.metadata, dict(named, **change)]))

    def test_read_failure_loses_the_short_proof(self):
        s = scenario()
        s.poll(0)
        step(s, 1, (512, 512, 512))
        step(s, 2, (512, 512, 512))
        original = s.observer.reader
        s.observer.reader = Mock(side_effect=OSError('unavailable'))
        self.assertFalse(step(s, 3, (512, 512, 512)))
        s.observer.reader = original
        for stamp in (4, 5, 6):
            self.assertFalse(step(s, stamp, (512, 512, 512)))
        self.assertEqual(len(step(s, 7, (512, 512, 512))), 3)

    def test_resumption_requires_fresh_new_networks_on_same_socket(self):
        self.assertFalse(parallel(scenario(), (48, 48, 48)))
        for changes in ({'after': 1}, {'sport': 40001}, {'expires': 3}, {'lease': ''},
                        {'networks': {'11.0.1.0/24'}}):
            with self.subTest(changes=changes):
                self.assertFalse(parallel(scenario(), (48, 48, 48), resume=changes))
        s = scenario()
        rows = parallel(s, (48, 48, 48), resume={})
        self.assertEqual(len(rows), 3)
        self.assertEqual({r['threshold_basis'] for r in rows}, {fast.RESUMED})
        self.assertEqual({r['anchor_lease'] for r in rows}, {'old'})
        self.assertEqual(rows[0]['metrics']['distributed_upload'], 384 * KIB)
        self.assertFalse(parallel(scenario(), (42, 42, 42), resume={}))

    def test_only_verified_uplink_growth_can_drop_and_no_other_peer_inherits(self):
        for resumed in (False, True):
            with self.subTest(resumed=resumed):
                s = scenario()
                row = (parallel(s, (48, 48, 48), resume={}) if resumed else parallel(s))[0]
                fw, nft, _ = environment(row)
                lease = fw.install(row, 120, 3.1)
                self.assertTrue(lease, fw.error)
                self.assertEqual(lease['packet_growth']['seconds'], 5)
                self.assertNotIn('handoff_gate', lease)
                writes = [data for args, data in nft.calls if data and '-c' not in args]
                rule, = [line for data in writes for line in data.splitlines()
                         if lease['chain'] in line and line.startswith('add rule')]
                self.assertNotIn('add @', rule)
                for check in ('ct direction original', 'meta oif 7', 'meta mark 0 ct mark 0',
                              'ct original bytes >= %d' % (row['upload']+16*KIB),
                              'ct reply bytes <= %d' % (row['download']+KIB)):
                    self.assertIn(check, rule)
                cohort = row['cohort']
                s.observer.witnesses[cohort] = tuple((i, str(i)) for i in range(4))
                s.observer.track_lease(row, lease)
                s.observer.confirm_upload(lease, 3.2)
                self.assertFalse(s.observer.confirmed)
                self.assertNotIn('_witnessed', lease)
                self.assertFalse(s.observer.inline_proofs(3.2))
                self.assertEqual(len(lease['_handoff']['receivers']), 7 if resumed else 3)

    def test_resumed_rules_cannot_outlive_the_hint_even_on_slow_compile(self):
        row = parallel(scenario(), (48, 48, 48), resume={})[0]
        for remaining, slow, expected in ((2.5, False, 2), (1.99, False, 0), (.9, False, 0), (2.5, True, 0)):
            with self.subTest(remaining=remaining, slow=slow), patch(
                    'anti_pcdn.firewall.time.monotonic', return_value=100.0) as timer:
                fw, nft, _ = environment(row)
                def runner(args, data=None):
                    if slow and '-c' in args and data and data.startswith('add chain'):
                        timer.return_value += 1
                    return nft(args, data)
                fw.runner = runner
                lease = fw.install(dict(row, _resume_until=3 + remaining), 120, 3)
                self.assertEqual(lease['packet_growth']['seconds'] if lease else 0, expected)
                if not expected:
                    self.assertFalse(nft.elements)
                if slow:
                    self.assertEqual(fw.install_outcome, 'candidate_stale')

    def test_reappearing_tuple_needs_fresh_measured_bytes(self):
        s = scenario()
        s.poll(0)
        step(s, 1, (640, 0, 0))
        old = s.records.pop()
        old['upload'], old['download'] = 512*KIB, KIB
        s.records.append(old)
        step(s, 2, (0, 0, 0))
        before = s.records.pop()
        step(s, 3, (32, 1024))
        s.records.append(before)
        self.assertFalse(step(s, 4, (32, 1024, 0)))
        self.assertTrue(step(s, 5, (32, 1024, 512)))

    def test_final_get_rejects_turnaround_and_missing_evidence(self):
        row = parallel(scenario())[0]
        current = exact(row)
        for changes in ({'download_bytes': row['download'] + 2*KIB}, {'lan_direction': 'reply'},
                        {'upload_bytes': row['upload']-1}, {'download_bytes': 0}):
            self.assertIsNone(firewall.handoff_growth_limits(row, dict(current, **changes)))
        for changes in ({'threshold_met': False}, {'decision': 'observe'}, {'upload_observations': 1},
                        {'guards': ['protected_transport']}, {'_support': row['_support'][:1]},
                        {'latest_upload_bytes': 86}, {'metrics': dict(row['metrics'], networks=2)},
                        {'threshold_basis': fast.RESUMED}, {'metrics': None},
                        {'_support': [row['_support'][0], row['_support'][0]]}):
            self.assertIsNone(firewall.handoff_growth_limits(dict(row, **changes), current))
        first, other = row['_support']
        for port in (443, 3478, 51820):
            changed = dict(row, _support=((first[0], port, *first[2:]), other))
            self.assertIsNone(firewall.handoff_growth_limits(changed, current))

    def test_late_protected_alias_also_vetoes_a_different_supporting_socket(self):
        s = scenario()
        for n, member in enumerate(s.metadata):
            member['sport'] += n
            s.records[n]['tuple'] = conntrack.flow_tuple(member)
        rows = parallel(s)
        self.assertEqual(len(rows), 3)
        target, witness = rows[:2]
        with tempfile.TemporaryDirectory() as directory:
            worker = Worker(s.settings, engine=s.stream.engine, firewall=FakeFirewall(),
                            runtime_dir=directory, clock=lambda: 3.2)
            worker.fast = s.observer
            lease = worker.firewall.install(target, 5, 3.1)
            worker.fast.track_lease(target, lease)
            self.assertEqual(lease['_handoff']['sports'], {m['sport'] for m in s.metadata})
            alias = dict(witness, id='alias', peer='11.4.1.7', mac='02:00:00:00:00:07',
                         protocol='RTP', guards=['protected_transport'])
            self.assertTrue(worker.revoke_protected(3.2, [dict(alias, sport=65000)]))
            self.assertTrue(worker.firewall.leases)
            self.assertTrue(worker.revoke_protected(3.3, [alias]))
            self.assertFalse(worker.firewall.leases)

    def test_late_witness_protection_releases_exact_rule(self):
        s = scenario()
        row = parallel(s)[0]
        with tempfile.TemporaryDirectory() as directory:
            worker = Worker(s.settings, engine=s.stream.engine, firewall=FakeFirewall(),
                            runtime_dir=directory, clock=lambda: 3.2)
            worker.fast = s.observer
            lease = worker.firewall.install(row, 5, 3.1)
            worker.fast.track_lease(row, lease)
            witness = next(m for m in s.metadata if m['id'] != row['id'])
            protected = dict(witness, sport=42060, guards=['protected_transport'])
            self.assertTrue(worker.revoke_protected(3.2, [protected]))
            self.assertFalse(worker.firewall.leases)


if __name__ == '__main__':
    unittest.main()
