"""Offline group lifecycle, transactional safety and counterfactual bounds."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from replay_anti_pcdn import (KIB, MIB, LIMIT, MAC, Transfer, VirtualWire, aggregate,
                               audit_summary, parallel, reconstruction, replay, rotation)
from anti_pcdn import conntrack, wave
from anti_pcdn.firewall import MAX_SCRIPT_BYTES, FirewallError, run_bounded
from anti_pcdn.fast import WAITING_SOCKET


class WaveTests(unittest.TestCase):
    def wire(self, flows=None, **settings):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return VirtualWire(flows or parallel(), directory.name, 30, settings)

    def replay_plans(self):
        wire = self.wire()
        batches = []
        install = wire.fw.install_wave
        def capture(rows, *args):
            batches.append(rows)
            return install(rows, *args)
        with patch.object(wire.fw, 'install_wave', side_effect=capture):
            wire.run()
        self.assertTrue(batches)
        return batches[0]

    def test_group_byte_limit_counts_new_peers_after_first_drop(self):
        for duration, gap in ((1000, 500), (300, 250)):
            for delay in (30, 70):
                with self.subTest(duration=duration, delay=delay):
                    result = replay(rotation(interval=gap, length=duration), delay)
                    self.assertEqual(result['offered'], 12*MIB)
                    self.assertTrue(result['under_5_mib'], result)
                    self.assertTrue(result['all_members_stopped'], result)
                    self.assertEqual(result['hit_flows'], 24)
                    self.assertGreater(result['tail'], 0)
                    self.assertEqual(result['bytes_at_first'] + result['tail'], result['forwarded'])
                    self.assertLess(result['last_pass_ms'], result['last_drop_ms'])

    def test_one_atomic_batch_and_no_reverse_rules(self):
        wire = self.wire()
        stats = wire.run()
        self.assertTrue(stats['under_5_mib'])
        self.assertEqual((stats['hit_flows'], stats['transactions']), (8, 1))
        scripts = [s for args, s in wire.nft.calls if s and 'jump lease_' in s and '-c' not in args]
        self.assertEqual(len(scripts), 1)
        self.assertLessEqual(len(scripts[0].encode()), MAX_SCRIPT_BYTES)
        for line in scripts[0].splitlines():
            if ' drop ' in line:
                for key in ('meta iifname "br-lan"', 'ct direction original', 'meta oif 7',
                            'meta mark 0 ct mark 0', 'ct original proto-src', 'ct original proto-dst',
                            'meta ipsec missing rt ipsec missing', 'meta length >= 256'):
                    self.assertIn(key, line)
                self.assertNotIn('dropped_download drop', line)
        self.assertEqual(wire.received, sum(f.down for f in wire.flows))

    def test_cold_spike_and_late_identification_are_not_reported_as_passes(self):
        for result in (replay(parallel(16, 250)), replay(rotation(interval=250, length=300), metadata_ms=100),
                       replay(rotation(interval=250, length=300), metadata_ms=200)):
            self.assertFalse(result['under_5_mib'])
            self.assertGreater(result['forwarded'], LIMIT)
        self.assertFalse(replay(parallel(4, 1000, 32*KIB))['under_5_mib'])

    def test_guards_and_benign_traffic(self):
        for name in ('RTP', 'WebRTC', 'RTCP', 'SRTP', 'HLS', 'Netify.Zoom', 'FaceTime',
                     'Microsoft Teams', 'WireGuard', 'Tailscale', 'OpenVPN', 'IPSec', 'SOCKS5', 'HTTP Proxy'):
            with self.subTest(label=name):
                result = replay(parallel(label=name))
                self.assertEqual((result['forwarded'], result['transactions']), (8*MIB, 0))
        for flows, settings in (
                (parallel(guard='proxy'), {}),
                (parallel(guard='allow-domain'), dict(allow_domains=['optout.example'])),
                (parallel(), dict(allow_devices=[MAC])),
                (parallel(), dict(threshold=100)),
                (parallel(), dict(mode='observe')),
                (parallel(network=3), {}),
                ([Transfer(0, 3000, MIB, 2*MIB) for _ in range(8)], {}),
                ([Transfer(0, 3000, MIB, MIB) for _ in range(8)], {}),
                ([Transfer(0, 3000, 8*MIB, 1000)] + [Transfer(0, 3000, 3000, 1000) for _ in range(40)], {})):
            with self.subTest(settings=settings):
                result = replay(flows, **settings)
                self.assertEqual(result['forwarded'], result['offered'])
                self.assertEqual(result['transactions'], 0)

    def test_audio_on_other_ports_never_lends_evidence_or_receives_a_lease(self):
        flows = parallel(8) + [Transfer(0, 4000, MIB, 2048, local=51000, label='WebRTC'),
                               Transfer(0, 4000, MIB, 2048, local=51001, guard='proxy')]
        wire = self.wire(flows)
        wire.run()
        self.assertTrue(wire.blocked)
        self.assertTrue(wire.blocked.isdisjoint((8, 9)))
        self.assertTrue(set(wire.nft.elements).isdisjoint((9, 10)))

    def test_observe_reports_conditional_only(self):
        wire = self.wire(mode='observe')
        wire.run()
        journal = wire.worker.observations.recent
        rows = [r for r in journal if r.get('detection_path') == wave.PATH]
        self.assertTrue(rows)
        self.assertTrue(all(not r['executed'] and r['outcome'] == 'would_arm' for r in rows))
        self.assertFalse(wire.nft.elements)

    def test_exact_batch_recheck_fails_closed_for_plans_open_for_traffic(self):
        plans = self.replay_plans()
        for reason in ('invalid_id', 'mark', 'reverse', 'tunnel', 'closed', 'other_cohort',
                       'missing_support', 'stale', 'mixed_device', 'duplicated', 'queue', 'guard', 'missing_ct'):
            with self.subTest(reason=reason):
                wire = self.wire()
                fw = wire.fw
                rows = [dict(x) for x in plans]
                now = rows[0]['last_observed']
                bad = rows[-1]
                if reason == 'tunnel':wire.nft.route = [{'dev':'vpn'}]
                if reason == 'closed':bad['closed'] = True
                if reason == 'other_cohort':bad['cohort'] = 'other'
                if reason == 'missing_support':bad['_support'] = ()
                if reason == 'mixed_device':bad['mac'] = '02:99:99:99:99:99'
                if reason == 'duplicated':bad['ct_id'] = rows[0]['ct_id']
                if reason == 'stale':bad['last_observed'] -= 1
                if reason == 'guard':bad['guards'] = ['protected_transport']
                def resolve(row):
                    exact = dict(id=row['ct_id'], tuple=conntrack.flow_tuple(row),
                                 upload_bytes=row['connection_upload_bytes'], download_bytes=row['connection_download_bytes'])
                    if row is bad:
                        if reason == 'invalid_id': exact['id'] += 100
                        if reason == 'mark':raise conntrack.IdentityError('marked')
                        if reason == 'reverse':exact['download_bytes'] += MIB
                        if reason == 'missing_ct':del exact['upload_bytes']
                    return exact
                fw.resolver = resolve
                calls = []
                def valid():
                    calls.append(1)
                    return reason != 'queue' or len(calls) <= len(rows) + 1
                self.assertFalse(fw.install_wave(rows, 120, now, valid))
                if reason == 'invalid_id':
                    self.assertEqual(fw.failed_member, bad['id'])
                    self.assertEqual(fw.install_outcome, 'connection_replaced')
                    self.assertFalse(fw.install_wave(rows,120,now,lambda:False))
                    self.assertIsNone(fw.failed_member)
                    self.assertEqual(fw.install_outcome, 'batch_invalidated')
                self.assertFalse(fw.leases or wire.nft.elements)
                self.assertEqual(wire.tx, 0)

    def test_partial_readback_rolls_back_every_identity(self):
        wire = self.wire()
        plans = self.replay_plans()
        wire.fw.resolver = lambda row:dict(id=row['ct_id'], tuple=conntrack.flow_tuple(row),
                    upload_bytes=row['connection_upload_bytes'], download_bytes=row['connection_download_bytes'])
        def partial(args, data=None):
            txt = wire.command(args, data)
            if 'map' in args and '-j' in args:
                value = json.loads(txt)
                value['nftables'][0]['map']['elem'].pop()
                return json.dumps(value)
            return txt
        wire.fw.runner = partial
        self.assertFalse(wire.fw.install_wave(plans, 120, plans[0]['last_observed'], lambda:True))
        self.assertEqual(wire.tx, 1)
        self.assertFalse(wire.fw.leases or wire.nft.elements)
        self.assertEqual(len(wire.fw.retired), 8)

    def test_late_protected_witness_withdraws_dependent_lease(self):
        wire = self.wire()
        wire.run()
        leases = wire.fw.leases
        self.assertTrue(leases)
        member = next(iter(leases.values()))
        guard = dict(member, id='changed', peer=next(iter(member['wave_peers'])),
                     sport=52000, guards=['protected_transport'])
        self.assertTrue(wire.worker.revoke_protected(4.1, [guard]))
        self.assertNotIn(member['id'], leases)

    def test_queue_arrival_between_write_and_readback_revokes_every_member(self):
        wire = self.wire()
        def interrupt(args, data=None):
            result = wire.command(args, data)
            if 'map' in args and '-j' in args and wire.tx:
                wire.worker.gap('disconnected')
                wire.worker.connected = False
            return result
        wire.fw.runner = interrupt
        wire.run()
        self.assertFalse(wire.nft.elements or wire.fw.leases)
        self.assertEqual(wire.worker.counters['wave_leases'], 0)

    def test_bounded_cursor_probe_and_state_reset(self):
        wire = self.wire(parallel(100))
        wire.run()
        planner = wire.worker.waves
        self.assertTrue(planner.counters['cohort_resets'])
        self.assertLessEqual(len(planner.cost), wave.MAX_PROBES_PER_SECOND)
        self.assertTrue(all(len(g.entries) <= wave.MEMBER_LIMIT for g in planner.groups.values()))
        planner.reset()
        self.assertFalse(planner.groups)
        self.assertFalse(planner.ready(10))

    def test_bounded_command_pipe(self):
        import sys
        command = [sys.executable, '-c', 'import sys;print(len(sys.stdin.buffer.read()))']
        self.assertEqual(int(run_bounded(command, 'x'*MAX_SCRIPT_BYTES)), MAX_SCRIPT_BYTES)
        with self.assertRaises(FirewallError):
            run_bounded(command, 'x'*(MAX_SCRIPT_BYTES + 1))

    def test_confirmed_wave_handoff_cannot_refresh_itself(self):
        wire = self.wire(parallel() + [Transfer(18000, 1200, 512*KIB, 500)])
        wire.run()
        group = next(iter(wire.worker.waves.groups.values()))
        self.assertEqual(wire.worker.waves.counters['confirmed'], 1)
        self.assertEqual(len(wire.blocked), 9)
        self.assertLessEqual(group.confirmed_until, 61)
        successor = next(l for l in wire.fw.leases.values() if l.get('derived'))
        original = group.confirmed_until
        wire.worker.waves.confirm(successor, 19.3)
        self.assertEqual(group.confirmed_until, original)
        self.assertTrue(group.expired(original + 1))
        wire.worker.waves.veto(dict(successor, guards=['allowlisted']))
        self.assertFalse(wire.worker.waves.groups)

    def test_only_preinstall_suffix_enters_history_once(self):
        wire = self.wire()
        row = self.replay_plans()[0]
        obs = wire.worker.fast
        obs.last_success = 0.25
        up, down = row['connection_upload_bytes'], row['connection_download_bytes']
        key = row['ct_id'], conntrack.flow_tuple(row)
        entry = dict(row=row, present=True, last=0.25, total=(up - 34000, down - 50))
        obs.entries[key] = entry
        lease = dict(id=row['id'], ct_id=row['ct_id'], checked_upload=up + 100, checked_download=down + 10)
        obs.settle_wave([row], [lease], 0.5)
        obs.suppress(row, 10)
        obs.settle_wave([row], [lease], 0.6)
        summary = obs.history.summaries(0.6)[row['cohort']]
        self.assertEqual((summary['upload'], summary['download'], summary['active_observations']), (34100, 60, 1))

    def test_clock_gaps_rebaseline_and_counter_reuse_is_rejected(self):
        row = self.replay_plans()[0]
        identity = conntrack.flow_tuple(row)
        c = wave.Cursor(row['birth'], identity, 0)
        r = dict(id=1, lan_direction='original', tuple=identity, upload_bytes=MIB, download_bytes=100)
        c.observe(r, 0)
        c.observe(dict(r, upload_bytes=2*MIB), 0.2)
        self.assertEqual(c.totals(0.2)[0], MIB)
        c.observe(dict(r, upload_bytes=4*MIB), 1)
        self.assertEqual(c.totals(1)[0], 0)
        for change in (dict(id=2), dict(upload_bytes=2*MIB), dict(lan_direction='reply'),
                       dict(download_bytes=None)):
            with self.assertRaises(ValueError):
                c.observe(dict(r, **{'upload_bytes':4*MIB, **change}), 1.1)

    def test_direct_wan_verification_does_not_require_a_proxy(self):
        wire = self.wire()
        wire.nft.document['nftables'].pop(2)
        wire.fw.modules = lambda:''
        self.assertEqual(wire.fw.inspect(0)['scope'], 'direct_wan')
        self.assertTrue(wire.run()['all_members_stopped'])

    def test_final_small_unblocked_flow_is_not_reported_as_a_group_stop(self):
        result = self.wire(parallel() + [Transfer(5000, 100, 3200, 100)]).run()
        self.assertTrue(result['under_5_mib'])
        self.assertFalse(result['all_members_stopped'])
        self.assertEqual(result['blocked_after_last_pass'], 0)

    def test_observed_check_totals_deduplicate_and_exclude_incomplete_lease(self):
        with tempfile.TemporaryDirectory() as d:
            records = []
            for idx in range(4):
                base = dict(session='a', id='id', ct_id=22, lease=str(idx), mac=MAC, ip='192.0.2.8',
                          peer='11.1.1.1', sport=12345, dport=22444, proto=17, timestamp=idx + 20)
                records.extend((dict(base, kind='decision', group='abc', action_result='installed', birth=16000,
                                     connection_upload_bytes=987, threshold_basis=WAITING_SOCKET),
                                dict(base, kind='lease_installed', connection_upload_bytes_at_check=1024,
                                     connection_download_bytes_at_check=89),
                                dict(base, kind='lease_closed', complete=idx != 3)))
            path = Path(d)/'synthetic'
            path.write_text(''.join(json.dumps(row) + '\n' for row in records))
            anonymous = aggregate([path], 30, seconds=15)
            self.assertNotIn(MAC, json.dumps(anonymous))
            report = audit_summary(anonymous)
            self.assertEqual((report['rules'], report['first'], report['check_up'], report['missed']), (3, 1, 1024, 1))
            self.assertEqual(sum(f.up for f in reconstruction(anonymous, 1000)), 1024)
            self.assertEqual(sum(f.up for f in reconstruction(anonymous, 1000, misses_only=True)), 1024)


if __name__ == '__main__':
    unittest.main()
