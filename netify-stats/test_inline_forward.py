"""Inline policy, kernel adapter contract and diagnostics, no live interfaces."""
from pathlib import Path
import copy
import errno
import json
import tempfile
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).parent / 'features'))
import anti_pcdn_rpc as rpc
from anti_pcdn import conntrack, firewall
from anti_pcdn.config import DEFAULTS
from anti_pcdn.fast import FastObserver
from inline_forward import (BIND, VETO, KEY, CLOSE, SUPPORT, RECEIPT, RECEIPT_V3, RECEIPT_V3_KEYS, GroupJournal,
                            Policy, rule_text, flow_key)


MAC = '02:11:22:33:44:55'


class Routing(unittest.TestCase):
    def test_uplink_only_and_fail_open(self):
        script = rule_text(2, (3, 8), [MAC])
        self.assertIn('hook forward priority 9; policy accept;', script)
        self.assertIn('meta iif != 2 return', script)
        self.assertIn('ether saddr { ' + MAC + ' } counter return', script)
        self.assertIn('ct status dnat return', script)
        self.assertIn('meta oif @live', script)
        self.assertIn('ct direction original ct reply bytes <= 262144', script)
        self.assertIn('meta mark 0 ct mark 0 meta ipsec missing rt ipsec missing', script)
        self.assertIn('queue flags bypass to 13013', script)
        self.assertIn('3 timeout 5s, 8 timeout 5s', script)
        self.assertNotIn('drop', script)
        for args in [(2, (), []), (None, (3,), []), (2, (True,), []), (2, (3,), ['not-mac'])]:
            with self.assertRaises(ValueError):
                rule_text(*args)

    def test_pppoe_requires_corroboration(self):
        link = dict(proto='pppoe', up=True, device='eth1', l3_device='ppp0',
                    route=[dict(mask=0, target='0.0.0.0')])
        def resolve(obj=link, allowed=('ppp0',), hardware=('eth1',), sessions=('eth1',), idx=6):
            return firewall.pppoe_ifindices(allowed, hardware, [obj], sessions, lambda dev: idx)
        self.assertEqual(resolve(), {6})
        for bad in (dict(proto='pptp'), dict(proto='wireguard'), dict(up=False),
                    dict(device='tun0'), dict(l3_device='other'), dict(route=[]),
                    dict(route=[dict(target='0.0.0.0', mask=1)])):
            self.assertEqual(resolve(dict(link, **bad)), set())
        for bad in (dict(allowed=()), dict(hardware=()), dict(sessions=()), dict(idx=None)):
            self.assertEqual(resolve(**bad), set())

    def test_route_cannot_grant_an_unverified_ppp_link(self):
        fw = firewall.Firewall(runner=Mock(return_value='[{"dev":"ppp0"}]'), ip='ip')
        identity = (4, 17, '192.168.1.2', 12345, '11.0.0.1', 23456)
        with patch('anti_pcdn.firewall._ppp_index', return_value=6):
            fw.wan_scope = (3,)
            with self.assertRaises(firewall.FirewallError):
                fw._route_wan(identity, 'br-lan')
            fw.wan_scope = (3, 6)
            self.assertEqual(fw._route_wan(identity, 'br-lan'), 6)


class Authorization(unittest.TestCase):
    def setUp(self):
        cfg = dict(copy.deepcopy(DEFAULTS), enabled=True, mode='auto')
        self.q = Mock()
        self.policy = Policy(cfg, self.q)
        self.birth = int(time.time()*1000)
        self.raw = dict(digest='x', first_seen_at=self.birth, local_mac=MAC, local_ip='192.168.1.2',
                        other_type='remote', other_ip='11.0.0.1', ip_protocol=17, local_port=41001,
                        other_port=20001, detected_protocol_name='QUIC', detected_application_name='Test')
        self.confirm = lambda row, **kw: dict(id=29, tuple=conntrack.flow_tuple(row), lan_direction='original')
        mocker = patch('inline_forward.conntrack.lookup', side_effect=self.confirm)
        self.lookup = mocker.start()
        self.addCleanup(mocker.stop)

    def flow(self, **values):
        self.policy.consume(dict(type='flow', interface='br-lan', internal=True, flow=dict(self.raw, **values)))

    def test_immediate_unique_binding_and_late_opt_out(self):
        self.flow()
        msg = self.q.send.call_args.args[0]
        self.assertEqual((len(msg), msg[0]), (69, BIND))
        self.assertEqual(KEY.unpack(msg[1:49])[:5], (4, 17, 29, 41001, 20001))
        self.assertEqual(int.from_bytes(msg[-8:], 'big'), self.birth)
        self.flow()
        self.q.send.assert_called_once()
        self.flow(detected_protocol_name='WireGuard')
        self.assertEqual(self.q.send.call_args.args[0], bytes([VETO])+msg[1:49])
        self.assertFalse(self.policy.bound)
        self.flow(digest='other', other_ip='11.0.0.2')
        self.assertFalse(self.policy.bound)

    def test_late_duplicate_and_wan_protection(self):
        self.flow()
        self.flow(digest='dup', detected_application_name='FaceTime')
        self.assertEqual(self.q.send.call_args.args[0][0], VETO)
        self.assertFalse(self.policy.bound)
        self.flow(digest='other', local_port=41003, other_ip='11.0.0.4')
        self.assertTrue(self.policy.bound)
        self.policy.consume(dict(type='flow', internal=False, interface='wan',
                                 flow=dict(self.raw, other_ip='11.0.0.4', detected_protocol_name='STUN')))
        self.assertFalse(self.policy.bound)

    def test_wan_partial_label_requires_same_generation_and_endpoint(self):
        self.flow()
        def report(kind, **raw):
            self.policy.consume(dict(type=kind, internal=False, interface='wan', flow=raw))
        report('flow', **dict(self.raw,digest='peer'))
        report('flow_stats', digest='peer', first_seen_at=self.birth-1, detected_protocol_name='RTP')
        report('flow_stats', digest='peer', other_port=20002, detected_protocol_name='RTP')
        self.assertTrue(self.policy.bound)
        report('flow_stats', digest='peer', ip_protocol=17, detected_protocol_name='RTP')
        self.assertFalse(self.policy.bound)
        self.assertEqual(self.q.send.call_args.args[0][0], VETO)

    def test_protected_and_allowlist(self):
        for i, label in enumerate(('OpenVPN', 'WireGuard', 'Socks5', 'RTP', 'WebRTC', 'STUN', 'Zoom')):
            self.flow(digest=str(i), local_port=50000+i, detected_protocol_name=label)
        self.flow(digest='proxy', local_port=50020, proxy=True)
        self.flow(digest='exempt', other_port=51820)
        self.policy.cfg['allow_devices'] = [MAC]
        self.flow(digest='mac', local_port=50021)
        self.policy.cfg['allow_devices'] = []
        self.policy.cfg['allow_domains'] = ['example.org']
        self.flow(digest='dns', local_port=50022, host_server_name='media.example.org')
        self.flow(digest='unknown', local_port=50023)
        self.q.send.assert_not_called()

    def test_identity_replacement_revokes_first(self):
        self.flow()
        key, row, at = next(iter(self.policy.bound.values()))
        self.assertNotEqual(flow_key(row, 30), key)
        self.lookup.side_effect = lambda r, **kw: dict(self.confirm(r), id=30)
        self.policy.enroll(row, at+2)
        self.assertEqual(self.q.send.call_args.args[0], bytes([VETO])+key)
        self.assertFalse(self.policy.bound)

    def test_normal_ct_expiry_does_not_revoke_other_members(self):
        self.flow()
        key, row, at = next(iter(self.policy.bound.values()))
        self.lookup.side_effect = FileNotFoundError(errno.ENOENT, 'expired')
        self.policy.enroll(row, at+2)
        self.assertEqual(self.q.send.call_args.args[0], bytes([CLOSE])+key)
        self.assertFalse(self.policy.bound)

    def test_support_is_short_scoped_and_vetoable(self):
        self.flow()
        _, row, at = next(iter(self.policy.bound.values()))
        label = row['cohort']
        start = int(at*1000)
        expiry = start+4000
        support = dict(policy=self.policy.policy_id, rows=[[label,start,expiry]])
        snap = dict(timestamp=time.time(), inline_support=support)
        self.policy.sync_support(snap,at)
        self.assertEqual(self.q.send.call_args.args[0],bytes([SUPPORT])+bytes.fromhex(label)+expiry.to_bytes(8,'big'))
        self.policy.sync_support(snap,at+5)
        self.assertEqual(self.q.send.call_args.args[0],bytes([SUPPORT]))
        self.policy.sync_support(snap,at)
        self.policy.protect(row)
        self.policy.sync_support(snap,at)
        self.assertEqual(self.q.send.call_args.args[0],bytes([SUPPORT]))
        self.policy.clear()
        self.policy.sync_support(snap,at)
        self.assertEqual(self.q.send.call_args.args[0],bytes([SUPPORT]))
        for bad in (dict(rows=[[label,start,expiry+20000]]),dict(policy='different')):
            self.policy.sync_support(dict(snap,inline_support=dict(support,**bad)),at)
            self.assertEqual(self.q.send.call_args.args[0],bytes([SUPPORT]))

    def test_only_independent_live_upload_proof_can_support_other_members(self):
        f=FastObserver(self.policy.cfg)
        f.last_success=110
        nets={('11.%d.0.0/24'%i, '11.%d.0.1'%i) for i in range(3)}
        proof=dict(lease='lease',observed=100,expires=160,generation=f.generation,
                   proto=17,witnesses=nets,initial_receivers={addr for _,addr in nets}|{'11.4.0.1'})
        f.confirmed['a'*24]=proof
        self.assertEqual(f.inline_proofs(110),[['a'*24,100000,114500]])
        for bad in (dict(renewals=1),dict(generation=-1),dict(proto=6),dict(lease=None),
                    dict(witnesses=[]),dict(revoked=True),dict(initial_receivers={'11.2.0.1'})):
            f.confirmed['a'*24]=dict(proof,**bad)
            self.assertEqual(f.inline_proofs(110),[])
        f.confirmed['a'*24]=proof
        self.assertEqual(f.inline_proofs(114),[])
        f.last_success=146
        self.assertEqual(f.inline_proofs(146),[])

    def test_recovery_needs_matching_live_report_and_does_not_override_media(self):
        for label,expect in (('WireGuard',False),('RTP',False),('UDP',True)):
            policy=Policy(self.policy.cfg,Mock())
            values=dict(first_seen_at=self.birth,last_seen_at=self.birth,digest='x',
                        total_bytes=20000,local_bytes=19000,other_bytes=1000)
            policy.consume(dict(type='flow_stats',internal=True,interface='br-lan',flow=values))
            with tempfile.TemporaryDirectory() as d:
                path=Path(d)/'export.json'
                f=dict(self.raw,**values,detected_application_name=label)
                path.write_text(json.dumps(dict(interfaces={'br-lan':{'role':'LAN'}},flows={'br-lan':[f]})))
                policy.recover(time.monotonic(),path)
                self.assertEqual(bool(policy.bound),expect)
                if expect:
                    self.assertEqual(len(policy.queue.send.call_args.args[0]),69)
                    self.assertFalse(next(iter(policy.engine.flows.values())).samples)

    def test_first_bind_never_rechecks_every_member_on_an_unprotected_socket(self):
        with patch.object(self.policy.engine,'socket_protected',side_effect=AssertionError('redundant scan')):
            for i in range(32):
                self.flow(digest='peer%d'%i,other_ip='11.0.0.%d'%(i+1))
        self.assertEqual(len(self.policy.bound),32)
        self.assertEqual(len(self.policy.grant_owners),32)
        self.policy.clear()
        self.assertFalse(self.policy.grant_owners)

    def test_retry_inspects_only_due_sockets_and_preserves_unrelated_grants(self):
        self.flow()
        first = next(iter(self.policy.bound))
        self.lookup.side_effect = FileNotFoundError(errno.ENOENT, 'not ready')
        self.flow(digest='new',local_port=41100)
        self.assertTrue(self.policy.pending)
        self.lookup.side_effect = self.confirm
        with patch.object(self.policy.engine,'fast_metadata',wraps=self.policy.engine.fast_metadata) as observed:
            self.policy.update(time.monotonic()+.1, False)
        self.assertEqual(observed.call_args.args[1], {('192.168.1.2',17,41100)})
        self.assertIn(first,self.policy.bound)
        self.assertEqual(len(self.policy.bound),2)

    def test_late_protection_across_link_aliases_also_vetoes_pending_retry(self):
        self.flow()
        self.lookup.side_effect = FileNotFoundError(errno.ENOENT, 'not ready')
        self.flow(digest='queued',other_ip='11.1.0.1')
        self.assertTrue(self.policy.pending)
        self.flow(digest='media',local_mac='02:00:00:00:00:42',other_ip='11.1.0.2',
                  detected_protocol_name='WebRTC')
        self.assertFalse(self.policy.bound)
        self.assertFalse(self.policy.pending)
        self.lookup.side_effect = self.confirm
        self.policy.update(time.monotonic()+5, True)  # The four-second grace elapsed while media stayed active.
        self.flow(digest='other',other_ip='11.2.0.3')
        self.assertFalse(self.policy.bound)
        self.flow(digest='independent',local_port=42000,other_ip='11.2.0.4')
        self.assertEqual(len(self.policy.bound),1)

    def test_reincarnated_flow_reusing_kernel_key_cannot_be_closed_by_old_token(self):
        self.flow()
        old_key, old, _ = next(iter(self.policy.bound.values()))
        self.flow(first_seen_at=self.birth+1)
        self.assertEqual([call.args[0][0] for call in self.q.send.call_args_list],[BIND,VETO,BIND])
        self.assertNotIn(old['id'],self.policy.bound)
        self.assertEqual(len(self.policy.bound),1)
        self.assertEqual(next(iter(self.policy.bound.values()))[0],old_key)
        self.policy.update(time.monotonic()+1,True)
        self.assertEqual(self.q.send.call_args.args[0][0],BIND)

    def test_no_binding_on_missing_or_reverse_ct(self):
        self.lookup.side_effect = OSError()
        self.flow()
        self.assertTrue(self.policy.pending)
        self.lookup.side_effect = lambda row, **kw: dict(self.confirm(row), lan_direction='reply')
        self.policy.update(time.monotonic()+0.05, False)
        self.assertFalse(self.policy.bound)
        self.q.send.assert_not_called()


class Diagnostics(unittest.TestCase):
    def test_receipts_are_cumulative_and_avoid_duplicate_writes(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'inline-actions.jsonl'
            journal=GroupJournal('x',path)
            def snap(n):
                return RECEIPT.pack(3,100,200,40960,n,0,0,2500,2,1,0,0,4,4,0,170,
                                    b'\x01'*12)+bytes(31*RECEIPT.size)
            journal.capture(snap(8192))
            journal.capture(snap(8192))
            journal.capture(snap(12288),force=True)
            records=[json.loads(l) for l in path.read_text().splitlines()]
            self.assertEqual([r['after'] for r in records],[8192,12288])
            self.assertEqual(records[-1]['group'],'01'*12)
            self.assertEqual(records[-1]['generation'],3)
            self.assertEqual(records[-1]['patch'],2)
            self.assertFalse('mac' in records[-1] or 'ip' in records[-1])

    def test_native_receipts_preserve_minute_boundaries_and_reasons(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'receipt'
            journal=GroupJournal('test',path)
            self.assertEqual(RECEIPT_V3.size*32,8192)
            fields=dict(generation=9,first_ms=3000,last_ms=80000,before=8192,after=900,
                        late=200,uncertain=48,denied=1248,packets=1,flows=1,start_ms=100,
                        after60=300,late60=200,uncertain60=48,pass_small=100,
                        pass_expired=600,pass_ratio=200,first_proof=2,last_proof=3,pre_late=64)
            raw=RECEIPT_V3.pack(*(fields.get(name,0) for name in RECEIPT_V3_KEYS),bytes(12))
            journal.capture(raw + bytes(31*RECEIPT_V3.size))
            receipt=json.loads(path.read_text())
            self.assertEqual(receipt['patch'],3)
            journal.patch=4
            journal.saved.clear()
            journal.capture(raw + bytes(31*RECEIPT_V3.size))
            self.assertEqual(json.loads(path.read_text().splitlines()[-1])['patch'],4)
            for key,value in fields.items():
                self.assertEqual(receipt[key],value)
            self.assertEqual(sum(v for k,v in receipt.items() if k.startswith('pass_')),receipt['after'])
            self.assertLess(receipt['after60'],receipt['after'])

    def test_expired_service_not_shown_as_active(self):
        settings = dict(DEFAULTS, enabled=True, mode='auto')
        def snapshot(path, *_):
            if path == rpc.INLINE_PATH:
                return dict(revision=13, timestamp=100, active=True)
            if path == rpc.STATUS_PATH:
                return dict(timestamp=100)
            raise FileNotFoundError
        with patch.object(rpc, 'load', return_value=settings), patch.object(rpc, 'read_object', snapshot):
            self.assertTrue(rpc.status(104)['runtime']['inline']['active'])
            self.assertFalse(rpc.status(105)['runtime']['inline']['active'])
            settings['mode'] = 'observe'
            self.assertFalse(rpc.status(103)['runtime']['inline']['active'])
