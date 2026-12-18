"""No interfaces, traffic, firewall tools or root required."""
from dataclasses import replace
import ctypes as c
import shutil
import tempfile
import unittest

from replay_egress import (AUTO, BOUND, CLEAR, DIRECT, FRESH, REQUIRED, SCORE_OK,
                           UNMARKED, PacketWire, compile_core, parallel, replay, rotation)
from replay_anti_pcdn import KIB, MIB, MAC, Transfer


@unittest.skipUnless(shutil.which('cc'), 'native packet replay requires a C compiler')
class PacketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.lib = compile_core(cls.temp.name)

    def wire(self, flows=None, delay=0, **config):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return PacketWire(self.lib,flows or parallel(),d.name,delay,**config)

    def test_delayed_identity_counts_spent_bytes_once_and_ages_proof(self):
        lib = self.lib
        ptr, tick = c.c_void_p, c.c_uint64
        lib.observe_prefix.argtypes = [ptr, tick, c.c_uint32]
        lib.observe_prefix.restype = None
        lib.accepted_prefix.argtypes = [ptr, ptr, tick, ptr]
        lib.accepted_prefix.restype = tick
        lib.group_forwarded.argtypes = [ptr]
        lib.group_forwarded.restype = tick
        group = c.create_string_buffer(lib.cohort_size())
        member = c.create_string_buffer(lib.member_size())
        for key, (events, now, recent) in enumerate((
                ([10, 410, 810, 1210, 1610, 2010], 2050, 6),
                ([2060, 2070], 4000, 0),
                ([4020, 4030, 45000, 45010], 45100, 2)), 1):
            pending = (tick*8)()
            before = lib.group_forwarded(group)
            for at in events:
                lib.observe_prefix(pending, at, 1200)
            self.assertEqual(lib.group_forwarded(group), before)
            self.assertTrue(lib.bind_member(group, member, 1, key, key, 0x12345678, now))
            self.assertEqual(lib.accepted_prefix(group, member, now, pending), recent*1200)
            self.assertEqual(lib.accepted_prefix(group, member, now, pending), 0)
            self.assertEqual(lib.group_forwarded(group), before+len(events)*1200)

    def test_parallel_and_rotating_both_ports(self):
        for flows in (parallel(),parallel(16,250),rotation(),rotation(interval=250,length=300)):
            for lag in (0,30):
                with self.subTest(n=len(flows),lag=lag):
                    r = replay(self.lib,flows,lag)
                    self.assertTrue(r['all_members_stopped'],r)
                    self.assertEqual(r['hit_flows'],len(flows))
                    self.assertLessEqual(r['forwarded'],5*MIB)
                    self.assertLessEqual(r['unbound'],r['forwarded'])
                    self.assertEqual(r['transactions'],0)

    def test_lost_time_is_never_credited_as_a_drop(self):
        r = replay(self.lib,parallel(16,250),100)
        self.assertGreater(r['unbound'],5*MIB)
        self.assertGreaterEqual(r['forwarded'],r['unbound'])
        self.assertFalse(r['under_5_mib'])
        x = replay(self.lib,rotation(interval=250,length=300),100)
        self.assertFalse(x['under_5_mib'])

    def test_protected_labels_and_limits(self):
        for label in ('SRTP','RTP','STUN','TURN','WebRTC','SIP','HLS','FaceTime',
                      'Netify.Zoom','WireGuard','Tailscale','IPSec','OpenVPN','SOCKS5'):
            with self.subTest(label=label):
                w=self.wire(parallel(label=label))
                self.assertEqual(w.run()['forwarded'],8*MIB)
                self.assertFalse(w.bindings)
        for fields, options in [
                (dict(guard='proxy'),{}),
                (dict(guard='allow-domain'),dict(allow_domains=['optout.example'])),
                ({},dict(allow_devices=[MAC])),({},dict(allow_domains=['other.example'])),
                ({},dict(enabled=False)),({},dict(mode='observe')),({},dict(threshold=100)),
                (dict(network=5),{})]:
            self.assertEqual(replay(self.lib,parallel(**fields),**options)['forwarded'],8*MIB)

    def test_bidirectional_and_single_network_aliases(self):
        for flows in (
                [Transfer(0,2000,MIB,2*MIB) for _ in range(8)],
                [Transfer(0,2000,MIB,MIB) for _ in range(8)],
                [Transfer(0,2000,MIB,MIB//4) for _ in range(8)],
                [Transfer(0,2000,10*MIB,1000)]+[Transfer(0,500,4000,900) for _ in range(60)],
                [Transfer(0,2000,60*KIB,100,network=1+i%4) for i in range(100)]):
            self.assertFalse(replay(self.lib,flows)['hit_flows'])

    def test_mixed_media_on_same_or_different_socket(self):
        flows = parallel()+[Transfer(0,4000,MIB,KIB,local=40000,label='RTP'),
                            Transfer(0,4000,MIB,KIB,local=56001,guard='proxy')]
        w = self.wire(flows)
        w.run()
        protected = {i for i,f in enumerate(flows) if f.local in (40000,56001)}
        self.assertFalse(protected & w.blocked)
        self.assertTrue(w.blocked)

    def test_each_live_permission_independently_vetoes(self):
        for flag in (BOUND,DIRECT,UNMARKED,CLEAR,SCORE_OK,AUTO,FRESH):
            w=self.wire()
            w.run()
            self.assertTrue(w.packet_filter(0,1200,1))
            w.permissions[0]=REQUIRED & ~flag
            self.assertFalse(w.packet_filter(0,1200,1))
            self.assertFalse(w.packet_filter(1,1200,1))

    def test_wrong_incarnation_late_media_and_changed_direction(self):
        w=self.wire()
        w.run()
        self.assertTrue(w.packet_filter(0,1200,1))
        self.assertFalse(w.packet_filter(0,60000,2))
        self.assertFalse(w.packet_filter(0,60000,2))
        self.assertFalse(w.packet_filter(0,60000,2))
        self.assertFalse(w.packet_filter(0,1200,1))
        self.assertTrue(w.packet_filter(2,1200,1))
        w.entries[2]['id']+=1000
        self.assertFalse(w.packet_filter(2,1200,1))
        self.assertFalse(w.packet_filter(3,1200,1))
        w=self.wire()
        w.run()
        m=w.open(0,replace(w.flows[0],label='WebRTC'))
        w.worker.submit(m)
        w.evaluate()
        self.assertFalse(w.packet_filter(0,1200,1))

    def test_no_extension_from_retries_or_silent_history(self):
        w=self.wire()
        w.run()
        for step in range(5,12):
            w.now=step*1000
            self.assertTrue(w.packet_filter(0,1200,1))
        w.now = 15000
        self.assertFalse(w.packet_filter(0,1200,1))
        w.now = 62000
        self.assertFalse(w.packet_filter(2,1200,1))
        w.now = 1
        self.assertFalse(w.packet_filter(2,1200,1))

    def test_requalification_after_idle_requires_repeated_same_socket_evidence(self):
        original=[Transfer(0,2000,MIB,KIB,local=43000) for _ in range(4)]
        renew=[Transfer(2500,1000,512*KIB,1000,local=43000) for _ in range(12)]
        for port, extension, expected in ((43000,renew,True),(43333,renew,False),(43000,[],False)):
            flows=original+extension+[Transfer(74000,1000,MIB,2000,local=port)]
            w=self.wire(flows)
            w.run()
            self.assertEqual(len(flows)-1 in w.blocked, expected)
        w=self.wire(original+renew+[Transfer(130000,1000,MIB,2000,local=43000)])
        w.run()
        self.assertNotIn(16,w.blocked)

    def test_memory_is_bounded_before_admission_tables(self):
        self.assertLessEqual(self.lib.cohort_size()*32+self.lib.member_size()*2048,300*KIB)

    def test_evidence_on_either_side_of_old_window_boundary_remains_independent(self):
        # The first foreign network is gone by the time the last one sends,
        # but four independently active receivers still overlap.
        seed = Transfer(0,500,20480,512,local=41000)
        staggered = [Transfer(stamp,1500,360*KIB,1000,local=41000)
                     for stamp in (18200,23100,28500,31100)]
        w = self.wire([seed]+staggered)
        w.run()
        self.assertIn(4,w.blocked)
        self.assertNotIn(0,w.blocked)

    def test_not_even_a_full_group_replaces_missing_identity(self):
        w = self.wire()
        w.run()
        g,m,cookie,key,*_ = w.bindings[0]
        self.assertEqual(self.lib.decide(g,m,cookie+1,key,w.now,1200,1,REQUIRED),0)
        self.assertFalse(w.packet_filter(1,1200,1))

    def test_same_member_requalifies_only_after_new_forwarded_growth(self):
        w = self.wire()
        w.run()
        self.assertTrue(w.packet_filter(0,1200,1))
        w.now = 15000
        # Blocked retries cannot rearm a member. It has to send again.
        for _ in range(13):
            self.assertFalse(w.packet_filter(0,1200,1))
        w.now += 12
        self.assertFalse(w.packet_filter(0,1200,1))
        self.assertTrue(w.packet_filter(0,1200,1))
        self.assertFalse(w.packet_filter(0,128,1))
        self.assertTrue(w.packet_filter(0,1200,1))
        w.now = 63000
        for i in range(24):
            w.now += 2
            self.assertFalse(w.packet_filter(0,1200,1))

    def test_protected_reversal_stops_rechecks(self):
        w = self.wire()
        w.run()
        self.assertTrue(w.packet_filter(0,1200,1))
        self.assertFalse(w.packet_filter(0,32768,2))
        for i in range(100):
            w.now += 150
            self.assertFalse(w.packet_filter(0,1200,1))

    def test_external_handoff_cannot_survive_expiry_or_create_a_permanent_block(self):
        lib = self.lib
        lib.handoff_deadline.argtypes = [c.c_void_p,c.c_uint64]
        lib.handoff_deadline.restype = None
        lib.last_hit_type.argtypes = [c.c_void_p]
        g = c.create_string_buffer(lib.cohort_size())
        m = c.create_string_buffer(lib.member_size())
        self.assertTrue(lib.bind_member(g,m,1,2,3,0x12345678,100))
        lib.handoff_deadline(g,4100)
        for i in range(16):
            self.assertFalse(lib.decide(g,m,1,2,100+i,1024,1,REQUIRED))
        self.assertTrue(lib.decide(g,m,1,2,117,1024,1,REQUIRED))
        self.assertEqual(lib.last_hit_type(m),5)
        self.assertFalse(lib.decide(g,m,1,2,4100,1024,1,REQUIRED))
        for i in range(24):
            self.assertFalse(lib.decide(g,m,1,2,4101+i,1024,1,REQUIRED))
        lib.handoff_deadline(g,8400)
        self.assertTrue(lib.decide(g,m,1,2,4200,1024,1,REQUIRED))
        lib.handoff_deadline(g,0)
        self.assertFalse(lib.decide(g,m,1,2,4201,1024,1,REQUIRED))
        self.assertEqual(self.lib.decide(None,None,0,0,0,1200,1,REQUIRED),0)


if __name__ == '__main__':
    unittest.main()
