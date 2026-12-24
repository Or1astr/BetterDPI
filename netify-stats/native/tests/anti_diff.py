"""C++ policy regressions and differential tests against the 0.5.6 observer.
Only generated fixtures and isolated files are used. No traffic or nft calls.
Usage: python3 native/tests/anti_diff.py /path/to/anti_driver
"""
from pathlib import Path
import copy
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'features')]
from anti_pcdn import config, conntrack, engine, fast, firewall, history
from test_anti_pcdn_engine import BASE, MAC, Stream
from test_anti_pcdn_identity_recheck import sparse_candidate

K = 1024
M = 1024 * K
DRIVER = str(Path(sys.argv.pop(1)).resolve())


def flow(index, at=0, **changes):
    raw = dict(digest=str(index), local_mac=MAC, local_ip='192.168.1.2',
               other_ip='11.%d.%d.2' % ((index // 250) % 250, index % 250),
               local_port=41000, other_port=25000 + index, ip_protocol=17,
               other_type='remote', first_seen_at=int((BASE + at) * 1000),
               detected_protocol_name='Unknown')
    raw.update(changes)
    return dict(type='flow', interface='br-lan', internal=True, flow=raw)


def stats(index, at, up, down, total, **changes):
    raw = dict(digest=str(index), last_seen_at=int((BASE + at) * 1000),
               local_bytes=up, other_bytes=down, total_bytes=total)
    raw.update(changes)
    return dict(type='flow_stats', interface='br-lan', internal=True, flow=raw)


def counter(event, identifier, upload=0, download=0):
    r = event['flow']
    return dict(ip=r['local_ip'], peer=r['other_ip'], proto=r['ip_protocol'],
                sport=r['local_port'], dport=r['other_port'], id=identifier,
                upload=upload, download=download)


def actual(row):
    return dict(id=row['ct_id'], ip=row['ip'], peer=row['peer'], proto=row['proto'],
                sport=row['sport'], dport=row['dport'], upload=row['connection_upload_bytes'],
                download=row['connection_download_bytes'])


def mirror(ct):
    i = ct.copy()
    i['ip'], i['peer'] = i['peer'], i['ip']
    i['sport'], i['dport'] = i['dport'], i['sport']
    i['upload'], i['download'] = i['download'], i['upload']
    return i


def reference_ct(ct):
    original = conntrack.flow_tuple(ct)
    return dict(id=ct['id'], tuple=original, reply=conntrack.reverse(original),
                upload=ct['upload'], download=ct['download'], excluded=ct.get('excluded', False))


def identity_hook(row):
    return dict(value=True, id=row['id'], ct_id=row['ct_id'], lease=row['chain'])


class Fixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='anti-policy-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.runtime = self.root/'tmp/betterdpi-anti-pcdn'
        self.runtime.mkdir(parents=True, mode=0o700)
        self.p = subprocess.Popen([DRIVER, str(self.root)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  text=True)
        self.addCleanup(self.shutdown)
        self.now = 0
        self.reset()

    def shutdown(self):
        self.p.stdin.close()
        rc = self.p.wait(timeout=15)
        self.p.stdout.close()
        self.assertEqual(rc, 0)

    def call(self, op, now=None, **args):
        if now is not None:
            self.now = now
        request = dict(op=op, now=self.now, wall=BASE+self.now)
        request.update(args)
        self.p.stdin.write(json.dumps(request, separators=(',', ':'))+'\n')
        self.p.stdin.flush()
        obj = json.loads(self.p.stdout.readline())
        if isinstance(obj, dict):
            self.assertNotIn('exception', obj)
        return obj

    def reset(self, *, lookup=False, **settings):
        cfg = {'enabled': True, 'mode': 'auto', **settings}
        self.cfg = self.call('reset', 0, settings=cfg, lookup=lookup)
        self.assertEqual(self.cfg, config.validate(cfg))

    def opening(self, count, at=0, offset=0, **changes):
        messages = [flow(n, at, **changes) for n in range(offset, offset+count)]
        self.call('consume', at, messages=messages)
        return [counter(e, n+100) for n, e in enumerate(messages, offset)]

    def status(self):
        return self.call('status')

    def burst(self, count, upload=96*K, down=K, *, start=0, offset=0, **changes):
        rows = self.opening(count, start, offset, **changes)
        self.call('tick', start, ct=rows)
        for i in range(1, 4):
            for row in rows:
                row['upload'] += upload
                row['download'] += down
            self.call('tick', start + i, ct=rows)
        return self.status()

    def drops(self, token, at=None, **changes):
        r = dict(kind='first_drop', direction='upload', timestamp=BASE+(at or self.now),
                 packets=3, bytes=3900, **identity_hook(token))
        r.update(changes)
        self.call('event', at, event=r)

    def lines(self, stem='auto-actions'):
        return [json.loads(line) for line in (self.runtime/(stem+'.jsonl')).read_text().splitlines()]

    def assert_no_rules(self, state):
        self.assertEqual(state['bindings'], {})
        self.assertFalse(state['leases'])
        self.assertFalse(state['proofs'])

    def test_old_and_new_regular_window_metrics_and_weighted_scores(self):
        for count, opts, fields in [
            (20, {}, {}),
            (80, dict(weights=dict(config.DEFAULTS['weights'], fanout=40, domain=5)), {}),
            (9, dict(pcdn_domains=['pcdn.example']), dict(host_server_name='edge.pcdn.example')),
            (80, dict(allow_devices=[MAC]), {}),
            (20, {}, dict(detected_application_name='Microsoft Teams')),
            (16, dict(allow_domains=['example.com']), dict(dns_host_name='sync.example.com')),
            (28, {}, dict(proxy=True)),
            (24, {}, dict(shared_transport=True)),
            (16, {}, dict(detected_protocol_name='WireGuard')),
            (36, {}, dict(other_ip='11.0.0.9')),
        ]:
            with self.subTest(count=count, opts=opts, fields=fields):
                s = Stream(**opts)
                self.reset(**opts)
                events = [s.metadata(n, other_port=32000+n, **fields) for n in range(count)]
                self.call('consume', 0, messages=events)
                for t in range(10, 341, 10):
                    msgs = [s.event(i, now=t, up=128*K if i<20 else K, down=K if i<20 else 256*K)
                            for i in range(count)]
                    self.call('consume', t, messages=msgs)
                oracle = {row['id']:row for row in s.engine.candidates(340)}
                result = {row['id']:row for row in self.call('regular', 340)}
                self.assertEqual(result.keys(), oracle.keys())
                for key, row in oracle.items():
                    self.assertEqual({k:result[key][k] for k in row}, row)

    def reference(self, events, steps, *, settings=None):
        """Distinguish sampling from installation to compare a whole time series."""
        self.reset(**(settings or {}))
        observer = engine.Engine(self.cfg, now=0)
        ct = [counter(e, n+1) for n,e in enumerate(events)]
        for event in events:
            observer.observe(event, 0, BASE)
        self.call('consume', 0, messages=events)
        old = fast.FastObserver(self.cfg, reader=lambda:[reference_ct(r) for r in ct], wall=lambda:BASE+stamp)
        for stamp, increments in steps:
            for c, (up,down) in zip(ct,increments):
                c['upload'] += up
                c['download'] += down
            metadata = observer.fast_metadata(stamp)
            old.poll(metadata,stamp)
            py = old.candidates(stamp,metadata)
            cpp = self.call('snapshot', stamp, ct=ct)
            include = ('id','birth','ct_id','scope','group','cohort','mac','ip','proto','sport','dport',
                       'score','reasons','guards','threshold_met','decision','upload','download','metrics',
                       'connection_upload_bytes','connection_download_bytes','required_upload_bytes',
                       'upload_observations','detection_path','threshold_basis','aggregation')
            def canonical(items):
                return {r['id']:{key:r[key] for key in include if key in r} for r in items}
            self.assertEqual(canonical(cpp), canonical(py), (stamp, canonical(cpp),canonical(py)))
        return cpp

    def test_cross_port_and_fanout_paths_match_original_decisions(self):
        for count, rate, down, active in [(3,256,1,3),(4,96,1,4),(8,96,1,8),(12,128,1,12),
                                            (20,1,1,0),(10,512,512,0),(1,8192,1,0)]:
            with self.subTest(count=count):
                events = [flow(i,local_port=40000+i) for i in range(count)]
                plan = [(0, [(0,0)]*count)] + [(i,[(rate*K,down*K)]*count) for i in range(1,4)]
                self.assertEqual(len(self.reference(events,plan)),active)

    def test_randomized_fast_differential(self):
        rng = random.Random(12664)
        for case in range(130):
            count=rng.choice([2,3,4,5,8,12])
            events=[flow(i, local_port=40001 + rng.randrange(3), other_port=43001 + i)
                    for i in range(count)]
            if case%7==1:
                events[-1]['flow']['detected_protocol_name']='netify.RTP'
            if case%7==2:
                events[0]['flow']['proxy']=True
            if case%7==3:
                events[-1]['flow']['dns_host_name']='customer.example.net'
            if case%7==4:
                events[-1]['flow']['other_ip']='11.0.0.134'
            if case%7==5:
                events[0]['flow']['shared_transport']=True
            steps=[(0,[(0,0)]*count)]
            for t in range(1,6):
                steps.append((t,[(rng.choice([0,8,32,64,96,128,256])*K,rng.choice([0,1,1,2,32])*K)
                                 for _ in events]))
            cfg=dict(allow_domains=['example.net']) if case%7==3 else {}
            with self.subTest(case=case):
                self.reference(events,steps,settings=cfg)

    def test_three_networks_require_strong_live_growth_no_transitive_support(self):
        state=self.burst(3,256*K)
        self.assertEqual(len(state['leases']),3)
        for row in state['proposals']:
            self.assertEqual(row['decision']['threshold_basis'],'balanced_growth')
            self.assertEqual(row['decision']['metrics']['upload'],2304*K)
            lease = row['lease']
            self.assertEqual(lease['packet_growth']['seconds'],5)
            self.assertEqual(lease['packet_growth']['min_upload'],768*K+16*K)
            self.assertLessEqual(lease['packet_growth']['max_download'],4*K)
            self.assertNotIn('handoff_gate',lease)
            self.drops(lease,3.2)
        self.call('tick', 3.3)
        state=self.status()
        self.assertEqual(state['counters']['upload_hit_leases'],3)
        self.assertFalse(state['proofs'])
        self.assertEqual(state['fast_path']['resume_hints'],0)
        self.assertFalse(any('_support' in row for row in state['candidates']))
        self.assertNotIn('_support',json.dumps(self.lines()))
        self.assertEqual(os.stat(self.runtime/'auto-actions.jsonl').st_mode&0o777,0o600)

    def test_unrelated_name_is_scoped_but_protected_sibling_withdraws(self):
        state=self.burst(3,256*K)
        self.assertEqual(len(state['leases']),3)
        self.call('consume',3.1,messages=[flow(40,host_server_name='service.example.org')])
        self.assertEqual(len(self.status()['leases']),3)
        self.call('consume',3.2,messages=[flow(41,detected_protocol_name='STUN',
                                            local_mac='02:01:02:03:04:05')])
        state=self.status()
        self.assert_no_rules(state)
        self.assertEqual(state['counters']['protected_leases_released'],3)

    def test_real_upstream_counter_is_the_only_source_of_support(self):
        initial=self.burst(4)
        self.assertEqual(len(initial['leases']),4)
        lease=initial['proposals'][0]['lease']
        for override in [dict(direction='download'),dict(ct_id=0),dict(lease='wrong'),
                         dict(id='other'),dict(packets=0),dict(peer='11.31.8.9'),dict(group='wrong')]:
            self.drops(lease,3.1,**override)
        self.call('tick',3.1)
        self.assertFalse(self.status()['proofs'])
        self.drops(lease,3.2)
        self.call('tick',3.2)
        state=self.status()
        self.assertEqual(len(state['proofs']),1)
        self.assertEqual(state['proofs'][0][1],3000)
        self.assertLessEqual(state['proofs'][0][2],7700)
        self.assertEqual(state['counters']['upload_hit_leases'],1)
        self.call('consume',3.3,messages=[flow(0,detected_application_name='FaceTime')])
        state=self.status()
        self.assertFalse(state['proofs'])
        self.assertEqual(len(state['leases']),0)

    def test_no_renewal_without_new_witnesses_and_fixed_resume_only(self):
        for count in (4,8):
            self.reset()
            initial=self.burst(count)
            self.drops(initial['proposals'][0]['lease'],3.1)
            for i in range(4,135):
                self.call('tick',i,ct=[])
            self.assertEqual(self.status()['fast_path']['resume_hints'],1)
            final=self.burst(3,48*K,512,start=135,offset=20)
            self.assertEqual(len(final['leases']),3)
            for row in final['proposals']:
                self.assertEqual(row['decision']['threshold_basis'],'resumed_growth')
                self.drops(row['lease'],138.2)
            self.call('tick',138.3)
            self.assertFalse(self.status()['proofs'])
            for i in range(139,185):
                self.call('tick',i,ct=[])
            self.assertEqual(self.status()['fast_path']['resume_hints'],0)

    def test_negative_protection_categories_do_not_create_a_rule(self):
        tests=[dict(detected_protocol_name=p) for p in ('WireGuard','RTP','Zoom',
              'DTLS-SRTP','OpenVPN','STUN','SIP','Apple FaceTime','Tailscale','SOCKS5','HTTP CONNECT')]
        tests += [dict(proxy=True), dict(shared_transport=True),dict(attribution='tunnel')]
        for fields in tests:
            with self.subTest(fields=fields):
                self.reset(threshold=1)
                self.assert_no_rules(self.burst(8,192*K,**fields))
        self.reset(allow_devices=[MAC])
        self.assert_no_rules(self.burst(8,192*K))
        self.reset(allow_domains=['example.org'])
        self.assert_no_rules(self.burst(8,192*K,dns_host_name='other.example.org'))

    def test_delayed_wan_protection_reaches_lan_siblings(self):
        target=flow(0);target.update(interface='wan',internal=False)
        target['flow']['digest']='wan-id'
        self.call('consume',0,messages=[target])
        state=self.burst(3,256*K)
        self.assertEqual(len(state['leases']),3)
        later=dict(type='flow_stats',interface='wan',internal=False,
                   flow=dict(digest='wan-id',detected_protocol_name='WireGuard'))
        self.call('consume',3.5,messages=[later])
        self.assert_no_rules(self.status())

    def test_observe_never_installs_or_logs_protected_rows(self):
        self.reset(mode='observe')
        state=self.burst(3,256*K)
        self.assert_no_rules(state)
        records=self.lines('observations')
        self.assertEqual(len(records),3)
        self.assertTrue(all(r['outcome']=='would_arm' and r['executed'] is False for r in records))
        self.assertTrue(all('_support' not in r for r in records))
        self.reset(mode='observe')
        self.assert_no_rules(self.burst(8,192*K,detected_protocol_name='STUN'))
        self.assertEqual(self.lines('observations'),records)

    def test_direction_and_kernel_gate_comparisons(self):
        for returning in (False,True):
            for increase in (0,128*K):
                self.reset()
                row=sparse_candidate(returning=returning)
                ct=actual(row);ct['upload']+=increase;ct['download']+=increase//64
                resolved=dict(upload_bytes=ct['upload'],download_bytes=ct['download'],lan_direction='original')
                expected=firewall.identity_growth_limits(row,resolved)
                result=self.call('verify',106.1,row=row,ct=[ct])
                self.assertTrue(result.get('identity_growth_gate'),result)
                growth=result['packet_growth']
                self.assertEqual((growth['min_upload'],growth['max_download']),expected)
                self.assertEqual(growth['seconds'],15)
                self.assertEqual(growth['burst_limits'],list(map(list,firewall.burst_limits(row,resolved,expected))))
                self.assertNotIn('handoff_gate',result)
                for change in (dict(id=ct['id']+1),dict(excluded=True),dict(download=ct['upload']),dict(upload=0)):
                    decision=self.call('verify',106.1,row=row,ct=[dict(ct,**change)])
                    self.assertFalse(decision['ok'],decision)
        for gap in (1,5):
            row=sparse_candidate(first=768*K,second=86,gap=gap)
            result=self.call('verify',101.1+gap,row=row,ct=[actual(row)])
            self.assertEqual(result['reason'],'awaiting_upload_growth')

    def test_manual_release_clears_proof_and_requires_fresh_request(self):
        first=self.burst(4)
        lease=first['proposals'][0]['lease']
        self.drops(lease,3.1)
        self.call('tick',3.2)
        self.assertTrue(self.status()['proofs'])
        request=dict(id=lease['id'],request_id='a'*32,timestamp=BASE-60)
        self.call('release',3.3,data=request)
        self.assertEqual(self.status()['events'][-1]['kind'],'release_failed')
        self.call('release',3.3,data=dict(request,timestamp=BASE+3.2))
        self.call('tick',3.5)
        state=self.status()
        self.assertNotIn(lease['id'],state['bindings'])
        self.assertFalse(state['proofs'])
        self.assertEqual(state['events'][-1]['kind'],'released')

    def test_queue_or_gap_cannot_reuse_authorization(self):
        self.reset()
        ct=self.opening(4)
        for t in range(4):
            self.call('tick',t,ct=[dict(c,upload=t*96*K,download=t*K) for c in ct],current=t!=3)
        self.assert_no_rules(self.status())
        self.call('gap',3.1)
        self.call('tick',3.2)
        self.assert_no_rules(self.status())
        self.call('connected',4,on=False)
        self.assert_no_rules(self.status())

    def test_slow_install_yields_before_more_leases_and_gap_invalidates_rest(self):
        ct=self.opening(4)
        for t in range(4):
            self.call('tick',t,ct=[dict(c,upload=t*96*K,download=t*K) for c in ct],slow_first=t==3)
        state=self.status()
        self.assertEqual(len(state['leases']),1)
        self.assertEqual(state['counters']['action_budget_deferred'],1)
        self.call('gap',3.34)
        self.call('tick',3.36)
        self.assert_no_rules(self.status())

    def test_wave_uses_measured_deltas_and_one_atomic_batch(self):
        self.reset(lookup=True)
        ct=self.opening(8)
        for t in (0,.06,.12,.18,.24,.30):
            self.call('tick',t,ct=[dict(c,upload=round(t*1024*K),download=round(t*8*K)) for c in ct])
        state=self.status()
        self.assertEqual(len(state['leases']),8,state['fast_path']['wave'])
        self.assertEqual(state['counters']['wave_transactions'],1)
        self.assertTrue(all(x['decision']['detection_path']=='wave_upload' for x in state['proposals']))
        self.assertTrue(all(x['lease']['packet_growth']['seconds']<=12 for x in state['proposals']))

    def test_stale_kernel_event_cannot_restore_proof_after_disconnect_or_gap(self):
        for stop in ('gap', 'connected'):
            with self.subTest(stop=stop):
                self.reset()
                state=self.burst(4)
                lease=state['proposals'][0]['lease']
                self.call(stop,3.01,on=False)
                self.drops(lease,3.1)
                self.call('tick',3.2)
                self.assert_no_rules(self.status())
                self.call('connected',4,on=True)
                self.call('tick',4,ct=[])
                self.assert_no_rules(self.status())

    def test_rescore_requires_fresh_observation_and_veto_survives_delay(self):
        ct=self.opening(3)
        for t in range(4):
            self.call('tick',t,ct=[dict(c,upload=t*256*K,download=t*K) for c in ct],current=t!=3)
        self.call('consume',3.1,messages=[flow(1,detected_application_name='Zoom')])
        self.call('tick',3.2)
        self.assert_no_rules(self.status())

    def test_low_memory_budget_preserves_existing_cursor_and_safe_browsing(self):
        self.opening(2048)
        self.opening(40,offset=2048)
        self.call('tick',1,ct=[])
        report=self.status()
        self.assertEqual(report['coverage']['resources']['flow_identities'],dict(used=2048,limit=2048))
        self.assertEqual(report['engine_counters']['flow_capacity'],40)
        self.assert_no_rules(report)
        self.call('consume',2,messages=[stats(n,2,128,2048,2176) for n in range(2048)])
        self.call('tick',2,ct=[])
        state=self.status()
        self.assertEqual(state['coverage']['candidate_count'],2048)
        self.assertEqual(len(state['candidates']),50)
        self.assert_no_rules(state)
        ended=[dict(stats(n,3,0,0,2176),type='flow_purge') for n in range(2048)]
        self.call('consume',3,messages=ended)
        self.call('tick',121,ct=[])
        self.assertEqual(self.status()['coverage']['resources']['closed_cursors']['used'],2048)

    def test_short_signed_gates_withdraw_on_late_alias_and_ignored_expiry(self):
        initial=self.burst(3,256*K)
        self.assertEqual(len(initial['leases']),3)
        lease=initial['proposals'][0]['lease']
        self.call('consume',7.9,messages=[flow(15,local_mac='02:de:ad:be:ef:77',detected_protocol_name='WireGuard')])
        state=self.status()
        self.assert_no_rules(state)
        self.drops(lease,8.1)
        self.drops(lease,8.2)
        self.call('tick',8.3,ct=[])
        state=self.status()
        self.assertEqual(state['counters']['upload_hit_leases'],1)
        self.assert_no_rules(state)
        self.assertEqual(state['fast_path']['resume_hints'],0)

    def test_handoff_does_not_cross_lease_generations(self):
        first=self.burst(4)
        self.drops(first['proposals'][0]['lease'],3.1)
        self.call('tick',3.2)
        self.assertTrue(self.status()['proofs'])
        for i in range(4,8):
            self.call('tick',i,ct=[])
        ct=self.opening(1,8,offset=19)
        self.call('tick',8,ct=ct)
        state=self.status()
        self.assertTrue(any(p['decision'].get('threshold_basis')=='same_socket_open' for p in state['proposals']))
        self.call('gap',8.1)
        self.call('tick',8.2,ct=ct)
        self.assert_no_rules(self.status())

    def test_history_does_not_override_marked_or_reversed_counters(self):
        for variant in ('mark','blocked_socket','same_prefix','same_port','reversed','old_only','alias'):
            with self.subTest(variant=variant):
                self.reset(threshold=1)
                raw=[flow(i) for i in range(3)]
                if variant=='blocked_socket':
                    raw.append(flow(20,local_mac='02:de:ad:be:ef:77',detected_protocol_name='OpenVPN'))
                if variant=='same_prefix':
                    raw[2]['flow']['other_ip']='11.0.1.13'
                if variant=='same_port':
                    raw[2]['flow']['other_port']=raw[0]['flow']['other_port']
                if variant=='alias':
                    raw.append(flow(17,local_mac='02:de:ad:be:ef:77',other_ip=raw[0]['flow']['other_ip'],
                                    other_port=raw[0]['flow']['other_port']))
                ct=[counter(e,i+1,16*M,4*K) for i,e in enumerate(raw[:3])]
                self.call('consume',0,messages=raw)
                self.call('tick',0,ct=ct)
                for t in range(1,4):
                    for r in ct:
                        r['upload']+=256*K if variant!='old_only' else K
                        r['download']+=K
                    if variant=='mark' and t==3:
                        ct[0]['excluded']=True
                    if variant=='reversed' and t==3:
                        ct[1]['download']+=M
                    self.call('tick',t,ct=ct)
                self.assert_no_rules(self.status())

    def test_delayed_protection_after_invalid_or_duplicate_byte_report(self):
        for guard in (dict(detected_protocol_name='Netify.IKEv2'),dict(attribution='proxy'),
                      dict(shared_transport=True),dict(detected_application_name='Microsoft Teams')):
            with self.subTest(guard=guard):
                self.reset()
                state=self.burst(4)
                self.assertTrue(state['leases'])
                self.call('consume',3.2,messages=[
                    dict(type='flow_stats',interface='br-lan',internal=True,flow=dict(digest='0',**guard))])
                self.assert_no_rules(self.status())

    def test_staggered_upload_new_and_legacy(self):
        events=[flow(i) for i in range(4)]
        steps=[(t,[(320*K,2*K) if t==1+18*i else (0,0) for i in range(4)]) for t in range(56)]
        result=self.reference(events,steps)
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]['threshold_basis'],'staggered_growth')

    def test_no_alias_across_ipv6_prefix_multiple_ports(self):
        events=[flow(i, local_ip='fd00::20', other_ip='2606:4700:100:30::%x' % (i+2)) for i in range(8)]
        steps=[(0,[(0,0)]*8)] + [(t,[(768*K,2*K)]*8) for t in range(1,4)]
        self.assertFalse(self.reference(events,steps))
        events=[flow(i, local_ip='fd00::20', other_ip='2606:4700:%x:30::2' % (i+2)) for i in range(8)]
        self.assertEqual(len(self.reference(events,steps)),8)

    def test_continuing_full_budget_activation_without_fourth_witness_credit(self):
        events=[flow(i,local_port=40000+i) for i in range(7)]
        steps=[(0,[(0,0)]*7)]
        for t in range(1,7):
            steps.append((t,[(192*K,K) if n<4 and t<=3 else (72*K,512) if n>=4 and t==4 else (0,0)
                              for n in range(7)]))
        self.reference(events,steps)

    def test_conditional_shortcuts_recheck_each_final_get(self):
        state=self.burst(3,256*K)
        row=state['proposals'][0]['decision']
        source=actual(row)
        for bad in [dict(guards=['allowlisted']),dict(guards=['protected_transport']),dict(closed=True),
                    dict(decision='observe'),dict(id=''),dict(_support=row['_support'][:1]),
                    dict(_support=[row['_support'][0]]*2),dict(required_upload_bytes=0),
                    dict(latest_upload_bytes=86),dict(threshold_met=False)]:
            with self.subTest(change=bad):
                self.assertFalse(self.call('verify',3.1,row=dict(row,**bad),ct=[source])['ok'])
        for bad in [dict(source,excluded=True),mirror(source),dict(source,id=999),
                    dict(source,download=source['upload']),dict(source,upload=0)]:
            self.assertFalse(self.call('verify',3.1,row=row,ct=[bad])['ok'])

    def test_metadata_recovery_is_baseline_only_and_zero_byte_purge_has_no_grant(self):
        self.call('consume',1,messages=[stats(1,1,60000,0,60000)])
        self.assertEqual(self.status()['coverage']['unresolved_metadata'],1)
        src=flow(1)['flow']
        src.update(total_bytes=60000,last_seen_at=(BASE+1)*1000)
        data={'interfaces':{'br-lan':{'role':'LAN'}},'flows':{'br-lan':[src]}}
        self.call('recover',1.2,data=data)
        self.call('tick',2,ct=[])
        state=self.status()
        self.assertEqual(state['coverage']['unresolved_metadata'],0)
        self.assertEqual(state['engine_counters']['metadata_recovered'],1)
        self.assertFalse(state['devices'])
        self.call('consume',3,messages=[dict(stats(1,3,0,0,60000),type='flow_purge')])
        self.assertTrue(self.status()['changes'][-1]['closed'])

    def test_single_kernel_exclusion_withdraws_all_short_witnesses(self):
        for n in (3,4):
            with self.subTest(n=n):
                self.reset()
                initial=self.burst(n,256*K if n==3 else 96*K)
                self.assertEqual(len(initial['bindings']),n)
                records=[counter(flow(i),100+i,2*M,8*K) for i in range(n)]
                records[0]['excluded']=True
                self.call('tick',4,ct=records)
                self.assert_no_rules(self.status())

    def test_post_gap_packet_rebind_needs_a_new_anchor(self):
        self.opening(2)
        self.call('consume',1,messages=[stats(0,1,200,100,300), stats(1,1,200,100,300)])
        self.status()
        self.call('gap',1.1)
        self.call('rebind',1.2)
        self.call('consume',2,messages=[stats(0,2,200,100,300), stats(1,2,0,0,300)])
        self.assertFalse(self.status()['changes'])
        self.call('consume',3,messages=[stats(0,3,200,100,600), flow(1)])
        state=self.status()
        self.assertEqual(len(state['changes']),2)
        self.assertTrue(all(not item['guards'] for item in state['changes']))
        self.call('consume',4,messages=[stats(0,4,200,100,900), flow(1)])
        self.assertFalse(self.status()['changes'])
        self.call('gap',5)
        self.call('consume',6,messages=[stats(0,6,200,100,1200,detected_protocol_name='WireGuard')])
        state=self.status()
        self.assertEqual(len(state['changes']),1)
        self.assertIn('protected_transport',state['changes'][0]['guards'])

    def test_flow_stats_retry_after_opening_misses_excludes_zero_purge_and_invalid_updates(self):
        self.opening(1)
        current=self.status()
        token=current['changes'][0]['id']
        self.assertEqual(current['controls'], ['BIND '+token])
        self.call('consume',1,messages=[stats(0,1,0,0,0)])
        self.call('consume',2,messages=[stats(0,2,2048,32,2080)])
        self.call('consume',3,messages=[stats(0,3,2048,32,2080)])
        self.call('consume',4,messages=[stats(0,4,2,0,5000)])
        self.call('consume',5,messages=[dict(stats(0,5,128,0,5128),type='flow_purge')])
        self.call('tick',121,ct=[])
        self.assertEqual(self.status()['controls'],['ACTIVITY '+token, 'CLOSE '+token])

    def test_recover_protects_complete_export_before_any_unprotected_binding(self):
        for unknown in (False, True):
            self.reset(allow_domains=['allow.example.org'] if unknown else [])
            self.call('consume',1,messages=[stats(n,1,60000,0,60000) for n in range(3)])
            rows=[flow(0,host_server_name='upload.example.org')['flow'],
                  flow(1,host_server_name='ok.example.net',local_port=41111)['flow'],
                  flow(2,detected_protocol_name='Unknown' if unknown else 'WireGuard')['flow']]
            for item in rows:
                item.update(total_bytes=60000,last_seen_at=(BASE+1)*1000)
            export={'interfaces':{'br-lan':{'role':'LAN'}},'flows':{'br-lan':rows}}
            self.call('recover',1.1,data=export)
            for repeat in range(2):
                if repeat:
                    self.call('rebind',1.2)
                state=self.status()
                self.assertEqual([f['dport'] for f in state['changes']],[25002,25001])
                self.assertFalse(state['changes'][0]['host'])
                if not unknown:
                    self.assertIn('protected_transport',state['changes'][0]['guards'])
                self.assertEqual(state['coverage']['unresolved_metadata'],0)
                self.assertFalse(state['devices'])

    def test_replacement_veto_precedes_rebind_without_an_extra_close(self):
        for another_digest in (False, True):
            with self.subTest(another_digest=another_digest):
                self.reset()
                original=flow(0)
                replacement=flow(0,.001,digest='another' if another_digest else '0')
                self.call('consume',0,messages=[original])
                self.call('consume',.01,messages=[replacement])
                state=self.status()
                old,new=state['changes']
                self.assertNotEqual(old['id'],new['id'])
                self.assertEqual(state['controls'], ['BIND '+old['id'],'VETO '+old['id'],'BIND '+new['id']])
                self.call('tick',30,ct=[])
                self.assertFalse(self.status()['controls'])

    def test_owner_replacement_disarms_old_inline_proof(self):
        initial=self.burst(4)
        self.drops(initial['proposals'][0]['lease'],3.1)
        self.call('tick',3.2)
        self.assertTrue(self.status()['proofs'])
        self.call('consume',3.3,messages=[flow(0,.001)])
        state=self.status()
        self.assert_no_rules(state)
        self.assertEqual(state['fast_path']['resume_hints'],0)

    def test_clock_reset_retires_live_bindings(self):
        initial=self.burst(4)
        self.drops(initial['proposals'][0]['lease'],3.05)
        self.call('tick',3.1)
        self.assertTrue(self.status()['proofs'])
        self.call('tick',1.5,ct=[])
        state=self.status()
        self.assert_no_rules(state)
        self.assertGreater(state['coverage']['global_wait_seconds'],0)

    def test_sparse_identity_probe_cannot_cross_generation(self):
        row=sparse_candidate(returning=True)
        row['identity_gate_allowed']=False
        record=actual(row)
        first=self.call('verify',106.1,row=dict(row,_generation=1),ct=[record])
        self.assertEqual(first['reason'],'identity_wait')
        stale=dict(row,_generation=2,last_observed=109)
        newer=dict(record,upload=record['upload']+64*K)
        self.assertEqual(self.call('verify',109.1,row=stale,ct=[newer])['reason'],'identity_wait')
        same=dict(stale,last_observed=112)
        self.assertEqual(self.call('verify',112.1,row=same,ct=[newer])['reason'],'awaiting_upload_growth')

    def test_metadata_alias_and_late_protection_remove_exact_lease(self):
        for label in (dict(detected_protocol_name='WireGuard'),dict(proxy=True),
                      dict(detected_application_name='Netify.WebRTC'),dict(shared_transport=True)):
            with self.subTest(label=label):
                self.reset()
                first=self.burst(4)
                self.assertEqual(len(first['leases']),4)
                late=flow(0,**label)
                late['flow']['digest']='alternate'
                self.call('consume',3.2,messages=[late])
                self.assert_no_rules(self.status())

    def test_stale_counter_samples_never_complete_three_network_proof(self):
        for broken in ('missing','failure','changed_id','reset','delayed'):
            with self.subTest(broken=broken):
                self.reset()
                ct=self.opening(3)
                self.call('tick',0,ct=ct)
                for t in (1,2):
                    for r in ct:
                        r['upload']+=384*K
                        r['download']+=2*K
                    self.call('tick',t,ct=ct if broken!='missing' or t!=2 else ct[:2],
                              failure=(broken=='failure' and t==2))
                for r in ct:
                    r['upload']+=64*K
                    r['download']+=K
                if broken=='changed_id':ct[-1]['id']+=40
                if broken=='reset':ct[-1]['upload']=10
                self.call('tick',9 if broken=='delayed' else 3,ct=ct)
                self.assert_no_rules(self.status())

    def test_no_kernel_platform_never_grants_from_observations(self):
        for how in ('not_direct','unavailable'):
            with self.subTest(how=how):
                self.reset()
                ct=self.opening(3)
                for t in range(4):
                    self.call('tick',t,ct=[dict(c,upload=t*256*K,download=t*K) for c in ct],
                              direct=how!='not_direct',available=how!='unavailable')
                state=self.status()
                self.assert_no_rules(state)
                self.assertEqual(state['counters'].get('verified_leases',0),0)

    def test_large_observation_stream_stays_bounded_and_keeps_connection_details(self):
        self.reset(mode='observe')
        state=self.burst(64,96*K)
        self.assert_no_rules(state)
        self.assertEqual(state['observations']['written'],8)
        self.assertEqual(state['observations']['pending'],56)
        self.assertTrue(all(r['sample_scope']=='connection' for r in state['observations']['recent']))
        self.call('tick',4,ct=[])
        self.assertEqual(self.status()['observations']['written'],16)

    def test_resume_revoked_on_late_approval_of_original_witness(self):
        state=self.burst(4)
        lease=state['proposals'][0]['lease']
        self.drops(lease,3.2)
        for tick in range(4,135):
            self.call('tick',tick,ct=[])
        result=self.burst(3,48*K,512,start=135,offset=21)
        self.assertEqual(len(result['leases']),3)
        self.call('consume',138.3,messages=[flow(1,detected_application_name='Zoom')])
        state=self.status()
        self.assert_no_rules(state)
        self.assertEqual(state['fast_path']['resume_hints'],0)

    def test_checkpoints_are_read_only_for_valid_boot_policy_and_clock(self):
        (self.root/'etc').mkdir()
        config_path=self.root/'etc/betterdpi-anti-pcdn.json'
        config_path.write_text(json.dumps(self.cfg))
        boot=self.root/'proc/sys/kernel/random/boot_id'
        boot.parent.mkdir(parents=True)
        boot.write_text('synthetic-boot\n')
        self.reset()
        self.burst(4)
        self.call('reset',3.4,settings=self.cfg)
        path=self.runtime/'distribution-history.json'
        payload=path.read_bytes()
        for changes in (dict(boot='new-boot'),dict(offset=0),dict(policy='invalid'),
                        dict(peers=[['c'*24,'127.0.0.1',[[0,1024,0]]]]),dict(peers=[1])):
            with self.subTest(changes=list(changes)):
                path.write_text(json.dumps(dict(json.loads(payload),**changes)))
                self.call('reset',3.4,settings=self.cfg)
                state=self.status()
                self.assertFalse(state['fast_path']['history_restored'])
                self.assertEqual(state['fast_path']['history']['peers'],0)
                self.assertFalse(state['leases'])

    def test_checkpoint_can_be_read_by_original_observer(self):
        (self.root/'etc').mkdir()
        config_path=self.root/'etc/betterdpi-anti-pcdn.json'
        config_path.write_text(json.dumps(self.cfg))
        boot=self.root/'proc/sys/kernel/random/boot_id'
        boot.parent.mkdir(parents=True)
        boot.write_text('synthetic-boot\n')
        # Match the original collector, including loopback and a duplicate
        # on the bridge. Neither address may become a client witness.
        routers={'','00:00:00:00:00:00','02:00:00:00:ab:ef'}
        for dev,mac in [('tun0',''),('lo','00:00:00:00:00:00'),('port','02:00:00:00:AB:EF'),
                        ('bridge','02:00:00:00:ab:ef')]:
            path=self.root/'sys/class/net'/dev/'address'
            path.parent.mkdir(parents=True)
            path.write_text(mac+'\n')
        self.reset()
        self.burst(4)
        self.reset()
        with patch.object(fast,'CONFIG_PATH',str(config_path)):
            old=fast.FastObserver(self.cfg,router_macs=routers,clock=lambda:3.1,wall=lambda:BASE+3.1)
        saved=history.DistributionHistory()
        self.assertTrue(saved.restore(str(self.runtime/'distribution-history.json'),3.1,BASE+3.1,
                                      'synthetic-boot',old.policy))
        self.assertEqual(len(saved.peers),4)
        # Read the identical 0.5.6 checkpoint back into a fresh C++ worker.
        # The short-term authority and signed memberships are never restored.
        self.call("reset",3.3,settings=self.cfg)
        state=self.status()
        self.assertTrue(state['fast_path']['history_restored'],state['fast_path'])
        self.assertEqual(state['fast_path']['history']['peers'],4)
        self.assertFalse(state['proofs'])
        self.assertFalse(state['fast_path']['resume_hints'])


if __name__=='__main__':
    unittest.main()
