"""Identity parsing and firewall fail-safe tests; mocks never alter the host."""
import copy
import ipaddress
import json
import os
import socket
import struct
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "features"))
from anti_pcdn import conntrack as ct
from anti_pcdn.firewall import (DROPPED_DOWNLOAD, DROPPED_UPLOAD, Firewall, FirewallError,
                               OWNER, SCOPED_FORWARD_PRIORITY, TABLE, capability, has_element,
                               owned_table, packet_growth_limits, recheck_short_upload, run_bounded)


ROW = {"id": "a" * 32, "mac": "02:00:00:00:00:01", "ip": "192.168.1.2", "peer": "8.8.8.8",
       "sport": 12345, "dport": 443, "proto": 6, "protocol": "TLS", "host": "pcdn.example.com",
       "interface": "br-lan", "birth": 1700000000000, "score": 90, "last_observed": 100}


def document(owned=False):
    records = [{"table": {"family": "inet", "name": "fw4"}},
               {"chain": {"family": "inet", "table": "fw4", "name": "forward", "type": "filter", "hook": "forward", "prio": 0}}]
    if owned:
        records += [{"table": {"family": "inet", "name": TABLE, "comment": OWNER}}]
    return {"nftables": records}


def conntrack_payload(identity, identifier=123, status=8, reply=None, zone=0):
    if reply is None:
        reply = (identity[0], identity[1], identity[4], identity[5], "203.0.113.4" if identity[0] == 4 else "2001:db8::1", 31000)
    family = socket.AF_INET if identity[0] == 4 else socket.AF_INET6
    return (bytes([family, 0, 0, 0]) + ct.attribute(0x8001, ct.tuple_attribute(identity))
            + ct.attribute(0x8002, ct.tuple_attribute(reply)) + ct.attribute(3, struct.pack("!I", status))
            + ct.attribute(12, struct.pack("!I", identifier)) + ct.attribute(18, struct.pack("!H", zone)))


class FakeNft:
    def __init__(self):
        self.document = document()
        self.calls = []
        self.elements = {}
        self.bad_readback = False
        self.bad_delete = False
        self.route = [{"dev": "wan"}]
        self.drop_counters = {DROPPED_UPLOAD: (0, 0), DROPPED_DOWNLOAD: (0, 0)}

    def __call__(self, args, data=None):
        self.calls.append((args, data))
        if args[0] == "ip":
            return json.dumps(self.route)
        if "-j" in args:
            if "counters" in args:
                return json.dumps({"nftables": [{"counter": {"family": "inet", "table": TABLE,
                    "name": name, "comment": OWNER, "packets": packets, "bytes": size}}
                    for name, (packets, size) in self.drop_counters.items()]})
            if "map" in args:
                entries = [[{"elem": {"val": identifier, "expires": 29, "timeout": 30}}, {"jump": {"target": name}}]
                           for identifier, name in self.elements.items()]
                return json.dumps({"nftables": [{"map": {"family": "inet", "table": TABLE, "name": "by_id",
                    "type": {"typeof": {"ct": {"key": "id"}}}, "map": "verdict", "comment": OWNER, "flags": ["timeout"],
                    "elem": [] if self.bad_readback else entries}}]})
            return json.dumps(self.document)
        if "-c" in args:
            return ""
        if data.startswith("add table"):
            self.document["nftables"].append({"table": {"family": "inet", "name": TABLE, "comment": OWNER}})
        for line in data.splitlines():
            if line.startswith("add counter"):
                self.drop_counters[line.split()[4]] = (0, 0)
            if line.startswith("delete counter"):
                self.drop_counters.pop(line.split()[4], None)
            if line.startswith("add element") and " by_id " in line:
                identifier = int(line.split("{ ", 1)[1].split()[0])
                name = line.split("jump ", 1)[1].split()[0]
                self.elements[identifier] = name
            if line.startswith("delete element"):
                if self.bad_delete:
                    raise FirewallError("delete failed")
                self.elements.pop(int(line.split("{ ", 1)[1].split()[0]), None)
        if data.startswith("delete table"):
            self.document = document()
            self.elements.clear()
        return ""


class IdentityTests(unittest.TestCase):
    def test_transport_protocol_requires_an_integer(self):
        for proto in (6.0, 17.0, True, "6"):
            with self.subTest(proto=proto), self.assertRaises(ct.IdentityError):
                ct.flow_tuple(dict(ROW, proto=proto))

    def test_subprocess_limits_output_and_elapsed_time(self):
        self.assertEqual(run_bounded([sys.executable, "-c", "print('ok')"]), "ok\n")
        with self.assertRaises(FirewallError):
            run_bounded([sys.executable, "-c", "print('x' * 300000)"])
        with self.assertRaises(FirewallError):
            run_bounded([sys.executable, "-c", "import time; time.sleep(2)"])

    def test_roundtrip_ipv4_ipv6_snat(self):
        for row in (ROW, dict(ROW, ip="fd00::2", peer="2606:4700:4700::1111", proto=17)):
            identity = ct.flow_tuple(row)
            self.assertEqual(ct.decode_conntrack(conntrack_payload(identity), identity), {"id": 123, "tuple": identity})

    def test_reject_dnat_offload_zone_and_missing_id(self):
        identity = ct.flow_tuple(ROW)
        for kwargs in ({"status": 8 | 1 << 14}, {"status": 8 | 1 << 15}, {"zone": 1}, {"identifier": 0}, {"status": 0},
                       {"reply": (4, 6, "127.0.0.1", 443, "192.168.1.2", 12345)}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ct.IdentityError):
                ct.decode_conntrack(conntrack_payload(identity, **kwargs), identity)

    def test_exact_tuple_and_invalid_attributes(self):
        identity = ct.flow_tuple(ROW)
        with self.assertRaises(ct.IdentityError):
            ct.decode_conntrack(conntrack_payload(ct.flow_tuple(dict(ROW, sport=12346))), identity)
        for data in (b"x", b"\x03\0\x01\0", b"\x08\0\x01\0", ct.attribute(1, b"a") * 2):
            with self.subTest(data=data), self.assertRaises(ct.IdentityError):
                ct.attributes(data)

    def test_message_sender_sequence_and_length(self):
        packet = struct.pack("=IHHII", 20, 0x100, 0, 55, 123) + b"abcd"
        self.assertEqual(ct.response_payload(packet, (0, 0), 0, 55, 0x100), b"abcd")
        for args in ((packet, (1, 0), 0, 55, 0x100), (packet, (0, 0), socket.MSG_TRUNC, 55, 0x100),
                     (packet, (0, 0), 0, 56, 0x100), (packet[:-1], (0, 0), 0, 55, 0x100),
                     (packet + packet, (0, 0), 0, 55, 0x100)):
            with self.subTest(args=args), self.assertRaises(ct.IdentityError):
                ct.response_payload(*args)

    def test_current_neighbour_and_incomplete_identity(self):
        ip = ipaddress.ip_address(ROW["ip"])
        def payload(state=2, index=7):
            return struct.pack("=BBHiHBB", socket.AF_INET, 0, 0, index, state, 0, 0) + ct.attribute(1, ip.packed) + ct.attribute(2, bytes.fromhex("020000000001"))
        self.assertEqual(ct.decode_neighbour(payload(), ip, 7), ROW["mac"])
        for state in (0, 1, 32):
            with self.assertRaises(ct.IdentityError):
                ct.decode_neighbour(payload(state), ip, 7)
        with self.assertRaises(ct.IdentityError):
            ct.decode_neighbour(payload(index=8), ip, 7)

    def test_inbound_non_nat_reverses_exact_get_only_on_missing_entry(self):
        identity = ct.flow_tuple(ROW)
        inbound = ct.reverse(identity)
        reply = identity
        with mock.patch.object(ct, "query", side_effect=[OSError(2, "missing"), conntrack_payload(inbound, reply=reply)]) as query:
            result = ct.lookup(ROW)
        self.assertEqual(result["tuple"], inbound)
        self.assertEqual(result["lan_direction"], "reply")
        self.assertEqual(query.call_count, 2)
        # A real kernel can match a reply tuple even in CTA_TUPLE_ORIG lookup.
        payload = conntrack_payload(inbound, reply=reply)
        with mock.patch.object(ct, "query", side_effect=[payload, payload]) as query:
            self.assertEqual(ct.lookup(ROW)["lan_direction"], "reply")
        self.assertEqual(query.call_count, 2)
        with mock.patch.object(ct, "query", side_effect=PermissionError(1, "denied")) as query:
            with self.assertRaises(PermissionError):
                ct.lookup(ROW)
        self.assertEqual(query.call_count, 1)

    def test_exact_get_reads_counters_in_lan_direction(self):
        identity = ct.flow_tuple(ROW)
        counts = b''.join(ct.attribute(0x8000 | key, ct.attribute(2, struct.pack('!Q', amount)))
                          for key, amount in ((9, 9000), (10, 2000)))
        for direct, expected in ((True, (9000, 2000)), (False, (2000, 9000))):
            original = identity if direct else ct.reverse(identity)
            payload = conntrack_payload(original, reply=ct.reverse(original)) + counts
            with self.subTest(direct=direct), mock.patch.object(ct, 'query', return_value=payload):
                value = ct.lookup(ROW)
                self.assertEqual((value['upload_bytes'], value['download_bytes']), expected)


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self.nft = FakeNft()
        self.identifier = 123
        self.firewall = Firewall(runner=self.nft, resolver=lambda row: {"id": self.identifier, "tuple": ct.flow_tuple(row)},
                                 neighbours=lambda ip, interface: ROW["mac"], modules=lambda: "nf_conntrack 123 1 - Live\n", nft="nft")

    def install(self, row=None, now=100):
        row = ROW if row is None else row
        self.assertIsNone(self.firewall.install(row, 30, now))
        return self.firewall.install(dict(row, last_observed=now + 2), 30, now + 2)

    def test_exact_upload_only_connection_and_ttl(self):
        lease = self.install()
        self.assertEqual(lease["ct_id"], 123)
        self.assertEqual(lease["key"], (123, ct.flow_tuple(ROW), "br-lan"))
        writes = "\n".join(data for args, data in self.nft.calls if data)
        self.assertIn("ct direction original meta iifname \"br-lan\"", writes)
        self.assertNotIn("ct direction reply", writes)
        self.assertNotIn('dropped_download drop', writes)
        self.assertIn("123 timeout 30s : jump lease_", writes)
        self.assertIn("ct original ip saddr 192.168.1.2 ct original proto-src 12345 ct original ip daddr 8.8.8.8 ct original proto-dst 443", writes)
        self.assertNotIn("flush", writes)
        before = len(self.nft.calls)
        self.assertEqual(self.firewall.install(dict(ROW, last_observed=104), 600, 104), lease)
        self.assertEqual(len(self.nft.calls), before)
        self.assertGreaterEqual(lease["expires"], 132)
        self.assertLessEqual(lease["expires"], 134)
        self.assertEqual(self.firewall.expire(134), [ROW["id"]])

    def test_identity_reuse_restarts_warmup(self):
        self.firewall.install(ROW, 30, 100)
        self.identifier = 456
        self.assertIsNone(self.firewall.install(dict(ROW, last_observed=102), 30, 102))
        lease = self.firewall.install(dict(ROW, last_observed=104), 30, 104)
        self.assertEqual(lease["ct_id"], 456)

    def test_inbound_rules_use_original_remote_tuple_and_reversed_interface(self):
        self.firewall.resolver = lambda row: {"id": 123, "tuple": ct.reverse(ct.flow_tuple(row)), "lan_direction": "reply"}
        lease = self.install()
        self.assertEqual(lease["lan_direction"], "reply")
        writes = "\n".join(data for args, data in self.nft.calls if data)
        self.assertNotIn('ct direction original', writes)
        self.assertNotIn('dropped_download drop', writes)
        self.assertIn('ct direction reply meta iifname "br-lan"', writes)
        self.assertIn("ct original ip saddr 8.8.8.8 ct original proto-src 443 ct original ip daddr 192.168.1.2 ct original proto-dst 12345", writes)

    def test_stale_observation_and_neighbour_change(self):
        self.assertIsNone(self.firewall.install(ROW, 30, 116))
        self.assertIn("stale", self.firewall.error)
        self.assertEqual(self.nft.calls, [])
        self.firewall.neighbours = lambda ip, interface: "02:00:00:00:00:02"
        self.assertIsNone(self.firewall.install(ROW, 30, 100))
        self.assertIn("MAC", self.firewall.error)
        self.assertFalse(self.nft.elements)

    def test_offload_tproxy_vendor_and_non_fw4_veto(self):
        for extra in ({"flowtable": {}}, {"rule": {"expr": [{"tproxy": {"port": 123}}]}},
                      {"rule": {"expr": [{"flow": {"op": "add", "flowtable": "ft"}}]}}):
            fixture = document()
            fixture["nftables"].append(extra)
            with self.assertRaises(FirewallError):
                capability(fixture, "")
        for modules in ("qca_nss_drv 0 0\n", "shortcut_fe 0 0\n", "mtk_hnat 0 0\n"):
            with self.assertRaises(FirewallError):
                capability(document(), modules)
        with self.assertRaises(FirewallError):
            capability({"nftables": []}, "")

    def enable_scoped_forwarding(self):
        self.nft.document["nftables"].extend([
            {"rule": {"expr": [{"tproxy": {"port": 123}}]}},
            {"rule": {"family": "inet", "table": "fw4", "chain": "accept_to_wan", "expr": [
                {"match": {"op": "in", "left": {"meta": {"key": "oifname"}},
                           "right": {"set": ["wan", "test-tun"]}}}, {"accept": None}]}},
        ])
        self.firewall.resolve_wan = lambda name: 7 if name == "wan" else None
        self.firewall.ip = "ip"
        self.firewall.modules = lambda: "nft_tproxy 0 0\nnf_tproxy_ipv4 0 0\n"

    def test_openwrt_prefers_ip_full_even_when_path_points_to_busybox(self):
        full = '/usr/libexec/ip-full'
        def which(name):
            return {full: full, 'ip': '/sbin/ip'}.get(name)
        with mock.patch('anti_pcdn.firewall.shutil.which', side_effect=which):
            fw = Firewall(runner=self.nft, nft='nft', resolve_wan=lambda dev:7 if dev=='wan' else None)
            self.assertEqual(fw.ip, full)
            self.assertEqual(Firewall(ip='/custom/ip').ip, '/custom/ip')
        fw.wan_scope = (7,)
        response = [{'dst':ROW['peer'],'from':ROW['ip'],'iif':'br-lan','dev':'wan','flags':[],'cache':[]}]
        fw.runner = mock.Mock(return_value=json.dumps(response))
        self.assertEqual(fw._route_wan(ct.flow_tuple(ROW),'br-lan'),7)
        fw.runner.assert_called_once_with([full,'-j','-4','route','get',ROW['peer'],'from',ROW['ip'],
                                           'iif','br-lan','mark','0','ipproto','tcp',
                                           'sport',str(ROW['sport']),'dport',str(ROW['dport'])])
        v6=dict(ROW,ip='2001:db8::1',peer='2606:4700::1111',proto=17)
        fw.runner.return_value=json.dumps([dict(response[0],dst=v6['peer'],**{'from':v6['ip']})])
        self.assertEqual(fw._route_wan(ct.flow_tuple(v6),'br-lan'),7)
        self.assertEqual(fw.runner.call_args.args[0][1:3],['-j','-6'])
        self.assertEqual(fw.runner.call_args.args[0][-5:], ['udp','sport','12345','dport','443'])

    def test_route_mismatch_or_unsupported_json_never_uses_weaker_lookup(self):
        self.enable_scoped_forwarding()
        for raw in ('BusyBox: unrecognized option -j', '[]', '[null]', '[{"dev":"wan"},{"dev":"wan"}]',
                    '[{"dev":"wan","nexthops":[{"dev":"tun"}]}]', '[{"dev":"wan","iif":"different"}]',
                    '[{"dev":"wan","dst":"192.0.2.8"}]', '[{"dev":"wan","from":"192.0.2.8"}]',
                    '[{"dev":"wan","type":"local"}]', '[{"dev":"wan","mark":1}]'):
            with self.subTest(raw=raw):
                self.firewall.wan_scope=(7,)
                self.firewall.runner=mock.Mock(return_value=raw)
                with self.assertRaises((FirewallError,ValueError)):
                    self.firewall._route_wan(ct.flow_tuple(ROW),'br-lan')
                self.firewall.runner.assert_called_once()

    def test_expired_conntrack_does_not_repeat_an_unrelated_ruleset_probe(self):
        self.firewall.resolver=mock.Mock(side_effect=FileNotFoundError(2,'ended'))
        for i in range(3):
            self.assertIsNone(self.firewall.install(dict(ROW,id=str(i)),30,100+i))
            self.assertEqual(self.firewall.install_outcome,'connection_ended')
        self.assertEqual(self.firewall.resolver.call_count,3)
        self.assertEqual(sum('ruleset' in args for args,_ in self.nft.calls),1)
        self.assertEqual(self.nft.elements,{})

    def test_proxy_coexistence_uses_only_the_verified_wan_route(self):
        self.enable_scoped_forwarding()
        self.assertEqual(self.firewall.inspect(100)["scope"], "direct_wan")
        self.assertEqual(self.install()["ct_id"], 123)
        writes = "\n".join(data for args, data in self.nft.calls if data)
        self.assertIn("priority %d" % SCOPED_FORWARD_PRIORITY, writes)
        self.assertIn('meta iifname "br-lan" meta oif 7 meta ipsec missing rt ipsec missing', writes)
        self.assertNotIn('meta oifname "br-lan"', writes)
        self.assertIn('meta mark 0 ct mark 0 counter name dropped_upload drop', writes)

    def test_drop_totals_survive_rule_expiry_and_owned_table_cleanup(self):
        lease = self.install()
        self.nft.drop_counters[DROPPED_UPLOAD] = (7, 4600)
        self.nft.drop_counters[DROPPED_DOWNLOAD] = (2, 380)
        self.firewall.sample_drops()
        self.firewall.expire(134)
        self.nft.drop_counters[DROPPED_UPLOAD] = (8, 5000)
        self.assertTrue(self.firewall.clear())
        self.assertEqual(self.firewall.drop_status()["upload"], {"packets": 8, "bytes": 5000})
        self.assertEqual(self.firewall.drop_status()["download"], {"packets": 2, "bytes": 380})
        self.assertFalse(self.firewall.leases)

    def test_auto_counters_survive_immediate_release_and_are_not_reused(self):
        self.firewall.audit = mock.Mock(return_value=True)
        self.firewall.wall = lambda: self.wall
        self.wall = 1000
        lease = self.install()
        previous = lease['chain']
        self.firewall.sample_drops()
        self.nft.drop_counters[previous + '_up'] = (1, 700)
        self.wall = 1001
        self.assertTrue(self.firewall.release(lease['id'], 104, 'pending_observations'))
        self.assertFalse(self.nft.elements)
        self.assertEqual(self.nft.drop_counters[previous + '_up'], (1, 700))
        self.firewall.expire(105)
        self.assertNotIn(previous + '_up', self.nft.drop_counters)
        calls = self.firewall.audit.call_args_list
        self.assertEqual([c.args[0] for c in calls], ['lease_installed', 'lease_retired', 'first_drop', 'lease_closed'])
        self.assertEqual(calls[1].kwargs['reason'], 'pending_observations')
        self.assertEqual(calls[2].kwargs, dict(direction='upload', packets=1, bytes=700, not_before=1000))
        self.assertEqual(calls[3].kwargs['counts']['download']['packets'], 0)
        self.assertTrue(calls[3].kwargs['complete'])
        row = dict(ROW, last_observed=106, prior_upload_observed=105, ct_id=123, evidence_source='conntrack_fast')
        self.assertNotEqual(self.firewall.install(row, 30, 106)['chain'], previous)

    def test_exact_kernel_byte_totals_do_not_change_identity_validation(self):
        identity = ct.flow_tuple(ROW)
        accounting = (ct.attribute(0x8009, ct.attribute(2, struct.pack('!Q', 700)))
                      + ct.attribute(0x800a, ct.attribute(2, struct.pack('!Q', 120))))
        with mock.patch.object(ct, 'query', return_value=conntrack_payload(identity) + accounting):
            self.assertEqual(ct.lookup(ROW)['upload_bytes'], 700)
        with mock.patch.object(ct, 'query', return_value=conntrack_payload(ct.reverse(identity)) + accounting):
            self.assertEqual(ct.lookup(ROW)['upload_bytes'], 120)

    def test_auto_cleanup_batches_fit_nft_input_budget(self):
        fw = self.firewall
        fw.audit = mock.Mock(return_value=True)
        self.install()
        for number in range(1, 24):
            name = 'lease_%024x' % number
            fw.retired[name] = dict(id=str(number), chain=name, detached=False, retired_reason='ttl_expired',
                                    drop_final=True, drop_last={})
        fw.expire(135)
        fw.expire(141)
        self.assertFalse(fw.retired)
        batches = [data for _, data in self.nft.calls if data and data.startswith('delete chain')]
        self.assertEqual(len(batches), 2)
        self.assertTrue(all(len(data.encode()) <= 4096 for data in batches))

    def test_proxy_coexistence_rejects_tunnel_route_and_later_mark_hook(self):
        self.enable_scoped_forwarding()
        self.nft.route = [{"dev": "test-tun"}]
        self.assertIsNone(self.firewall.install(ROW, 30, 100))
        self.assertFalse(self.nft.elements)
        self.assertIn("verified direct WAN", self.firewall.error)
        self.nft.document["nftables"].append({"chain": {"family": "ip", "table": "filter",
            "hook": "forward", "prio": SCOPED_FORWARD_PRIORITY}})
        self.assertFalse(self.firewall.inspect(100)["supported"])

    def test_ownership_collision_no_write(self):
        self.nft.document = document(True)
        self.nft.document["nftables"][-1]["table"]["comment"] = "another owner"
        self.assertFalse(self.firewall.clear())
        self.assertIsNone(self.firewall.install(ROW, 30, 100))
        self.assertFalse(any(data for args, data in self.nft.calls))

    def test_failed_readback_rolls_back_only_exact_element(self):
        self.nft.bad_readback = True
        self.assertIsNone(self.install())
        self.assertEqual(self.firewall.leases, {})
        writes = [data for args, data in self.nft.calls if data and data.startswith("delete")]
        self.assertEqual(len(writes), 1)
        self.assertIn("by_id { 123 }", writes[0])
        self.assertTrue(writes[0].startswith("delete element"))

    def test_timeout_after_committed_write_is_rolled_back(self):
        original = self.firewall.runner
        def timeout_after_write(args, data=None):
            result = original(args, data)
            if data and "add element" in data:
                raise FirewallError("firewall command timed out")
            return result
        self.firewall.runner = timeout_after_write
        self.assertIsNone(self.install())
        self.assertFalse(self.nft.elements)
        self.assertFalse(self.firewall.leases)

    def test_same_conntrack_id_never_rebinds_to_second_tuple(self):
        self.install()
        row = dict(ROW, id="b" * 32, sport=54321, last_observed=104)
        self.assertIsNone(self.install(row, 104))
        self.assertIn("already has a lease", self.firewall.error)
        self.assertEqual(len(self.nft.elements), 1)

    def test_failed_rollback_keeps_visible_cleanup_debt_until_ttl(self):
        self.nft.bad_readback = self.nft.bad_delete = True
        self.assertIsNone(self.install())
        self.assertEqual(self.firewall.leases[ROW["id"]]["state"], "unverified_cleanup_pending")
        self.assertIn("rollback failed", self.firewall.error)
        self.assertEqual(self.firewall.expire(134), [ROW["id"]])

    def test_readback_requires_live_expiry_and_exact_id(self):
        lease = self.install()
        fixture = json.loads(self.nft(["nft", "-j", "list", "map", "inet", TABLE, "by_id"]))
        self.assertTrue(has_element(fixture, lease["chain"], lease["ct_id"]))
        fixture["nftables"][0]["map"]["elem"][0][0]["elem"]["expires"] = 0
        self.assertFalse(has_element(fixture, lease["chain"], lease["ct_id"]))

    def test_release_during_last_partial_second_still_removes_owned_binding(self):
        lease = self.install()
        self.assertTrue(self.nft.elements)
        fixture = self.firewall._json('list', 'map', 'inet', TABLE, 'by_id')
        fixture['nftables'][0]['map']['elem'][0][0]['elem']['expires'] = 0
        original = self.firewall._json
        self.firewall._json = lambda *args: fixture if 'map' in args else original(*args)
        self.assertFalse(has_element(fixture, lease['chain'], lease['ct_id']))
        self.assertTrue(self.firewall.release(lease['id'], 131.7, 'protection_updated'))
        self.assertNotIn(lease['ct_id'], self.nft.elements)

    def test_release_race_requires_exact_binding_to_be_absent(self):
        for expired in (False, True):
            with self.subTest(expired=expired):
                self.setUp()
                lease = self.install()
                def race(_):
                    if expired:
                        self.nft.elements.clear()
                    raise FirewallError('No such file or directory')
                self.firewall._delete_element = race
                self.assertEqual(self.firewall.release(lease['id'], 131.7), expired)
                self.assertEqual(lease['id'] in self.firewall.leases, not expired)

    def test_shutdown_of_old_lease_cannot_delete_replacement_target(self):
        lease = self.install()
        self.nft.elements[lease['ct_id']] = 'replacement'
        self.assertTrue(self.firewall.release(lease['id'], 131.7))
        self.assertEqual(self.nft.elements[lease['ct_id']], 'replacement')

    def test_release_and_clear_only_owned_objects(self):
        lease = self.install()
        self.assertTrue(self.firewall.release(lease["id"], 110))
        self.assertFalse(self.firewall.leases)
        self.assertTrue(self.firewall.clear())
        deleted = [data for args, data in self.nft.calls if data and data.startswith("delete table")]
        self.assertEqual(deleted, ["delete table inet " + TABLE + "\n"])

    def test_stale_owned_rules_not_adopted_after_restart(self):
        self.nft.document = document(True)
        self.nft.document["nftables"].append({"set": {"family": "inet", "table": TABLE, "name": "old"}})
        self.assertIsNone(self.firewall.install(ROW, 30, 100))
        self.assertIn("cleanup", self.firewall.error)


    def growth_candidate(self, inbound=False):
        self.enable_scoped_forwarding()
        self.firewall.audit = mock.Mock(return_value=True)
        row = dict(ROW, ct_id=123, evidence_source='conntrack_fast', aggregation='cross_port',
                   detection_path='continuing_distribution', threshold_basis='new_connection_total',
                   upload=8192, download=512, connection_upload_bytes=65536,
                   connection_download_bytes=1024, metrics={'supporting_peers': 3})
        identity = ct.flow_tuple(row)
        exact = dict(id=123, tuple=ct.reverse(identity) if inbound else identity,
                     lan_direction='reply' if inbound else 'original', upload_bytes=65600, download_bytes=1152)
        self.firewall.resolver = lambda _: exact
        return row, exact

    def test_handoff_kernel_confirmation_is_upload_only_nonrenewing_and_reaped(self):
        for inbound in (False, True):
            with self.subTest(inbound=inbound):
                self.setUp()
                row, exact = self.growth_candidate(inbound)
                row.update(detection_path='confirmed_group_handoff', threshold_basis='same_socket_open',
                           anchor_lease='lease_previous', handoff_until=160, upload=0, download=0)
                lease = self.firewall.install(row, 120, 100)
                self.assertIsNotNone(lease, self.firewall.error)
                bounds = lease['packet_growth']
                self.assertEqual((bounds['seconds'], bounds['arm_seconds']), (15, 5))
                self.assertGreaterEqual(bounds['min_upload'], exact['upload_bytes']+4096)
                self.assertGreaterEqual(bounds['min_upload'], row['connection_upload_bytes']+16*1024)
                self.assertGreaterEqual(bounds['min_upload'], 8*bounds['max_download'])
                script, = [data for args, data in self.nft.calls if data and '-c' not in args and 'add @' in data]
                rules = [line for line in script.splitlines() if line.startswith('add rule')]
                self.assertEqual(len(rules), 2)
                self.assertIn('@'+lease['chain']+'_live', rules[0])
                self.assertIn('ct id @pending_uploads', rules[1])
                self.assertIn('add @'+lease['chain']+'_live', rules[1])
                self.assertIn('timeout 5s', script)
                self.assertNotIn('update @', script)
                for line in rules:
                    self.assertIn('ct direction '+('reply' if inbound else 'original'), line)
                    for guard in ('meta oif 7','meta ipsec missing rt ipsec missing','meta mark 0 ct mark 0','meta length >= 256'):
                        self.assertIn(guard, line)
                chain = lease['chain']
                self.firewall.release(row['id'], 101)
                self.firewall.expire(105)
                self.assertTrue(any(data and 'delete set inet '+TABLE+' '+chain+'_live' in data for _, data in self.nft.calls))

    def test_live_gate_requires_exact_upload_growth_and_independent_evidence(self):
        from anti_pcdn.fast import LIVE_PATH, LIVE_SOCKET, LIVE_GROWTH, LIVE_UPLOAD
        for case in ('outbound', 'inbound', 'rotating', 'tcp_socket', 'old_id', 'echo',
                     'stale', 'sparse', 'ports', 'reverse', 'not_direct', 'no_counters'):
            with self.subTest(case=case):
                self.setUp()
                row, exact = self.growth_candidate()
                row.update(proto=17, detection_path=LIVE_PATH, threshold_basis=LIVE_SOCKET, handoff_until=130,
                           upload=0, download=0, connection_upload_bytes=512, connection_download_bytes=128,
                           metrics={'supporting_peers':4, 'socket_witnesses':4, 'networks':4, 'distributed_upload':1048576})
                exact.update(upload_bytes=512, download_bytes=128)
                if case=='tcp_socket':
                    row['proto']=6
                if case=='old_id':
                    exact['id']+=1
                if case=='echo':
                    row['metrics']['supporting_peers']=3
                if case=='ports':
                    row['metrics']['socket_witnesses']=3
                if case=='stale':
                    row['handoff_until']=99
                if case=='sparse':
                    row['metrics']['distributed_upload']-=1
                if case=='reverse':
                    exact['download_bytes']=16384
                if case=='not_direct':
                    self.nft.route=[{'dev':'test-tun'}]
                if case=='no_counters':
                    del exact['upload_bytes']
                if case=='rotating':
                    row.update(threshold_basis=LIVE_GROWTH, upload=8192, connection_upload_bytes=9000)
                    row['metrics']['socket_witnesses']=0
                    exact['upload_bytes']=9000
                exact['tuple']=ct.flow_tuple(row)
                if case=='inbound':
                    exact.update(tuple=ct.reverse(exact['tuple']),lan_direction='reply')
                lease=self.firewall.install(row,120,100)
                self.assertEqual(bool(lease),case in ('outbound','inbound','rotating'),self.firewall.error)
                if not lease:
                    continue
                gate=lease['packet_growth']
                self.assertGreaterEqual(gate['min_upload'],exact['upload_bytes']+LIVE_UPLOAD)
                self.assertGreaterEqual(gate['min_upload'],8*gate['max_download'])
                self.assertEqual((gate['seconds'],gate['arm_seconds']),(24,24))
                script,=[v for args,v in self.nft.calls if v and '-c' not in args and 'add @' in v]
                uplink='reply' if case=='inbound' else 'original'
                self.assertIn('ct %s bytes >= %d' % (uplink,gate['min_upload']),script)
                self.assertNotIn('dropped_download drop',script)
                self.assertNotIn('update @',script)
                for line in script.splitlines():
                    if ' drop comment ' in line:
                        self.assertIn('ct direction %s meta iifname "br-lan" meta oif 7' % uplink,line)
                        self.assertIn('meta mark 0 ct mark 0',line)

    def test_waiting_socket_gate_requires_anchor_and_keeps_stricter_floor(self):
        from anti_pcdn.fast import HANDOFF_PATH, WAITING_SOCKET, LIVE_UPLOAD
        for case in ('valid','unconfirmed','reverse','one_way','short_ttl'):
            with self.subTest(case=case):
                self.setUp()
                row, exact = self.growth_candidate()
                row.update(proto=17, detection_path=HANDOFF_PATH, threshold_basis=WAITING_SOCKET,
                           anchor_lease='proof' if case!='unconfirmed' else None, handoff_until=106 if case=='short_ttl' else 130,
                           upload=0, download=0, connection_upload_bytes=540,
                           connection_download_bytes=0 if case=='one_way' else 230)
                exact.update(tuple=ct.flow_tuple(row), upload_bytes=551, download_bytes=5555 if case=='reverse' else 240)
                installed=self.firewall.install(row,60,100)
                self.assertEqual(bool(installed),case in ('valid','short_ttl'))
                if installed:
                    limit=installed['packet_growth']
                    self.assertEqual(limit['seconds'],6 if case=='short_ttl' else 24)
                    self.assertGreaterEqual(limit['min_upload'],551+LIVE_UPLOAD)
                    self.assertTrue(self.firewall.audit.call_args.kwargs['upload_only'])

    def test_whole_second_readback_must_remain_positive_without_extending_a_handoff(self):
        row, exact = self.growth_candidate()
        row.update(detection_path='confirmed_group_handoff', threshold_basis='window_growth',
                   anchor_lease='previous', handoff_until=101.99, upload=32768, download=256,
                   threshold_met=True, decision='block', proto=17, dport=44019)
        exact['tuple'] = ct.flow_tuple(row)
        self.assertIsNone(self.firewall.install(row, 120, 100))
        self.assertFalse(self.nft.elements)
        self.assertEqual(self.firewall.install_outcome, 'handoff_expiring')
        self.assertFalse(self.firewall.error)
        row['handoff_until'] = 102.5
        lease = self.firewall.install(row, 120, 100)
        self.assertEqual(lease['packet_growth']['seconds'], 2)

    def test_paused_handoff_uses_strong_asymmetric_growth_for_late_activation(self):
        from anti_pcdn.firewall import burst_limits
        row, exact = self.growth_candidate()
        row.update(detection_path='confirmed_group_handoff', threshold_basis='window_growth',
                   anchor_lease='previous', handoff_until=155, upload=32768, download=256,
                   threshold_met=True, decision='block', proto=17, dport=44019)
        exact['tuple'] = ct.flow_tuple(row)
        lease = self.firewall.install(row,120,100)
        limits = lease['packet_growth']
        self.assertEqual(limits['arm_seconds'],5)
        self.assertEqual(limits['burst_seconds'],15)
        self.assertEqual(len(limits['burst_limits']),2)
        script = next(data for args,data in self.nft.calls if data and '-c' not in args and 'add @' in data)
        for up,down in limits['burst_limits']:
            self.assertGreaterEqual(up-exact['upload_bytes'],16*(down-exact['download_bytes']))
            self.assertGreaterEqual(up-row['connection_upload_bytes'],16*(down-row['connection_download_bytes']))
            self.assertGreaterEqual(up,16*down)
            self.assertIn('ct original bytes >= %d ct reply bytes <= %d' % (up,down),script)
        for line in (l for l in script.splitlines() if l.startswith('add rule')):
            for marker in ('ct direction original','meta mark 0 ct mark 0','meta oif 7','meta length >= 256'):
                self.assertIn(marker,line)
        for bad in (dict(proto=6),dict(guards=['protected_transport']),dict(anchor_lease=None),
                    dict(threshold_met=False),dict(metrics={'supporting_peers':2})):
            self.assertFalse(burst_limits(dict(row,**bad),exact,(100,10)))

    def test_handoff_cannot_fall_back_to_unconditional_rule(self):
        for case in ('forward_only','direction_changed','too_small','expired','unsupported','no_witness'):
            with self.subTest(case=case):
                self.setUp()
                row, exact = self.growth_candidate()
                row.update(detection_path='confirmed_group_handoff', threshold_basis='window_growth',
                           anchor_lease='lease_previous', handoff_until=159, upload=32768, download=1024)
                if case == 'forward_only':
                    self.nft.doc = document()
                    self.firewall.wan_scope = ()
                    self.firewall.checked_at = 100
                elif case == 'direction_changed':
                    exact['download_bytes'] += 32000
                elif case == 'too_small':
                    row['upload'] = 8191
                elif case == 'expired':
                    row['handoff_until'] = 100
                elif case == 'unsupported':
                    self.firewall.handoff_supported = False
                else:
                    row['metrics'] = {'supporting_peers':2}
                self.assertIsNone(self.firewall.install(row, 120, 100))
                self.assertFalse(self.firewall.leases)

    def test_rotated_open_credits_verified_growth_and_requires_a_fresh_uplink_packet(self):
        from anti_pcdn.fast import ROTATED_OPEN
        from anti_pcdn.firewall import handoff_growth_limits
        row, exact = self.growth_candidate()
        row.update(threshold_basis=ROTATED_OPEN, anchor_lease='lease_previous',
                   connection_upload_bytes=8192, connection_download_bytes=256)
        exact.update(upload_bytes=20480, download_bytes=384)
        self.assertEqual(handoff_growth_limits(row, exact), (24576,896))
        row['connection_upload_bytes']=8191
        self.assertIsNone(handoff_growth_limits(row, exact))
        row['connection_upload_bytes']=8192
        exact['download_bytes']=8192
        self.assertIsNone(handoff_growth_limits(row, exact))

    def test_earlier_detection_requires_conditional_direct_wan_upload(self):
        from anti_pcdn.fast import EARLY_PATH
        for case in ('ok', 'reverse', 'no_score_evidence', 'stale', 'unsupported', 'no_wan', 'protected'):
            with self.subTest(case=case):
                self.setUp()
                row, exact = self.growth_candidate()
                row.update(detection_path=EARLY_PATH, threshold_basis='window_growth',
                           connection_upload_bytes=150000, upload=140000, prior_upload_observed=99,
                           metrics={'networks':4, 'distributed_upload':1048576, 'supporting_peers':3})
                exact['upload_bytes'] = 160000
                if case == 'reverse':
                    exact['download_bytes'] = 16000
                if case == 'no_score_evidence':
                    row['metrics']['distributed_upload'] = 1048575
                if case == 'stale':
                    row['prior_upload_observed'] = 92
                if case == 'unsupported':
                    self.firewall.handoff_supported = False
                if case == 'no_wan':
                    self.nft.doc = document()
                    self.firewall.wan_scope = ()
                    self.firewall.checked_at = 100
                if case == 'protected':
                    row['guards'] = ['protected_transport']
                lease = self.firewall.install(row, 120, 100)
                self.assertEqual(bool(lease), case == 'ok', self.firewall.error)
                if lease:
                    self.assertTrue(lease['handoff_gate'])
                    self.assertGreaterEqual(lease['packet_growth']['min_upload'], 164096)
                    self.assertLessEqual(lease['packet_growth']['seconds'], 15)
                    self.assertEqual(lease['packet_growth']['arm_seconds'], 5)

    def test_staggered_single_growth_can_only_arm_a_directional_gate(self):
        from anti_pcdn.fast import EARLY_PATH, STAGGERED
        for case in ('ok', 'below', 'download', 'wrong_id', 'unsupported'):
            with self.subTest(case=case):
                self.setUp()
                row, exact = self.growth_candidate()
                row.update(detection_path=EARLY_PATH, threshold_basis=STAGGERED,
                           upload=65536, download=120, latest_upload_bytes=65536,
                           metrics={'networks':4, 'distributed_upload':1048576, 'supporting_peers':3})
                if case == 'below':
                    row['latest_upload_bytes'] -= 1
                if case == 'download':
                    exact['download_bytes'] += 10000
                if case == 'wrong_id':
                    exact['id'] += 1
                if case == 'unsupported':
                    self.firewall.handoff_supported = False
                lease = self.firewall.install(row, 120, 100)
                self.assertEqual(bool(lease), case == 'ok', self.firewall.error)
                if lease:
                    self.assertTrue(lease['handoff_gate'])
                    self.assertGreaterEqual(lease['packet_growth']['min_upload'], exact['upload_bytes']+4096)
                    self.assertLessEqual(lease['packet_growth']['max_download'], exact['download_bytes']+512)

    def test_flat_short_flow_arms_only_a_five_second_guarded_upload(self):
        for inbound in (False, True):
            with self.subTest(inbound=inbound):
                self.setUp()
                row, exact = self.growth_candidate(inbound)
                lease = self.firewall.install(row, 120, 100)
                self.assertIsNotNone(lease)
                bounds = lease['packet_growth']
                up, down = bounds['min_upload'], bounds['max_download']
                self.assertEqual((up, down, bounds['seconds']), (70144, 2176, 5))
                self.assertEqual(recheck_short_upload(row, exact, False), 'awaiting_upload_growth')
                self.assertEqual(recheck_short_upload(row, dict(upload_bytes=up, download_bytes=down), False), '')
                writes = [data for args, data in self.nft.calls if data and '-c' not in args and 'timeout 5s' in data]
                script, = writes
                line, = [line for line in script.splitlines() if line.startswith('add rule')]
                uplink, reverse = ('reply', 'original') if inbound else ('original', 'reply')
                self.assertIn('ct direction %s meta iifname "br-lan" meta oif 7' % uplink, line)
                self.assertIn('meta ipsec missing rt ipsec missing', line)
                self.assertIn('meta length >= 256 meta mark 0 ct mark 0 ct %s bytes >= %d ct %s bytes <= %d' %
                              (uplink, up, reverse, down), line)
                self.assertIn('counter name dropped_upload drop', line)
                self.assertFalse(any('dropped_download drop' in text for text in script.splitlines()))
                self.assertEqual(self.firewall.audit.call_args.kwargs['packet_growth'], bounds)
                self.nft.drop_counters[lease['chain'] + '_up'] = (1, 512)
                self.assertTrue(self.firewall.sample_drops())
                hits = [c for c in self.firewall.audit.call_args_list if c.args[0] == 'first_drop']
                self.assertEqual([c.kwargs['direction'] for c in hits], ['upload'])
                self.assertEqual(self.firewall.expire(107), [row['id']])

    def test_packet_growth_fails_open_for_protection_direction_and_unsupported_kernels(self):
        for condition in ('guard', 'tunnel', 'id', 'witness', 'download', 'unsupported'):
            with self.subTest(condition=condition):
                self.setUp()
                row, exact = self.growth_candidate()
                if condition == 'guard':
                    row['guards'] = ['allowlisted']
                elif condition == 'tunnel':
                    self.nft.route = [{"dev": "test-tun"}]
                elif condition == 'id':
                    exact['id'] += 1
                elif condition == 'witness':
                    row['metrics']['supporting_peers'] = 2
                elif condition == 'download':
                    exact['download_bytes'] += 8192
                else:
                    def unsupported(args, data=None):
                        if '-c' in args and 'ct original bytes' in (data or ''):
                            raise FirewallError('unsupported accounting')
                        return self.nft(args, data)
                    self.firewall.runner = unsupported
                self.assertIsNone(self.firewall.install(row, 120, 100))
                self.assertFalse(self.nft.elements)
                if condition == 'unsupported':
                    self.assertFalse(self.firewall.growth_gate_supported)
                    exact['upload_bytes'] += 8192
                    lease = self.firewall.install(row, 120, 100.2)
                    self.assertIsNotNone(lease)
                    self.assertNotIn('packet_growth', lease)

    def test_packet_growth_shared_bounds_hold_even_at_the_download_ceiling(self):
        row, exact = self.growth_candidate()
        for checked_up in (65536, 67000, 69000):
            for checked_down in (1024, 1800, 2800):
                exact.update(upload_bytes=checked_up, download_bytes=checked_down)
                low, high = packet_growth_limits(row, exact)
                self.assertGreaterEqual(low - checked_up, 4096)
                for n in (checked_down, high):
                    self.assertGreaterEqual(low - checked_up, 4 * (n - checked_down))
                    self.assertEqual(recheck_short_upload(row, dict(upload_bytes=low, download_bytes=n), False), '')
        exact['upload_bytes'] = 2 ** 63 - 1
        self.assertIsNone(packet_growth_limits(row, exact))


if __name__ == "__main__":
    unittest.main()
