"""Run with a locally built packet_policy executable. No router access."""
import ipaddress
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

BASE = 1800000000000
MAC = '02:11:22:33:44:55'
BIND, VETO, FLUSH, CLOSE, SUPPORT = 1, 2, 3, 4, 7
KEY = struct.Struct('!BBIHH6s16s16s')


def flow(n=1, **attrs):
    raw = dict(digest=str(n), first_seen_at=BASE, local_mac=MAC,
               local_ip='192.168.1.2', other_ip=f'11.0.{n // 250}.{n % 250 + 1}',
               local_port=41000, other_port=25000 + n, ip_protocol=17,
               other_type='remote', detected_protocol_name='Unknown')
    raw.update(attrs)
    return dict(type='flow', internal=True, interface='br-lan', flow=raw)


def stats(ms, n=1, total=11000, *, purge=False, **attrs):
    raw = dict(digest=str(n), local_bytes=10000, other_bytes=1000, total_bytes=total,
               last_seen_at=BASE + ms)
    raw.update(attrs)
    return dict(type='flow_purge' if purge else 'flow_stats', internal=True,
                interface='br-lan', flow=raw)


def step(ms, *events, **options):
    return dict(ms=ms, events=events, **options)


class PacketPolicy(unittest.TestCase):
    def trace(self, *steps, **settings):
        cfg = dict(enabled=True, mode='auto')
        cfg.update(settings)
        with tempfile.TemporaryDirectory(prefix='packet-policy-') as root:
            (Path(root) / 'tmp/betterdpi-anti-pcdn').mkdir(mode=0o700, parents=True)
            request = json.dumps(dict(settings=cfg, steps=steps))
            result = subprocess.run([DRIVER, str(Path(root).resolve())], input=request,
                                    capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        log = json.loads(result.stdout)
        self.assertEqual(len(log), len(steps))
        self.commands = []
        for event in log:
            self.assertEqual(event['active'], event['hook'])
            self.commands.append([bytes.fromhex(x) for x in event['wire']])
        self.lookups = [r['lookups'] for r in log]
        self.active = [r['active'] for r in log]
        return [[message[0] for message in commands] for commands in self.commands]

    def test_binding_wire_format_and_duplicate_events(self):
        for ip, peer in [('192.168.1.2', '11.0.0.2'), ('fd00::2', '2606:4700::2')]:
            with self.subTest(ip=ip):
                src, dst = ipaddress.ip_address(ip), ipaddress.ip_address(peer)
                event = flow(local_ip=ip, other_ip=peer)
                ops = self.trace(step(0, event), step(10, event), step(80, stats(80)),
                                 step(90, stats(80)), step(2000))
                self.assertEqual(ops, [[BIND], [], [], [], [BIND]])
                self.assertEqual(self.lookups, [1, 0, 0, 0, 1])
                msg = self.commands[0][0]
                self.assertEqual(len(msg), 69)
                self.assertEqual(msg[1:49], KEY.pack(src.version, 17, 29, 41000, 25001,
                                                      bytes.fromhex(MAC.replace(':', '')),
                                                      src.packed, dst.packed))
                self.assertEqual(int.from_bytes(msg[-8:], 'big'), BASE)
                self.assertEqual(self.commands[4][0], msg)

    def test_replacement_revokes_before_new_birth_on_same_kernel_key(self):
        for digest in ('1', 'new'):
            with self.subTest(digest=digest):
                next_flow = flow(digest=digest, first_seen_at=BASE + 1)
                ops = self.trace(step(0, flow()), step(1, next_flow), step(2000))
                self.assertEqual(ops, [[BIND], [VETO, BIND], [BIND]])
                first, (revoke, new), last = self.commands
                self.assertEqual(revoke[1:], first[0][1:49])
                self.assertEqual(new[1:49], revoke[1:])
                self.assertEqual(int.from_bytes(new[-8:], 'big'), BASE + 1)
                self.assertEqual(last, [new])

    def test_normal_purge_and_expiry_do_not_veto_a_group(self):
        self.assertEqual(self.trace(step(0, flow()), step(200, stats(200, purge=True)),
                                    step(2000)), [[BIND], [CLOSE], []])
        for lookup, expected in [('missing', CLOSE), ('error', VETO),
                                 ('reverse', VETO), ('excluded', VETO)]:
            with self.subTest(lookup=lookup):
                ops = self.trace(step(0, flow()), step(2000, lookup=lookup))
                self.assertEqual(ops, [[BIND], [expected]])
                self.assertEqual(self.commands[1][0][1:], self.commands[0][0][1:49])
        self.assertEqual(self.trace(step(0, flow()), step(2000, ct_id=30)), [[BIND], [VETO]])

    def test_fresh_increment_after_all_initial_lookups_missed(self):
        ops = self.trace(step(0, flow(), lookup='missing'), step(2, stats(2)),
                         step(7, lookup='missing'), step(32, lookup='missing'),
                         step(100, stats(2)), step(105, stats(105, local_bytes=0, other_bytes=0)),
                         step(140, stats(140, total=22000)), step(150, stats(150, total=33000)))
        self.assertEqual(self.lookups, [1, 0, 1, 1, 0, 0, 1, 0])
        self.assertEqual(ops, [[], [], [], [], [], [], [BIND], []])

    def test_unknown_hostname_grace_ends_only_for_a_non_allowed_host(self):
        for host, expected in [('other.example.net', [BIND]), ('cdn.example.org', [])]:
            with self.subTest(host=host):
                ops = self.trace(step(0, flow()), step(10, flow(host_server_name=host)),
                                 step(1000, stats(1000)), step(2000), step(3000), step(3999),
                                 step(4001), allow_domains=['example.org'])
                self.assertEqual(ops, [[], [], [], [], [], [], expected])
                self.assertEqual(sum(self.lookups), len(expected))

    def test_pending_retry_and_bound_alias_obey_late_socket_guard(self):
        protected = flow(3, local_mac='02:00:00:00:00:42', detected_protocol_name='WebRTC')
        ops = self.trace(step(0, flow()), step(1, flow(2), lookup='missing'),
                         step(3, protected), step(8), step(4001), step(8001, stats(8001, 2)))
        self.assertEqual(ops, [[BIND], [], [VETO], [], [], []])
        self.assertEqual(sum(self.lookups), 2)

    def test_recovery_checks_the_whole_export_before_any_bind(self):
        for both in [(1, 2), (2, 1)]:
            with self.subTest(order=both):
                rows = []
                for i in (*both, 3):
                    raw = flow(i, local_port=42000 if i == 3 else 41000,
                               detected_protocol_name='WireGuard' if i == 2 else 'UDP')['flow']
                    rows.append(dict(raw, total_bytes=11000, last_seen_at=BASE + 1000))
                data = dict(interfaces={'br-lan': {'role': 'LAN'}}, flows={'br-lan': rows})
                ops = self.trace(step(1000, *(stats(1000, i) for i in (1, 2, 3))),
                                 step(1200, export=data))
                self.assertEqual(ops, [[], [BIND]])
                self.assertEqual(self.lookups, [0, 1])
                self.assertEqual(KEY.unpack(self.commands[1][0][1:49])[3], 42000)

    def test_rebind_obeys_live_unknown_host_protection(self):
        identified = flow(host_server_name='other.example.net')
        ops = self.trace(step(1, healthy=False), step(100, identified, flow(2), healthy=False),
                         step(2100), step(6100, stats(6100)), allow_domains=['example.org'])
        self.assertEqual(self.active, [False, False, True, True])
        self.assertEqual(sum(self.lookups), 0)
        self.assertFalse(any(BIND in step_ops for step_ops in ops))

    def test_flush_requires_fresh_evidence_before_rebinding(self):
        ops = self.trace(step(0, flow()), step(100, stats(100)), step(200, gap=True),
                         step(300, stats(100)), step(500, stats(500, total=22000)))
        self.assertEqual(ops, [[BIND], [], [FLUSH], [], [BIND]])

    def test_proof_expires_and_cannot_survive_veto_or_flush(self):
        self.trace(step(0, flow()))
        label = self.commands[0][0][49:61]
        rows = [[label.hex(), 100500, 104500]]
        ops = self.trace(step(0, flow()), step(500, support=rows), step(600, support=rows),
                         step(700, flow(detected_protocol_name='WireGuard'), support=rows),
                         step(800, gap=True), step(900, support=rows))
        self.assertEqual(ops, [[BIND], [SUPPORT], [], [VETO, SUPPORT], [FLUSH], [SUPPORT]])
        self.assertEqual(self.commands[1][0][1:], label + (104500).to_bytes(8, 'big'))
        self.assertEqual(self.commands[3][-1], bytes([SUPPORT]))
        self.assertEqual(self.commands[5], [bytes([SUPPORT])])
        ops = self.trace(step(500, support=rows), step(4500, support=rows))
        self.assertEqual(ops, [[SUPPORT], [SUPPORT]])
        self.assertEqual(self.commands[-1], [bytes([SUPPORT])])

    def test_protection_capacity_allows_updates_and_closure(self):
        events = [flow(i, local_port=30000+i) for i in range(2048)]
        steps = [step(0, *events), step(1, flow(0, local_port=30000, host_server_name='media.example.org')),
                 step(2, stats(2, 0, purge=True))]
        self.assertEqual(self.trace(*steps, allow_devices=[MAC]), [[], [], []])
        self.assertEqual(self.active, [True] * len(steps))
        self.assertEqual(sum(self.lookups), 0)

    def test_disabled_and_observe_modes_never_attach(self):
        for cfg in [dict(enabled=False), dict(mode='observe')]:
            with self.subTest(config=cfg):
                self.assertEqual(self.trace(step(0, flow()), step(2000), **cfg), [[], []])
                self.assertEqual(self.active, [False, False])
                self.assertEqual(sum(self.lookups), 0)


if __name__ == '__main__':
    DRIVER = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
