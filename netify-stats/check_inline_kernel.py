#!/usr/bin/env python3
"""Exercise the inline and fallback hooks in disposable Linux network namespaces.

Run with Python 3 on the target, as root. Requires ip, nft, veth and NFQUEUE.
Use the installed service or pass an absolute native library path in a source
checkout. No physical NIC, live traffic, Netify service or customer data is used.
"""
import contextlib
import ctypes
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
CLIENT = '192.0.2.2'
MAC = '02:12:12:00:00:03'
PEERS = ['198.18.%d.2' % i for i in range(1, 9)]
SIZE = 1200 + 28


def isolate():
    previous = os.readlink('/proc/self/ns/net')
    if ctypes.CDLL(None).unshare(0x40000000) or os.readlink('/proc/self/ns/net') == previous:
        raise SystemExit('network isolation failed')
    if {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise SystemExit('unexpected interface in test namespace')


def load_backend():
    if (HERE/'inline_forward.py').is_file():
        sys.path.insert(0, str(HERE/'features'))
        import inline_forward
        return inline_forward
    sys.path.insert(0, '/usr/lib/netify-stats')
    loader = importlib.machinery.SourceFileLoader('inline_forward', '/usr/sbin/betterdpi-inline')
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def run(*command, text=None):
    subprocess.run(command, input=text, text=True, check=True, timeout=5)


def endpoint(client, pipe, shared=False):
    isolate()
    pipe.send(b'ready')
    if pipe.recv(16) != b'start':
        return
    name = 'client' if client else 'remote'
    run('ip', 'link', 'set', 'lo', 'up')
    if client:
        run('ip', 'link', 'set', name, 'address', MAC)
    run('ip', 'link', 'set', name, 'up')
    run('ip', 'addr', 'add', CLIENT+'/24' if client else '198.51.100.2/24', 'dev', name)
    run('ip', 'route', 'add', 'default', 'via', '192.0.2.1' if client else '198.51.100.1')
    streams = []
    for i, peer in enumerate(PEERS):
        if shared and client and i:
            streams.append(streams[0])
            continue
        if not client:
            run('ip', 'addr', 'add', peer+'/32', 'dev', 'lo')
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        udp.bind((CLIENT if client else peer, (41000 if client else 44000)+i))
        udp.setblocking(False)
        streams.append(udp)
    pipe.send(b'ok')
    while True:
        raw = pipe.recv(128)
        if not raw:
            return
        count, width, offset = json.loads(raw)
        if count:
            for _ in range(count):
                for i in range(offset, offset+width):
                    dest = (PEERS[i], 44000+i) if client else (CLIENT, 41000 if shared else 41000+i)
                    streams[i].sendto(b'L'*1200, dest)
                time.sleep(.001)
            pipe.send(b'ok')
        else:
            received = [0]*8
            for i, stream in enumerate(streams):
                while True:
                    try:
                        stream.recv(2048)
                    except BlockingIOError:
                        break
                    received[i] += 1
            pipe.send(json.dumps(received).encode())


@contextlib.contextmanager
def side(client, shared=False):
    parent, child = socket.socketpair()
    pid = os.fork()
    if not pid:
        parent.close()
        try:
            endpoint(client, child, shared)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)
        os._exit(0)
    child.close()
    parent.settimeout(5)
    try:
        assert parent.recv(16) == b'ready'
        name, other = ('lan14', 'client') if client else ('wan14', 'remote')
        run('ip', 'link', 'add', name, 'type', 'veth', 'peer', 'name', other)
        run('ip', 'link', 'set', other, 'netns', str(pid))
        run('ip', 'link', 'set', name, 'up')
        run('ip', 'addr', 'add', '192.0.2.1/24' if client else '198.51.100.1/24', 'dev', name)
        parent.send(b'start')
        assert parent.recv(16) == b'ok'
        yield parent
    finally:
        parent.close()
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGTERM)
        os.waitpid(pid, 0)


def send(source, target, count, width, offset=0):
    source.send(json.dumps([count, width, offset]).encode())
    assert source.recv(16) == b'ok'
    time.sleep(.06)
    target.send(b'[0,0,0]')
    return json.loads(target.recv(1024))


def flow(i):
    return dict(ip=CLIENT, peer=PEERS[i], mac=MAC, proto=17, sport=41000+i, dport=44000+i,
                birth=int(time.time()*1000), cohort='a'*24)


def inline_check(m, library, client, remote, wan):
    lan = socket.if_nametoindex('lan14')
    hook = m.Hook()
    messages, keys = [], []
    with contextlib.closing(m.Queue(library)) as q:
        def bind(i):
            row = flow(i)
            key = m.flow_key(row, m.conntrack.lookup(row)['id'])
            keys.append(key)
            messages.append(m.grant(row, key))
            q.send(messages[-1])

        q.open(lan, (wan,))
        hook.attach(lan, (wan,), [])
        # Idle control messages must not occupy all 32 group slots. No packets
        # are sent on any of these synthetic tuples.
        for i in range(96):
            idle = dict(flow(i%8), sport=50000+i, cohort='%024x' % (1+i))
            q.send(m.grant(idle, m.flow_key(idle, 500+i)))
        idle_stats = q.pulse()
        assert idle_stats['staged'] == 96 and not idle_stats['capacity']
        print('Idle grants staged without group pressure', idle_stats['staged'], flush=True)
        offered = received = 0
        for _ in range(9):
            q.pulse()
            assert send(client, remote, 4, 4) == [4]*4+[0]*4
            offered += 16
            received += 16
            time.sleep(.20)
        for i in range(4):
            bind(i)
        assert q.pulse()['delayed_credit'] == received*SIZE
        a = send(client, remote, 300, 4)
        assert all(0 < x < 300 for x in a[:4])
        offered += 1200
        received += sum(a)
        assert send(client, remote, 4, 8) == [0]*4+[4]*4
        offered += 32
        received += 16
        for i in range(4,8):
            bind(i)
        for turn in range(2):
            q.pulse()
            a = send(client, remote, 300, 8)
            assert a[:4] == [0]*4 and max(a[4:]) <= 4
            if turn:
                assert sum(a) == 0
            offered += 2400
            received += sum(a)
        initial = q.pulse()
        assert initial['reject_flows'] == 8
        assert offered*SIZE == received*SIZE + initial['reject_bytes']
        print('Initial bytes offered and delivered', offered*SIZE, received*SIZE, flush=True)

        # Keep identities and authorization fresh across a real idle period.
        until = time.monotonic()+12.45
        while time.monotonic() < until:
            for message in messages:
                q.send(message)
            q.pulse()
            hook.refresh((wan,))
            time.sleep(.45)
        a = send(client, remote, 100, 8)
        current = q.pulse()
        assert all(13 <= n <= 18 for n in a) and current['rechecks'] == 8
        assert 800*SIZE == sum(a)*SIZE + current['reject_bytes'] - initial['reject_bytes']
        print('Resumed bytes offered and delivered', 800*SIZE, sum(a)*SIZE, flush=True)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'receipt.jsonl'
            journal = m.GroupJournal('fixture', path)
            journal.capture(q.reports())
            row = json.loads(path.read_text())
            assert row['before']+row['after']+row['late'] == (received+sum(a))*SIZE
            assert row['denied'] == current['reject_bytes'] and row['rechecks'] == 8

        assert send(remote, client, 3, 4) == [3]*4+[0]*4
        # Remove one admission and open it again after a download. Its first
        # packet must pass without cancelling the other seven members.
        q.send(bytes([m.CLOSE])+keys[7])
        q.send(messages[7])
        q.pulse()
        assert send(remote, client, 60, 1, 7)[7] == 60
        probe = send(client, remote, 1, 8)
        repeat = send(client, remote, 1, 8)
        print('Download-only admission. Packets received',probe,repeat,flush=True)
        assert probe == repeat == [0]*7+[1]
        assert q.pulse()['non_witness'] >= 1
        q.send(bytes([m.VETO])+keys[1])
        q.pulse()
        assert send(client, remote, 2, 4) == [2]*4+[0]*4
        q.send(bytes([m.FLUSH]))
        for message in messages:
            q.send(message)
        for label, expected in [('b',12), ('a',None)]:
            deadline = int(time.monotonic()*1000)+3200
            q.send(bytes([m.SUPPORT])+bytes.fromhex(label*24)+struct.pack('!Q',deadline))
            q.pulse()
            count = 12 if expected else 90
            result = send(client, remote, count, 1)[0]
            assert result == expected if expected else 0 < result < count
        assert q.pulse()['assisted'] == 1
        q.send(bytes([m.SUPPORT]))
        q.pulse()
        assert send(client, remote, 4, 1)[0] == 4
        before = q.pulse()['packets']
        hook.attach(lan, (wan,), [MAC])
        assert send(client, remote, 3, 4)[:4] == [3]*4 and q.pulse()['packets'] == before
        hook.attach(lan, (wan,), [])
        run('nft', '-f', '-', text='''add table inet marktest
add chain inet marktest scope { type filter hook forward priority 0; policy accept; }
add rule inet marktest scope meta mark set 1
''')
        assert send(client, remote, 3, 4)[:4] == [3]*4 and q.pulse()['packets'] == before
        run('nft', 'delete', 'table', 'inet', 'marktest')
    assert send(client, remote, 3, 4)[:4] == [3]*4
    hook.remove()


def fallback_check(m, client, remote, wan):
    from anti_pcdn import firewall as fw
    row = flow(0)
    x = m.conntrack.lookup(row)
    up, down = x['upload_bytes'], x['download_bytes']
    row.update(detection_path='confirmed_group_handoff', anchor_lease='test', threshold_met=True,
               evidence_source='conntrack_fast', decision='block', aggregation='cross_port',
               metrics={'supporting_peers':4}, connection_upload_bytes=up, connection_download_bytes=down)
    primary = up+4096,down+512
    bursts = fw.burst_limits(row,x,primary)
    assert len(bursts) == 2
    table = fw.TABLE
    base = f'''add table inet {table}
add chain inet {table} forward {{ type filter hook forward priority 10; policy accept; }}
add counter inet {table} {fw.DROPPED_UPLOAD}
add set inet {table} pending_uploads {{ typeof ct id; flags timeout; size 128; }}
add map inet {table} by_id {{ typeof ct id : verdict; flags timeout; size 128; }}
add rule inet {table} forward ct id vmap @by_id
'''
    rule = fw.lease_script('resume', 'lan14', x['tuple'], x['id'], 15, 'original', wan,
                           count_connection=True, growth_limits=primary, handoff=True, bursts=bursts)
    # The new fixed growth rules have no latched "live" state. Check them
    # using real post-GET increments and packets received by the remote side.
    from anti_pcdn.fast import strong_growth_limits
    for index, seconds in ((1, fw.GROWTH_GATE_SECONDS), (2, fw.HANDOFF_LEASE_SECONDS)):
        member = m.conntrack.lookup(flow(index))
        up, down = member['upload_bytes'], member['download_bytes']
        limits = strong_growth_limits(up, down, up, down)
        assert limits == (up + 16384, down + 1024)
        rule += fw.lease_script('fixed%d' % index, 'lan14', member['tuple'], member['id'],
                                seconds, 'original', wan, count_connection=True, growth_limits=limits)
    run('nft', '-c', '-f', '-', text=base+rule)
    run('nft', '-f', '-', text=base+rule)
    assert send(client, remote, 20, 2, 1)[1:3] == [13, 13]
    # Reply traffic is never dropped. A single full reverse datagram ends
    # the low-diversity gate even before its five-second timeout.
    assert send(remote, client, 1, 1, 1)[1] == 1
    assert send(client, remote, 3, 2, 1)[1:3] == [3, 0]
    time.sleep(5.35)
    assert send(client, remote, 3, 2, 1)[1:3] == [3, 0]
    assert send(remote, client, 1, 1, 2)[2] == 1
    assert send(client, remote, 3, 1, 2)[2] == 3
    print('Fixed upload gates and direction reversal passed', flush=True)
    assert send(remote, client, 2, 1)[0] == 2
    passed = send(client, remote, 150, 1)[0]
    assert passed == 53
    assert send(remote, client, 13, 1)[0] == 13
    assert send(client, remote, 5, 1)[0] == 5
    print('Delayed gate, reverse traffic, withdrawal, allowlist, mark and bypass passed')


def short_rule_check(client, remote, wan):
    """Use fixture DPI identities, actual CT samples, actual map readback and real UDP delivery."""
    from anti_pcdn import fast
    from anti_pcdn.config import validate
    from anti_pcdn.firewall import Firewall

    # Only the disposable veth represents WAN in this namespace. Do not
    # consult physical-interface discovery or change system fw4 settings.
    run('nft', '-f', '-', text='''add table inet fw4
add chain inet fw4 forward { type filter hook forward priority 0; policy accept; }
add chain inet fw4 accept_to_wan
add rule inet fw4 forward ct state established,related counter
add rule inet fw4 accept_to_wan oifname "wan14" accept
''')
    cfg = validate(dict(enabled=True, mode='auto', interface='lan14'))
    observer = fast.FastObserver(cfg)
    def audit(kind, wall, lease, **fields):
        if kind == 'first_drop':
            assert fields['direction'] == 'upload'
            observer.confirm_upload(lease, time.monotonic())
        return True
    fw = Firewall(resolve_wan=lambda name: wan if name == 'wan14' else None, audit=audit)
    def sample(rows):
        now = time.monotonic()
        observer.poll(rows, now)
        assert not observer.error, observer.error
        return observer.candidates(time.monotonic(), rows)

    def upload(count, offset, batch):
        rows = [dict(flow(i), sport=41000, id='peer%d' % i, interface='lan14',
                     protocol='Unknown', application='', host='', scope='scope',
                     group='fixture', guards=[], closed=False) for i in range(offset, offset+count)]
        assert sum(send(client, remote, 2, count, offset)) == 2*count
        assert sum(send(remote, client, 1, count, offset)) == count
        assert not sample(rows)
        for _ in range(3):
            # Drain the receiver in small batches even with a small SO_RCVBUF.
            for packets in (min(batch, 100), max(batch-100, 0)):
                if packets:
                    assert sum(send(client, remote, packets, count, offset)) == packets*count
            assert sum(send(remote, client, 1, count, offset)) == count
            time.sleep(.4)
            actions = sample(rows)
        return rows, sorted(actions, key=lambda r:r['dport'])

    def exercise(actions, offset, expected):
        for row in actions:
            lease = fw.install(row, 30, time.monotonic())
            assert lease and lease['ct_id'] == row['ct_id'], fw.error
            observer.track_lease(row, lease)
            observer.suppress(row, lease['expires'])
        delivered = send(client, remote, 24, len(actions), offset)
        assert delivered[offset:offset+len(actions)] == [expected]*len(actions), delivered
        assert fw.sample_drops(), fw.drop_counter_error
        assert all(fw.leases[row['id']]['drop_first'] == {'upload'} for row in actions)
        return sum(delivered)*SIZE

    _, actions = upload(3, 0, 200)
    assert len(actions) == 3 and all(r['threshold_basis'] == fast.BALANCED for r in actions)
    delivered = exercise(actions, 0, 13)
    assert not observer.confirmed and not observer.resume_hints
    assert sum(send(remote, client, 1, 3)) == 3
    assert sum(send(client, remote, 3, 3)) == 9
    print('Three networks, measured and delivered until first drops',
          actions[0]['metrics']['upload'], delivered, flush=True)
    assert fw.clear()
    # Four independent receivers establish the original hit. All previously
    # transmitted bytes are baselines for this fresh observer.
    observer = fast.FastObserver(cfg)
    _, actions = upload(4, 0, 160)
    assert len(actions) == 4
    exercise(actions[:1], 0, 0)
    group = actions[0]['cohort']
    assert group in observer.resume_hints and observer.inline_proofs(time.monotonic())
    deadline = observer.confirmed[group]['expires']
    print('Four networks confirmed, waiting for actual expiry', flush=True)
    while time.monotonic() <= deadline:
        time.sleep(1)
        fw.expire(time.monotonic())
        sample([])
    assert not observer.confirmed and not observer.inline_proofs(time.monotonic()) and not fw.leases
    _, actions = upload(3, 4, 40)
    assert len(actions) == 3 and all(r['threshold_basis'] == fast.RESUMED for r in actions)
    delivered = exercise(actions, 4, 13)
    assert not observer.confirmed
    print('Three new networks after expiry, measured and delivered until first drops',
          actions[0]['metrics']['upload'], delivered, flush=True)
    # Remaining time is rounded down by nft. In the last fractional second
    # an explicitly released connection must pass while its siblings still drop.
    first = fw.leases[actions[0]['id']]
    delay = first['submitted_at'] + first['packet_growth']['seconds'] - time.time() - .65
    assert delay > 0
    time.sleep(delay)
    assert fw.release(first['id'], time.monotonic(), 'protection_updated'), fw.error
    assert send(client, remote, 40, 3, 4)[4:7] == [40, 0, 0]
    print('Final-second withdrawal passed all 40 packets on the released connection', flush=True)
    assert fw.clear()


def main():
    if sys.platform != 'linux' or sys.flags.optimize or len(sys.argv) > 2:
        raise SystemExit('Use Linux python3 without -O, with an optional inline.so path or --short-rules.')
    isolate()
    m = load_backend()
    short = sys.argv[1:] == ['--short-rules']
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
    Path('/proc/sys/net/netfilter/nf_conntrack_acct').write_text('1')
    with side(True, short) as client, side(False, short) as remote:
        run('ip', 'route', 'add', '198.18.0.0/15', 'via', '198.51.100.2')
        wan = socket.if_nametoindex('wan14')
        if short:
            return short_rule_check(client, remote, wan)
        library = Path(sys.argv[1]).resolve(strict=True) if len(sys.argv) == 2 else m.LIB
        inline_check(m, library, client, remote, wan)
        fallback_check(m, client, remote, wan)


if __name__ == '__main__':
    main()
