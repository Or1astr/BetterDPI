#!/usr/bin/python3
"""R14 direct-WAN service. No firewall reload and no queue on the return path."""
import collections
import ctypes as c
import errno
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

if __name__ == '__main__':
    sys.path.insert(0, '/usr/lib/netify-stats')
from anti_pcdn import conntrack
from anti_pcdn.audit import append_journal, json_line
from anti_pcdn.config import domain_matches, load
from anti_pcdn.engine import Engine
from anti_pcdn.fast import policy_id
from anti_pcdn.firewall import Firewall, capability, objects
from anti_pcdn.runtime import project, wan_veto
from anti_pcdn.scoring import fast_score
from betterdpi_files import write_snapshot, runtime_directory

ROOT = Path('/tmp/betterdpi-anti-pcdn')
LIB = Path('/usr/lib/netify-stats/inline.so')
SOCKET = '/var/run/netifyd/netifyd.sock'
# Retain the table and ownership marker so an upgrade can remove its old hook.
TABLE = 'betterdpi_r13'
OWNER = 'BetterDPI R13 verified uplink'
NUMBER = 13013
FIELDS = ('packets bytes identities grants admitted reject_packets reject_bytes reject_flows '
          'pending_bytes verified_prefix unbound bad_ct wrong_path revoked capacity clock_error '
          'reverse_bytes resets largest_group_at_hit first_hit_bytes first_hit_monotonic_ms '
          'id_le_1 id_le_5 id_le_10 id_le_30 id_slow '
          'label_le_5 label_le_10 label_le_30 label_le_100 label_slow aged_bytes skipped delayed_credit '
          'rechecks assisted reversed after_pass after_pending after_uncertain hit_groups missed_reports '
          'staged activated staged_bytes group_busy slot_busy recycled '
          'non_witness unbound_bytes').split()
BIND, VETO, FLUSH, CLOSE, STOP, PULSE, SUPPORT, REPORT = range(1,9)
KEY = struct.Struct('!BBIHH6s16s16s')
RECEIPT = struct.Struct('=16Q12s4x')
RECEIPT_KEYS = ('generation first_ms last_ms before after late uncertain denied packets '
                'flows rechecks assisted first_ct last_ct last_start_ms last_hold_ms').split()


# R14.3 adds interval and release diagnostics. Continue to accept R14.2
# reports during independent upgrades of the wrapper and native library.
RECEIPT_V3 = struct.Struct('=30Q12s4x')
RECEIPT_V3_KEYS = RECEIPT_KEYS + (
    'start_ms after60 late60 uncertain60 pass_unconfirmed pass_expired pass_small '
    'pass_reversed pass_ratio pass_warmup pass_recheck first_proof last_proof pre_late').split()


class GroupJournal:
    """Cumulative snapshots. Never sum successive rows of the same generation."""
    def __init__(self, session, path=ROOT/'inline-actions.jsonl'):
        self.session = session
        self.path = str(path)
        self.saved = {}
        self.written = self.errors = 0
        self.patch = 3  # Last V3 layout without an exported version.

    def capture(self, raw, force=False):
        layout, keys = (RECEIPT_V3, RECEIPT_V3_KEYS) if len(raw) == 32*RECEIPT_V3.size else (RECEIPT, RECEIPT_KEYS)
        if len(raw) != 32*layout.size:
            raise ValueError('invalid native report')
        if layout is RECEIPT:
            self.patch = 2
        now, wall = time.monotonic(), time.time()
        active = set()
        batch, saved = [], {}
        for values in layout.iter_unpack(raw):
            generation = values[0]
            if not generation:
                continue
            active.add(generation)
            row = dict(zip(keys, values[:-1]))
            stamp = row['flows'], row['rechecks'], row['assisted']
            state = row['last_ms'], row['denied'], row['after'], row['late'], row['uncertain'], row.get('pre_late', 0)
            previous = self.saved.get(generation)
            if previous and previous[0] == stamp and (previous[1] == state or
                    not force and now-previous[2] < 10):
                continue
            row.update(session=self.session, group=values[-1].hex(), revision=14, patch=self.patch,
                       timestamp=round(wall,3), monotonic_ms=int(now*1000))
            batch.append(json_line(row))
            saved[generation] = stamp, state, now
        if batch:
            try:
                append_journal(self.path, b''.join(batch), 512*1024)
            except OSError:
                self.errors += 1
                return
            self.written += len(batch)
            self.saved.update(saved)
        for old in self.saved.keys() - active:
            del self.saved[old]


def flow_key(row, ct_id):
    af = socket.AF_INET6 if ':' in row['ip'] else socket.AF_INET
    return KEY.pack(6 if af==socket.AF_INET6 else 4, row['proto'], ct_id,
                    row['sport'], row['dport'], bytes.fromhex(row['mac'].replace(':','')),
                    socket.inet_pton(af,row['ip']),socket.inet_pton(af,row['peer']))


def grant(row, key):
    return bytes([BIND])+key+bytes.fromhex(row['cohort'])+struct.pack('!Q',row['birth'])


def live_set(wan):
    return ('flush set inet %s live\nadd element inet %s live { %s }\n' %
            (TABLE,TABLE,', '.join('%d timeout 5s'%i for i in wan)))


def rule_text(lan, wan, allowed, number=NUMBER, replace=False):
    """A separate, expiring hook after fw4 and before R12. No packet rewriting."""
    if not wan or len(wan)>16 or any(type(i)!=int or not 0<i<2**31 for i in [lan,*wan]):
        raise ValueError('interfaces')
    lines = ['delete table inet '+TABLE] if replace else []
    lines += ['create table inet %s { comment %s; }'%(TABLE,json.dumps(OWNER)),
              'add set inet %s live { typeof meta oif; flags timeout; gc-interval 1s; }'%TABLE,
              'add chain inet %s uplink { type filter hook forward priority 9; policy accept; }'%TABLE]
    base = 'add rule inet %s uplink '%TABLE
    lines.append(base+'meta iif != %d return'%lan)
    if allowed:
        for mac in allowed:
            if len(mac)!=17 or any(ch not in '0123456789abcdef:' for ch in mac):
                raise ValueError('mac')
        lines.append(base+'ether saddr { '+', '.join(allowed)+' } counter return')
    lines += [base+'ct status dnat return',
              base+'meta l4proto { tcp, udp } th dport { 1194, 1701, 3478-3481, 4500, 5060, 5061, 5349, 41641, 51820 } return',
              base+'meta oif @live meta l4proto { tcp, udp } th dport >= 1024 '
              'ct direction original ct reply bytes <= 262144 '
              'meta mark 0 ct mark 0 meta ipsec missing rt ipsec missing '
              'limit rate 20000/second burst 256 packets counter queue flags bypass to %d'%number]
    return '\n'.join(lines)+'\n'+live_set(wan)


class Hook:
    def __init__(self):
        self.fw = Firewall()
        self.active = False

    def owned(self):
        tables = [o['table'] for o in objects(self.fw._json('list','tables'))
                  if o.get('table',{}).get('family')=='inet' and o['table'].get('name')==TABLE]
        if tables and (len(tables)!=1 or tables[0].get('comment')!=OWNER):
            raise RuntimeError('owner_conflict')
        return bool(tables)

    def wan(self):
        return capability(self.fw._json('-t','list','ruleset'), self.fw.modules(), self.fw.resolve_wan)

    def attach(self, lan, wan, allowed):
        script = rule_text(lan,wan,allowed,replace=self.owned())
        self.fw.runner([self.fw.nft,'-c','-f','-'],script)
        self.fw._apply(script)
        self.active = True
        if not self.owned():
            raise RuntimeError('readback_failed')

    def refresh(self,wan):
        if not self.active or not self.owned():
            raise RuntimeError('hook_missing')
        self.fw._apply(live_set(wan))

    def remove(self):
        if self.owned():
            self.fw._apply('delete table inet '+TABLE+'\n')
        self.active=False


class Queue:
    """The native reader owns all verdicts. Its private policy socket carries metadata only."""
    def __init__(self, path=LIB):
        self.q = q = c.CDLL('libnetfilter_queue.so.1',mode=c.RTLD_GLOBAL)
        self.native = c.CDLL(str(path))
        v,u,s = c.c_void_p,c.c_uint32,c.c_uint16
        q.nfq_open.restype=v
        q.nfq_create_queue.argtypes=[v,s,v,v]
        q.nfq_create_queue.restype=v
        q.nfq_set_mode.argtypes=[v,c.c_ubyte,u]
        q.nfq_set_queue_flags.argtypes=[v,u,u]
        q.nfq_set_queue_maxlen.argtypes=[v,u]
        q.nfq_fd.argtypes=[v]
        q.nfq_destroy_queue.argtypes=[v]
        q.nfq_close.argtypes=[v]
        self.native.run_queue.argtypes=[c.c_int,v,c.c_int,s,c.c_int,c.POINTER(u),u]
        self.callback=c.CFUNCTYPE(c.c_int,v,v,v,v)(lambda *args:0)
        self.parent,self.child=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
        self.parent.setblocking(False)
        self.thread=None
        self.exitcode=None
        self.stats={}

    def open(self, lan, wan, number=NUMBER):
        q=self.q
        h=q.nfq_open()
        if not h:
            raise RuntimeError('nfq_open')
        handle=None
        try:
            handle=q.nfq_create_queue(h,number,self.callback,None)
            if not handle:
                raise RuntimeError('queue_busy')
            if (q.nfq_set_mode(handle,2,1) or q.nfq_set_queue_maxlen(handle,128)
                    or q.nfq_set_queue_flags(handle,3,3)):
                raise RuntimeError('queue_flags')
            fd=q.nfq_fd(h)
            with socket.fromfd(fd,socket.AF_NETLINK,socket.SOCK_RAW) as s:
                s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,512*1024)
            os.set_blocking(fd,False)
            outputs=(c.c_uint32*len(wan))(*wan)
            def run():
                try:
                    self.exitcode=self.native.run_queue(fd,handle,self.child.fileno(),number,lan,outputs,len(wan))
                finally:
                    q.nfq_destroy_queue(handle)
                    q.nfq_close(h)
            self.thread=threading.Thread(target=run,daemon=True,name='r13-verdict')
            self.thread.start()
        except BaseException:
            if handle:q.nfq_destroy_queue(handle)
            q.nfq_close(h)
            raise
        self.pulse()

    def send(self,msg):
        if self.exitcode is not None:
            raise RuntimeError('queue_exit_%s'%self.exitcode)
        if self.parent.send(msg)!=len(msg):
            raise RuntimeError('short_control')

    def pulse(self):
        self.send(bytes([PULSE]))
        if not select.select([self.parent],[],[],.25)[0]:
            raise RuntimeError('no_queue_ack')
        raw=self.parent.recv(2048)
        self.stats=dict(zip(FIELDS,struct.unpack('='+str(len(FIELDS))+'Q',raw)))
        return self.stats

    def reports(self):
        self.send(bytes([REPORT]))
        if not select.select([self.parent],[],[],.25)[0]:
            raise RuntimeError('no_report_ack')
        return self.parent.recv(8192)

    def close(self):
        if self.thread:
            try:self.send(bytes([STOP]))
            except (OSError,RuntimeError):pass
            self.thread.join(.6)
        self.parent.close()
        self.child.close()


def socket_key(row):
    # The policy owns one LAN interface. Link-layer aliases on a bridge
    # must not allow a protected socket to be bound under a different MAC.
    return row['ip'], row['proto'], row['sport']


class Policy:
    """Follow Netify events independently of the statistics writer and full CT dump."""
    def __init__(self,cfg,queue):
        self.cfg,self.queue=cfg,queue
        self.engine=Engine(cfg)
        self.bound={}
        self.grant_owners = {}
        self.pending={}
        self.metrics=collections.Counter()
        self.peers=collections.OrderedDict()
        self.protected={}
        self.policy_id = policy_id(cfg)
        self.support = b''
        self.barrier = 0
        self.vetoes = {}
        self.export_stamp = None
        self.next_export = 0

    def sync_support(self, snapshot, now):
        proof = snapshot.get('inline_support', {})
        rows = proof.get('rows', []) if isinstance(proof, dict) and proof.get('policy') == self.policy_id else []
        cutoff = int(now*1000)
        self.vetoes = {k:v for k,v in self.vetoes.items() if cutoff-v < 45000}
        packet = bytearray([SUPPORT])
        if (isinstance(rows, list) and len(rows)<=32 and
                0 <= time.time()-snapshot.get('timestamp',0) <= 5):
            for row in rows:
                if not isinstance(row, list) or len(row)!=3:
                    continue
                cohort, start, end = row
                if (not isinstance(cohort, str) or len(cohort)!=24
                        or any(ch not in '0123456789abcdef' for ch in cohort)
                        or type(start) is not int or type(end) is not int
                        or not max(self.barrier,self.vetoes.get(cohort,0)) < start <= cutoff < end
                        or end-start > 45000 or end-cutoff > 5000):
                    continue
                packet.extend(bytes.fromhex(cohort))
                packet.extend(struct.pack('!Q',end))
        if packet != self.support:
            self.queue.send(bytes(packet))
            self.support = bytes(packet)
            self.metrics['assisted_groups'] = (len(packet)-1)//20

    def clear(self):
        self.queue.send(bytes([FLUSH]))
        self.barrier = int(time.monotonic()*1000)
        self.support = b''
        self.metrics['assisted_groups'] = 0
        self.bound.clear()
        self.grant_owners.clear()
        self.pending.clear()

    def remove(self,token,reason=VETO):
        previous=self.bound.pop(token,None)
        self.pending.pop(token,None)
        if previous:
            self.grant_owners.pop(previous[0], None)
            if reason == VETO:
                self.vetoes[previous[1]['cohort']] = int(time.monotonic()*1000)
                if len(self.vetoes) > 1024:
                    self.vetoes.clear()
                    self.clear()
                    return
            self.queue.send(bytes([reason])+previous[0])
            self.metrics['closed' if reason==CLOSE else 'vetoed']+=1

    def protect(self,row):
        if not row:return
        source = socket_key(row)
        self.protected[source] = time.monotonic() + 4
        if len(self.protected)>2048:
            self.clear()
            raise RuntimeError('protection_capacity')
        for token, (_, _, sock) in tuple(self.pending.items()):
            if sock == source:
                self.pending.pop(token, None)
        for token, (_, old, _) in tuple(self.bound.items()):
            if (row['id'] == token or socket_key(old) == source or
                    row['mac'] == old['mac'] and row['ip'] == old['ip'] and row['proto'] == old['proto']
                    and (row['peer'], row['dport']) == (old['peer'], old['dport'])):
                self.remove(token)

    def held(self, sock, now):
        expiry = self.protected.get(sock)
        if expiry is None:
            return False
        if now < expiry:
            return True
        # Only recheck a previously protected socket as its grace expires.
        # Checking all active aliases on every new grant is quadratic when
        # hundreds of peers share one local UDP port.
        if self.engine.socket_protected(sock):
            self.protected[sock] = now + 4
            return True
        del self.protected[sock]
        return False

    def enroll(self,row,now,attempt=0):
        token=row['id']
        if row['closed']:
            self.remove(token,CLOSE)
            return
        if (row['guards'] or row['mac'] in self.cfg['allow_devices']
                or self.cfg['allow_domains'] and (not row.get('host')
                    or domain_matches(row['host'],self.cfg['allow_domains']))):
            self.protect(row)
            self.remove(token)
            return
        sock = socket_key(row)
        if self.held(sock, now):
            self.remove(token)
            return
        if (row['dport']<1024 or row['dport'] in (1194,1701,3478,3479,3480,3481,4500,5060,5061,5349,41641,51820)
                or fast_score(self.cfg['weights'],domain_matches(row.get('host'),self.cfg['pcdn_domains']))[0]<self.cfg['threshold']):
            self.remove(token)
            return
        old=self.bound.get(token)
        if old and old[1]['cohort']!=row['cohort']:
            self.remove(token)
            return
        if old and now-old[2]<1.8:return
        if len(self.bound)>=1024 and not old:
            self.metrics['capacity']+=1
            return
        try:
            exact=conntrack.lookup(row,timeout=.004)
            if exact['lan_direction']!='original' or exact['tuple']!=conntrack.flow_tuple(row):
                self.remove(token)
                return
            key=flow_key(row,exact['id'])
            if old and old[0]!=key:
                self.remove(token)
                return
        except (OSError,ValueError,KeyError) as exc:
            # A normal kernel expiry retires this identity only. A changed
            # identity, a mark, or any other uncertain lookup still vetoes.
            ended = isinstance(exc,OSError) and exc.errno == errno.ENOENT
            self.remove(token,CLOSE if ended else VETO)
            if not old and attempt<2 and len(self.pending)<64:
                self.pending[token]=(now+(.006 if attempt==0 else .024),attempt+1,sock)
            self.metrics['lookup_miss']+=1
            return
        self.pending.pop(token,None)
        # The C control channel identifies a slot only by its 48-byte key.
        # Revoke its previous generation before sending a new BIND; a delayed
        # CLOSE from the stale token would otherwise cancel the new grant.
        owner = self.grant_owners.get(key)
        if owner is not None and owner != token:
            prior = self.bound[owner][1]
            if row['birth'] <= prior['birth']:
                self.protect(row)
                return
            self.remove(owner)
            self.metrics['replaced'] += 1
        self.queue.send(grant(row,key))
        self.bound[token]=(key,row,now)
        self.grant_owners[key] = token
        if not old:
            self.metrics['authorized']+=1
            delta=time.time()*1000-row['birth']
            if 0<=delta<=5000:
                for threshold in (5,10,30,100,500,5000):
                    if delta<=threshold:
                        self.metrics['ready_le_'+str(threshold)]+=1
                        break
            else:
                self.metrics['late_or_existing']+=1

    def consume(self,data):
        now=time.monotonic()
        if data.get('internal') is False:
            veto = wan_veto(data, self.peers, self.cfg, now, limit=2048)
            if veto:
                endpoint, guard = veto
                for row in self.engine.protect_endpoint(endpoint, guard, now):
                    self.protect(row)
            return
        msg=project(data,self.cfg['interface'])
        if not msg:return
        key=(msg['interface'],msg['flow'].get('digest'))
        opened=self.engine.observe(msg,now,time.time())
        flow=opened or self.engine.flows.get(key)
        self.consider(key,flow,now)

    def consider(self,key,flow,now):
        if flow is not None:
            row=self.engine.fast_flow(flow,now)
            if row['guards']:
                self.protect(row)
            elif self.engine.tuples.get(self.engine._tuple(flow))!=key:
                self.remove(row['id'])
            else:self.enroll(row,now)

    def recover(self, now, path=Path('/var/run/netifyd/sink-request.json')):
        """Rejoin active exports after reconnect. Never count exported traffic."""
        if not self.engine.missing or now < self.next_export:
            return
        self.next_export = now+3
        wall = time.time()
        wanted = {k:r for k,r in self.engine.missing.items()
                  if r[2] and r[2] >= 8192 and r[3] and 0 <= wall-r[3]/1000 <= 25}
        if not wanted:
            return
        try:
            st = path.stat()
            if not 0 <= wall-st.st_mtime <= 25 or st.st_size > 2*1024*1024:
                return
            stamp = st.st_mtime_ns, st.st_size
            if self.export_stamp == stamp:
                return
            with path.open('rb') as handle:
                raw = handle.read(2*1024*1024+1)
            if len(raw) > 2*1024*1024:
                return
            data = json.loads(raw)
            iface = self.cfg['interface']
            if data['interfaces'][iface]['role'] != 'LAN':
                return
            self.export_stamp = stamp
            found = []
            for item in data['flows'][iface]:
                key = (iface,item.get('digest'))
                req = wanted.get(key)
                if not req:
                    continue
                birth, seen, total = (item.get(k) for k in ('first_seen_at','last_seen_at','total_bytes'))
                if (not all(type(v) is int for v in (birth,seen,total))
                        or not 0 < birth <= req[3] <= seen <= wall*1000+1000 or total < req[2]
                        or req[1] is not None and birth != req[1]):
                    continue
                msg = project(dict(type='flow',internal=True,interface=iface,flow=item),iface)
                found.append((key,msg))
        except (OSError,KeyError,ValueError,TypeError,AttributeError):
            self.metrics['recovery_miss'] += 1
            return
        # See all protection information before restoring any grants.
        for key,msg in found:
            msg['type']='flow_seed'
            self.engine.observe(msg,time.monotonic(),time.time())
        for key,_ in sorted(found,key=lambda r: not bool(self.engine.protection_update(r[0]))):
            flow = self.engine.flows.get(key)
            if flow is not None and flow.recovered and not flow.closed:
                self.consider(key,flow,time.monotonic())
                self.metrics['restored'] += 1

    def update(self,now,renew):
        if renew:
            for sock in tuple(self.protected):
                self.held(sock, now)
        if not self.pending and not (renew and self.bound):return
        # A 6/24 ms retry needs only its own socket and aliases. The 1 s
        # renewal cycle independently revalidates every active grant.
        due = {token:(count,sock) for token,(at,count,sock) in self.pending.items() if now >= at}
        sockets = {sock for _,sock in due.values()}
        if renew:
            sockets.update(socket_key(row) for _,row,_ in self.bound.values())
        if not sockets:
            return
        current = {r['id']:r for r in self.engine.fast_metadata(now,sockets)}
        protected = {socket_key(r) for r in current.values() if r['guards']}
        if renew:
            for token in list(self.bound):
                if token not in self.bound:
                    continue
                r = current.get(token)
                if r is None or r['closed']:
                    self.remove(token,CLOSE)
                elif socket_key(r) in protected:
                    self.remove(token)
                elif now-self.bound[token][2]>=1.8:
                    self.enroll(r,now)
        for token, (count,sock) in due.items():
            if self.pending.pop(token,None) is None:
                continue
            r = current.get(token)
            if r and socket_key(r)==sock and sock not in protected:
                self.enroll(r,now,count)


def healthy(snapshot=None):
    if snapshot is None:
        snapshot=json.loads((ROOT/'status.json').read_bytes())
    s=json.loads(Path('/tmp/netify-stats/status.json').read_bytes())
    ready=snapshot.get('execution_readiness',{})
    return (s.get('connected') and snapshot.get('enabled') and snapshot.get('connected')
            and snapshot.get('mode')=='auto' and not snapshot.get('error')
            and ready.get('supported') and ready.get('scope')=='direct_wan'
            and all(0<=time.time()-d['timestamp']<12 for d in (s,snapshot)))


def counters():
    for line in Path('/proc/net/netfilter/nfnetlink_queue').read_text().splitlines():
        parts=line.split()
        if len(parts)>=8 and int(parts[0])==NUMBER:
            return dict(depth=int(parts[2]),kernel_lost=int(parts[5]),user_lost=int(parts[6]))
    return None


def serve():
    import fcntl
    runtime_directory(ROOT,prepare=True)
    lock=os.open(ROOT/'inline.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    stop=threading.Event()
    for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP):
        signal.signal(sig,lambda *_:stop.set())
    hook=Hook()
    hook.remove()
    while not stop.is_set():
        session=os.urandom(6).hex()
        journal=GroupJournal(session)
        net,queue,policy=None,None,None
        fail=''
        try:
            cfg=load()
            if not cfg['enabled'] or cfg['mode']!='auto' or not healthy():
                raise RuntimeError('policy_inactive')
            lan=socket.if_nametoindex(cfg['interface'])
            wan=hook.wan()
            if not wan:raise RuntimeError('no_wan')
            net=socket.socket(socket.AF_UNIX)
            net.settimeout(1)
            net.connect(SOCKET)
            net.setblocking(False)
            queue=Queue()
            version = getattr(queue.native, 'betterdpi_inline_patch', None)
            if version:
                journal.patch = version()
            queue.open(lan,wan)
            policy=Policy(cfg,queue)
            hook.attach(lan,wan,cfg['allow_devices'])
            begin=time.time()
            last_heartbeat=last_renew=last_health=last_scope=last_report=last_hook=0
            previous_release=0
            pending=b''
            while not stop.is_set():
                now=time.monotonic()
                if now-last_heartbeat>=.3:
                    queue.pulse()
                    last_heartbeat=now
                if now-last_health>=.4:
                    snap=json.loads((ROOT/'status.json').read_bytes())
                    if load()!=cfg or not healthy(snap) or socket.if_nametoindex(cfg['interface'])!=lan:
                        raise RuntimeError('state_changed')
                    if (ROOT/'release.json').exists():
                        policy.clear()
                    stamp=max((e['timestamp'] for e in snap.get('events',()) if e['kind']=='released'),default=0)
                    if stamp>previous_release:
                        previous_release=stamp
                        policy.clear()
                    if not (ROOT/'release.json').exists():
                        policy.sync_support(snap, now)
                    last_health=now
                if now-last_scope>=10:
                    if hook.wan()!=wan:raise RuntimeError('scope_changed')
                    last_scope=now
                if now-last_hook>=2:
                    hook.refresh(wan)
                    last_hook=now
                if now-last_report>=2:
                    qc=counters()
                    if qc is None:raise RuntimeError('queue_absent')
                    journal.capture(queue.reports())
                    state=dict(revision=14,patch=journal.patch,session=session,started=begin,active=True,mode='auto',
                               audit=dict(written=journal.written,errors=journal.errors),
                               queue=NUMBER,wan_count=len(wan),stats=queue.stats,timestamp=time.time(),
                               depth=qc,policy=dict(policy.metrics),bound=len(policy.bound))
                    write_snapshot(str(ROOT/'inline.json'),json.dumps(state,separators=(',',':')).encode())
                    last_report=now
                if policy.pending or now-last_renew>=1:
                    renew=now-last_renew>=1
                    if renew:
                        last_renew=now
                        policy.recover(now)
                    if renew or min((at for at,_,_ in policy.pending.values()),default=now+1)<=now:
                        policy.update(now,renew)
                delay=.10
                if policy.pending:
                    delay=max(.001,min(.10,min(at for at,_,_ in policy.pending.values())-time.monotonic()))
                if not select.select([net],[],[],delay)[0]:continue
                block=net.recv(65536)
                if not block:raise RuntimeError('socket_closed')
                pending+=block
                if len(pending)>2*1024*1024:raise RuntimeError('source_limit')
                parts=pending.split(b'\n')
                pending=parts.pop()
                for line in parts:
                    if not line:continue
                    data=json.loads(line)
                    if data.get('type') in ('flow','flow_stats','flow_purge'):
                        policy.consume(data)
        except Exception as exc:
            fail=(str(exc)[:40] if type(exc)==RuntimeError and str(exc).replace('_','').isalnum()
                  else type(exc).__name__)
        finally:
            if queue:
                if queue.thread and queue.exitcode is None:
                    try:journal.capture(queue.reports(),force=True)
                    except (OSError,RuntimeError,ValueError):pass
                try:queue.send(bytes([FLUSH]))
                except (RuntimeError,OSError):pass
            if hook.active:
                try:hook.remove()
                except Exception:fail='hook_cleanup'
            if queue:queue.close()
            if net:net.close()
            value=dict(revision=14,active=False,error=fail,timestamp=time.time(),session=session)
            if queue:value.update(patch=journal.patch,stats=queue.stats)
            write_snapshot(str(ROOT/'inline.json'),json.dumps(value,separators=(',',':')).encode())
        if not stop.is_set():
            stop.wait(3)
    os.close(lock)


if __name__=='__main__':
    serve()
