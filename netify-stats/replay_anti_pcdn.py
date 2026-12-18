"""Offline comparison of group enforcement. No live firewall or packet capture.

The journal has decision-time observations, not a packet trace. Only the
audit totals are measurements. Reconstructed peers, rates and all effects of
different sampling or enforcement are scenario results. Keep input private.
"""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / 'features'))
from anti_pcdn import conntrack, fast
from anti_pcdn.config import validate
from anti_pcdn.firewall import Firewall
from anti_pcdn.runtime import Worker
from anti_pcdn.scoring import KIB, MIB
from test_anti_pcdn_firewall import FakeNft

LIMIT = 5 * MIB
BASE = 1800000000
MAC = '02:00:00:00:01:02'
COLUMNS = 'elapsed rules first hit wait wait_hit check_up check_down active active_check active_trigger missed missed_up'


def aggregate(paths, end, seconds=900):
    """Keep separate sessions/groups. Join on a lease plus exact incarnation.
    Count the first check only, never overlapping window sums or drop bytes.
    """
    records = defaultdict(dict)
    for path in paths:
        with open(path, 'rb') as stream:
            for raw in stream:
                r = json.loads(raw)
                if not r.get('lease') or r.get('kind') not in (
                        'lease_installed', 'decision', 'lease_closed', 'first_drop'):
                    continue
                key = tuple(r.get(k) for k in ('session','lease','id','ct_id','mac','ip','peer','proto','sport','dport'))
                if None in key or r['kind'] == 'first_drop' and r.get('direction') != 'upload':
                    continue
                records[key][r['kind']] = r
    windows = defaultdict(lambda: defaultdict(Counter))
    seen = set()
    for key, rec in sorted(records.items(), key=lambda x: x[1].get('decision', {}).get('timestamp', 0)):
        d, installed = rec.get('decision'), rec.get('lease_installed')
        if not d or not installed:
            continue
        session, _, token, ct, _, _, peer, _, sport, dport = key
        identity = (session, token, ct, peer, sport, dport)
        first = identity not in seen
        seen.add(identity)
        t = d['timestamp']
        if (not end-seconds <= t < end or d.get('action_result') != 'installed'
                or not rec.get('lease_closed', {}).get('complete')):
            continue
        up, down = (installed.get('connection_'+s+'_bytes_at_check') for s in ('upload','download'))
        if any(type(v) is not int or v < 0 for v in (up, down)):
            continue
        v = windows[session, d['group']][int(t-(end-seconds))]
        waiting = d.get('threshold_basis') == 'confirmed_waiting_socket'
        hit = 'first_drop' in rec
        v.update(rules=1, hit=int(hit), wait=int(waiting), wait_hit=int(waiting and hit))
        if first and end-seconds <= d.get('birth',0)/1000 <= t:
            v.update(first=1, check_up=up, check_down=down)
            if not waiting:
                v.update(active=1, active_check=up, active_trigger=d.get('connection_upload_bytes', 0))
            if not hit:
                v.update(missed=1, missed_up=up)
    if not windows:
        raise ValueError('No complete, joined connection records in this window')
    peak = max(windows.values(), key=lambda x: sum(v['check_up'] for v in x.values()))
    return dict(meta=dict(columns=COLUMNS), bins=[[t]+[v[k] for k in COLUMNS.split()[1:]]
                                                  for t,v in sorted(peak.items())])


def bins(data):
    if data['meta']['columns'] != COLUMNS:
        raise ValueError('Unknown aggregate columns')
    result = []
    for row in data['bins']:
        if len(row) != len(COLUMNS.split()) or any(type(n) is not int or n < 0 for n in row):
            raise ValueError('Invalid time bin')
        item = dict(zip(COLUMNS.split(),row))
        if (item['first'] > item['rules'] or item['active'] > item['first']
                or item['active_check'] > item['check_up']
                or result and item['elapsed'] <= result[-1]['elapsed']):
            raise ValueError('Inconsistent time bin')
        result.append(item)
    return result


def densest(rows, width):
    # Use one contiguous observed interval for both versions.
    def span(t):
        return [r for r in rows if t <= r['elapsed'] < t+width]
    return max((span(r['elapsed']) for r in rows), key=lambda x: sum(r['check_up'] for r in x))


def audit_summary(data):
    rows = bins(data)
    sums = {k:sum(r[k] for r in rows) for k in COLUMNS.split()[1:]}
    sums['max_in_second'] = max(row['first'] for row in rows)
    sums['peak_60s_checks'] = sum(r['check_up'] for r in densest(rows,60))
    return sums


@dataclass(frozen=True)
class Transfer:
    start: int  # milliseconds relative to this replay
    length: int
    up: int
    down: int
    local: int = 40000
    label: str = 'UDP'
    guard: str = ''
    network: int = 0


def reconstruction(data, duration, width=60, misses_only=False):
    """One possible intra-second assignment, with no claim about true rates.
    Keep active and idle byte totals separate. Preserve both byte sums.
    """
    if width<=0 or duration<=0:
        raise ValueError('Positive replay intervals required')
    rows = densest(bins(data), width)
    result = []
    for row in rows:
        n = row['missed'] if misses_only else row['first']
        if not n:
            continue
        if misses_only:
            # Misses have a measured uplink total only. Assign the bin's
            # observed down/up ratio, not zero or an invented exact pairing.
            row = dict(row,active=n,active_check=row['missed_up'],
                       check_down=row['check_down']*row['missed_up']//max(1,row['check_up']))
        active = row['active']
        down = row['check_down']
        for i in range(n):
            volume = row['active_check'] if i < active else row['check_up']-row['active_check']
            count = active if i < active else n-active
            index = i if i < active else i-active
            upload = volume//count + int(index < volume % count)
            download = down//n + int(i < down % n)
            result.append(Transfer((row['elapsed']-rows[0]['elapsed'])*1000, duration, upload, download))
    return result


def parallel(n=8, length=4000, up=MIB, **fields):
    return [Transfer(0,length,up,up//64,local=40000+i%3,**fields) for i in range(n)]


def rotation(n=24, interval=500, length=1000, up=512*KIB, **fields):
    return [Transfer((i//4)*interval,length,up,up//64,local=40000+i%4,**fields) for i in range(n)]


class VirtualWire:
    """Clocked CT counters with injected lookups and in-memory nft readback.
    Simulate 1200-byte uplink packets, received bytes always pass. Schedule
    visibility after a configurable per-transaction delay, including serial
    writes in a single evaluation. No retries or sender adaptation modeled.
    """
    packet_filter = None

    def __init__(self, flows, directory, commit_ms, settings, metadata_ms=0):
        self.flows = flows
        self.now = 0
        self.delay = commit_ms
        self.metadata_ms = metadata_ms
        self.busy_until = 0
        self.visible = {}
        self.expires = {}
        self.started = set()
        self.received, self.sent, self.offered = 0,0,0
        self.last_pass, self.last_drop, self.first_drop = None,None,None
        self.since_last_pass = 0
        self.at_first = None
        self.blocked = set()
        self.last_packet_blocked = set()
        self.tx = 0
        self.entries, self.by_tuple = {}, {}
        self.nft = FakeNft()
        self.nft.document['nftables'].extend([
            {'rule':{'expr':[{'tproxy':{'port':123}}]}},
            {'rule':{'family':'inet','table':'fw4','chain':'accept_to_wan','expr':[
                {'match':{'op':'==','left':{'meta':{'key':'oifname'}},'right':'wan'}},{'accept':None}]}}])
        self.fw = Firewall(runner=self.command, resolver=self.lookup, neighbours=lambda *_:MAC,
                           nft='nft',ip='ip',resolve_wan=lambda name:7 if name=='wan' else None,modules=lambda:'nft_tproxy 0 0',
                           wall=self.wall)
        self.worker = Worker(validate(dict({'enabled':True,'mode':'auto'},**settings)),runtime_dir=directory,
                             firewall=self.fw,clock=self.clock,wall=self.wall)
        self.fw.audit = self.worker.kernel_event if self.worker.audit else None
        self.worker.fast.reader = self.snapshot
        self.worker.fast.checkpoint_path = None
        self.worker.connected = self.worker.cleanup_ready = True
        self.worker.applied_generation = 0
        self.worker.execution_readiness = {'supported': True,'scope':'direct_wan'}

    def clock(self):
        return self.now / 1000

    def wall(self):
        return BASE+self.clock()

    def command(self,args,data=None):
        if data and '-c' not in args and 'add element' in data and ' by_id ' in data:
            self.tx += 1
            self.busy_until = max(self.now,self.busy_until)+self.delay
            for line in data.splitlines():
                if line.startswith('add element') and ' by_id ' in line:
                    name = line.split('jump ', 1)[1].split()[0]
                    self.visible[name] = self.busy_until
                    ttl = int(line.split('timeout ', 1)[1].split('s', 1)[0])
                    self.expires[name] = self.busy_until + ttl*1000
        return self.nft(args,data)

    def open(self, i, transfer):
        # Synthetic addresses and ports are unrelated to router identities.
        peer = '11.%d.%d.%d' % (transfer.network or i//250+1,
                                1 if transfer.network else i%250+1, i%249+1)
        data = dict(digest='sim'+str(i), first_seen_at=BASE*1000+transfer.start,
                    local_mac=MAC,local_ip='192.0.2.8',other_type='remote',other_ip=peer,
                    local_port=transfer.local,other_port=45000+i,ip_protocol=17,
                    detected_protocol_name=transfer.label)
        if transfer.guard == 'proxy':
            data['proxy']=True
        if transfer.guard == 'allow-domain':
            data['host_server_name']='optout.example'
        key=(4,17,data['local_ip'],transfer.local,peer,data['other_port'])
        entry=self.entries[i]=dict(id=i+1,tuple=key,reply=conntrack.reverse(key),upload=0,download=0)
        self.by_tuple[key]=entry
        return dict(type='flow',interface='br-lan',internal=True,flow=data)

    def lookup(self,row,timeout=None):
        e=self.by_tuple.get(conntrack.flow_tuple(row))
        if e is None:
            raise FileNotFoundError('expired simulated flow')
        return dict(id=e['id'],tuple=e['tuple'],lan_direction='original',
                    upload_bytes=e['upload'],download_bytes=e['download'])

    def snapshot(self):
        return [dict(e) for e in self.entries.values()]

    def transfer(self,i,dt,lease):
        f=self.flows[i]
        entry=self.entries[i]
        elapsed=min(f.length,self.now-f.start)
        def inc(n):
            return n*elapsed//f.length - n*max(0,elapsed-dt)//f.length
        def sent(t):
            # Emit whole packets. Only the last one may be a short fragment.
            return f.up if t>=f.length else (f.up*max(0,t)//f.length//1200)*1200
        upload,download=sent(elapsed)-sent(elapsed-dt),inc(f.down)
        entry['download']+=download
        self.received+=download
        if download and self.packet_filter and self.packet_filter(i, download, 2):
            raise AssertionError('reverse packet blocked')
        visible=self.visible.get(lease['chain']) if lease else None
        while upload:
            size=min(upload,1200)
            upload-=size
            self.offered+=size
            entry['upload']+=size
            drop = self.packet_filter(i, size, 1) if self.packet_filter else False
            if (lease and visible is not None and self.now>visible
                    and self.now < self.expires[lease['chain']] and size >= 256
                    and self.nft.elements.get(i+1)==lease['chain']):
                rule=lease.get('packet_growth')
                drop=not rule or (
                    self.now-visible <= 1000*rule.get('arm_seconds',rule['seconds'])
                    and entry['upload']>=rule['min_upload'] and entry['download']<=rule['max_download'])
                if lease.get('handoff_gate') and lease['chain'] in self.started:
                    drop=True
            if drop:
                if self.first_drop is None:
                    self.first_drop,self.at_first=self.now,self.sent
                self.last_drop=self.now
                self.since_last_pass+=size
                self.blocked.add(i)
                self.last_packet_blocked.add(i)
                if lease:
                    self.started.add(lease['chain'])
                    for tag in (lease['chain']+'_up','dropped_upload'):
                        packets,amount=self.nft.drop_counters.get(tag,(0,0))
                        self.nft.drop_counters[tag]=(packets+1,amount+size)
            else:
                self.sent+=size
                self.last_packet_blocked.discard(i)
                self.since_last_pass=0
                self.last_pass=self.now

    def evaluate(self):
        w=self.worker
        now=self.clock()
        if not w.drain_observations():
            return
        if hasattr(w,'review_waves'):
            w.review_waves(now)
        if self.now%3000==0:
            self.fw.sample_drops()
            w.last_drop_sample=now
            self.fw.expire(now)
            if w.audit:w.audit.flush()
        w.sample_pending_anchors(now)
        regular=now-w.last_evaluation>=1
        early=not regular and w.fast.early_poll_due(now)
        urgent=w.fast.handoff_queued
        if not (regular or early or urgent or w.rescore_at is not None and now>=w.rescore_at):
            return
        if early or now-w.last_fast>=1:
            if early:w.fast.last_early_poll=now
            w.fast.poll(w.engine.fast_metadata(now),now)
            w.last_fast=now
            if w.fast.error:raise RuntimeError(w.fast.error)
        w.fast.handoff_queued=False
        if regular:
            w.last_evaluation=now
            w.evaluate(now)
        else:
            w.evaluate(now,fast_only=True)

    def run(self):
        dt=5
        if self.metadata_ms<0 or self.metadata_ms%dt or self.delay<0:
            raise ValueError('Use nonnegative delays with metadata in 5 ms steps')
        starts=defaultdict(list)
        pending=defaultdict(list)
        for i,flow in enumerate(self.flows):
            if flow.start%dt or flow.length%dt or flow.length<=0:raise ValueError('Invalid clock step')
            starts[flow.start].append(i)
        end=max(f.start+f.length for f in self.flows)
        with patch.object(conntrack,'lookup',self.lookup),patch.object(conntrack,'counter_snapshot',side_effect=AssertionError('live I/O forbidden')):
            for self.now in range(0,end+dt,dt):
                leases={lease['ct_id']:lease for lease in self.fw.leases.values()}
                for i in tuple(self.entries):
                    flow=self.flows[i]
                    if self.now<=flow.start+flow.length:
                        self.transfer(i,dt,leases.get(i+1))
                    elif self.now>flow.start+flow.length+1000:
                        last = self.entries.pop(i)
                        self.by_tuple.pop(last['tuple'],None)
                        self.worker.submit(dict(type='flow_purge',interface='br-lan',internal=True,
                            flow=dict(digest='sim'+str(i),first_seen_at=BASE*1000+flow.start,
                                      last_seen_at=BASE*1000+flow.start+flow.length,
                                      local_bytes=flow.up,other_bytes=flow.down,total_bytes=flow.up+flow.down)))
                for i in starts.pop(self.now,()):
                    pending[self.now+self.metadata_ms].append(self.open(i,self.flows[i]))
                for message in pending.pop(self.now,()):
                    self.worker.submit(message)
                if self.now>=self.busy_until:self.evaluate()
        assert self.offered==sum(f.up for f in self.flows)
        assert self.received==sum(f.down for f in self.flows)
        under = self.offered>LIMIT and self.sent<=LIMIT and bool(self.blocked)
        return dict(offered=self.offered,forwarded=self.sent,first_drop_ms=self.first_drop,
                    bytes_at_first=self.at_first,tail=self.sent-self.at_first if self.first_drop is not None else None,
                    last_pass_ms=self.last_pass,last_drop_ms=self.last_drop,flows=len(self.flows),
                    hit_flows=len(self.blocked),transactions=self.tx,
                    under_5_mib=under,blocked_after_last_pass=self.since_last_pass,
                    all_members_stopped=under and len(self.last_packet_blocked) == len(self.flows)
                    and self.last_pass is not None and self.last_pass<self.last_drop,
                    snapshots=self.worker.fast.counters['snapshots'])


def replay(flows, commit_ms=30, metadata_ms=0, **settings):
    with tempfile.TemporaryDirectory() as directory:
        return VirtualWire(flows,directory,commit_ms,settings,metadata_ms).run()


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--aggregate',type=Path)
    cli.add_argument('--journal',nargs='+',type=Path)
    cli.add_argument('--end',type=int,help='fixed, exclusive end of a 15-minute journal window')
    cli.add_argument('--commit-ms',type=int,default=30)
    cli.add_argument('--metadata-ms',type=int,default=0)
    cli.add_argument('--misses-only',action='store_true',help='reconstruct only transfers with a final zero upload-drop count')
    cli.add_argument('--width',type=int,default=60,help='busiest contiguous seconds of reconstructed input')
    args=cli.parse_args()
    if args.journal and (args.aggregate or not args.end):
        cli.error('Use --journal with --end, or --aggregate')
    data=(aggregate(args.journal,args.end) if args.journal else
          json.loads(args.aggregate.read_text()) if args.aggregate else None)
    cases={'parallel':parallel(),'rotation':rotation(),'short':rotation(interval=250,length=300),
           'cold_spike':parallel(n=16,length=250)}
    if data:
        print('measured',json.dumps(audit_summary(data)))
        for duration in (250,1000,3000):
            cases['reconstructed_%dms'%duration]=reconstruction(data,duration,width=args.width,misses_only=args.misses_only)
    print('version',fast.REVISION,fast.PATCH)
    for name,flows in cases.items():
        print(name,json.dumps(replay(flows,args.commit_ms,args.metadata_ms)))


if __name__=='__main__':
    main()
