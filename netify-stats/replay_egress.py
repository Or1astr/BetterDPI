"""Evaluate a portable, inline group budget against the same offline wire.

The compiled module is loaded only in the simulator. There is no router
hook here. metadata_ms includes the delay to *verified* packet attribution.
"""
import argparse
import collections
import ctypes as c
import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile

from replay_anti_pcdn import VirtualWire, parallel, rotation, reconstruction, conntrack
from anti_pcdn.config import domain_matches
from anti_pcdn.scoring import fast_score
from anti_pcdn.wave import scope, socket_key

BOUND, DIRECT, UNMARKED, CLEAR, SCORE_OK, AUTO, FRESH = (1 << i for i in range(7))
REQUIRED = BOUND | DIRECT | UNMARKED | CLEAR | SCORE_OK | AUTO | FRESH
MAX_GROUPS = 32
MAX_BINDINGS = 2048


def compile_core(directory):
    dest = Path(directory)/'egress.so'
    subprocess.run(['cc','-O2','-std=c11','-Wall','-Wextra','-Werror','-fPIC','-shared',
                    str(Path(__file__).with_name('egress_budget.c')),'-o',str(dest)], check=True)
    lib = c.CDLL(str(dest))
    p, u, u64 = c.c_void_p, c.c_uint32, c.c_uint64
    for name in ('cohort_size', 'member_size'):
        getattr(lib, name).restype = c.c_size_t
    lib.bind_member.argtypes = [p,p,u64,u64,u64,u,u64]
    lib.decide.argtypes = [p,p,u64,u64,u64,u,u,u]
    lib.betterdpi_revoke_group.argtypes = [p]
    lib.betterdpi_revoke_group.restype = None
    return lib


class PacketWire(VirtualWire):
    def __init__(self, lib, flows, directory, metadata_ms=0, **settings):
        super().__init__(flows, directory, 0, settings, metadata_ms)
        self.lib = lib
        self.bindings = {}
        self.groups = {}
        self.blind = 0
        self.skipped = 0
        self.permissions = {}
        self.worker.waves = None

    def evaluate(self):
        if self.worker.queue.empty():
            return
        # Synchronous delivery at the selected attribution delay. No packet
        # in the preceding interval is retrospectively eligible.
        self.worker.drain_observations()
        rows = self.worker.engine.fast_metadata(self.clock())
        config = self.worker.settings
        counts = collections.Counter(conntrack.flow_tuple(r) for r in rows)
        veto = {socket_key(r) for r in rows if r['guards']}
        keep = set()
        for row in rows:
            identity = conntrack.flow_tuple(row)
            flow = self.by_tuple.get(identity)
            if not flow or row['closed']:
                continue
            i = flow['id']-1
            previous = self.bindings.get(i)
            score,_ = fast_score(config['weights'],domain_matches(row.get('host'), config['pcdn_domains']))
            if (row['guards'] or socket_key(row) in veto or counts[identity]!=1
                    or config['allow_domains'] and not row['host']
                    or not config['enabled'] or score<config['threshold'] or config['mode']!='auto'
                    or previous and previous[4:]!=(scope(row),row['id'],row['birth'],identity)):
                self.skipped += 1
                if previous:
                    self.lib.betterdpi_revoke_group(previous[0])
                continue
            keep.add(i)
            if previous or len(self.bindings)>=MAX_BINDINGS:
                continue
            group_key = scope(row)
            if group_key not in self.groups:
                if len(self.groups)>=MAX_GROUPS:
                    continue
                self.groups[group_key] = (c.create_string_buffer(self.lib.cohort_size()),len(self.groups)+1)
            group, cookie = self.groups[group_key]
            member = c.create_string_buffer(self.lib.member_size())
            # Cookies are unique in this simulation. The real caller must
            # verify CT incarnation, route and mark on each direction change.
            key = flow['id']
            addr = ipaddress.ip_address(row['peer'])
            net = int(addr) >> (8 if addr.version==4 else 80)
            ports = row['sport']<<16 | row['dport']
            if self.lib.bind_member(group,member,cookie,key,net,ports,self.now):
                self.bindings[i]=(group,member,cookie,key,group_key,row['id'],row['birth'],identity)
        for i in set(self.bindings)-keep:
            self.bindings.pop(i)

    def packet_filter(self, i, size, direction):
        binding = self.bindings.get(i)
        if binding is None:
            if direction==1:
                self.blind += size
            return False
        g,m,cookie,key,_,_,_,identity = binding
        flow = self.entries[i]
        flags = self.permissions.get(i,REQUIRED)
        if flow['tuple']!=identity or flow['id']!=key:
            flags &= ~BOUND
        return bool(self.lib.decide(g,m,cookie,key,self.now,size,direction,flags))

    def run(self):
        result = super().run()
        material = {i for i,f in enumerate(self.flows) if f.up>=128*1024 and f.up>=8*max(1,f.down)}
        result.update(unbound=self.blind,groups=len(self.groups),protected_reviews=self.skipped,
                      material=len(material),material_hits=len(material & self.blocked))
        return result


def replay(lib, flows, delay=0, **settings):
    with tempfile.TemporaryDirectory() as directory:
        return PacketWire(lib,flows,directory,delay,**settings).run()


def matrix(data):
    cases = dict(parallel8=parallel(),rotate24=rotation(),rotate_short24=rotation(interval=250,length=300),
                 cold16=parallel(16,250),same_port24=rotation())
    from dataclasses import replace
    cases['same_port24']=[replace(t,local=40000) for t in cases['same_port24']]
    if data:
        for label,width,miss in [('peak',60,False),('all',900,False),('misses',900,True)]:
            for duration in (250,1000,3000):
                cases[label+'_'+str(duration)]=reconstruction(data,duration,width,miss)
    return cases


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--aggregate',type=Path)
    parser.add_argument('--delays',nargs='+',type=int,default=[0,30,100])
    args=parser.parse_args()
    source=json.loads(args.aggregate.read_text()) if args.aggregate else None
    with tempfile.TemporaryDirectory() as root:
        lib=compile_core(root)
        result={'cohort_bytes':lib.cohort_size(),'member_bytes':lib.member_size(),'cases':{}}
        for k,flows in matrix(source).items():
            result['cases'][k]=[dict(metadata_ms=delay,**replay(lib,flows,delay)) for delay in args.delays]
        print(json.dumps(result,indent=2))
