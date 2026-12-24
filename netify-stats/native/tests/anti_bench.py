"""Comparable single-thread synthetic ledger pressure; never measures real bandwidth."""
import json
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import time


def legacy(size, rounds):
    base = Path(__file__).resolve().parents[2]
    sys.path[:0] = [str(base), str(base/'features')]
    from anti_pcdn import engine, fast, conntrack, config
    cfg = config.validate({'enabled': True, 'mode': 'auto'})
    e = engine.Engine(cfg, now=0)
    records = []
    for n in range(size):
        ip, peer = '192.168.1.2', '11.0.%d.%d' % (n//250,n%250+1)
        raw = dict(digest=str(n), local_mac='02:11:22:33:44:55', local_ip=ip,
                   other_ip=peer, local_port=40000+n//16, other_port=25000+n, ip_protocol=17,
                   other_type='remote',detected_protocol_name='Unknown',first_seen_at=1800000000000)
        e.observe(dict(type='flow',internal=True,interface='br-lan',flow=raw), 0, 1800000000)
        identity = (4,17,ip,40000+n//16,peer,25000+n)
        records.append(dict(id=n+1,tuple=identity,reply=conntrack.reverse(identity),upload=0,download=0))
    f=fast.FastObserver(cfg,reader=lambda:records)
    times=[]
    for tick in range(rounds+1):
        start=time.process_time()
        if tick:
            for n,r in enumerate(records):
                r['upload']+=1024
                r['download']+=8192
                raw=dict(digest=str(n),last_seen_at=1800000000000+tick*1000,
                         total_bytes=r['upload']+r['download'],local_bytes=1024,other_bytes=8192)
                e.observe(dict(type='flow_stats',internal=True,interface='br-lan',flow=raw),
                          tick,1800000000+tick)
        rows=e.fast_metadata(tick)
        f.poll(rows,tick)
        count=len(e.candidates(tick))+len(f.candidates(tick,rows))
        if tick:
            times.append(1000*(time.process_time()-start))
    times.sort()
    return dict(count=size,rounds=rounds,candidates=count,
                peak_rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                p50_ms=times[rounds//2],p95_ms=times[rounds*95//100])


if __name__=='__main__' and sys.argv[1]=='--legacy':
    print(json.dumps(legacy(int(sys.argv[2]),int(sys.argv[3]))))
elif __name__=='__main__':
    results=[]
    for size in (128,512,2048):
        for native in (True,False):
            rounds=24
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp)/'tmp').mkdir()
                if native:
                    seq=[dict(op='reset',settings=dict(enabled=True,mode='auto')),
                         dict(op='benchmark',count=size,rounds=rounds)]
                    data=subprocess.check_output([sys.argv[1],tmp],text=True,
                            input=''.join(json.dumps(r)+'\n' for r in seq),timeout=120).splitlines()[-1]
                else:
                    data=subprocess.check_output([sys.executable,'-B',__file__,'--legacy',str(size),str(rounds)],
                                                  text=True,timeout=120)
            r=json.loads(data)
            assert r['candidates']==size
            rss=r.pop('peak_rss')/(1024*1024 if sys.platform=='darwin' else 1024)
            results.append(dict(r,native=native,peak_mib=round(rss,3)))
    print(json.dumps(results,indent=2))
