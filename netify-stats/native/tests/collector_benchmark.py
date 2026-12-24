"""Compare parsing, projection and batched SQLite writes with synthetic UDP reports.

Pass a release build of the collector test driver. This fixture deliberately
uses no real interfaces, NAT, packet reader, policy engine, or external I/O.
The peak RSS includes each standalone process and its runtime.
"""
import json
from pathlib import Path
import sys
import time


def measure_legacy(root):
    import resource
    from types import SimpleNamespace
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
    import netify_collector as c
    import netify_minute
    import netify_accounting
    import netify_storage
    import netify_proxy
    clock=SimpleNamespace(monotonic=lambda:elapsed,time=lambda:1800000000+elapsed)
    elapsed=0.0
    c.DATA_DIR=c.RUNTIME_DIR=str(root/'tmp/netify-stats')
    c.DB_PATH=c.DATA_DIR+'/stats.db'
    c.STATUS_PATH=c.DATA_DIR+'/status.json'
    c.EXPORT_PATH=c.DATA_DIR+'/export.json'
    netify_storage.CONFIG_PATH=str(root/'etc/netify-stats.json')
    netify_accounting.NET_ROOT=root/'sys/class/net'
    netify_accounting.discover_tunnels=lambda: {}
    c.FeatureBridge.tick=lambda self:None
    c.glob.glob=lambda *_:[]
    for m in (c,netify_minute,netify_storage,netify_accounting,netify_proxy):
        m.time=clock
    worker=c.Collector()
    worker.connected=True
    worker.minutes.heartbeat(clock.time(),True)
    started=time.process_time()
    for i,line in enumerate(sys.stdin.buffer):
        elapsed=i/512
        worker.read_message(line)
    elapsed=(i+1)/512
    worker.last_commit=elapsed-4
    worker.maintenance()
    print(json.dumps(dict(upload=worker.upload,download=worker.download,events=worker.events,
                          cpu=time.process_time()-started,maxrss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)))
    worker.db.close()


def stream(n, size):
    for i in range(n):
        tick=1800000000000+i*1000//512
        k=i%size
        if i<size:
            flow=dict(digest=str(k),ip_protocol=17,local_mac='02:11:22:33:44:%02x'%(k%32),
                      local_ip='192.0.2.%d'%(1+k%32),other_type='remote',other_ip='198.51.100.%d'%(1+k%240),
                      local_port=10000+k,other_port=24000+k,
                      first_seen_at=tick,detected_protocol_name='UDP',host_server_name=f'host{k%250}.example.org')
        else:
            flow=dict(digest=str(k),local_bytes=1024,other_bytes=32,total_bytes=(i//size)*1056,last_seen_at=tick)
        yield json.dumps(dict(type='flow' if i<size else 'flow_stats',interface='br-lan',
                              internal=True,flow=flow),separators=(',',':'))+'\n'


def compare(driver,n=32768,size=512,repeats=3):
    from statistics import median
    import tempfile
    import subprocess
    with tempfile.TemporaryDirectory() as temp:
        folder=Path(temp).resolve()
        trace=folder/'feed.jsonl'
        trace.write_text(''.join(stream(n,size)))
        results={}
        for name in ('legacy','native'):
            samples=[]
            for i in range(repeats):
                root=folder/(name+str(i))
                (root/'tmp/netify-stats').mkdir(mode=0o700,parents=True)
                (root/'etc').mkdir()
                (root/'etc/netify-stats.json').write_text('{"enabled":true,"interface":"","max_storage_mib":0}')
                (root/'proc/sys/kernel/random').mkdir(parents=True)
                (root/'proc/sys/kernel/random/boot_id').write_text('fixture')
                cmd=[sys.executable,'-B',__file__,'--legacy',str(root)] if name=='legacy' else [driver,str(root),'--measure']
                with trace.open('rb') as f:
                    result=json.loads(subprocess.check_output(cmd,stdin=f,timeout=120))
                assert (result['events'],result['upload'],result['download'])==(n-size,(n-size)*1024,(n-size)*32)
                samples.append(result)
            results[name]={'cpu_seconds':round(median(s['cpu'] for s in samples),4),
                           'peak_mib':round(median(s['maxrss'] for s in samples)/(1048576 if sys.platform=='darwin' else 1024),2)}
        print(json.dumps(dict(messages=n,flows=size,repeats=repeats,**results)))


if __name__=='__main__':
    if sys.argv[1]=='--legacy':
        measure_legacy(Path(sys.argv[2]))
    else:
        compare(str(Path(sys.argv[1]).resolve()),*map(int,sys.argv[2:]))
