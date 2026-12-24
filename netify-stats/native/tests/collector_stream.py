"""Netify stream projection equivalence, malformed input and size bounds."""
import json
from pathlib import Path
import random
import subprocess
import sys

FIELDS = {'digest','first_seen_at','last_seen_at','local_mac','other_mac','local_ip','other_ip',
          'local_port','other_port','ip_protocol','other_type','local_type','detected_application_name',
          'detected_protocol_name','host_server_name','dns_host_name','local_bytes','other_bytes',
          'total_bytes','local_packets','other_packets','proxy','shared_transport','attribution'}


def projected(source):
    if not isinstance(source,dict) or source.get('type') not in ('flow','flow_stats','flow_purge'):
        return None
    return dict(type=source['type'],interface=source['interface'],internal=source['internal'],
                flow={k:v for k,v in source['flow'].items() if k in FIELDS})


def check(driver):
    rng=random.Random(23333)
    envelope=dict(type='flow',internal=True,interface='br-lan')
    attrs=dict(digest='sample-初',first_seen_at=12345,last_seen_at=123456,local_mac='02:00:00:00:01:02',
               other_mac='02:00:00:00:01:04',local_ip='192.0.2.1',other_ip='2001:db8::6',
               local_port=33333,other_port=443,ip_protocol=6,local_type='local',other_type='remote',
               detected_application_name='netify.example',detected_protocol_name='TLS',
               host_server_name='utf8-例子.test',dns_host_name='a.example.test',local_bytes=11,
               other_bytes=109,total_bytes=120,local_packets=1,other_packets=2,proxy=True,
               shared_transport=True,attribution='tunnel')
    assert set(attrs)==FIELDS
    extra=[None,False,0,1.0,{'local_ip':'nested','internal':True,'flow':attrs},
           [dict(type='flow',flow=attrs),False,[[],{'digest':'nested'}]]]
    docs=[None,[],[dict(envelope,flow=attrs)], {"length":131},0,True,{'type':'periodic','flow':attrs},
          dict(envelope,flow=attrs),dict(envelope,flow=dict(attrs,unknown='x'*1000000))]
    for _ in range(5000):
        flow={'digest':'a'*rng.randrange(1,129)}
        for k,v in attrs.items():
            if rng.random()>.42:flow[k]=v
        if rng.randrange(8)==0:flow['first_seen_at']='1900000000001'
        if rng.randrange(8)==0:flow['host_server_name']=None
        flow['opaque']=rng.choice(extra)
        a=list(flow.items())
        rng.shuffle(a)
        event=dict(envelope,flow=dict(a),ignored=rng.choice(extra))
        event.update(type=rng.choice(('flow','flow_stats','flow_purge','metadata')),internal=bool(rng.randrange(2)))
        b=list(event.items())
        rng.shuffle(b)
        docs.append(dict(b))
    bad=[b'{',b'""[]',b'{}\0{}',b'{"x": NaN}',b'[1,]',b'"bad\xff"',
         b'{"type":"flow", "flow":3}',b'['*68+b']'*68,
         b'{"type":"flow","flow":{"digest":"d","digest":"c"},"interface":"lan","internal":true}',
         b'{"type":"flow","flow":{"digest":"d"},"flow":{},"interface":"lan","internal":false}',
         b'{"type":"flow","flow":{"digest":"d"},"interface":"lan","internal":false,"internal":true}',
         b'{"type":"flow","type":"flow_stats","flow":{"digest":"d"},"interface":"lan","internal":false}',
         b'{"type":"status","type":"flow_stats","flow":{"digest":"d"},"interface":"lan","internal":false}',
         b'{"ignored":1e400}',b'"'+b'X'*(8*1024*1024)+b'"']
    for key,badval in [('digest',''),('digest','q'*129),('digest',{}),('digest','x\0y'),('proxy',1),
                       ('ip_protocol',256),('ip_protocol',1.5),('other_port',True),('other_port',65536),
                       ('local_port',-1),('local_ip','x'*513),('host_server_name',['VPN']),
                       ('local_packets',-1),('other_packets',2**64),('first_seen_at','3.5'),
                       ('total_bytes',2**63),('dns_host_name',{'host':'vpn'}),('attribution',True),
                       ('shared_transport',{}),('detected_application_name',{}),('local_bytes',False)]:
        bad.append(json.dumps(dict(envelope,flow={'digest':'unit',key:badval})).encode())
    for value in ({'interface':'q'*65},{'internal':2},{'interface':None},{'internal':None},{'flow':None}):
        bad.append(json.dumps({**envelope,'flow':attrs,**value}).encode())
    lines=[json.dumps(d,ensure_ascii=bool(i%2)).encode() for i,d in enumerate(docs)]+bad
    result=subprocess.run([driver],input=b'\n'.join(lines)+b'\n',capture_output=True,check=True,timeout=120)
    actual=result.stdout.splitlines()
    assert len(actual)==len(lines)
    for d,g in zip(docs,actual):
        assert g!=b'invalid' and json.loads(g)==projected(d),(str(d)[:100],g[:100])
    for d,g in zip(bad,actual[len(docs):]):
        assert g==b'invalid',(d[:150],g[:120])
    print('valid',len(docs),'rejected',len(bad))


if __name__=='__main__':
    check(str(Path(sys.argv[1]).resolve()))
