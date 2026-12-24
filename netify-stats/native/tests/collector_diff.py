"""Native collector regressions on synthetic traffic and disposable databases.

Run with the collector.cpp test driver path. The Python 0.5.6 implementation
serves only as an offline oracle. No real interfaces or Netify sockets are used.
"""
from contextlib import contextmanager, ExitStack, closing
import hashlib
import json
from pathlib import Path
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import netify_accounting as accounting
import netify_collector as legacy
import netify_minute
import netify_storage as storage
from test_storage import make_version_two, original_schema

BASE = 1800000000
DAY = 24 * 3600
MAC = '02:00:00:00:00:01'
IP = '192.0.2.1'
DRIVER = None


@contextmanager
def site(install_rules=True):
    with tempfile.TemporaryDirectory(prefix='collector-test-') as folder:
        root = Path(folder).resolve()
        db = root / 'tmp/netify-stats/stats.db'
        config = root / 'etc/netify-stats.json'
        boot = root / 'proc/sys/kernel/random/boot_id'
        snapshot = root / 'proc/net/nf_conntrack'
        rules = root / 'usr/share/netify-stats/community-rules.json'
        for file in (db, config, boot, snapshot, rules):
            file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        config.write_text('{"enabled":true,"interface":"","max_storage_mib":0}')
        boot.write_text('boot-fixture')
        snapshot.write_text('ipv4 2 tcp 6 100 ESTABLISHED src=192.0.2.1 dst=192.0.2.2 sport=4001 dport=443 '
                            'src=192.0.2.254 dst=192.0.2.1 sport=7999 dport=4001 [ASSURED]\n')
        if install_rules:
            shutil.copyfile(ROOT / 'rules/community-rules.json', rules)
        yield root, db, config


def drive(root, commands=(), *, expect_error=False):
    result = subprocess.run([DRIVER, str(root)], input=''.join(json.dumps(m)+'\n' for m in commands),
                            capture_output=True, text=True, timeout=150)
    if bool(result.returncode) != expect_error or 'Sanitizer' in result.stderr or 'runtime error:' in result.stderr:
        raise AssertionError(str(result.returncode)+' '+result.stderr[:2000])
    return [json.loads(line) for line in result.stdout.splitlines()]


def op(name, at, **fields):
    return dict(op=name, now=at, wall=BASE+at, **fields)


def flow(n, *, external=False, iface=None, **fields):
    ident = int(n) if str(n).isdigit() else 1
    raw = dict(digest=str(n), ip_protocol=17, local_mac=MAC, local_ip=IP,
               other_ip='198.51.100.%d' % (ident%250+1), other_type='remote',
               local_port=39001, other_port=49001, first_seen_at=BASE*1000)
    raw.update(fields)
    return dict(type='flow', interface=iface or ('wan' if external else 'br-lan'),
                internal=not external, flow=raw)


def delta(n, up, down, total, when, *, purge=False, external=False, iface=None, **extra):
    raw = dict(digest=str(n), local_bytes=up, other_bytes=down, total_bytes=total,
               last_seen_at=(BASE+when)*1000, first_seen_at=BASE*1000)
    raw.update(extra)
    return dict(type='flow_purge' if purge else 'flow_stats', interface=iface or ('wan' if external else 'br-lan'),
                internal=not external, flow=raw)


def events(at,*items):
    return op('events',at,messages=items)


def verify(path):
    with closing(sqlite3.connect(path)) as db:
        assert db.execute('PRAGMA quick_check').fetchone()[0] == 'ok'
        assert db.execute('PRAGMA foreign_key_check').fetchall() == []
        assert db.execute('PRAGMA user_version').fetchone()[0] == 5
        assert db.execute('SELECT * FROM hourly_label_refs ORDER BY 1,2').fetchall() == db.execute(
            'SELECT app_id,protocol_id,COUNT(*) FROM hourly_data GROUP BY 1,2 ORDER BY 1,2').fetchall()
        for host, key in db.execute('SELECT value,lookup_hash FROM traffic_hosts'):
            assert hashlib.blake2b(host.encode(),digest_size=8).digest() == key


def migration():
    for revision in (0,2,5):
        with site() as (root,path,cfg):
            before = cfg.read_bytes()
            fixture = [(BASE + (i%3)*3600, MAC, IP, 'netify.telegram', 'TLS', 't%d.测试.invalid' % i, i, 90, 1)
                       for i in range(350)]
            with closing(sqlite3.connect(path)) as db:
                original_schema(db)
                db.executemany('INSERT INTO hourly VALUES (?,?,?,?,?,?,?,?,?)', fixture)
                db.commit()
                if revision == 2:
                    make_version_two(db)
                if revision == 5:
                    storage.compact_schema(db)
                    db.execute('DROP TRIGGER label_change')
                    db.commit()
            drive(root,[op('online',0,active=True),op('tick',3)])
            assert cfg.read_bytes() == before
            verify(path)
            with closing(sqlite3.connect(path)) as db:
                assert sorted(fixture)==sorted(db.execute('SELECT * FROM hourly'))
                # The old writer must still append through the compatibility view.
                storage.compact_schema(db)
                storage.record_hourly(db,fixture[1])
                db.commit()
            drive(root)
            verify(path)
            with closing(sqlite3.connect(path)) as db:
                row=db.execute('SELECT upload,download,flows FROM hourly WHERE host=?',(fixture[1][5],)).fetchone()
                assert row==(2,180,2),row
    with site() as (root,path,_):
        with closing(sqlite3.connect(path)) as db:
            original_schema(db)
            make_version_two(db)
            db.execute('INSERT INTO hourly_data VALUES(1,1,1,1,?,1,1,1)',('orphan',))
            db.commit()
        drive(root,expect_error=True)
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('PRAGMA user_version').fetchone()==(2,)
            assert db.execute('SELECT COUNT(*) FROM hourly_data').fetchone()==(1,)
    with site() as (root,path,_):
        with closing(sqlite3.connect(path)) as db:
            db.execute('PRAGMA user_version=19')
        drive(root,expect_error=True)
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('PRAGMA user_version').fetchone()==(19,)


def metadata_repair():
    with site() as (root,path,_):
        a=flow(1)
        export=dict(interfaces={'br-lan':dict(role='LAN')},flows={'br-lan':[a['flow']]})
        cmd=[op('online',0,active=True),events(1,delta(1,'30','40','70',1)),op('tick',3),op('status',4),
             op('export',4,data=export),events(5,delta(1,30,40,70,1)),
             events(6,flow(1,detected_application_name='netify.apple-icloud',host_server_name='iCloud.com',
                           detected_protocol_name='TLS')),
             events(7,delta(1,7,4,81,7,purge=True)),op('tick',7),op('status',8),
             events(9,delta(2,33,44,77,9)),op('tick',12),op('tick',72),op('status',72)]
        waiting,resolved,lost=drive(root,cmd)
        assert waiting['pending_stats']==1 and waiting['need_export']
        assert resolved['recovered_stats']==1 and resolved['pending_stats']==0
        assert resolved['lan_meter']['duplicates']==1 and resolved['lan_meter']['label_corrected_upload']==30
        assert resolved['upload']==37 and resolved['download']==44
        assert lost['unattributed_upload']==33 and lost['unattributed_download']==44
        assert lost['minute']['metadata_timeout']==1 and not lost['pending_stats']
        verify(path)
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT application,host,upload,download,flows FROM hourly').fetchall()==[
                ('netify.apple-icloud','icloud.com',37,44,1)]
            assert db.execute('SELECT upload,download FROM device_minutes').fetchall()==[(37,44)]
            assert db.execute('SELECT fault FROM minute_coverage WHERE bucket=?',(BASE,)).fetchone()==(4,)


def counter_and_clock():
    with site() as (root,path,_):
        m=flow(3)
        d=delta(3,101,203,304,1)
        cmd=[op('online',0,active=True), events(1,m,d,d), events(2,delta(3,30,40,309,2)),
             events(3,delta(3,10,0,317,3)), events(4,delta(3,1,0,311,4)),
             events(5,flow(3,first_seen_at=(BASE+5)*1000),delta(3,0,0,0,0,purge=True)),
             events(6,delta(3,10,10,20,6,first_seen_at=(BASE+5)*1000)),
             op('event',6,invalid=True,message=delta(3,-1,8,7,6)),
             op('event',6,invalid=True,message=delta(3,2**63,0,2**63,6)),
             op('tick',6),op('status',7)]
        r,=drive(root,cmd)
        assert (r['upload'],r['download'],r['events'],r['invalid_messages'])==(121,213,3,2),r
        for reason in ('duplicates','counter_regressions','overlapping_events','identity_mismatch'):
            assert r['lan_meter'][reason]==1,reason
        assert r['lan_meter']['missing_delta_bytes']==3
        verify(path)
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT sum(upload),sum(download),sum(flows) FROM hourly').fetchone()==(121,213,2)
            assert db.execute('SELECT state FROM minute_issues').fetchall()==[(1,)]
    with site() as (root,path,_):
        cmd=[op('online',0,active=True),events(3700,flow(1),delta(1,10,5,15,1),delta(1,10,5,30,2)),
             events(3701,delta(1,12,20,62,3701)),op('tick',3702),op('status',3703)]
        r,=drive(root,cmd)
        assert r['lan_meter']['time_corrected']==2
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT bucket,upload,download,flows FROM hourly ORDER BY 1').fetchall()==[
                (BASE,20,10,1),(BASE+3600,12,20,1)]


def wan():
    with site() as (root,path,_):
        ext=dict(external=True)
        m=flow(1,detected_protocol_name='Tailscale',**ext)
        d=delta(1,100,10,110,1,**ext)
        cmd=[op('online',0,active=True),op('proxy',1),
             events(1,m,d,d,flow(1,detected_protocol_name='UDP',**ext),delta(1,90,20,220,1,**ext)),
             events(2,delta(2,21,22,43,2,**ext)),
             op('export',3,data=dict(interfaces={'wan':{'role':'WAN'}},flows={'wan':[
                 flow(2,last_seen_at=(BASE+3)*1000,detected_protocol_name='ZeroTier',**ext)['flow']]})),
             events(4,delta(2,50,103,196,4,**ext)),op('tick',5),op('status',6)]
        r,=drive(root,cmd)
        assert r['upload']==r['download']==0 and r['wan']['events']==4
        assert r['wan']['duplicates']==1 and r['wan']['recovered_metadata']==1
        verify(path)
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT COUNT(*) FROM hourly').fetchone()==(0,)
            assert db.execute('SELECT category,sum(upload),sum(download) FROM wan_hourly GROUP BY category ORDER BY 1').fetchall()==[
                ('tunnel',240,133),('unattributed',21,22)]


def archiving():
    with site() as (root,path,_):
        samples=[flow(n,host_server_name='cloud.example.org') for n in range(8)]
        cmd=[op('online',0,active=True),events(1,*samples),
             events(3,*(delta(n,50,9,59,3) for n in range(8))),op('tick',4),
             op('tick',8*DAY),op('status',8*DAY)]
        r,=drive(root,cmd)
        assert not r['storage']['error'],r['storage']
        verify(path)
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT COUNT(*) FROM hourly').fetchone()==(0,)
            assert db.execute('SELECT sum(upload),sum(download),sum(flows) FROM traffic_archive').fetchone()==(400,72,8)
            assert db.execute('SELECT COUNT(*) FROM device_minutes').fetchone()==(0,)
    with site(False) as (root,path,_):
        cmd=[op('online',0,active=True),events(1,flow(1),delta(1,50,9,59,1)),
             op('tick',3),op('tick',8*DAY),op('status',8*DAY)]
        r,=drive(root,cmd)
        assert r['storage']['error'] and r['storage']['archive_pending']
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT SUM(upload) FROM hourly').fetchone()==(50,)


def baseline_reload():
    with site() as (root,path,cfg):
        cfg.write_text('{"enabled":true,"interface":"test0","max_storage_mib":16}')
        nt=root/'sys/class/net/test0'
        (nt/'statistics').mkdir(parents=True)
        (nt/'address').write_text('02:10:20:30:40:50')
        for n,(index,down,up) in enumerate([(4,120,380),(4,490,480),(5,401,799),(5,600,809)]):
            (nt/'ifindex').write_text(str(index))
            (nt/'statistics/rx_bytes').write_text(str(down))
            (nt/'statistics/tx_bytes').write_text(str(up))
            drive(root,[op('tick',n*3,force=True)])
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT download,upload,resets FROM interface_hourly').fetchall()==[(569,110,1)]
        (nt/'statistics/tx_bytes').write_text('9000000')
        drive(root,[op('clear',12)])
        (nt/'statistics/tx_bytes').write_text('9000100')
        drive(root,[op('tick',15,force=True)])
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT download,upload,resets FROM interface_hourly').fetchall()==[(0,100,0)]


def differential():
    rng=random.Random(1871)
    sequence=[]
    for n in range(64):
        sequence.append((0,flow(n,ip_protocol=6 if n%4==0 else 17,local_ip='192.0.2.%d'%(n+1),
                                local_mac='02:00:00:00:01:%02x'%n,
                                detected_protocol_name='UDP',dns_host_name='initial.example')))
    totals=[0]*64
    for step in range(1,130):
        for _ in range(rng.randint(8,36)):
            n=rng.randrange(64)
            up,down=rng.randrange(90000),rng.randrange(24000)
            totals[n]+=up+down
            item=delta(n,up,down,totals[n],step)
            sequence.append((step,item))
            if rng.random()<.15:
                sequence.append((step,item))
            if step in (8,30,75) and n%3==0:
                sequence.append((step,flow(n,ip_protocol=6 if n%4==0 else 17,local_ip='192.0.2.%d'%(n+1),
                                           local_mac='02:00:00:00:01:%02x'%n,
                                           detected_protocol_name='TLS',host_server_name='service.example',
                                           detected_application_name='netify.apple-icloud')))
    with site() as (root,path,_), tempfile.TemporaryDirectory() as folder, ExitStack() as context:
        clock=[0]
        tm=SimpleNamespace(monotonic=lambda:clock[0],time=lambda:BASE+clock[0])
        for module,key,value in [(legacy,'time',tm),(netify_minute,'time',tm),
                                  (legacy,'DB_PATH',str(Path(folder)/'stats.db')),
                                  (legacy,'DATA_DIR',folder),(legacy,'RUNTIME_DIR',folder),
                                  (accounting,'discover_tunnels',lambda:{}),(legacy.FeatureBridge,'tick',lambda *_:None)]:
            context.enter_context(patch.object(module,key,value))
        old=legacy.Collector()
        context.callback(old.db.close)
        old.proxy.refresh=lambda:None
        old.local_macs=set()
        old.minutes.heartbeat(BASE,True)
        commands=[op('online',0,active=True)]
        last=0
        for tick,msg in sequence:
            clock[0]=tick
            if tick//3 > last//3:
                old.expire_original_candidates()
                while old.unlabelled and next(iter(old.unlabelled.values()))[0] <= tick:
                    old.unlabelled.popitem(last=False)
                old.minutes.heartbeat(BASE+tick,True)
                old.commit_collection()
                commands.append(op('tick',tick))
            last=tick
            if msg['type']=='flow':
                old.update_metadata(msg)
            else:
                old.add_stats(msg)
            commands.append(events(tick,msg))
        old.minutes.heartbeat(BASE+132,True)
        old.commit_collection()
        commands.extend([op('tick',132),op('status',132)])
        r,=drive(root,commands)
        assert (r['upload'],r['download'],r['events'])==(old.upload,old.download,old.events)
        verify(path)
        with closing(sqlite3.connect(path)) as db:
            for query in ('SELECT * FROM hourly','SELECT * FROM device_latest','SELECT * FROM minute_coverage',
                          'SELECT m.bucket,d.mac,d.ip,m.upload,m.download FROM device_minutes m JOIN traffic_devices d ON d.id=m.device_id',
                          'SELECT * FROM minute_issues'):
                got=sorted(db.execute(query))
                expected=sorted(old.db.execute(query))
                if got!=expected:
                    raise AssertionError((query, list(set(got)-set(expected))[:2],list(set(expected)-set(got))[:2]))
        print('matched legacy events and committed projections', len(sequence))



GATEWAY = '02:00:00:00:00:fe'
LOCAL = '192.0.2.254'
LISTENER = 'tcp 0 0 0.0.0.0:7999 0.0.0.0:* LISTEN 44/mihomo\n'
REDIRECT = ('ipv4 2 tcp 6 100 src=192.0.2.1 dst=192.0.2.2 sport=4001 dport=443 '
            'packets=10 bytes=345 src=192.0.2.254 dst=192.0.2.1 sport=7999 dport=4001\n')


def interfaces(root):
    for name,index,mac in [('br-lan',4,GATEWAY),('tun0',7,'00:00:00:00:00:00')]:
        p=root/'sys/class/net'/name
        (p/'statistics').mkdir(parents=True)
        (p/'address').write_text(mac)
        (p/'ifindex').write_text(str(index))
        (p/'statistics/rx_bytes').write_text('40000')
        (p/'statistics/tx_bytes').write_text('12000')


def redirection():
    original=flow(1,ip_protocol=6,local_port=4001,other_port=443,other_mac=GATEWAY)
    original['flow']['other_ip']='192.0.2.2'
    translated=flow(2,ip_protocol=6,local_ip=LOCAL,local_port=7999,local_mac=GATEWAY,
                    other_ip=IP,other_port=4001,other_type='local',other_mac=MAC)
    for mode in ('immediate','late','reused','metadata_wait','refreshed','restart'):
        with site() as (root,path,_):
            interfaces(root)
            cmd=[op('ct',0,text=REDIRECT if mode=='immediate' else ''),
                 op('kernel',0,sockets=LISTENER),op('online',0,active=True),
                 events(1,original,delta(1,100,200,300,1)),op('tick',3)]
            if mode=='reused':
                nxt=dict(original,flow=dict(original['flow'],first_seen_at=(BASE+4)*1000))
                cmd.append(events(4,nxt,delta(1,100,200,300,4,first_seen_at=(BASE+4)*1000)))
            if mode=='metadata_wait':
                cmd.extend([events(4,translated,delta(2,200,100,300,4)),op('status',4)])
            cmd.append(op('ct',5,text=REDIRECT))
            if mode=='refreshed':
                cmd.append(events(5,original))
            if mode!='metadata_wait':
                cmd.append(events(6,translated,delta(2,200,100,300,6)))
            cmd.extend([op('tick',7),op('status',7)])
            if mode=='restart':
                # A stale mapping must not claim the re-used tuple.
                cmd.extend([op('online',8,active=False),op('ct',8,text=''),
                            op('kernel',8,sockets=''),op('online',9,active=True),
                            events(10,dict(original,flow=dict(original['flow'],first_seen_at=(BASE+10)*1000)),
                                   delta(1,100,200,300,10,first_seen_at=(BASE+10)*1000)),
                            op('tick',13),op('status',13)])
            state=drive(root,cmd)
            if mode=='metadata_wait': assert state[0]['pending_stats']==1
            result=state[-1]
            count=2 if mode in ('reused','restart') else 1
            assert (result['upload'],result['download'])==(100*count,200*count),(mode,result)
            verify(path)
            with closing(sqlite3.connect(path)) as db:
                assert db.execute('SELECT SUM(upload),SUM(download),SUM(flows) FROM hourly').fetchone()==(100*count,200*count,count),mode
                assert db.execute('SELECT SUM(upload),SUM(download) FROM device_minutes').fetchone()==(100*count,200*count),mode


def tunnels():
    nat=('ipv4 2 udp 17 100 src=198.51.100.23 dst=192.0.2.1 sport=9000 dport=4001 '
         'src=192.0.2.1 dst=192.0.2.254 sport=4001 dport=5000\n')
    a=flow(1,other_type='local',other_ip='198.51.100.23',local_port=4001,other_port=9000,other_mac=GATEWAY)
    b=flow(2,other_type='local',local_ip=LOCAL,local_port=5000,local_mac=GATEWAY,
           other_port=4001,other_ip=IP,other_mac=MAC)
    for mode in ('complete','timeout','stale_purge','reuse','restart'):
        with site() as (root,path,_):
            interfaces(root)
            cmd=[op('ct',0,text=''), op('kernel',0,links={'tun0':['wireguard',7]},routes={'198.51.100.23':7,LOCAL:0}),
                 op('online',0,active=True),events(1,b,delta(2,200,100,300,1)),op('status',2)]
            if mode=='timeout':
                cmd.extend([events(30,delta(2,300,100,700,30)),op('tick',42),op('status',42)])
            elif mode=='reuse':
                cmd.append(events(2,dict(b,flow=dict(b['flow'],first_seen_at=(BASE+2)*1000))))
            elif mode=='stale_purge':
                cmd.append(events(2,delta(2,0,0,0,0,first_seen_at=(BASE-2)*1000,purge=True)))
            elif mode=='restart':
                cmd.extend([op('online',2,active=False),op('online',3,active=True)])
            cmd.extend([op('ct',44,text=nat),events(45 if mode=='timeout' else 4,flow(9,external=True)),
                        op('tick',46 if mode=='timeout' else 6),
                        events(48 if mode=='timeout' else 8,a,delta(1,100,200,300,8)),op('tick',49 if mode=='timeout' else 9),
                        op('status',49 if mode=='timeout' else 9)])
            states=drive(root,cmd)
            assert states[0]['lan_meter']['tunnel_pending']==1
            if mode=='timeout':
                assert states[1]['lan_meter']['tunnel_pending']==1
                assert states[1]['lan_meter']['tunnel_unresolved_download']==200
            state=states[-1]
            assert state['lan_meter']['tunnel_pending']==0
            # A reconnect clears the stale NAT alias. The newly supplied
            # unaliased original leg therefore carries both directions.
            if mode=='restart': assert state['lan_meter']['tunnel_unresolved_download']==200
            down=300 if mode=='timeout' else 0 if mode=='reuse' else 200
            assert (state['upload'],state['download'])==(100,down),(mode,state)
            verify(path)
            with closing(sqlite3.connect(path)) as db:
                assert db.execute('SELECT protocol,SUM(upload),SUM(download),SUM(flows) FROM hourly GROUP BY protocol').fetchall()==[
                    ('\x1ftunnel/tun0\x1fUDP',100,down,1)],mode
                assert db.execute('SELECT SUM(upload),SUM(download) FROM device_minutes').fetchone()==(100,down),mode
                if mode in ('complete','stale_purge'):
                    assert db.execute('SELECT * FROM minute_issues').fetchall()==[]


def hot_settings():
    with site() as (root,path,_):
        interfaces(root)
        cmd=[op('online',0,active=True), op('tick',3),op('status',3),
             op('config',4,data={'max_storage_mib':32,'interface':'br-lan'}),
             op('tick',6),op('status',6),op('tick',9),
             op('config',10,data={'max_storage_mib':1,'interface':'bad/name'}),
             op('tick',12),op('status',12),op('missing_config',13),op('tick',15),op('status',15)]
        before,after,broken,restored=drive(root,cmd)
        assert before['storage']['max_storage_mib']==0
        assert after['storage']['max_storage_mib']==32
        assert broken['storage']['error'] and broken['interface_error']
        assert not restored['storage']['error'] and restored['storage']['max_storage_mib']==0
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT COUNT(*) FROM interface_hourly').fetchone()==(1,)
            assert db.execute('SELECT COUNT(*) FROM interface_baseline').fetchone()==(0,)


def capacity():
    with site() as (root,path,_):
        drive(root)
        with closing(sqlite3.connect(path)) as db:
            storage.compact_schema(db)
            db.executemany('INSERT INTO hourly VALUES(?,?,?,?,?,?,?,?,?)',(
                (BASE-3600,MAC,IP,'Unknown','TCP',f'{i:06}.'+('q'*180)+'.example.org',2,3,1)
                for i in range(22000)))
            storage.record_hourly(db,(BASE,MAC,IP,'New','UDP','current.example',555,777,1))
            db.commit()
        assert path.stat().st_size>4*1024*1024
        cmd=[op('online',0,active=True),op('config',1,data={'max_storage_mib':4})]
        cmd.extend(op('tick',i*3) for i in range(1,180))
        cmd.append(op('status',540))
        status,=drive(root,cmd)
        assert status['storage']['pruned_hours']==1,status['storage']
        assert status['storage']['used_bytes']<=4*1024*1024,status['storage']
        verify(path)
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT host,upload,download,flows FROM hourly').fetchall()==[('current.example',555,777,1)]
            assert db.execute('SELECT COUNT(*) FROM traffic_hosts').fetchone()==(1,)


def bounds():
    with site() as (root,path,_):
        # Keep one labelled row alive across an unrelated LRU eviction.
        cmd=[op('online',0,active=True),events(1,flow(0),delta(0,40,50,90,1))]
        for off in range(1,8193,1024):
            cmd.append(events(2,*(flow(i) for i in range(off,off+1024))))
        cmd.extend([events(3,delta(0,10,15,115,3),flow(0)),op('tick',4),op('status',5)])
        status,=drive(root,cmd)
        assert status['active_metadata']==8192
        assert status['metadata_evictions']==2 and status['recovered_stats']==1
        assert (status['upload'],status['download'])==(50,65)
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT upload,download,flows FROM hourly').fetchall()==[(50,65,1)]
    with site() as (root,path,_):
        cmd=[op('online',0,active=True)]
        for off in range(0,4097,512):
            cmd.append(events(1,*(delta(i,1,2,3,1) for i in range(off,min(off+512,4097)))))
        cmd.extend([op('tick',3),op('status',4),op('tick',63),op('status',63)])
        a,b=drive(root,cmd)
        assert a['pending_stats']==4096 and a['wanted']==4096 and a['unattributed_upload']==1
        assert b['pending_stats']==0 and b['unattributed_upload']==4097 and b['unattributed_download']==8194
        verify(path)



def transactional_counters():
    for action in ('ABORT','ROLLBACK'):
        with site() as (root,path,_):
            drive(root)
            with closing(sqlite3.connect(path)) as db:
                db.execute(f"""CREATE TRIGGER block_bad BEFORE INSERT ON hourly_data
                             WHEN NEW.upload=9 BEGIN SELECT RAISE({action},'fixture'); END;""")
            cmd=[op('online',0,active=True),events(1,flow(1),delta(1,50,50,100,1)),
                 op('event',2,message=delta(1,9,0,109,2),invalid=True)]
            if action=='ROLLBACK':
                cmd += [events(3,delta(1,50,50,100,1))]
            cmd += [events(4,delta(1,8,1,109,2),delta(1,8,1,109,2)),op('tick',6),op('status',6)]
            r,=drive(root,cmd)
            assert (r['events'],r['upload'],r['download'],r['dedup_entries'])==(2,58,51,1),r
            assert r['invalid_messages']==1 and r['lan_meter']['duplicates']==1
            verify(path)
            with closing(sqlite3.connect(path)) as db:
                assert db.execute('SELECT upload,download,flows FROM hourly').fetchall()==[(58,51,1)]
                assert db.execute('SELECT upload,download FROM device_minutes').fetchall()==[(58,51)]
    with site() as (root,path,_):
        drive(root)
        with closing(sqlite3.connect(path)) as db:
            db.execute("""CREATE TRIGGER block_wan BEFORE INSERT ON wan_hourly
                         WHEN NEW.upload=9 BEGIN SELECT RAISE(ABORT,'fixture'); END;""")
        cmd=[op('online',0,active=True),events(1,flow(1,external=True),delta(1,50,50,100,1,external=True)),
             op('event',2,message=delta(1,9,0,109,2,external=True),invalid=True),
             events(3,delta(1,8,1,109,2,external=True)),op('tick',5),op('status',5)]
        r,=drive(root,cmd)
        assert r['wan']['events']==2 and r['wan']['duplicates']==0
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT SUM(upload),SUM(download) FROM wan_hourly').fetchone()==(58,51)


def recovery_edges():
    for source in ('old_snapshot','old_flow','old_excluded','two_generations'):
        with site() as (root,path,_):
            newer=flow('late',first_seen_at=(BASE+3)*1000,local_ip='192.0.2.44')
            d=delta('late',15,60,75,4,first_seen_at=(BASE+3)*1000)
            old=flow('late',other_type='local' if source=='old_excluded' else 'remote')
            cmd=[op('online',0,active=True)]
            if source in ('old_flow','old_excluded'):
                cmd.append(events(1,old))
            if source=='two_generations':
                cmd.append(events(1,delta('late',8,1,9,1)))
            cmd.extend([events(4,d),op('export',5,data=dict(interfaces={'br-lan':{'role':'LAN'}},
                                                            flows={'br-lan':[old['flow']]})),
                        op('status',5),events(6,newer),op('tick',7),op('status',8)])
            a,b=drive(root,cmd)
            assert a['pending_stats']==1 and a['wanted']==1 and not a['unattributed_upload'],(source,a)
            assert b['pending_stats']==0 and not b['unattributed_upload']
            with closing(sqlite3.connect(path)) as db:
                rows=db.execute('SELECT ip,upload,download FROM hourly ORDER BY 1').fetchall()
                prior=[(IP,8,1)] if source=='two_generations' else []
                assert rows==prior+[('192.0.2.44',15,60)],(source,rows)
    with site() as (root,path,_):
        other=flow(1,local_ip='192.0.2.99',local_mac='02:00:00:00:33:11',first_seen_at=(BASE+4)*1000)
        trigger=events(2,delta(1,1,2,3,1),delta(1,0,0,3,1,purge=True),
                       delta(1,11,13,24,5,first_seen_at=(BASE+4)*1000))
        cmd=[op('online',0,active=True),trigger,events(6,flow(1)),op('status',6),events(7,other),
             op('tick',9),op('status',9)]
        a,b=drive(root,cmd)
        assert a['pending_stats']==1 and a['active_metadata']==0
        assert b['pending_stats']==0 and b['recovered_stats']==2
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT ip,upload,download,flows FROM hourly ORDER BY 1').fetchall()==[
                (IP,1,2,1),('192.0.2.99',11,13,1)]
    with site() as (root,path,_):
        cmd=[op('online',0,active=True),events(1,delta(3,110,201,311,1)),
             op('export',2,data={'flows':{'br-lan':[{'digest':'3','other_port':70000}]},
                                 'interfaces':{'br-lan':{'role':'LAN'}}}),
             op('status',2),op('export',64,data={'flows':{'br-lan':[flow(3)['flow']]},
                                   'interfaces':{'br-lan':{'role':'LAN'}}}),op('tick',66),op('status',66)]
        a,b=drive(root,cmd)
        assert a['export_error'] and a['pending_stats']==1
        assert b['pending_stats']==0 and b['events']==0 and b['unattributed_upload']==110
        verify(path)


def minute_continuity():
    with site() as (root,path,_):
        cmd=[op('online',0,active=True)]
        cmd.extend(op('tick',t) for t in range(3,61,3))
        cmd.extend([op('online',61,active=False),op('online',64,active=True)])
        cmd.extend(op('tick',t) for t in range(67,122,3))
        cmd.extend([events(122,flow(1),delta(1,1,1,2,122)),op('gap',123),op('tick',124)])
        drive(root,cmd)
        with closing(sqlite3.connect(path)) as db:
            rows=netify_minute.query_series(db,BASE,BASE+125)['timeline']
            assert [(p['coverage'],p['observed_seconds']) for p in rows]==[
                ('complete',60),('partial',56),('partial',4)],rows
            assert not rows[0]['upload'] and rows[-1]['upload']==1
        verify(path)


def archive_batches():
    with site() as (root,path,_):
        drive(root)
        with closing(sqlite3.connect(path)) as db:
            storage.compact_schema(db)
            db.executemany('INSERT INTO hourly VALUES(?,?,?,?,?,?,?,?,?)',(
                (BASE,MAC,IP,'Unknown','TLS',f't{n}.example.org',11,77,2) for n in range(1200)))
            db.execute("INSERT INTO interface_baseline VALUES('up','boot1',2000,1000,?)",(BASE,))
            db.execute("INSERT INTO interface_hourly VALUES(?, 'up',100,101,?,?,1)",(BASE,BASE,BASE+8))
            db.executemany('INSERT INTO wan_hourly VALUES(?,?,?,?,?,?,?,?,?,?,?)',(
                (BASE,'up','forwarded','conntrack_lan_tuple',MAC,f'p{n}','UDP',89,1001,4,BASE)
                for n in range(550)))
            db.commit()
        drive(root,[op('tick',8*DAY+3*i,force=True) for i in range(18)])
        verify(path)
        with closing(sqlite3.connect(path)) as db:
            for table in ('hourly','interface_hourly','wan_hourly','traffic_hosts'):
                assert not db.execute('SELECT COUNT(*) FROM '+table).fetchone()[0],table
            assert db.execute('SELECT SUM(upload),SUM(download),SUM(flows) FROM traffic_archive').fetchone()==(13200,92400,2400)
            assert db.execute('SELECT SUM(upload),SUM(download),SUM(events) FROM wan_archive').fetchone()==(48950,550550,2200)
            assert db.execute('SELECT upload,download,resets FROM interface_archive').fetchone()==(101,100,1)


def reset_history():
    with site() as (root,path,config):
        previous=config.read_bytes()
        drive(root,[op('online',0,active=True),
                    events(1,flow(1),delta(1,512,99,611,1),flow(2,external=True),
                           delta(2,700,15,715,1,external=True)),op('tick',4,force=True)])
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT sum(upload) FROM hourly').fetchone()==(512,)
            assert db.execute('SELECT count(*) FROM wan_hourly').fetchone()==(1,)
            db.execute("INSERT INTO interface_baseline VALUES('wan','boot',101,102,?)",(BASE,))
            db.execute("INSERT INTO interface_archive VALUES('wan',100,100,1,1,0,1,1)")
            db.execute("INSERT INTO traffic_archive SELECT device_id,'old',protocol_id,1,2,1,1,2 FROM hourly_data")
            db.execute("INSERT INTO wan_archive VALUES('wan','router','old','','TCP',1,2,3,4,5)")
            db.execute("INSERT INTO minute_issues VALUES(?,?,?,1)",(BASE,MAC,IP))
            db.execute("INSERT INTO traffic_hosts(value,lookup_hash) VALUES(zeroblob(1048576),X'0102')")
            db.commit()
        status,=drive(root,[op('online',5,active=True),
            events(6,flow(1),delta(1,220,20,851,6),delta(3,200,1,201,6)),
            op('clear',7),events(8,flow(3),delta(3,200,1,201,6),delta(2,100,10,825,6,external=True)),
            op('status',8)])
        assert status['connected'] and status['events']==status['pending_stats']==0
        verify(path)
        assert path.stat().st_size<512*1024
        with closing(sqlite3.connect(path)) as db:
            for table in ('traffic_devices','device_latest','hourly','wan_hourly','interface_hourly',
                          'traffic_hosts','traffic_protocols','traffic_apps','device_minutes','minute_issues',
                          'traffic_archive','wan_archive','interface_baseline','interface_archive'):
                assert not db.execute('SELECT COUNT(*) FROM '+table).fetchone()[0],table
        # Stale deltas cannot repopulate the ledger after reconnect. New deltas
        # from the same long-lived connection must still count exactly once.
        drive(root,[op('online',9,active=True),events(10,flow(1),delta(1,512,99,611,1),
             delta(1,101,2,954,10),delta(1,101,2,954,10)),op('tick',12,force=True)])
        verify(path)
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('SELECT sum(upload),sum(download) FROM hourly').fetchone()==(101,2)
        assert config.read_bytes()==previous


if __name__=='__main__':
    DRIVER=str(Path(sys.argv[1]).resolve())
    for test in (migration,metadata_repair,counter_and_clock,wan,archiving,baseline_reload,differential,
                 redirection,tunnels,hot_settings,capacity,bounds,transactional_counters,
                 recovery_edges,minute_continuity,archive_batches,reset_history):
        test()
        print(test.__name__,'ok')
