"""Executable native/report equivalence tests on generated, disposable data.

Run with the path to report_probe (common.cpp + classify/query/report.cpp).
The reference modules are only imported by this test, never on the router.
"""
from contextlib import contextmanager, ExitStack
import json
import hashlib
from pathlib import Path
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import netify_classify as classifier
import netify_minute as minute
import netify_report
import netify_rpc as rpc
import netify_storage as storage
import netify_wan
from test_storage import make_version_two, original_schema

RULES = ROOT / 'rules/community-rules.json'
NOW = int(time.time())
HOUR = NOW // 3600 * 3600
KEYS = ['community:openai', 'community:icloud', 'netify.apple-icloud', 'protocol:vpn',
        'protocol:tls', 'Unknown', 'organization:tencent', 'domain:opaque.example',
        'netify.video-player', 'community:wechat']


def equal(got, wanted, name=''):
    if got == wanted and type(got) is type(wanted):
        return
    if isinstance(got, dict) and isinstance(wanted, dict):
        if set(got) != set(wanted):
            raise AssertionError(f'{name} keys differ {set(got)^set(wanted)}')
        for key in wanted:
            equal(got[key], wanted[key], f'{name}.{key}')
        return
    if isinstance(got, list) and isinstance(wanted, list):
        if len(got) != len(wanted):
            raise AssertionError(f'{name} array size {len(got)} != {len(wanted)}')
        for n,(a,b) in enumerate(zip(got,wanted)):
            equal(a,b,f'{name}[{n}]')
        return
    raise AssertionError(f'{name}: {str(got)[:200]} != {str(wanted)[:200]}')


@contextmanager
def sandbox(probe):
    with tempfile.TemporaryDirectory() as d, ExitStack() as stack:
        root = Path(d).resolve()
        cfg = root/'etc/netify-stats.json'
        dbpath = root/'tmp/netify-stats/stats.db'
        rules = root/'usr/share/netify-stats/community-rules.json'
        for p in (cfg,dbpath,rules):
            p.parent.mkdir(mode=0o700,parents=True)
        shutil.copyfile(RULES, rules)
        cfg.write_text('{"enabled":true,"interface":"uplink","max_storage_mib":32}')
        (root/'tmp/dhcp.leases').write_text('0 M00 192.0.2.5 Local *\n0 m12 192.0.2.3 Current *\n')
        (dbpath.parent/'status.json').write_text('{"connected":true,"events":23}')
        (root/'sys/class/net/uplink').mkdir(parents=True)
        (root/'sys/class/net/lan').mkdir()
        device_names = {'m00':'Local','192.0.2.5':'Local','m12':'Current','192.0.2.3':'Current'}
        stack.enter_context(patch.object(storage,'CONFIG_PATH',str(cfg)))
        stack.enter_context(patch.multiple(rpc, DB_PATH=str(dbpath), VERSION='0.6.2',
                COLLECTOR_STATUS=str(dbpath.parent/'status.json'),
                control_status=lambda enabled:{'enabled':enabled}, read_status=lambda _:{},
                device_names=lambda:device_names, interface_choices=lambda:['lan','uplink'],
                Classifier=lambda:classifier.Classifier(rules)))
        stack.enter_context(patch.object(netify_report.HistoryCache,'open',return_value=None))
        with subprocess.Popen([probe,root],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              text=True,encoding='utf8') as proc:
            def query(request, compare=True):
                proc.stdin.write(json.dumps(request,ensure_ascii=False)+'\n')
                proc.stdin.flush()
                line = proc.stdout.readline()
                assert line, 'Report process stopped'
                output = json.loads(line)
                if compare:
                    assert 'error' not in output, (request,output.get('error'))
                    with patch.object(rpc.time,'time',return_value=output['generated_at']):
                        reference = rpc.query_summary(request)
                    candidate = output.copy()
                    candidate.pop('history_cache_hit',None)
                    if candidate['rules_error'] and reference['rules_error']:
                        candidate['rules_error'] = reference['rules_error']
                    equal(candidate, reference, str(request))
                return output
            yield root,dbpath,rules,query


def labels(probe):
    rows = []
    ref = classifier.Classifier(RULES)
    for table in ('exact','suffix'):
        for host in ref.rules[table]:
            rows.append(['Unknown',host,'TLS'])
            rows.append(['unknown','prefix.'+host.upper()+'.','QUIC'])
    rows.extend(['unknown','192.0.2.1',alias] for group in classifier.PROTOCOL_ALIASES.values() for alias in group)
    rows.extend([app,'missing.example','TLS'] for app in classifier.REPORT_IDS if app.startswith('netify.'))
    rows.extend([name,host,protocol] for name in ('Unknown','netify.tencent','netify.cloudflare','netify.apple-mail')
                for host in ('www.weixin.qq.com','bad.wechat.com..','2001:db8::1','004.5.6.7','www.icloud.com','')
                for protocol in ('HTTP','WireGuard','UDP'))
    with sandbox(probe) as (_,_,rules,query):
        for n in range(0,len(rows),300):
            ref = classifier.Classifier(RULES)
            sample = rows[n:n+300]
            values = [[ref.classify(*r),classifier.native_rank(r[0]),classifier.protocol_rank(r[2]),
                       classifier.normalized_domain(r[1])] for r in sample]
            apps = {key:dict(ref.describe_metadata(key),name=ref.describe(key)[0],source=ref.describe(key)[1])
                    for key in {v[0] for v in values}}
            equal(query(sample,False), {'error':'','apps':apps,'rows':values})
        for broken in (None,[],{},dict(schema=1,exact={'bad.example':[9]},suffix={},labels={}),
                       dict(schema=1,exact={},suffix={},labels={},sources=[{}]),
                       dict(schema=1,exact={},suffix={},labels={},rule_sources={'suffix':[]}),
                       dict(schema=1,exact={},suffix={},labels={'a':True}),{'schema':1}):
            rules.write_text(json.dumps(broken))
            actual = query([['Unknown','foo.example','WireGuard'],['netify.demo','foo.example','TLS']],False)
            assert actual['error'] and [r[0] for r in actual['rows']]==['protocol:vpn','netify.demo']
    print(f'Classification and complete evidence matched on {len(rows)} fixtures',flush=True)


def fixture(path,schema):
    rng = random.Random(1701)
    db = sqlite3.connect(path)
    original_schema(db)
    db.execute('PRAGMA journal_mode=WAL')
    apps = ['Unknown','Unclassified',' unknown ','netify.apple-icloud','netify.tencent',
            'netify.cloudflare','netify.video-player','netify.tiktok','netify.ntp']
    domains = ['chatgpt.com','api.openai.com','us.icloud.com','www.weixin.qq.com','qq.com','bad.example..',
               '192.0.2.1','2001:db8::1','opaque.example','unknown','www.api.kimi.com',
               'tenant.appspot.com','shop.taobao.com','video.bilibili.com','amazonaws.com','bcebos.com','']
    protocols = ['TCP','UDP','QUIC','TLS','WireGuard','Unknown','PPTP','HTTP','WebRTC','SRTP']
    if schema>1:
        protocols += [storage.stored_protocol('UDP','tun0'),storage.stored_protocol('WireGuard','tun1')]
    rng.shuffle(domains)
    for n in range(1400):
        if n%3==0:
            buckets = [0,1,2,3,4,23,24,167,168]
        else:
            buckets = list(range(90))
        bucket = HOUR - 3600*rng.choice(buckets) - (n%9 and n%2)
        i = rng.randrange(19)
        db.execute('INSERT OR IGNORE INTO hourly VALUES(?,?,?,?,?,?,?,?,?)',
                   (bucket,f'm{i:02d}',f'192.0.2.{2+i+n%2}',rng.choice(apps),rng.choice(protocols),
                    rng.choice(domains),rng.randrange(6000),rng.randrange(4000),rng.randrange(0,4)))
    db.execute('INSERT INTO device_latest VALUES (?,?,?)',('m01','2001:db8::f',NOW))
    db.commit()
    if schema == 2:
        make_version_two(db)
    elif schema == 5:
        storage.compact_schema(db)
    if schema>1:
        minute.MinuteSeries(db)
        for idx in range(75):
            bucket = NOW//60*60-idx*60
            if idx%8:
                db.execute('INSERT INTO minute_coverage VALUES(?,?,?)',
                           (bucket,(1<<(60 if idx%7 else 20))-1,idx%6))
            if idx%6:
                db.execute('INSERT INTO device_minutes VALUES(?,?,?,?)',(bucket,1,100+idx,25*idx))
            if idx%5:
                db.execute('INSERT INTO minute_issues VALUES(?,?,?,?)',
                           (bucket,'m01','192.0.2.3',1 if idx%3 else 2))
    netify_wan.create_schema(db)
    for n in range(190):
        bucket = HOUR - n*3600
        db.execute('INSERT INTO interface_hourly VALUES(?,?,?,?,?,?,?)',
                   (bucket,'uplink',1000000,2000000,bucket+5,bucket+900,n%2))
        for k in range(4):
            device = f'm{rng.randrange(10):02d}'
            kind = rng.choice(netify_wan.CATEGORIES)
            evidence = rng.choice(['missing_metadata','direction_unconfirmed','conntrack_local_tuple',
                                   'observed_vpn_protocol','forwarded'])
            db.execute('INSERT OR IGNORE INTO wan_hourly VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                       (bucket, 'uplink' if k%2 else 'backup',kind,evidence,device,
                        f'203.0.113.{n%13}',rng.choice(protocols),200+k,50+n,1,bucket))
    for key in ('tunnel/wireguard/wg0','backup'):
        db.execute('INSERT INTO interface_hourly VALUES(?,?,?,?,?,?,?)',(HOUR,key,70,80,HOUR,HOUR+2,0))
    db.execute('INSERT INTO wan_archive VALUES(?,?,?,?,?,?,?,?,?,?)',
               ('uplink','forwarded','direct','m00','TLS',700,900,2,HOUR-500*3600,HOUR-270*3600))
    if schema == 5:
        db.execute('INSERT INTO interface_archive VALUES(?,?,?,?,?,?,?,?)',
                   ('uplink',18,10,1,5,3,HOUR-400*3600,HOUR-290*3600))
        for n,name in enumerate(('archive:domain','Unknown','community:icloud','netify.tencent','netify.apple-icloud')):
            db.execute('INSERT INTO traffic_archive VALUES(?,?,?,?,?,?,?,?)',
                       (1,name,n+1,12,10,1,HOUR-450*3600,HOUR-200*3600))
    db.commit()
    return db


def reports(probe):
    global HOUR
    cases = 0
    for schema in (1,2,5):
        with sandbox(probe) as (root,path,rules,query):
            query({'hours':1,'trend':'hour'})
            db = fixture(path,schema)
            cfg = root/'etc/netify-stats.json'
            for setting in ({'enabled':0,'interface':'uplink'}, {'interface':42}, {'max_storage_mib':-1}):
                cfg.write_text(json.dumps(setting))
                query({'hours':24, 'expanded':'{}'})
            cfg.write_text('{"enabled":true,"interface":"uplink","max_storage_mib":32}')
            for period in (0,1,24,168):
                for trend in ('range','hour','recent'):
                    query(dict(hours=period,trend=trend,expanded='{}'))
                    cases += 1
                query(dict(hours=period,expanded=json.dumps(KEYS)))
                query(dict(hours=period,expanded='{"wan":true}'))
                query(dict(hours=period,expanded='bad json'))
                cases += 3
                for device in ('','M00','m01','192.0.2.3','not-a-device'):
                    for n,change in enumerate((dict(search=' ChatGPT.COM '),dict(search='微信'),
                           dict(search='騰訊'),dict(search='OpenAI'),dict(search='苹果云'),dict(search='tls'),
                           dict(search='Video Player'),dict(identification='domain'),
                           dict(identification='unknown'),dict(application='netify.apple-icloud'),
                           dict(application='protocol:vpn'),dict(identification='protocol'),
                           dict(app_page=2,device_page=2),dict(app_page=999,device_page='wrong'))):
                        query(dict(hours=period,device=device,expanded=json.dumps({'apps':KEYS,'wan':True}),
                                   trend='hour' if n%2 else 'recent',
                                   sort=['upload','download','flows','total'][n%4],
                                   direction='asc' if n%2 else 'desc',**change))
                        cases += 1
            if schema==5:
                # The other matrices can finish in a different wall-clock
                # hour. Keep the revision and fixture clock aligned too.
                now_hour = int(time.time()) // 3600 * 3600
                if now_hour > HOUR:
                    db.execute('UPDATE hourly_data SET bucket=? WHERE bucket=?',(now_hour,HOUR))
                    db.commit()
                    HOUR = now_hour
                weekly = dict(hours=168,expanded='{}')
                query(weekly)
                assert query(weekly)['history_cache_hit']
                cache = path.with_name('week.cache')
                assert cache.stat().st_size <= 262144 and cache.stat().st_mode & 0o777 == 0o600
                cache.write_bytes(b'bad')
                assert not query(weekly)['history_cache_hit']
                db.execute('UPDATE hourly_data SET upload=upload+100 WHERE bucket=?',(HOUR-3*3600,))
                db.commit()
                assert not query(weekly)['history_cache_hit']
                assert query(weekly)['history_cache_hit']
                db.execute('UPDATE hourly_data SET upload=upload+100 WHERE bucket=?',(HOUR-2*3600,))
                db.commit()
                assert query(weekly)['history_cache_hit']
                db.execute('UPDATE hourly_data SET bucket=bucket+3600 WHERE bucket=?',(HOUR,))
                db.commit()
                assert 'history_cache_hit' not in query(weekly)
                assert query({'hours':24})['clock_anomaly']
                assert query({})['clock_anomaly']
            db.close()
            print(f'Compared v{schema} hours, filters, coverage and labels',flush=True)
    print(f'{cases} dashboard reports matched',flush=True)


def high_cardinality(probe):
    with sandbox(probe) as (_,path,_,query):
        with sqlite3.connect(path) as db:
            original_schema(db)
            data = [(HOUR, 'm00', '192.0.2.5', 'Unknown','TCP',f'host{i}.example',i,2*i,1)
                    for i in range(7200)]
            data += [(HOUR,'m01','192.0.2.3','Unknown','TCP',f'node{i}.chatgpt.com',i*2,i,1)
                     for i in range(1150)]
            data += [(HOUR,'m01','192.0.2.3','Unclassified','UDP',f'node{i}.chatgpt.com',i*i,0,1)
                     for i in range(1150)]
            db.executemany('INSERT INTO hourly VALUES(?,?,?,?,?,?,?,?,?)',data)
            db.commit()
            for migrate in (None,make_version_two,storage.compact_schema):
                if migrate: migrate(db)
                for index in (1,2,720,721):
                    query(dict(hours=168,expanded='["community:openai"]',app_page=index))
                query(dict(hours=24,sort='upload',direction='asc',expanded='["community:openai"]'))
                query(dict(hours=24,search='example',app_page=333,sort='flows'))
            assert db.execute('pragma quick_check').fetchone()[0]=='ok'
    with sandbox(probe) as (_,path,_,query):
        with sqlite3.connect(path) as db:
            original_schema(db)
            db.execute("INSERT INTO hourly VALUES(?, 'm00','192.0.2.2',NULL,NULL,NULL,1,2,1)",(HOUR,))
            db.commit()
            query(dict(hours=24,expanded='["Unknown"]'))
    print('Spill-to-SQLite rankings and nullable dimensions matched',flush=True)


def stopped_collector(probe):
    with sandbox(probe) as (_,path,_,query):
        db = fixture(path,5)
        db.close()
        assert not path.with_name('stats.db-wal').exists()
        before = hashlib.sha256(path.read_bytes()).digest()
        # A platform may recreate its empty SQLite WAL files on first access.
        first = query(dict(hours=24,expanded='{}'),False)
        assert first.get('total',{}).get('upload',0)>0, first.get('error')
        query(dict(hours=24,expanded='{}'))
        assert hashlib.sha256(path.read_bytes()).digest() == before
        with sqlite3.connect(path) as writer:
            writer.execute('UPDATE hourly_data SET upload=upload+1 WHERE bucket=?',(HOUR,))
            query(dict(hours=24,expanded='{}'))
            writer.commit()
            query(dict(hours=24,expanded='{}'))
        writer.close()
    print('Paused and active WAL snapshots matched',flush=True)


def wan_ranges(probe):
    with sandbox(probe) as (_,path,_,query):
        db = fixture(path,5)
        db.execute('DELETE FROM wan_hourly')
        db.execute('DELETE FROM wan_archive')
        # Complete pages, partial pages, ties across devices, normalized
        # VPN collisions and a separate archived ranking item.
        for age in range(176):
            for link in ('backup','uplink'):
                for category,evidence in (('router','socket:test'),('tunnel','observed_vpn_protocol'),
                        ('forwarded','direct'),('unattributed','missing_metadata')):
                    for n in range(64 + age%3):
                        proto = ('WireGuard',' Tailscale ','UDP')[n%3]
                        db.execute('INSERT INTO wan_hourly VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                                  (HOUR-age*3600,link,category,evidence,f'm{n//4}',f'192.0.2.{100+n%4}',
                                   proto,500 if n%5 else 499,250,2,HOUR))
        for n in range(70):
            for group in ('router','forwarded'):
                db.execute('INSERT INTO wan_archive VALUES(?,?,?,?,?,?,?,?,?,?)',
                           ('uplink',group,'old',f'm{n}','OpenVPN',999,888,1,HOUR-500*3600,HOUR-400*3600))
        db.commit()
        for hours in (0,1,24,168,720):
            result = query({'hours':hours,'expanded':'{"wan":true}'})
            assert all(len(w['details']) == 10 and len(w['hours']) <= 168 for w in result['wan_interfaces'])
        db.close()
    print('WAN merge pagination, archived totals and VPN attribution matched',flush=True)


if __name__=='__main__':
    exe = Path(sys.argv[1]).resolve(strict=True)
    labels(exe)
    reports(exe)
    high_cardinality(exe)
    stopped_collector(exe)
    wan_ranges(exe)
