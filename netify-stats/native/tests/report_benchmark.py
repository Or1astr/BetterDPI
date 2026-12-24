"""Measure native and legacy dashboards on a generated 7-day SQLite database."""
import hashlib
import json
from pathlib import Path
import random
import resource
import sqlite3
import sys
import time
from unittest.mock import patch

from report_diff import HOUR, equal, netify_report, original_schema, rpc, sandbox, storage


def populate(path, rows, wan):
    with sqlite3.connect(path) as db:
        original_schema(db)
        storage.compact_schema(db)
        db.execute('pragma journal_mode=WAL')
        db.execute('pragma synchronous=OFF')
        for n in range(42):
            db.execute('INSERT INTO traffic_devices VALUES (?,?,?)',(n+1, 'fixture%02d'%n, '192.0.2.%d'%(n+2)))
        for n,name in enumerate(('Unknown','netify.apple-icloud','netify.tencent','netify.cloudflare')):
            db.execute('INSERT INTO traffic_apps VALUES (?,?)',(n+1,name))
        for n,name in enumerate(('UDP','TCP','TLS','QUIC','Unknown',storage.stored_protocol('UDP','tun0'))):
            db.execute('INSERT INTO traffic_protocols VALUES (?,?)',(n+1,name))
        for n in range(50000):
            host = (['n%d.chatgpt.com'%n,'n%d.icloud.com'%n,'n%d.wechat.com'%n,
                     'n%d.bcebos.com'%n][n%4] if n%10==1 or n%10==2 else '198.18.%d.%d'%divmod(n,256))
            db.execute('INSERT INTO traffic_hosts VALUES(?,?,?)',
                       (n+1,host,hashlib.blake2b(host.encode(),digest_size=8).digest()))
        randomizer = random.Random(8711)
        def lan_rows():
            for n in range(rows):
                bucket = HOUR - 3600 * (167 - n*168//rows)
                yield (bucket,1+n%42,1 if n%13 else randomizer.randint(2,4),1+n%6,
                       1+((n*191)%50000),n%1300+20,n%1700+10,1)
        db.executemany('INSERT INTO hourly_data VALUES(?,?,?,?,?,?,?,?)',lan_rows())
        def wan_rows():
            for n in range(wan):
                bucket = HOUR - 3600 * (167 - n*168//wan)
                yield (bucket,'uplink','forwarded','direct','fixture%02d'%(n%42),
                       '198.19.%d.%d'%divmod(n%36000,256), 'UDP' if n%2 else 'TLS',
                       n%1300+20, n%1700+10,1,bucket)
        db.executemany('INSERT INTO wan_hourly VALUES(?,?,?,?,?,?,?,?,?,?,?)',wan_rows())
        db.commit()
        assert db.execute('pragma quick_check').fetchone()[0] == 'ok'
    db.close()


def bench(probe, rows=434000, wan=805000):
    original_cache = netify_report.HistoryCache.open
    def legacy_cache(*args):
        cache = original_cache(*args)
        if cache:
            cache.path = cache.path.with_name('legacy-week.cache')
        return cache
    with sandbox(probe) as (root,path,_,query), patch.object(netify_report.HistoryCache,'open',legacy_cache):
        populate(path,rows,wan)
        writer = sqlite3.connect(path)
        writer.execute('SELECT 1 FROM sqlite_master LIMIT 1').fetchone()
        print('rows',rows,wan,'database',round(path.stat().st_size/2**20,1),'MiB',flush=True)
        for mode,params in (
            ('week',dict(hours=168,expanded='{}')),
            ('week-hit',dict(hours=168,expanded='{}')),
            ('24h',dict(hours=24,expanded='{}')),
            ('search',dict(hours=168,expanded='{}',search='chatgpt')),
            ('drill',dict(hours=168,expanded='{"apps":["protocol:udp"]}')),
            ('WAN',dict(hours=168,expanded='{"wan":true}'))):
            t0 = time.perf_counter()
            result = query(params,False)
            assert 'error' not in result, result
            t1 = time.perf_counter()
            if mode in ('week','week-hit','WAN'):
                assert result['history_cache_hit'] == (mode != 'week')
            with patch.object(rpc.time,'time',return_value=result['generated_at']):
                expected = rpc.query_summary(params)
            t2 = time.perf_counter()
            equal(result,expected)
            print(mode,'native ms',round((t1-t0)*1000,1),'legacy ms',round((t2-t1)*1000,1),
                  'same report',len(json.dumps(result,ensure_ascii=False)),flush=True)
        writer.close()
    unit = 1024**2 if sys.platform=='darwin' else 1024
    print('Native high-water RSS MiB',round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss/unit,1))


if __name__=='__main__':
    bench(Path(sys.argv[1]).resolve(strict=True),*map(int,sys.argv[2:]))
