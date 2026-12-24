"""The report accelerator must never change evidence, totals or filters."""
from pathlib import Path
import json
import sqlite3
import zlib
import tempfile
import unittest
from unittest.mock import patch

import netify_report as rollup
from netify_classify import Classifier
from netify_query import aggregate
from netify_storage import compact_schema, stored_protocol
from test_storage import original_schema

H = rollup.HOUR
END = 500000 * H
RULES = Path(__file__).parent / 'rules/community-rules.json'


class HistoryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dbpath = Path(folder.name) / 'stats.db'
        self.db = sqlite3.connect(self.dbpath)
        self.addCleanup(self.db.close)
        original_schema(self.db)
        compact_schema(self.db)
        for i in (168,167,82,3,2,1,0):
            self.put(i, 'chatgpt.com', i+11)
            self.put(i, 'api.icloud.com', i+2, 'netify.apple-icloud' if i > 2 else 'Unknown')
            self.put(i, '192.0.2.1', 1, protocol='UDP')
            self.put(i, 'cdn.example', 16, protocol=stored_protocol('WireGuard','tun0'))
        self.db.commit()

    def put(self, age, host, up, app='Unknown', protocol='TLS'):
        self.db.execute('INSERT INTO hourly VALUES (?,?,?,?,?,?,?,?,?)',
                        (END-age*H,'device','192.0.2.10',app,protocol,host,up,up+2,1))

    def query(self, cached=True, end=END, digest=None, **options):
        c = Classifier(RULES)
        cache = rollup.HistoryCache.open(self.db, self.dbpath, end, digest or c.rules_digest, 'test') if cached else None
        params = dict(start=end-rollup.HISTORY, device='', now=end+100, classifier=c,
                      names={}, latest_ips={}, app_page=1, device_page=1, sort_key='total',
                      direction='desc', expanded=[], end=end, history=cache)
        params.update(options)
        return aggregate(self.db, **params), cache

    def check_report(self, hit, **options):
        result, cache = self.query(**options)
        self.assertEqual(result, self.query(cached=False,**options)[0])
        self.assertEqual(bool(cache and cache.hit),hit)
        return cache

    def test_live_increments_and_rollover(self):
        cache = self.check_report(False)
        self.assertLessEqual(cache.path.stat().st_size,rollup.MAX_FILE)
        self.assertEqual(cache.path.stat().st_mode & 0o777,0o600)
        self.put(0,'api.openai.com',9000)
        self.put(2,'chatgpt.com',5)
        self.db.commit()
        self.check_report(True, direction='asc',names={'device':'updated'})
        self.put(-1,'example.org',300)
        self.check_report(False,end=END+H)
        self.check_report(True,end=END+H)

    def test_edits_prunes_and_rollback_invalidate_exact_history(self):
        self.check_report(False)
        self.put(167,'chatgpt.com',12)
        self.db.rollback()
        self.check_report(True)
        for sql in ('UPDATE hourly_data SET upload=upload+10 WHERE bucket=?',
                    'DELETE FROM hourly_data WHERE bucket=?'):
            self.db.execute(sql,(END-167*H,))
            self.db.commit()
            self.check_report(False)
        self.put(3,'edge.example',100)
        self.check_report(False)
        self.db.execute("UPDATE traffic_hosts SET value='changed.example' WHERE value='edge.example'")
        self.check_report(False)
        self.db.execute('DELETE FROM hourly_data WHERE bucket=?',(END-168*H,))
        self.check_report(True)

    def test_filtering_expansion_and_rule_changes_cannot_use_wrong_totals(self):
        self.check_report(False)
        for params in ({'search':'icloud'}, {'application':'community:openai'},
                       {'identification':'protocol'}, {'device':'device'},
                       {'expanded':['community:icloud']}, {'start':END-23*H}):
            self.check_report(False,**params)
        self.check_report(True)
        self.check_report(False,digest='new-rules')
        self.check_report(False)

    def test_cache_io_errors_are_non_fatal(self):
        cache = self.check_report(False)
        cache.path.write_bytes(b'broken')
        with patch.object(rollup,'write_snapshot',side_effect=OSError('no space')):
            self.check_report(False)
        self.check_report(False)
        self.check_report(True)
        cache.path.write_bytes(b'x'*(rollup.MAX_FILE+1))
        self.check_report(False)
        cache.path.unlink()
        with patch.object(rollup,'MAX_JSON',16):
            self.check_report(False)
            self.assertFalse(cache.path.exists())

    def test_cold_and_live_partition_preserves_tunnel_counts_and_all_seconds(self):
        # A NAT leg can carry the hourly connection count and zero selected
        # bytes. Its traffic in a later hour must not erase the old count.
        proto = stored_protocol('WireGuard', 'tun0')
        self.db.execute('INSERT INTO hourly VALUES (?,?,?,?,?,?,?,?,?)',
                        (END-3*H,'device','192.0.2.10','Unknown',proto,'edge.example',0,0,1))
        self.put(1,'edge.example',400,protocol=proto)
        self.db.execute('INSERT INTO hourly VALUES (?,?,?,?,?,?,?,?,?)',
                        (END-2*H-1,'device','192.0.2.10','Unknown','TCP','edge.example',33,12,1))
        self.db.commit()
        self.check_report(False)
        self.check_report(True)
        result, _ = self.query()
        vpn = next(row for row in result['applications'] if row['id']=='protocol:vpn')
        self.assertEqual(vpn['tunnel_paths']['tun0']['flows'],8)
        self.assertEqual(vpn['tunnel_paths'],result['tunnel_paths'])

    def test_valid_compressed_but_inconsistent_cache_recomputes_from_database(self):
        cache = self.check_report(False)
        saved = zlib.decompress(cache.path.read_bytes())
        for part in ('app','device','total','hour','route','malformed','evidence'):
            with self.subTest(part=part):
                payload = json.loads(saved)
                apps, devices, total, hours, routes = payload[1]
                if part == 'app':
                    next(iter(apps.values()))['upload'] += 1
                elif part == 'device':
                    devices['device']['flows'] += 1
                elif part == 'total':
                    total['download'] += 1
                elif part == 'hour':
                    next(iter(hours.values()))[0] += 1
                elif part == 'route':
                    routes['tunnel_paths']['tun0']['upload'] -= 1
                elif part == 'malformed':
                    devices['device']['tunnel_paths'] = None
                elif part == 'evidence':
                    payload[2][1]['community:icloud'][0][1] = None
                cache.path.write_bytes(zlib.compress(json.dumps(payload).encode()))
                self.check_report(False)
                self.check_report(True)

    def test_rollback_and_clock_changes_cannot_reuse_a_different_snapshot(self):
        before, _ = self.query()
        self.put(30,'other.example',1299)
        self.check_report(False)
        self.db.rollback()
        self.check_report(False)
        self.assertEqual(self.query()[0],before)
        self.check_report(False,end=END-H)
        self.check_report(False,end=END+H)

    def test_warm_refresh_reads_only_three_hot_hours(self):
        self.check_report(False)
        statements = []
        self.db.set_trace_callback(statements.append)
        outcome, cache = self.query()
        self.assertTrue(cache.hit)
        scans = [s for s in statements if 'FROM hourly_data WHERE' in s]
        self.assertEqual(len(scans),2)
        self.assertTrue(all('bucket >= '+str(END-2*H) in s for s in scans))
        self.assertGreater(outcome['total']['upload'],0)
