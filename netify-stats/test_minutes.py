"""Minute charts reuse accounted deltas and preserve gaps and corrections."""
from contextlib import contextmanager
import os
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import netify_collector as collector
import netify_minute as minute
from netify_proxy import RedirectMap
from netify_storage import HourlyWriter, compact_schema

BASE = 1800000000
MAC = '02:11:22:33:44:55'


@contextmanager
def database():
    db = sqlite3.connect(':memory:')
    db.execute('''CREATE TABLE hourly (bucket INTEGER,mac TEXT,ip TEXT,application TEXT,
        protocol TEXT,host TEXT,upload INTEGER,download INTEGER,flows INTEGER,
        PRIMARY KEY(bucket,mac,ip,application,protocol,host))''')
    compact_schema(db)
    try:
        yield db, HourlyWriter(db), minute.MinuteSeries(db)
    finally:
        db.close()


def write(writer, timestamp=BASE, mac=MAC, ip='192.168.1.2', upload=100, download=200):
    return writer.write((timestamp // 3600 * 3600, mac, ip, 'App', 'UDP', 'example.com', upload, download, 1))


class MinuteTests(unittest.TestCase):
    def test_repeated_device_timeout_cannot_exhaust_global_issue_limit(self):
        with database() as (db, writer, series), patch.object(minute,'MAX_ISSUES',2):
            for t in range(0,61,3):
                series.heartbeat(BASE+t,True)
            for i in range(5):
                series.track_device(BASE,MAC,'192.0.2.1',0,failed=True)
                series.flush(BASE+60)
            series.track_device(BASE,'second','192.0.2.2',1)
            series.flush(BASE+60)
            series.track_device(BASE,'second','192.0.2.2',-1)
            series.flush(BASE+60)
            self.assertEqual(series.scoped_rows,1)
            self.assertEqual(series.counters['issue_limit'],0)
            self.assertEqual(minute.query_series(db, BASE,BASE+60,'unrelated')['timeline'][0]['coverage'],'complete')
            series.track_device(BASE,'third','192.0.2.3',1)
            series.flush(BASE+60)
            series.track_device(BASE,'third','192.0.2.3',-1,failed=True)
            series.flush(BASE+60)
            self.assertEqual(series.scoped_rows,2)
            self.assertEqual(series.counters['issue_limit'],0)
            series.track_device(BASE,'fourth','192.0.2.4',0,failed=True)
            series.flush(BASE+60)
            self.assertEqual(series.counters['issue_limit'],1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM minute_issues').fetchone(),(2,))

    def test_same_minute_flush_avoids_recounts_until_row_limit_is_at_risk(self):
        with database() as (db, writer, series), patch.object(minute, 'MAX_ROWS', 3):
            devices = [write(writer, ip='192.0.2.' + str(i)) for i in range(1, 5)]
            trace = []
            db.set_trace_callback(trace.append)
            for index in range(3):
                series.add(BASE, devices[0], 1, 2)
                series.flush(BASE + index * 3)
            self.assertEqual(trace.count('SELECT COUNT(*) FROM device_minutes'), 1)
            for device in devices[1:]:
                series.add(BASE, device, 1, 2)
            series.flush(BASE + 9)
            db.set_trace_callback(None)
            self.assertEqual(trace.count('SELECT COUNT(*) FROM device_minutes'), 2)
            self.assertEqual(series.counters['pruned_rows'], 4)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM device_minutes').fetchone(), (0,))
            self.assertEqual(db.execute('SELECT fault FROM minute_coverage').fetchone(), (1,))

    def test_missing_device_cannot_be_reported_as_a_complete_zero(self):
        with database() as (db, _writer, series):
            series.heartbeat(BASE, True)
            series.heartbeat(BASE + 3, True)
            series.add(BASE, 1, 50, 20)
            series.flush(BASE + 3)
            point = minute.query_series(db, BASE, BASE + 3)['timeline'][0]
            self.assertEqual((point['coverage'], point['upload'], series.counters['missing_device_rows']),
                             ('missing', None, 1))

    def test_legacy_history_is_not_split_into_invented_minutes(self):
        db = sqlite3.connect(':memory:')
        try:
            result = minute.query_series(db, BASE - 3600, BASE)
            self.assertFalse(result['available'])
            self.assertEqual(result['timeline'], [])
        finally:
            db.close()
        with database() as (db, writer, series):
            write(writer)
            result = minute.query_series(db, BASE - 120, BASE + 1)
            self.assertTrue(result['available'])
            self.assertTrue(all(row['coverage'] == 'missing' and row['upload'] is None for row in result['timeline']))

    def test_exact_minute_assignment_and_zero_vs_missing(self):
        with database() as (db, writer, series):
            series.heartbeat(BASE, True)
            for second in range(3, 64, 3):
                series.heartbeat(BASE + second, True)
            device = write(writer)
            series.add(BASE + 1, device, 100, 200)
            series.add(BASE + 61, device, 300, 400)
            series.flush(BASE + 63)
            rows = minute.query_series(db, BASE - 60, BASE + 63)['timeline']
            self.assertEqual([row['coverage'] for row in rows], ['missing', 'complete', 'complete'])
            self.assertEqual([(row['upload'], row['download']) for row in rows], [(None, None), (100, 200), (300, 400)])
            rows = minute.query_series(db, BASE, BASE + 63, device='02:00:00:00:00:01')['timeline']
            self.assertTrue(all(row['covered'] and row['upload'] == 0 for row in rows))

    def test_device_attribution_is_separate_from_capture_and_other_devices(self):
        with database() as (db, writer, series):
            device = write(writer)
            db.execute('INSERT INTO device_minutes VALUES (?,?,120,240)',(BASE,device))
            db.execute('INSERT INTO minute_coverage VALUES (?,?,4)',(BASE,(1<<60)-1))
            db.executemany('INSERT INTO minute_issues VALUES (?,?,?,?)',[
                (BASE,'device-b','192.0.2.3',1),(BASE,'device-b','192.0.2.4',1),
                (BASE,'device-c','192.0.2.5',2)])
            def point(mac=''):
                return minute.query_series(db,BASE,BASE+60,mac)['timeline'][0]
            self.assertEqual(point()['coverage'],'attribution')
            self.assertEqual(point()['affected_devices'],1)
            self.assertEqual(point()['issues'],['device','waiting','unattributed'])
            self.assertEqual(point()['observed_seconds'],60)
            self.assertEqual(point(MAC)['issues'],['unattributed'])
            self.assertEqual(point('device-b')['coverage'],'missing')
            db.execute('UPDATE minute_coverage SET mask=mask-1')
            self.assertEqual(point()['coverage'],'partial')
            self.assertEqual(point()['issues'][0],'capture')
            self.assertEqual(point()['upload'],120)

    def test_current_flush_delay_cannot_conceal_an_internal_gap(self):
        with database() as (db, writer, series):
            device = write(writer)
            db.execute('INSERT INTO device_minutes VALUES (?,?,100,200)', (BASE,device))
            db.execute('INSERT INTO minute_coverage VALUES (?,?,0)',(BASE,(1<<20)-1))
            self.assertEqual(minute.query_series(db,BASE,BASE+23)['timeline'][0]['coverage'],'live')
            self.assertEqual(minute.query_series(db,BASE,BASE+60)['timeline'][0]['coverage'],'partial')
            db.execute('UPDATE minute_coverage SET mask=mask-2')
            self.assertEqual(minute.query_series(db,BASE,BASE+22)['timeline'][0]['coverage'],'partial')

    def test_disconnect_stall_and_restart_do_not_fill_gaps(self):
        with database() as (db, writer, series):
            series.heartbeat(BASE, True)
            series.heartbeat(BASE + 3, True)
            series.heartbeat(BASE + 6, False)
            series.heartbeat(BASE + 60, True)
            series.heartbeat(BASE + 63, True)
            series.heartbeat(BASE + 120, True)  # A long blocked event loop.
            series.flush(BASE + 120)
            rows = minute.query_series(db, BASE, BASE + 120)['timeline']
            self.assertEqual([row['coverage'] for row in rows], ['partial', 'partial', 'missing'])
            db.commit()
            restarted = minute.MinuteSeries(db)
            restarted.heartbeat(BASE + 180, True)
            restarted.flush(BASE + 180)
            row = minute.query_series(db, BASE + 120, BASE + 180)['timeline'][0]
            self.assertEqual(row['coverage'], 'missing')

    def test_device_mac_filter_combines_ip_changes_but_ip_filter_stays_specific(self):
        with database() as (db, writer, series):
            one = write(writer, ip='192.168.1.2')
            two = write(writer, ip='2001:db8::2')
            other = write(writer, mac='02:00:00:00:00:02')
            for device, value in ((one, 10), (two, 20), (other, 90)):
                series.add(BASE, device, value, value * 2)
            series.flush(BASE + 1)
            self.assertEqual(minute.query_series(db, BASE, BASE + 1, MAC)['timeline'][0]['upload'], 30)
            self.assertEqual(minute.query_series(db, BASE, BASE + 1, '192.168.1.2')['timeline'][0]['upload'], 100)

    def test_pending_projection_is_not_replayed_after_transaction_rollback(self):
        with database() as (db, writer, series):
            one = write(writer)
            series.add(BASE, one, 100, 200)
            db.rollback()
            writer.clear_cache()
            # A subsequent write can reuse the rolled-back dictionary ID.
            two = write(writer, mac='02:00:00:00:00:02')
            self.assertEqual(one, two)
            series.add(BASE, two, 300, 400)
            series.flush(BASE + 1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM device_minutes').fetchone()[0], 0)
            self.assertEqual(series.counters['discarded_batches'], 1)
            self.assertEqual(db.execute('SELECT SUM(upload),SUM(download) FROM hourly').fetchone(), (100, 200))
            series.add(BASE + 2, two, 5, 6)
            series.flush(BASE + 3)
            self.assertEqual(db.execute('SELECT upload,download FROM device_minutes').fetchone(), (5, 6))

    def test_retention_and_maximum_rows_are_bounded(self):
        with database() as (db, writer, series):
            device = write(writer)
            for number in range(125):
                series.add(BASE + number * 60, device, 1, 2)
            series.flush(BASE + 124 * 60)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM device_minutes').fetchone()[0], 120)
            self.assertEqual(db.execute('SELECT MIN(bucket) FROM device_minutes').fetchone()[0], BASE + 5 * 60)
            with patch.object(minute, 'MAX_ROWS', 3):
                series.flush(BASE + 124 * 60)
            self.assertLessEqual(db.execute('SELECT COUNT(*) FROM device_minutes').fetchone()[0], 3)
            self.assertEqual(series.counters['pruned_rows'], 117)

    def test_deleted_data_is_missing_even_with_complete_capture_heartbeat(self):
        with database() as (db, writer, series):
            device = write(writer)
            series.heartbeat(BASE, True)
            for second in range(3, 61, 3):
                series.heartbeat(BASE + second, True)
            series.add(BASE, device, 100, 200)
            series.flush(BASE + 60)
            series.prune_hours({BASE // 3600 * 3600})
            row = minute.query_series(db, BASE, BASE + 59)['timeline'][0]
            self.assertEqual((row['coverage'], row['upload'], row['download']), ('missing', None, None))

    def test_buffer_overflow_marks_coverage_incomplete_and_fk_cascade_is_safe(self):
        with database() as (db, writer, series):
            one = write(writer)
            two = write(writer, mac='02:00:00:00:00:02')
            with patch.object(minute, 'MAX_PENDING', 1):
                self.assertTrue(series.add(BASE, one, 100, 200))
                self.assertFalse(series.add(BASE, two, 300, 400))
            series.flush(BASE + 1)
            self.assertEqual(series.counters['buffer_drops'], 1)
            self.assertEqual(minute.query_series(db, BASE, BASE + 1)['timeline'][0]['coverage'], 'partial')
            db.execute('DELETE FROM hourly_data WHERE device_id=?', (one,))
            db.execute('DELETE FROM traffic_devices WHERE id=?', (one,))
            self.assertEqual(db.execute('SELECT COUNT(*) FROM device_minutes').fetchone()[0], 0)

    def test_late_correction_before_and_after_flush_does_not_go_negative(self):
        with database() as (db, writer, series):
            device = write(writer)
            series.add(BASE + 1, device, 100, 200)
            series.correct(BASE, device, 100)
            series.flush(BASE + 3)
            self.assertEqual(db.execute('SELECT upload,download FROM device_minutes').fetchone(), (0, 200))
            series.add(BASE + 10, device, 300, 0)
            series.flush(BASE + 11)
            series.correct(BASE, device, 300)
            series.flush(BASE + 12)
            self.assertEqual(db.execute('SELECT upload,download FROM device_minutes').fetchone(), (0, 200))
            series.correct(BASE, device, 300)
            series.flush(BASE + 13)
            self.assertEqual(db.execute('SELECT upload,download FROM device_minutes').fetchone(), (0, 200))
            self.assertEqual(series.counters['correction_gaps'], 1)

    def test_full_buffer_cannot_drop_a_known_duplicate_upload_correction(self):
        with database() as (db, writer, series):
            one = write(writer)
            two = write(writer, mac='02:00:00:00:00:02')
            series.add(BASE, one, 100, 0)
            series.flush(BASE + 1)
            db.commit()
            with patch.object(minute, 'MAX_PENDING', 1):
                series.add(BASE + 60, two, 1, 0)
                self.assertTrue(series.correct(BASE, one, 100))
                series.flush(BASE + 61)
                series.add(BASE + 60, one, 100, 0)
                series.flush(BASE + 62)
            self.assertEqual(db.execute('SELECT SUM(upload) FROM device_minutes WHERE device_id=?', (one,)).fetchone()[0], 100)

    def test_clock_rollback_discards_future_projection_but_not_hourly_history(self):
        with database() as (db, writer, series):
            device = write(writer, timestamp=BASE + 3600)
            series.add(BASE + 3600, device, 100, 200)
            series.heartbeat(BASE + 3600, True)
            series.heartbeat(BASE + 3603, True)
            series.flush(BASE + 3603)
            series.add(BASE + 6, device, 1, 2)
            series.heartbeat(BASE + 6, True)
            series.flush(BASE + 6)
            self.assertEqual(db.execute('SELECT MAX(bucket) FROM device_minutes').fetchone()[0], BASE)
            self.assertEqual(db.execute('SELECT MAX(bucket) FROM minute_coverage').fetchone()[0], BASE)
            self.assertEqual(db.execute('SELECT SUM(upload) FROM hourly').fetchone()[0], 100)


class CollectorMinuteTests(unittest.TestCase):
    def test_reused_digest_does_not_share_a_late_proxy_correction(self):
        with self.collector() as c:
            c.update_metadata(self.metadata(first_seen_at=BASE*1000))
            c.add_stats(dict(self.event(),type='flow_purge'),BASE+1)
            c.update_metadata(self.metadata(first_seen_at=(BASE+2)*1000))
            c.add_stats(self.event(upload=77,download=91),BASE+3)
            c.reconcile_original('br-lan', (6,'10.1.1.2',12345,'203.0.113.4',443))
            self.assertEqual((c.upload,c.download),(100,291))
            self.assertEqual(c.db.execute('SELECT SUM(upload),SUM(flows) FROM hourly').fetchone(),(100,2))
            c.minutes.flush(BASE+4)
            self.assertEqual(c.db.execute('SELECT SUM(upload) FROM device_minutes').fetchone()[0],100)

    def test_late_redirect_on_old_tuple_cannot_attach_to_a_different_successor(self):
        with self.collector() as c:
            c.update_metadata(self.metadata(first_seen_at=BASE*1000))
            c.add_stats(dict(self.event(),type='flow_purge'),BASE+1)
            c.update_metadata(self.metadata(first_seen_at=(BASE+2)*1000,other_port=2443))
            c.reconcile_original('br-lan', (6,'10.1.1.2',12345,'203.0.113.4',443))
            c.add_stats(self.event(upload=77,download=91),BASE+3)
            self.assertEqual((c.upload,c.download),(77,291))
            self.assertIsNone(c.flows[('br-lan','one')]['redirect'])
            self.assertEqual(c.db.execute('SELECT SUM(upload),SUM(flows) FROM hourly').fetchone(),(77,2))

    def test_late_service_label_survives_later_proxy_reconciliation(self):
        with self.collector() as c:
            c.update_metadata(self.metadata(first_seen_at=BASE*1000))
            c.add_stats(self.event(), BASE+5)
            c.minutes.flush(BASE+6)
            c.db.commit()
            c.update_metadata(self.metadata(first_seen_at=BASE*1000, detected_application_name='netify.apple-icloud'))
            self.assertEqual(c.db.execute('SELECT application,upload,download,flows FROM hourly').fetchall(),
                             [('netify.apple-icloud',100,200,1)])
            c.reconcile_original('br-lan', (6,'10.1.1.2',12345,'203.0.113.4',443))
            c.minutes.flush(BASE+7)
            self.assertEqual(c.db.execute('SELECT upload,download,flows FROM hourly').fetchall(),[(0,200,1)])
            self.assertEqual(c.db.execute('SELECT upload,download FROM device_minutes').fetchall(),[(0,200)])
            self.assertEqual((c.minute_correction_count,c.upload,c.download),(0,0,200))

    def test_label_move_respects_expiry_capacity_and_weak_evidence(self):
        with self.collector() as c, patch.object(collector,'LABEL_LIMIT',2):
            for digest in ('old','one','two'):
                c.update_metadata(self.metadata(digest,first_seen_at=BASE*1000,ip_protocol=17))
                c.add_stats(self.event(digest),BASE+2)
            self.assertEqual(len(c.unlabelled),2)
            for digest,fields in [('old',{'host_server_name':'old.example'}),
                                  ('one',{'dns_host_name':'dns.example'}),
                                  ('two',{'detected_application_name':'netify.cloudflare'})]:
                c.update_metadata(self.metadata(digest,ip_protocol=17,first_seen_at=BASE*1000, **fields))
            with patch.object(collector.time,'monotonic',return_value=time.monotonic()+61):
                c.update_metadata(self.metadata('one',ip_protocol=17,first_seen_at=BASE*1000,host_server_name='one.example'))
            c.update_metadata(self.metadata('two',ip_protocol=17,first_seen_at=(BASE+8)*1000,host_server_name='new.example'))
            self.assertEqual(c.db.execute('SELECT host,upload,download,flows FROM hourly').fetchall(),
                             [('203.0.113.4',300,600,3)])

    def test_label_move_never_resurrects_a_pruned_row(self):
        with self.collector() as c:
            c.update_metadata(self.metadata(first_seen_at=BASE*1000,ip_protocol=17))
            c.add_stats(self.event(),BASE+8)
            c.db.execute('DELETE FROM hourly_data')
            c.update_metadata(self.metadata(first_seen_at=BASE*1000,ip_protocol=17,host_server_name='example.com'))
            self.assertFalse(c.db.execute('SELECT 1 FROM hourly_data').fetchone())

    def test_failed_optional_move_keeps_accepted_bytes_and_collection_live(self):
        with self.collector() as c:
            c.update_metadata(self.metadata(first_seen_at=BASE*1000,ip_protocol=17))
            c.add_stats(self.event(), BASE+2)
            with patch.object(c.writer,'write',side_effect=sqlite3.OperationalError('simulated write failure')):
                c.update_metadata(self.metadata(first_seen_at=BASE*1000,ip_protocol=17,host_server_name='service.example'))
            c.add_stats(self.event(),BASE+4)
            self.assertEqual(c.db.execute('SELECT SUM(upload),SUM(download),SUM(flows) FROM hourly').fetchone(),(200,400,1))
            self.assertEqual(c.lan_stats['label_write_errors'],1)

    def test_delayed_reports_in_one_old_minute_count_one_connection(self):
        with self.collector() as c:
            c.update_metadata(self.metadata(first_seen_at=BASE*1000))
            for i in (1,2):
                event=self.event()
                event['flow'].update(last_seen_at=(BASE+i)*1000,total_bytes=300*i)
                c.add_stats(event,BASE+3800+i)
            self.assertEqual(c.db.execute('SELECT bucket,upload,flows FROM hourly').fetchall(), [(BASE,200,1)])

    def test_rollback_cannot_move_another_connections_counters(self):
        with self.collector() as c:
            c.update_metadata(self.metadata('other',first_seen_at=BASE*1000,ip_protocol=17))
            c.add_stats(self.event('other'),BASE+4)
            c.minutes.flush(BASE+5)
            c.db.commit()
            c.update_metadata(self.metadata(first_seen_at=BASE*1000,ip_protocol=17))
            c.add_stats(self.event(),BASE+6)
            c.db.rollback()
            c.update_metadata(self.metadata(first_seen_at=BASE*1000,ip_protocol=17,host_server_name='bad.example'))
            self.assertEqual(c.db.execute('SELECT host,upload,download FROM hourly').fetchall(),[('203.0.113.4',100,200)])

    def test_generic_platform_update_does_not_erase_native_service(self):
        with self.collector() as c:
            c.update_metadata(self.metadata(first_seen_at=BASE*1000,detected_application_name='netify.apple-icloud'))
            c.update_metadata(self.metadata(first_seen_at=BASE*1000,detected_application_name='netify.akamai'))
            c.add_stats(self.event(),BASE+1)
            self.assertEqual(c.db.execute('SELECT application FROM hourly').fetchone(), ('netify.apple-icloud',))
            c.update_metadata(self.metadata(first_seen_at=(BASE+2)*1000,detected_application_name='netify.akamai'))
            c.add_stats(self.event(),BASE+3)
            self.assertEqual(c.db.execute('SELECT COUNT(*) FROM hourly').fetchone(),(2,))

    def test_partial_birth_labels_do_not_split_an_active_flow(self):
        with self.collector() as c:
            c.update_metadata(self.metadata())
            for n in (1,2,3):
                event=self.event()
                if n==2:
                    event['flow']['first_seen_at']=BASE*1000
                c.add_stats(event,BASE+n)
            self.assertEqual(c.db.execute('SELECT upload,flows FROM hourly').fetchall(),[(300,1)])

    def test_server_name_beats_dns_and_invalid_server_can_fall_back(self):
        with self.collector() as c:
            c.update_metadata(self.metadata(host_server_name='chatgpt.com', detected_protocol_name='WireGuard'))
            c.update_metadata(self.metadata(dns_host_name='unrelated.example', detected_protocol_name='TLS'))
            c.add_stats(self.event(),BASE+1)
            self.assertEqual(c.db.execute('SELECT host, protocol FROM hourly').fetchone(),
                             ('chatgpt.com','WireGuard'))
            _, m = c.normalize_metadata(self.metadata(host_server_name='bad.example..',dns_host_name='chatgpt.com'))
            self.assertEqual(m['host'],'chatgpt.com')

    def test_old_zero_purge_does_not_clear_new_flow_or_merge_incarnations(self):
        with self.collector() as c:
            for i in (0,10):
                c.update_metadata(self.metadata(first_seen_at=(BASE+i)*1000))
                c.add_stats(self.event(),BASE+i+1)
            stale = self.event(upload=0,download=0)
            stale['type']='flow_purge'
            stale['flow']['first_seen_at']=BASE*1000
            c.add_stats(stale,BASE+12)
            self.assertIn(('br-lan','one'), c.flows)
            c.add_stats(self.event(),BASE+13)
            self.assertEqual(c.db.execute('SELECT SUM(upload),SUM(flows) FROM hourly').fetchone(), (300,2))

    def test_queued_decimal_counters_preserve_dedup_and_generation(self):
        with self.collector() as c:
            event = self.event()
            event['flow'].update(total_bytes='300', first_seen_at=str(BASE*1000),last_seen_at=str((BASE+1)*1000))
            c.add_stats(event,BASE+1)
            c.update_metadata(self.metadata(first_seen_at=BASE*1000))
            c.add_stats(event,BASE+2)
            self.assertEqual(c.upload,100)
            self.assertEqual(c.lan_stats['duplicates'],1)
            c.add_stats(dict(event,flow=dict(event['flow'],digest='two')),BASE+3)
            c.update_metadata(self.metadata('two',first_seen_at=(BASE+2)*1000))
            self.assertEqual(c.upload,100)
            self.assertEqual(c.lan_stats['identity_mismatch'],1)

    def test_local_route_and_router_origin_or_exact_reverse_owner_are_required(self):
        for evidence in ('incoming', 'outgoing', 'socket', 'wrong-port', 'stale-socket', 'nonlocal', 'collision'):
            with self.subTest(evidence=evidence), self.collector() as c, patch(
                    'netify_accounting.forward_ifindex',return_value=None if evidence=='nonlocal' else 0):
                c.accounting.tunnels = {'tun42': ('tun',42)}
                c.update_metadata(self.metadata(local_mac='aa:aa:aa:aa:aa:aa', other_mac=MAC, ip_protocol=6,
                    local_ip='10.1.1.1', other_ip='10.1.1.2', local_port=43123, other_port=8000, other_type='local'))
                c.add_stats(self.event(),BASE+5)
                self.assertEqual(c.tunnel_wait_count,1)
                router = ('10.1.1.1','10.1.1.2','43123','8000')
                client = ('10.1.1.2','10.1.1.1','8000','43123')
                if evidence in ('socket','wrong-port','stale-socket','collision'):
                    port = 8001 if evidence == 'wrong-port' else 8000
                    c.proxy._apply_sockets(f'tcp 0 0 10.1.1.1:43123 10.1.1.2:{port} ESTABLISHED 42/local')
                    c.proxy.owners_updated = time.monotonic() - (40 if evidence=='stale-socket' else 0)
                    if evidence=='collision':
                        c.proxy.observe_event(6,(router,client))
                        c.proxy.observe_event(6,(('10.11.1.9','10.1.1.2','50000','8000'),client))
                else:
                    c.proxy.observe_event(6, (router,client) if evidence=='incoming' else (client,router))
                c.retry_tunnels(time.monotonic())
                resolved = evidence in ('incoming','outgoing','socket')
                self.assertEqual(c.tunnel_wait_count,int(not resolved))
                self.assertEqual(c.minutes.counters['local_service_events'],int(resolved))
                if resolved:
                    counter = {'incoming':'local_reverse','outgoing':'local_direct','socket':'local_socket'}[evidence]
                    self.assertEqual(c.lan_stats[counter+'_upload'],200)
                    self.assertEqual(c.lan_stats[counter+'_download'],100)
                self.assertEqual((c.upload,c.download),(0,0))

    def test_tunnel_wait_accepts_late_redirect_without_double_counting(self):
        line = ('ipv4 2 tcp 6 100 src=10.1.1.2 dst=203.0.113.4 sport=12345 dport=443 '
                'src=10.1.1.1 dst=10.1.1.2 sport=7892 dport=12345')
        with self.collector() as c, patch('netify_accounting.forward_ifindex',return_value=0):
            c.accounting.tunnels = {'tun42': ('tun',42)}
            c.proxy.ports.clear()
            c.update_metadata(self.metadata('orig'))
            c.add_stats(self.event('orig'),BASE+5)
            c.update_metadata(self.metadata('translated',local_mac='aa:aa:aa:aa:aa:aa', other_mac=MAC,
                local_ip='10.1.1.1', other_ip='10.1.1.2', local_port=7892, other_port=12345, other_type='local'))
            c.add_stats(self.event('translated',upload=200,download=100),BASE+6)
            self.assertEqual(c.tunnel_wait_count,1)
            c.proxy._apply_sockets('tcp 0 0 0.0.0.0:7892 0.0.0.0:* LISTEN 42/mihomo')
            c.proxy.owners_updated=time.monotonic()
            c.proxy.entries=dict(RedirectMap.parse(line,{7892}))
            c.retry_tunnels(time.monotonic())
            self.assertEqual((c.tunnel_wait_count,c.proxy_upload),(0,100))
            self.assertEqual((c.upload,c.download),(100,200))
            self.assertEqual(c.db.execute('SELECT SUM(upload),SUM(download),SUM(flows) FROM hourly').fetchone(),(100,200,1))
            c.minutes.flush(BASE+8)
            self.assertEqual(c.db.execute('SELECT SUM(upload),SUM(download) FROM device_minutes').fetchone(),(100,200))
            self.assertEqual(c.minutes.counters['local_service_events'],0)

    def test_failed_tunnel_replay_keeps_later_items_and_wait_counters_matched(self):
        with self.collector() as c:
            c.accounting.tunnels={'tun42': ('tun',42)}
            c.accounting.tunnel_route = lambda *args: None
            c.update_metadata(self.metadata(other_mac='aa:aa:aa:aa:aa:aa',ip_protocol=17,other_type='local'))
            c.add_stats(self.event(),BASE+5)
            c.add_stats(self.event(upload=72,download=4),BASE+8)
            c.accounting.tunnel_route = lambda *args: 'tun42'
            with patch.object(c.writer,'write',side_effect=sqlite3.OperationalError('write failed')):
                with self.assertRaises(sqlite3.OperationalError):
                    c.retry_tunnels(time.monotonic())
            self.assertEqual(sum(len(v) for v in c.tunnel_wait.values()),1)
            self.assertEqual(sum(c.minutes.scoped_waits.values()),1)
            c.retry_tunnels(time.monotonic())
            self.assertFalse(c.tunnel_wait or c.tunnel_wait_count or c.minutes.scoped_waits)
            self.assertEqual((c.upload,c.download),(72,4))
            self.assertEqual(c.lan_stats['tunnel_recovered_upload'],72)

    def test_late_redirect_on_second_metadata_replays_existing_wait(self):
        line = ('ipv4 2 tcp 6 100 src=10.1.1.2 dst=203.0.113.4 sport=12345 dport=443 '
                'src=10.1.1.1 dst=10.1.1.2 sport=7892 dport=12345')
        with self.collector() as c, patch('netify_accounting.forward_ifindex',return_value=0):
            c.accounting.tunnels = {'tun42': ('tun',42)}
            c.proxy.ports.clear()
            message = self.metadata(other_mac='aa:aa:aa:aa:aa:aa',other_ip='10.1.1.1',
                                    other_port=7892,other_type='local',first_seen_at=BASE*1000)
            c.update_metadata(message)
            c.add_stats(self.event(),BASE+2)
            self.assertEqual(c.tunnel_wait_count,1)
            c.proxy.ports={7892}
            c.proxy.entries=dict(RedirectMap.parse(line,{7892}))
            c.update_metadata(message)
            c.retry_tunnels(time.monotonic())
            self.assertEqual((c.tunnel_wait_count,c.proxy_upload,c.upload,c.download),(0,100,100,0))
            self.assertFalse(c.minutes.scoped_finished)

    def test_tunnel_timeout_only_expires_the_oldest_deltas(self):
        with self.collector() as c, patch.object(collector.time,'monotonic',return_value=100) as mono:
            c.accounting.tunnels={'tun42': ('tun',42)}
            c.accounting.tunnel_route = lambda *args: None
            c.update_metadata(self.metadata(other_mac='aa:aa:aa:aa:aa:aa',ip_protocol=17,other_type='local'))
            c.add_stats(self.event(),BASE+49)
            mono.return_value = 135
            c.add_stats(self.event(upload=321,download=54),BASE+84)
            self.assertEqual(c.tunnel_wait_count,2)
            mono.return_value = 141
            c.accounting.tunnel_route = lambda *args: 'tun42'
            c.retry_tunnels(mono.return_value)
            self.assertEqual(c.tunnel_wait_count,0)
            self.assertEqual((c.upload,c.download),(321,54))
            self.assertEqual(c.lan_stats['tunnel_unresolved_upload'],100)
            self.assertEqual(c.minutes.scoped_finished,{(BASE,MAC,'10.1.1.2')})

    def test_zero_tunnel_purge_does_not_mark_an_extra_minute_as_missing(self):
        with self.collector() as c, patch('netify_accounting.forward_ifindex',return_value=None):
            c.accounting.tunnels = {'tun42': ('tun',42)}
            c.update_metadata(self.metadata(other_mac='aa:aa:aa:aa:aa:aa',ip_protocol=17,other_type='local'))
            c.add_stats(self.event(),BASE+59)
            c.add_stats(dict(self.event(upload=0,download=0),type='flow_purge'),BASE+61)
            c.retry_tunnels(float('inf'))
            self.assertEqual(c.tunnel_wait_count,0)
            self.assertNotIn(('br-lan','one'),c.flows)
            self.assertEqual(c.lan_stats['tunnel_unresolved'],1)
            self.assertEqual(c.minutes.scoped_finished,{(BASE,MAC,'10.1.1.2')})

    def test_local_delivery_evidence_arriving_while_waiting_clears_minute(self):
        with self.collector() as c, patch('netify_accounting.forward_ifindex',return_value=0):
            c.accounting.tunnels = {'tun42': ('tun',42)}
            c.update_metadata(self.metadata(local_mac='aa:aa:aa:aa:aa:aa', other_mac=MAC, ip_protocol=17,
                local_ip='10.1.1.1', other_ip='10.1.1.2', local_port=53, other_port=8000, other_type='local'))
            for n in range(0,61,3):
                c.minutes.heartbeat(BASE+n,True)
            c.add_stats(self.event(),BASE+5)
            self.assertEqual(c.tunnel_wait_count,1)
            c.proxy._apply_sockets('udp 0 0 0.0.0.0:53 0.0.0.0:* 42/dnsmasq')
            c.proxy.owners_updated = time.monotonic()
            c.retry_tunnels(time.monotonic())
            self.assertEqual(c.tunnel_wait_count,0)
            self.assertEqual(c.minutes.counters['local_service_events'],1)
            self.assertEqual((c.upload, c.download), (0,0))
            c.minutes.flush(BASE+60)
            self.assertEqual(minute.query_series(c.db, BASE, BASE+59, MAC)['timeline'][0]['coverage'],'complete')

    def test_late_identity_moves_only_its_own_contribution_once(self):
        with self.collector() as c:
            for digest in ('one','other'):
                c.update_metadata(self.metadata(digest,first_seen_at=BASE*1000,ip_protocol=17))
                c.add_stats(self.event(digest),BASE+3)
            c.commit_collection()
            m = self.metadata(first_seen_at=BASE*1000,ip_protocol=17,host_server_name='chatgpt.com',
                              detected_protocol_name='QUIC')
            c.update_metadata(m)
            c.update_metadata(m)
            c.add_stats(self.event(upload=5,download=11),BASE+4)
            self.assertEqual(c.db.execute('SELECT host,upload,download,flows FROM hourly ORDER BY host').fetchall(),
                             [('203.0.113.4',100,200,1),('chatgpt.com',105,211,1)])
            self.assertEqual((c.upload,c.download,c.events),(205,411,3))
            self.assertEqual(c.lan_stats['label_corrected_upload'],100)
            self.assertEqual(c.db.execute('SELECT SUM(refs) FROM hourly_label_refs').fetchone()[0],2)

    def test_continuous_tcp_upload_survives_four_minutes_and_late_reconciliation(self):
        with self.collector() as instance:
            with patch.object(collector.time, 'monotonic', return_value=100):
                instance.update_metadata(self.metadata('original'))
            for second in range(5, 360, 10):
                with patch.object(collector.time, 'monotonic', return_value=100 + second):
                    instance.add_stats(self.event('original'), received_at=BASE + second)
                    instance.expire_original_candidates()
                    instance.minutes.flush(BASE + second)
                    instance.db.commit()
            self.assertEqual(instance.db.execute('SELECT SUM(upload),SUM(download) FROM hourly').fetchone(), (3600, 7200))
            self.assertEqual(instance.db.execute('SELECT SUM(upload),SUM(download) FROM device_minutes').fetchone(), (3600, 7200))
            self.assertEqual(instance.minutes.counters['correction_capacity'], 0)
            self.assertEqual(instance.minute_correction_count, 6)
            with patch.object(collector.time, 'monotonic', return_value=456):
                instance.reconcile_original('br-lan', (6, '10.1.1.2', 12345, '203.0.113.4', 443))
            instance.minutes.flush(BASE + 356)
            self.assertEqual(instance.minute_correction_count, 0)
            self.assertEqual(instance.db.execute('SELECT SUM(upload),SUM(download) FROM device_minutes').fetchone(), (0, 7200))

    def test_minute_correction_history_rolls_with_retention_and_clock_rollback(self):
        with self.collector() as instance:
            instance.update_metadata(self.metadata())
            for number in range(125):
                instance.add_stats(self.event(), received_at=BASE + number * 60)
                instance.minutes.flush(BASE + number * 60)
                instance.db.commit()
            self.assertEqual(instance.minute_correction_count, 120)
            self.assertEqual(instance.db.execute('SELECT SUM(upload) FROM device_minutes').fetchone()[0], 12000)
            instance.add_stats(self.event(), received_at=BASE + 123 * 60)
            instance.minutes.flush(BASE + 123 * 60)
            self.assertEqual(instance.minute_correction_count, 119)
            self.assertEqual(instance.db.execute('SELECT SUM(upload) FROM device_minutes').fetchone()[0], 12000)
            instance.reconcile_original('br-lan', (6, '10.1.1.2', 12345, '203.0.113.4', 443))
            instance.minutes.flush(BASE + 123 * 60)
            self.assertEqual(instance.db.execute('SELECT SUM(upload) FROM device_minutes').fetchone()[0], 0)
            self.assertEqual(instance.minute_correction_count, 0)

    def test_correction_budget_is_shared_bounded_and_reclaimed_on_expiry(self):
        with self.collector() as instance, patch.object(collector, 'MINUTE_CORRECTION_LIMIT', 2):
            with patch.object(collector.time, 'monotonic', return_value=100):
                instance.update_metadata(self.metadata())
                instance.add_stats(self.event(), received_at=BASE)
                instance.add_stats(self.event(), received_at=BASE + 60)
                instance.add_stats(self.event(), received_at=BASE + 120)
                # Download-only observations must not claim omitted uploads.
                instance.add_stats(self.event(upload=0), received_at=BASE + 120)
            instance.minutes.flush(BASE + 120)
            self.assertEqual(instance.minutes.counters['correction_capacity'], 1)
            self.assertEqual(instance.minute_correction_count, 2)
            self.assertEqual(instance.db.execute('SELECT SUM(upload),SUM(download) FROM device_minutes').fetchone(), (200, 800))
            self.assertEqual(instance.db.execute('SELECT SUM(upload),SUM(download) FROM hourly').fetchone(), (300, 800))
            with patch.object(collector.time, 'monotonic', return_value=161):
                instance.expire_original_candidates()
            self.assertEqual(instance.minute_correction_count, 0)

    @contextmanager
    def collector(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(collector, 'DATA_DIR', directory), \
                patch.object(collector, 'RUNTIME_DIR', directory), \
                patch.object(collector, 'DB_PATH', os.path.join(directory, 'stats.db')):
            instance = collector.Collector()
            instance.local_macs = {'aa:aa:aa:aa:aa:aa'}
            instance.proxy.refresh = lambda: None
            instance.proxy.ports = {7892}
            try:
                yield instance
            finally:
                instance.db.close()

    @staticmethod
    def metadata(digest='one', **fields):
        flow = dict(digest=digest, other_type='remote', local_mac=MAC, local_ip='10.1.1.2',
                    other_ip='203.0.113.4', ip_protocol=6, local_port=12345, other_port=443)
        flow.update(fields)
        return {'type': 'flow', 'interface': 'br-lan', 'internal': True, 'flow': flow}

    @staticmethod
    def event(digest='one', upload=100, download=200):
        return {'type': 'flow_stats', 'interface': 'br-lan', 'internal': True,
                'flow': {'digest': digest, 'local_bytes': upload, 'other_bytes': download}}

    def test_pending_metadata_uses_original_arrival_minute_and_wan_is_excluded(self):
        with self.collector() as instance:
            instance.add_stats(self.event(), received_at=BASE + 59)
            self.assertEqual(instance.minutes.pending, {})
            with patch.object(collector.time, 'time', return_value=BASE + 65):
                instance.update_metadata(self.metadata())
            event = dict(self.event(), interface='wan', internal=False)
            instance.add_stats(event, received_at=BASE + 65)
            instance.minutes.flush(BASE + 66)
            rows = minute.query_series(instance.db, BASE, BASE + 66)['timeline']
            self.assertEqual([(row['upload'], row['download']) for row in rows], [(100, 200), (None, None)])
            self.assertEqual(instance.db.execute('SELECT SUM(upload),SUM(download) FROM hourly').fetchone(), (100, 200))

    def test_counter_cursor_commits_with_bytes_and_never_attaches_old_reports(self):
        with self.collector() as c:
            c.update_metadata(self.metadata(first_seen_at=BASE*1000))
            event = self.event(upload=8192, download=0)
            event['flow'].update(total_bytes=8192, last_seen_at=(BASE+10)*1000)
            c.add_stats(event, BASE+98)
            c.add_stats(event, BASE+99)
            self.assertEqual(c.lan_stats['duplicates_upload'], 8192)
            self.assertEqual(c.lan_stats['time_corrected'], 1)
            self.assertEqual(c.upload, 8192)
            c.minutes.flush(BASE+100)
            self.assertEqual(c.db.execute('SELECT bucket,upload FROM device_minutes').fetchall(), [(BASE,8192)])
            c.db.commit()
            c.add_stats(dict(event, flow=dict(event['flow'], digest='reuse')), BASE+98)
            c.update_metadata(self.metadata('reuse', first_seen_at=(BASE+28)*1000))
            self.assertEqual(c.upload, 8192)
            self.assertEqual(c.lan_stats['identity_mismatch_upload'], 8192)
            c.update_metadata(self.metadata(first_seen_at=(BASE+110)*1000))
            event['flow'].update(total_bytes=8192, last_seen_at=(BASE+160)*1000)
            c.add_stats(event, BASE+190)
            self.assertEqual(c.lan_stats['time_uncertain_bytes'], 8192)
            self.assertEqual(c.upload, 16384)

    def test_lan_rollback_releases_counter_and_overlap_does_not_inflate(self):
        with self.collector() as c:
            c.update_metadata(self.metadata(first_seen_at=BASE*1000))
            event = self.event()
            event['flow'].update(total_bytes=300, last_seen_at=(BASE+9)*1000)
            c.add_stats(event, BASE+10)
            c.db.rollback()
            c.add_stats(event, BASE+11)
            self.assertEqual((c.upload,c.download), (100,200))
            event['flow']['total_bytes'] = 350
            c.add_stats(event, BASE+13)
            self.assertEqual(c.lan_stats['overlapping_events_upload'],100)
            self.assertEqual(c.db.execute('SELECT SUM(upload), SUM(download) FROM hourly').fetchone(),(100,200))

    def test_delayed_snat_restores_full_delta_and_is_scoped(self):
        with self.collector() as c:
            c.accounting.tunnels = {'tun42': ('tun', 42)}
            c.accounting.tunnel_route = lambda iface, addr, peer: 'tun42' if peer == '192.168.88.8' else None
            c.update_metadata(self.metadata(local_mac='aa:aa:aa:aa:aa:aa', other_mac=MAC, ip_protocol=17,
                local_ip='10.1.1.1', other_ip='10.1.1.2', local_port=9001, other_port=8000, other_type='local'))
            for n in range(0,61,3):
                c.minutes.heartbeat(BASE+n,True)
            c.add_stats(self.event(upload=65536,download=0),BASE+5)
            c.minutes.flush(BASE+60)
            def row(dev):
                return minute.query_series(c.db, BASE, BASE+59, dev)['timeline'][0]
            self.assertEqual(row(MAC)['issue'], 'waiting')
            self.assertEqual(row('unrelated')['coverage'], 'complete')
            c.proxy.observe_event(17,(('192.168.88.8','10.1.1.2','9000','8000'),
                                     ('10.1.1.2','10.1.1.1','8000','9001')))
            c.add_stats(self.event(upload=32768,download=0),BASE+40)
            c.minutes.flush(BASE+60)
            self.assertEqual((c.upload,c.download,c.tunnel_wait_count), (0,98304,0))
            self.assertEqual(row(MAC)['coverage'], 'complete')
            self.assertEqual(row(MAC)['download'],98304)
            self.assertEqual(c.lan_stats['tunnel_recovered_download'],98304)

    def test_route_timeout_does_not_blame_other_devices(self):
        with self.collector() as c:
            c.accounting.tunnels = {'tun42': ('tun',42)}
            c.accounting.tunnel_route = lambda *args: None
            c.update_metadata(self.metadata(other_mac='aa:aa:aa:aa:aa:aa',ip_protocol=17,other_type='local'))
            for n in range(0,61,3):
                c.minutes.heartbeat(BASE+n,True)
            c.add_stats(self.event(),BASE+5)
            c.retry_tunnels(float('inf'))
            c.minutes.flush(BASE+60)
            self.assertEqual(c.lan_stats['tunnel_unresolved_upload'],100)
            self.assertEqual(minute.query_series(c.db, BASE, BASE+59, MAC)['timeline'][0]['issue'],'device')
            self.assertEqual(minute.query_series(c.db, BASE, BASE+59,'other')['timeline'][0]['coverage'],'complete')

    def test_router_listener_is_excluded_only_after_local_delivery_check(self):
        with self.collector() as c:
            c.accounting.tunnels = {'tun42': ('tun',42)}
            c.proxy._apply_sockets('udp 0 0 0.0.0.0:53 0.0.0.0:* 42/dnsmasq')
            c.proxy.owners_updated = time.monotonic()
            c.update_metadata(self.metadata(local_mac='aa:aa:aa:aa:aa:aa', other_mac=MAC, ip_protocol=17,
                local_ip='10.1.1.1', other_ip='10.1.1.2', local_port=53, other_port=8000, other_type='local'))
            with patch('netify_accounting.forward_ifindex',return_value=0):
                c.add_stats(self.event(),BASE+5)
            self.assertEqual(c.minutes.counters['local_service_events'],1)
            self.assertEqual(c.tunnel_wait_count,0)
            c.accounting.route_cache.clear()
            with patch('netify_accounting.forward_ifindex',return_value=None):
                c.add_stats(self.event(),BASE+8)
            self.assertEqual(c.tunnel_wait_count,1)

    def test_pending_unknown_traffic_is_not_displayed_as_complete_zero(self):
        with self.collector() as instance:
            instance.minutes.heartbeat(BASE, True)
            for second in range(3, 61, 3):
                instance.minutes.heartbeat(BASE + second, True)
            instance.add_stats(self.event(), received_at=BASE + 10)
            instance.minutes.flush(BASE + 60)
            row = minute.query_series(instance.db, BASE, BASE + 59)['timeline'][0]
            self.assertEqual((row['coverage'], row['upload']), ('missing', None))
            instance.discard_pending(instance.pop_pending(next(iter(instance.pending_stats))), 'metadata_timeout')
            instance.minutes.flush(BASE + 61)
            self.assertEqual(instance.minutes.counters['unattributed_events'], 1)

    def test_last_replay_restores_complete_minute_for_active_and_idle_devices(self):
        with self.collector() as instance:
            for second in range(0, 61, 3):
                instance.minutes.heartbeat(BASE + second, True)
            for digest in ('one', 'two'):
                instance.add_stats(self.event(digest), received_at=BASE + 10)
            def row(device):
                return minute.query_series(instance.db, BASE, BASE + 60, device)['timeline'][0]
            def flush():
                instance.minutes.flush(BASE + 65)
                instance.db.commit()
            idle = '02:00:00:00:00:01'
            flush()
            self.assertEqual(row(idle)['coverage'], 'missing')
            instance.update_metadata(self.metadata('one'))
            flush()
            self.assertEqual((row(MAC)['coverage'], row(MAC)['upload']), ('waiting', 100))
            self.assertEqual(row(idle)['coverage'], 'missing')
            instance.update_metadata(self.metadata('two'))
            flush()
            self.assertEqual((row(MAC)['coverage'], row(MAC)['upload'], row(MAC)['download']), ('complete', 200, 400))
            self.assertEqual((row(idle)['coverage'], row(idle)['upload']), ('complete', 0))
            self.assertEqual((instance.recovered_stats, instance.unattributed_upload), (2, 0))
            self.assertFalse(instance.minutes.waiting_by_minute)

    def test_capacity_loss_remains_after_other_replay_and_zero_byte_end_marker(self):
        with self.collector() as instance, patch.object(collector, 'PENDING_LIMIT', 2):
            for second in range(0, 61, 3):
                instance.minutes.heartbeat(BASE+second, True)
            instance.add_stats(self.event('one', 11, 19), received_at=BASE + 5)
            end = dict(self.event('one', 0, 0), type='flow_purge')
            instance.add_stats(end, received_at=BASE + 5)
            instance.add_stats(self.event('two'), received_at=BASE + 10)
            instance.update_metadata(self.metadata('two'))
            instance.recover_metadata()
            instance.minutes.flush(BASE + 65)
            self.assertEqual(instance.minutes.counters['metadata_capacity'], 1)
            self.assertEqual(instance.minutes.counters['unattributed_events'], 1)
            self.assertEqual((instance.unattributed_upload, instance.unattributed_download), (11, 19))
            self.assertEqual(instance.db.execute('SELECT fault FROM minute_coverage WHERE bucket=?', (BASE,)).fetchone(), (minute.UNATTRIBUTED,))
            self.assertEqual(minute.query_series(instance.db, BASE, BASE+59)['timeline'][0]['issue'], 'unattributed')
            self.assertFalse(instance.minutes.waiting_by_minute)

    def test_timeout_keeps_gap_if_another_flow_in_the_minute_is_excluded(self):
        with self.collector() as instance:
            with patch.object(collector.time, 'time', return_value=BASE), patch.object(collector.time, 'monotonic', return_value=0):
                instance.add_stats(self.event('old', 3, 4), received_at=BASE)
                instance.add_stats(self.event('excluded'), received_at=BASE)
                instance.minutes.flush(BASE)
                instance.db.commit()
                instance.update_metadata(self.metadata('excluded', local_mac='aa:aa:aa:aa:aa:aa'))
            with patch.object(collector.time, 'monotonic', return_value=collector.PENDING_TTL + 1):
                instance.recover_metadata()
            instance.minutes.flush(BASE + 65)
            self.assertEqual(instance.minutes.counters['metadata_excluded'], 1)
            self.assertEqual(instance.minutes.counters['metadata_timeout'], 1)
            self.assertEqual(instance.minutes.counters['metadata_timeout_download'], 4)
            self.assertEqual((instance.unattributed_upload, instance.unattributed_download), (3, 4))
            self.assertEqual(instance.db.execute('SELECT fault FROM minute_coverage').fetchall(), [(minute.UNATTRIBUTED,)])

    def test_zero_byte_end_marker_does_not_harm_another_minute(self):
        with self.collector() as instance:
            instance.add_stats(self.event(), received_at=BASE + 59)
            instance.add_stats(dict(self.event(upload=0, download=0), type='flow_purge'), received_at=BASE + 61)
            for second in range(60, 121, 3):
                instance.minutes.heartbeat(BASE + second, True)
            while instance.pending_stats:
                instance.discard_pending(instance.pop_pending(next(iter(instance.pending_stats))), 'metadata_shutdown')
            instance.minutes.flush(BASE + 121)
            self.assertEqual(instance.minutes.counters['metadata_shutdown'], 1)
            second_minute = minute.query_series(instance.db, BASE + 60, BASE + 120)['timeline'][0]
            self.assertEqual((second_minute['coverage'], second_minute['upload']), ('complete', 0))

    def test_replay_does_not_clear_independent_chart_fault_in_same_minute(self):
        with self.collector() as instance:
            instance.minutes.note_gap(BASE, 'invalid_messages')
            instance.add_stats(self.event(), received_at=BASE)
            instance.minutes.flush(BASE)
            instance.db.commit()
            self.assertEqual(instance.db.execute('SELECT fault FROM minute_coverage').fetchone(), (3,))
            instance.update_metadata(self.metadata())
            instance.minutes.flush(BASE + 1)
            self.assertEqual(instance.db.execute('SELECT fault FROM minute_coverage').fetchone(), (1,))

    def test_reused_flow_after_queued_purge_waits_for_new_device_metadata(self):
        with self.collector() as instance:
            instance.add_stats(self.event('one', 7, 9), received_at=BASE)
            instance.add_stats(dict(self.event('one', 0, 0), type='flow_purge'), received_at=BASE)
            instance.add_stats(self.event('one', 13, 15), received_at=BASE + 1)
            instance.update_metadata(self.metadata())
            self.assertEqual((instance.recovered_stats, len(instance.pending_stats)), (1, 1))
            instance.update_metadata(self.metadata(local_mac='02:00:00:00:00:01'))
            instance.minutes.flush(BASE + 5)
            first = minute.query_series(instance.db, BASE, BASE + 5, MAC)['timeline'][0]
            other = minute.query_series(instance.db, BASE, BASE + 5, '02:00:00:00:00:01')['timeline'][0]
            self.assertEqual((first['upload'], other['upload'], instance.recovered_stats), (7, 13, 2))

    def test_restart_and_rolled_back_replay_keep_unresolved_minute_incomplete(self):
        with self.collector() as instance:
            instance.add_stats(self.event(), received_at=BASE)
            instance.minutes.flush(BASE)
            instance.db.commit()
            self.assertEqual(instance.db.execute('SELECT fault FROM minute_coverage').fetchone(), (2,))
            instance.update_metadata(self.metadata())
            instance.minutes.flush(BASE + 3)
            instance.db.rollback()
            instance.minutes.flush(BASE + 6)
            self.assertEqual(instance.db.execute('SELECT fault FROM minute_coverage').fetchone(), (1,))
            self.assertEqual(instance.db.execute('SELECT COUNT(*) FROM device_minutes').fetchone(), (0,))
            instance.add_stats(self.event('unknown'), received_at=BASE + 60)
            instance.minutes.flush(BASE + 60)
            instance.db.commit()
            restarted = minute.MinuteSeries(instance.db)
            restarted.flush(BASE + 61)
            self.assertEqual(instance.db.execute('SELECT fault FROM minute_coverage ORDER BY bucket').fetchall(), [(1,), (1,)])

    def test_late_redirect_removes_original_minute_upload_without_recounting(self):
        line = ('ipv4 2 tcp 6 100 src=10.1.1.2 dst=203.0.113.4 sport=12345 dport=443 '
                'packets=1 bytes=10 src=10.1.1.1 dst=10.1.1.2 sport=7892 dport=12345 packets=1 bytes=20')
        with self.collector() as instance:
            original = self.metadata('original')
            instance.update_metadata(original)
            instance.add_stats(self.event('original'), received_at=BASE + 59)
            instance.minutes.flush(BASE + 59)
            instance.db.commit()
            instance.proxy.entries = dict(RedirectMap.parse(line, {7892}))
            translated = self.metadata('translated', local_ip='10.1.1.1', local_port=7892,
                                       local_mac='aa:aa:aa:aa:aa:aa', other_ip='10.1.1.2',
                                       other_port=12345, other_mac=MAC, other_type='local')
            instance.update_metadata(translated)
            instance.add_stats(self.event('translated', upload=200, download=100), received_at=BASE + 61)
            instance.minutes.flush(BASE + 63)
            rows = minute.query_series(instance.db, BASE, BASE + 63)['timeline']
            self.assertEqual([(row['upload'], row['download']) for row in rows], [(0, 200), (100, 0)])
            self.assertEqual(instance.db.execute('SELECT SUM(upload),SUM(download) FROM hourly').fetchone(), (100, 200))
            # Repeated metadata reconciliation does not apply a second correction.
            instance.update_metadata(translated)
            instance.minutes.flush(BASE + 64)
            self.assertEqual(instance.db.execute('SELECT SUM(upload),SUM(download) FROM device_minutes').fetchone(), (100, 200))

    def test_rolled_back_original_cannot_correct_a_reused_device_id(self):
        with self.collector() as instance:
            instance.update_metadata(self.metadata('original'))
            instance.add_stats(self.event('original', upload=100, download=0), received_at=BASE)
            instance.db.rollback()
            instance.writer.clear_cache()
            instance.minutes.flush(BASE + 1)
            instance.db.commit()
            instance.update_metadata(self.metadata('other', local_mac='02:00:00:00:00:02',
                                                   local_ip='10.1.1.3', ip_protocol=17))
            instance.add_stats(self.event('other', upload=200, download=0), received_at=BASE + 2)
            instance.minutes.flush(BASE + 3)
            instance.db.commit()
            instance.reconcile_original('br-lan', (6, '10.1.1.2', 12345, '203.0.113.4', 443))
            instance.minutes.flush(BASE + 4)
            self.assertEqual(instance.db.execute('SELECT SUM(upload) FROM device_minutes').fetchone()[0], 200)
            self.assertEqual(instance.db.execute('SELECT SUM(upload) FROM hourly').fetchone()[0], 200)


if __name__ == '__main__':
    unittest.main()
