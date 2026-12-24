#!/usr/bin/python3
import json
from contextlib import closing
import os
import sqlite3
import sys
import time

sys.path.insert(0, "/usr/lib/netify-stats")
from betterdpi_files import database_files, runtime_file
from netify_classify import Classifier
from netify_storage import save_limit, footprint, read_settings_snapshot
from netify_control import set_enabled, control_status
from netify_query import aggregate, empty_classification_coverage, normalize_filters
from netify_accounting import interface_choices, save_interface, split_interface_history
from netify_update import read_status, start_check, start_install
from netify_wan import query_wan
from netify_minute import query_series
from netify_report import HistoryCache

VERSION = "0.5.6"


DB_PATH = "/tmp/netify-stats/stats.db"
COLLECTOR_STATUS = "/tmp/netify-stats/status.json"
MAX_REQUEST_BYTES = 64 * 1024
METHODS = {"summary": {"hours": 0, "device": "", "app_page": 0, "device_page": 0,
                       "sort": "", "direction": "", "expanded": "", "identification": "",
                       "search": "", "application": "", "trend": ""},
           "set_interface": {"interface": ""}, "set_storage": {"max_storage_mib": 0},
           "set_enabled": {"enabled": False}, "check_update": {}, "install_update": {"version": ""}}


def load_json(path):
    try:
        with os.fdopen(runtime_file(path), 'rb') as handle:
            raw = handle.read(256 * 1024 + 1)
        if len(raw) <= 256 * 1024:
            value = json.loads(raw)
            if isinstance(value, dict):
                return value
    except (OSError, ValueError, RecursionError):
        pass
    return {}


def device_names():
    names = {}
    try:
        with open("/tmp/dhcp.leases", "r", encoding="utf-8") as handle:
            for line in handle:
                fields = line.split()
                if len(fields) >= 4:
                    mac, ip, name = fields[1].lower(), fields[2], fields[3]
                    if name != "*":
                        names[mac] = name
                        names[ip] = name
    except OSError:
        pass
    return names


def expanded_sections(value):
    """LuCI sends the visible sections. Older callers sent just an app list."""
    try:
        sections = json.loads(value or '[]')
    except (ValueError, TypeError, RecursionError):
        return [], False
    if isinstance(sections, dict):
        apps, wan = sections.get('apps'), sections.get('wan') is True
    else:
        apps, wan = sections, True
    return ([v for v in apps if isinstance(v, str)][:10] if isinstance(apps, list) else []), wan


def history_bounds(db, tables, now, all_time):
    """Only all-time reports need archive start dates. MAX uses the end indexes."""
    first = last = now
    for name in tables:
        archived = name.endswith('_archive')
        begin = 'first_bucket' if archived else 'bucket'
        end = 'last_bucket' if archived else 'bucket'
        if all_time:
            value = db.execute(f'SELECT MIN({begin}) FROM {name}').fetchone()[0]
            if value is not None:
                first = min(first, value)
        value = db.execute(f'SELECT MAX({end}) FROM {name}').fetchone()[0]
        if value is not None:
            last = max(last, value)
    return first, last


def query_summary(params):
    if not isinstance(params, dict):
        params = {}
    try:
        hours = int(params.get("hours", 0))
    except (TypeError, ValueError, OverflowError):
        hours = 24
    hours = max(hours, 0)  # Zero means all retained data from this boot.
    device = str(params.get("device") or "").lower()
    identification, search, application = normalize_filters(
        params.get('identification'), params.get('search'), params.get('application'))
    filtered = bool(identification or search or application)
    expanded, include_wan = expanded_sections(params.get('expanded'))
    # A single period drives the dashboard. Explicit legacy chart requests
    # retain their rolling 60-minute or hourly response.
    trend = params.get('trend')
    if trend != 'recent' and not (trend == 'hour' and hours == 1):
        trend = 'range'
    minute_trend = not filtered and trend != 'range'
    now = int(time.time())
    # Exactly N hour buckets, including the partial current bucket. Expose
    # actual bounds rather than advertising an exact rolling time window.
    start = max(0, (now//3600-max(0,hours-1))*3600) if hours else 0
    timeline_start = max(0, (now//60-59)*60) if minute_trend and trend == 'recent' else start
    names = device_names()
    classifier = Classifier()
    def page_value(key):
        try:
            return max(1, min(100000, int(params.get(key) or 1)))
        except (ValueError, TypeError, OverflowError):
            return 1
    app_page, device_page = page_value('app_page'), page_value('device_page')
    sort = params.get('sort') if params.get('sort') in ('total','upload','download','flows') else 'total'
    direction = 'asc' if params.get('direction') == 'asc' else 'desc'
    config = read_settings_snapshot()
    control = control_status(config['enabled'])
    control['config_error'] = config['config_error']
    selected = config['interface']
    storage = dict(database_bytes=0, wal_bytes=0, shm_bytes=0, used_bytes=0,
                   max_storage_mib=config['max_storage_mib'], error=config['storage_error'])
    available = False
    try:
        database_files(DB_PATH)
        storage.update(footprint(DB_PATH))
        available = True
    except FileNotFoundError:
        pass
    except OSError as exc:
        storage['error'] = str(exc)
    response = {
        "version": VERSION,
        "enabled": config['enabled'],
        "config_error": config['config_error'],
        "control": control,
        "update": read_status(VERSION),
        "rules_revision": classifier.rules.get("revision", ""),
        "rules_error": classifier.error,
        "rules_sources": classifier.rules.get("sources", []),
        "hours": hours,
        "device": device,
        "identification": identification,
        "search": search,
        "application": application,
        "generated_at": now,
        "range_start": start,
        "range_end": now,
        "clock_anomaly": False,
        "clock_warning": "",
        "resolution_seconds": 3600,
        "collector": load_json(COLLECTOR_STATUS),
        "total": {"upload": 0, "download": 0, "flows": 0},
        "classification_coverage": empty_classification_coverage(),
        "timeline": [],
        "trend_mode": trend,
        "trend_fallback": 'filtered' if trend != 'range' and filtered else '',
        "timeline_source": 'device_minutes' if minute_trend else 'hourly',
        "timeline_resolution_seconds": 60 if minute_trend else 3600,
        "timeline_range_start": timeline_start,
        "timeline_range_end": now,
        "minute_history_available": False,
        "devices": [],
        "applications": [],
        "hosts": [],
        "interfaces": [],
        "tunnels": [],
        "wan_interfaces": [] if include_wan else None,
        "window_mode": "hour_buckets",
        "vpn_total": {"upload": 0, "download": 0, "flows": 0},
        "interface_choices": interface_choices(),
        "selected_interface": selected,
        "active_interfaces": [selected] if selected else [],
        "storage": storage,
    }
    if not available:
        return response
    # A failed classifier/query must release its read snapshot immediately too,
    # otherwise retained tracebacks can keep WAL pages pinned indefinitely.
    with closing(sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        if filtered or expanded:
            # Temporary selection keys spill to SQLite's temporary storage;
            # the bounded page cache does not grow with the full result size.
            db.execute('PRAGMA temp_store=FILE')
        db.execute("BEGIN")  # All totals and drill-downs share a consistent snapshot.
        available_tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        table = 'hourly_data' if 'hourly_data' in available_tables else 'hourly'
        history = {table, 'interface_hourly', 'wan_hourly', 'traffic_archive',
                   'interface_archive', 'wan_archive'} & available_tables
        first, last = history_bounds(db, history, now, not hours)
        if not hours:
            response.update(range_start=first, range_end=last)
        current_bucket = now//3600*3600
        if last//3600*3600 > current_bucket:
            response.update(clock_anomaly=True, clock_warning='Retained records extend beyond the current system time.')
        end = current_bucket if hours else None
        if 'interface_hourly' in history:
            where = 'bucket >= ?' + (' AND bucket <= ?' if end is not None else '')
            args = [start] + ([end] if end is not None else [])
            response['interfaces'] = [dict(row) for row in db.execute('''
                SELECT name, SUM(download) download, SUM(upload) upload,
                       MIN(since) since, MAX(until) until, SUM(resets) resets
                FROM interface_hourly WHERE '''+where+' GROUP BY name ORDER BY name', args)]
        if 'interface_archive' in history and not hours:
            interfaces = {row['name']: row for row in response['interfaces']}
            for row in db.execute('SELECT name,download,upload,since,until,resets FROM interface_archive'):
                name = row['name']
                if name not in interfaces:
                    interfaces[name] = dict(row)
                else:
                    for key in ('download','upload','resets'):
                        interfaces[name][key] += row[key]
                    interfaces[name]['since'] = min(interfaces[name]['since'], row['since'])
                    interfaces[name]['until'] = max(interfaces[name]['until'], row['until'])
            response['interfaces'] = [interfaces[name] for name in sorted(interfaces)]
        response['interfaces'], response['tunnels'] = split_interface_history(response['interfaces'])
        if include_wan and not (device or filtered):
            response['wan_interfaces'] = query_wan(db, start, end, now)
            kernel = {row['name']:row for row in response['interfaces']}
            for item in response['wan_interfaces']:
                # Only compare matching interface names over the same SQL
                # range. Signed residuals are discrepancies, not VPN/blocking.
                if item['name'] in kernel:
                    meter = kernel[item['name']]
                    if not item['direction_unconfirmed_bytes']:
                        item['residual'] = {key:meter[key]-item[key] for key in ('upload','download')}
                    item['interface_total'] = {key:meter[key] for key in ('upload','download')}
                    item['interface_since'] = meter['since']
                    item['interface_until'] = meter['until']
        latest_ips = {}
        if 'device_latest' in available_tables:
            latest_ips = dict(db.execute('SELECT mac, ip FROM device_latest'))
        cache = None
        if (hours == 168 and not (filtered or device or expanded or minute_trend or classifier.error)
                and 'report_revision' in available_tables):
            cache = HistoryCache.open(db, DB_PATH, end, classifier.rules_digest, VERSION)
        response.update(aggregate(db, start, device, now, classifier, names, latest_ips,
                                  app_page, device_page, sort, direction, expanded, end=end,
                                  identification=identification, search=search, application=application,
                                  hourly_timeline=not minute_trend, history=cache))
        if cache is not None:
            response['history_cache_hit'] = cache.hit
        if minute_trend:
            # Minute records are a short-lived derivative for this chart only.
            # Never add them to totals or invent them from aggregated history.
            # Application/domain filters use the existing classified hour data.
            minutes = query_series(db, timeline_start, now, device=device)
            response.update(timeline=minutes['timeline'],
                            timeline_resolution_seconds=60,
                            timeline_range_start=minutes['range_start'],
                            timeline_range_end=minutes['range_end'],
                            minute_history_available=minutes['available'])
        elif response['timeline']:
            response['timeline_range_start'] = max(start, response['timeline'][0]['bucket'])
            response['timeline_range_end'] = max(now, response['timeline'][-1]['bucket'])
        if 'interface_archive' in history and db.execute('SELECT 1 FROM interface_archive LIMIT 1').fetchone():
            response['history_compacted'] = True
    return response


def main():
    if len(sys.argv) < 2:
        return 1
    if sys.argv[1] == "list":
        print(json.dumps(METHODS, separators=(',', ':')))
        return 0
    if sys.argv[1] != 'call' or len(sys.argv) < 3 or sys.argv[2] not in METHODS:
        print(json.dumps({"error": "unknown_method"}))
        return 0
    method = sys.argv[2]
    try:
        raw = getattr(sys.stdin, 'buffer', sys.stdin).read(MAX_REQUEST_BYTES + 1)
        if isinstance(raw, str):
            raw = raw.encode('utf-8')
        if len(raw) > MAX_REQUEST_BYTES:
            raise ValueError('Request exceeds the size limit.')
        params = json.loads(raw or b'{}')
        if not isinstance(params, dict):
            raise ValueError('Expected a JSON object.')
        if method == 'summary':
            result = query_summary(params)
        elif method == 'set_interface':
            result = save_interface(params.get('interface'))
        elif method == 'set_storage':
            result = save_limit(params.get('max_storage_mib'))
        elif method == 'set_enabled':
            result = set_enabled(params.get('enabled'))
        elif method == 'check_update':
            result = start_check(VERSION)
        else:
            result = start_install(VERSION, params.get('version'))
    except Exception as exc:
        result = {'error': str(exc)}
        if method == 'set_enabled':
            result['control'] = control_status()
    print(json.dumps(result, separators=(',', ':')))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
