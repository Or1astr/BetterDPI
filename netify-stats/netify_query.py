"""Aggregate compact SQLite dimensions before classifying application groups."""
from heapq import nsmallest

from netify_classify import APP_NAME_MSGIDS, PROTOCOL_LOOKUP, REPORT_IDS
from netify_storage import protocol_path
from netify_report import HISTORY, LIVE


# Search the small set of names translated by the built-in UI without loading
# translation catalogs or changing the factual label returned by the API.
_TRADITIONAL_APP_NAMES = {
    'tencent': '騰訊', 'huawei': '華為', 'bilibili': '嗶哩嗶哩',
    'jd': '京東', 'taobao': '淘寶',
}
SEARCH_APP_ALIASES = {
    tag: (english.casefold(), _TRADITIONAL_APP_NAMES.get(tag, ''))
    for tag, english in APP_NAME_MSGIDS.items()
}

SEARCH_APP_ALIASES['wechat'] += ('腾讯', '騰訊', '微信')
SEARCH_APP_ALIASES.update({'icloud': ('苹果云', '蘋果雲'), 'qcloud': ('腾讯云', '騰訊雲'),
                           'aliyun': ('阿里云', '阿里雲'), 'bytedance': ('字节跳动', '字節跳動')})


def _add(target, upload, download, flows):
    target['upload'] += upload
    target['download'] += download
    target['flows'] += flows


def _counts(**labels):
    return dict(upload=0, download=0, flows=0, **labels)


def _add_path(item, link, upload, download, flows):
    # A single NAT leg may carry the connection count but no selected
    # bytes. Dropping it here makes totals depend on the grouping boundary.
    if link and (upload or download or flows):
        paths = item.setdefault('tunnel_paths', {})
        if link not in paths:
            paths[link] = _counts()
        _add(paths[link], upload, download, flows)


def _add_device(devices, mac, ip, upload, download, flows, link=None):
    if mac not in devices:
        devices[mac] = _counts(mac=mac, ip=ip or '')
    item = devices[mac]
    item['ip'] = max(item['ip'], ip or '')
    _add(item, upload, download, flows)
    _add_path(item, link, upload, download, flows)


class _TopHosts:
    """Host-ordered input lets each expanded app keep five winners and one running sum."""
    def __init__(self):
        self.current = None
        self.best = []

    def add(self, name, upload, download, flows):
        if not self.current or name != self.current['name']:
            self.finish()
            self.current = _counts(name=name)
        _add(self.current, upload, download, flows)

    @staticmethod
    def order(item):
        return -item['upload']-item['download'], item['name']

    def finish(self):
        item, self.current = self.current, None
        if item and (len(self.best) < 5 or self.order(item) < self.order(self.best[-1])):
            self.best.append(item)
            self.best.sort(key=self.order)
            del self.best[5:]

    def rows(self):
        self.finish()
        return self.best


def empty_classification_coverage():
    return {level: _counts() for level in ('application', 'domain', 'protocol', 'unknown')}


def normalize_filters(identification='', search='', application=''):
    identification = identification if identification in ('application', 'domain', 'protocol', 'unknown') else ''
    search = search.strip()[:128] if isinstance(search, str) else ''
    application = application.strip()[:512] if isinstance(application, str) else ''
    return identification, search, application


def aggregate(db, start, device, now, classifier, names, latest_ips,
              app_page, device_page, sort_key, direction, expanded, end=None,
              identification='', search='', application='', *, hourly_timeline=True, history=None):
    identification, search, application = normalize_filters(identification, search, application)
    filtered = bool(identification or search or application)
    if device or expanded or filtered or not hourly_timeline or end is None or end-start != HISTORY:
        history = None
    try:
        return _aggregate(db, start, device, now, classifier, names, latest_ips,
                          app_page, device_page, sort_key, direction, expanded, end,
                          identification, search, application, filtered, hourly_timeline, history)
    finally:
        if filtered or expanded:
            db.execute('DROP TABLE IF EXISTS temp.netify_selected_groups')


def _aggregate(db, start, device, now, classifier, names, latest_ips,
               app_page, device_page, sort_key, direction, expanded, end,
               identification, search, application, filtered, hourly_timeline, history):
    normalized = bool(db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='hourly_data'").fetchone())
    host_ids = normalized and any(row[1] == 'host_id' for row in
                                 db.execute('PRAGMA table_info(hourly_data)'))
    device_labels = dict((key, (mac, ip)) for key, mac, ip in db.execute(
        'SELECT id,mac,ip FROM traffic_devices')) if normalized else {}
    native_labels = dict(db.execute('SELECT id,value FROM traffic_apps')) if normalized else {}
    protocol_labels = dict(db.execute('SELECT id,value FROM traffic_protocols')) if normalized else {}
    paths = {}
    for key, label in protocol_labels.items():
        protocol_labels[key], link = protocol_path(label)
        if link:
            paths[key] = link
    route_totals = {}
    table = 'hourly_data' if normalized else 'hourly'
    native_column = 'app_id' if normalized else 'application'
    protocol_column = 'protocol_id' if normalized else 'protocol'
    host_column = 'host_id' if host_ids else 'host'
    args = [start]
    where = 'bucket >= ?'
    if end is not None:
        where += ' AND bucket <= ?'
        args.append(end)
    if device:
        if normalized:
            # Resolve in SQLite so a device with many historical IPv6 addresses
            # cannot exceed the SQL parameter limit.
            where += ' AND device_id IN (SELECT id FROM traffic_devices WHERE mac=? OR ip=?)'
            args.extend((device, device))
        else:
            where += ' AND (mac=? OR ip=?)'
            args.extend((device, device))
    sums = 'SUM(upload),SUM(download),SUM(flows)'
    device_columns = 'device_id' if normalized else 'mac,ip'
    apps, devices = {}, {}
    total = _counts()
    hour_totals = {}
    archived_total = _counts()
    has_archive = normalized and bool(db.execute(
        "SELECT 1 FROM sqlite_master WHERE name='traffic_archive'").fetchone())
    include_archive = has_archive and start == 0 and end is None

    requested = tuple(dict.fromkeys(REPORT_IDS.get(key, key) for key in expanded))
    slots = {app: i for i, app in enumerate(requested)}
    application = REPORT_IDS.get(application, application)
    detail_hosts = {app: _TopHosts() for app in requested}
    detail_devices = {app: {} for app in requested}
    coverage = empty_classification_coverage()
    search_key, label_matches = search.casefold(), {}
    pending_keys = []
    if filtered or requested:
        # A local scratch index avoids retaining a large Python membership set
        # or constructing an IN clause beyond SQLite's parameter limit. New
        # compact data uses only integer keys. Legacy nullable dimensions need
        # a rowid table and NULL-safe comparisons instead of a WITHOUT ROWID PK.
        db.execute('PRAGMA temp.cache_size=-256')
        # Matching column affinities let SQLite use this primary key directly
        # instead of rebuilding membership data or scanning the scratch table.
        key_types = ('INTEGER', 'INTEGER', 'INTEGER') if host_ids else (
            ('INTEGER', 'INTEGER', 'TEXT') if normalized else ('TEXT', 'TEXT', 'TEXT'))
        db.execute(('CREATE TEMP TABLE netify_selected_groups ('
                    'native_key %s,protocol_key %s,host_key %s,slot INTEGER,'
                    'PRIMARY KEY(native_key,protocol_key,host_key))' % key_types)
                   + (' WITHOUT ROWID' if host_ids else ''))

    def add_app(app, link, upload, download, flows):
        if app not in apps:
            apps[app] = _counts(id=app, identification_level=classifier.identification_level(app))
        item = apps[app]
        _add(item, upload, download, flows)
        _add_path(item, link, upload, download, flows)

    def matches(app, host):
        if identification and classifier.identification_level(app) != identification:
            return False
        if application and app != application:
            return False
        if not search_key or (isinstance(host, str) and search_key in host.casefold()):
            return True
        if search_key in app.casefold():
            return True
        # Domain labels are their IDs without the prefix; formatting them
        # cannot create another match. Keep application-label reuse bounded
        # even when the input contains many distinct native application names.
        if app.startswith('domain:'):
            return False
        if app in label_matches:
            return label_matches[app]
        aliases = SEARCH_APP_ALIASES.get(app.partition(':')[2], ()) if app.startswith(
            ('community:', 'organization:', 'infrastructure:')) else ()
        matched = (search_key in classifier.describe(app)[0].casefold()
                   or any(search_key in alias for alias in aliases))
        if len(label_matches) < 1024:
            label_matches[app] = matched
        return matched
    def scan(where, args):
        matched_groups = rejected_groups = 0
        # Resolve names only after grouping compact keys. Expanded reports
        # need contiguous host contributions across native labels and protocols.
        label = '(SELECT value FROM traffic_hosts WHERE id=host_id)' if host_ids else 'host'
        dimensions = f'{native_column},{protocol_column},{host_column}'
        by_host = f'{host_column},{native_column},{protocol_column}'
        groups = by_host if requested else f'{native_column},{host_column},{protocol_column}'
        app_sql = (f'SELECT {dimensions},{label},{sums} FROM {table} WHERE {where} '
                   f'GROUP BY {groups}' + (f' ORDER BY {by_host}' if requested else ''))
        for native_key, protocol_key, host_key, host, upload, download, flows in db.execute(app_sql, args):
            native = native_labels[native_key] if normalized else native_key
            protocol = protocol_labels[protocol_key] if normalized else protocol_key
            app = classifier.classify(native, host, protocol, matches if filtered else None)
            if app is None:
                rejected_groups += 1
                continue
            matched_groups += 1
            add_app(app, paths.get(protocol_key), upload, download, flows)
            if filtered or app in slots:
                pending_keys.append((native_key, protocol_key, host_key, slots.get(app)))
                if len(pending_keys) == 256:
                    db.executemany('INSERT INTO temp.netify_selected_groups VALUES (?,?,?,?)', pending_keys)
                    pending_keys.clear()
            if app in detail_hosts and host and host.lower() != 'unknown':
                detail_hosts[app].add(host, upload, download, flows)

        # Join the same selection index for filters and drill-downs. A left
        # join keeps unexpanded traffic in the totals on an unfiltered page.
        if pending_keys:
            db.executemany('INSERT INTO temp.netify_selected_groups VALUES (?,?,?,?)', pending_keys)
        join = ''
        slot = 'NULL'
        if filtered and not matched_groups:
            where += ' AND 0'
        elif requested or rejected_groups:
            kind = 'JOIN' if filtered else 'LEFT JOIN'
            join = (f' {kind} temp.netify_selected_groups ON native_key IS {native_column}'
                    f' AND protocol_key IS {protocol_column} AND host_key IS {host_column}')
            slot = 'slot'

        # One pass supplies the device list, timeline and expanded device totals.
        # Split on tunnel labels only for protocols which have a known path.
        path = 'NULL'
        if paths:
            ids = ','.join(str(int(k)) for k in paths)
            path = f'CASE WHEN protocol_id IN ({ids}) THEN protocol_id END'
        # Keep the unfiltered dashboard on the bucket/device index prefix.
        columns = 'device_id,NULL' if normalized else device_columns
        groups = device_columns + (',path_id' if paths else '') + (',slot' if requested and join else '')
        sql = (f'SELECT bucket,{columns},{path} AS path_id,{slot},{sums} FROM {table}{join} '
               f'WHERE {where} GROUP BY bucket,{groups}')
        for bucket, key, ip, path_id, index, upload, download, flows in db.execute(sql, args):
            mac, ip = device_labels[key] if normalized else (key, ip)
            link = paths.get(path_id)
            if index is not None:
                _add_device(detail_devices[requested[index]], mac, ip, upload, download, flows, link)
            _add_device(devices, mac, ip, upload, download, flows, link)
            _add_path(route_totals, link, upload, download, flows)
            _add(total, upload, download, flows)
            if hourly_timeline:
                hour = hour_totals.setdefault(bucket, [0, 0])
                hour[0] += upload
                hour[1] += download

    if history is not None:
        previous = history.read(classifier)
        if previous is None:
            scan(where, [start, end-LIVE-1])
            history.save(classifier, (apps, devices, total, hour_totals, route_totals))
        else:
            apps, devices, total, hour_totals, route_totals = previous
        args[0] = end-LIVE
    scan(where, args)

    if include_archive:
        archive_where, archive_args = '', []
        if device:
            archive_where = ' WHERE device_id IN (SELECT id FROM traffic_devices WHERE mac=? OR ip=?)'
            archive_args = [device, device]
        for key, frozen, protocol_key, upload, download, flows in db.execute(
                'SELECT device_id,application,protocol_id,SUM(upload),SUM(download),SUM(flows) '
                'FROM traffic_archive'+archive_where+' GROUP BY device_id,application,protocol_id', archive_args):
            archived_protocol = protocol_labels[protocol_key]
            category = PROTOCOL_LOOKUP.get(archived_protocol.strip().casefold())
            # Only reclassify an unknown archive row when an observed protocol
            # survives. Never reconstruct discarded hostnames or duplicate data.
            from_protocol = category == 'vpn' or (frozen == 'Unknown' and bool(category))
            app = 'protocol:' + category if from_protocol else REPORT_IDS.get(frozen, frozen)
            # These are frozen classification IDs, not raw native app names.
            # Domain samples were removed, so only the retained labels match.
            if filtered and not matches(app, ''):
                continue
            if from_protocol:
                classifier.classify('Unknown', None, archived_protocol)
            elif frozen != app:
                classifier.report_id(frozen)
            link = paths.get(protocol_key)
            add_app(app, link, upload, download, flows)
            _add_path(route_totals, link, upload, download, flows)
            apps[app]['has_archived_data'] = True
            mac, ip = device_labels[key]
            _add_device(devices, mac, ip, upload, download, flows, link)
            _add(total, upload, download, flows)
            _add(archived_total, upload, download, flows)
            if app in detail_devices:
                _add_device(detail_devices[app], mac, ip, upload, download, flows, link)

    # Reuse completed application aggregates before pagination, rather than
    # incrementing coverage again for every host/protocol row. This is tiny for
    # the common case of many IPs collapsing to a few protocol-only groups.
    for app in apps.values():
        _add(coverage[app['identification_level']], app['upload'], app['download'], app['flows'])

    def order_total(item, identity):
        return -item['upload']-item['download'], item[identity]

    def order(item, identity):
        metric = item['upload']+item['download'] if sort_key == 'total' else item[sort_key]
        return (metric if direction == 'asc' else -metric, item[identity])

    app_page = min(app_page, max(1, (len(apps)+9)//10))
    device_page = min(device_page, max(1, (len(devices)+9)//10))
    app_rows = nsmallest(app_page*10, apps.values(), key=lambda x: order(x,'id'))[(app_page-1)*10:]
    device_rows = nsmallest(device_page*10, devices.values(), key=lambda x: order(x,'mac'))[(device_page-1)*10:]

    def label_device(item):
        # Keep the matched address in IP-scoped results even after DHCP
        # reassigns it. Never borrow the new owner's name for an old lease.
        mac, ip = item['mac'], item['ip']
        current = latest_ips.get(mac) or ip
        if not device or device == mac:
            item['ip'] = current
        fallback = names.get(current, current or mac) if item['ip'] == current else ip
        item['name'] = names.get(mac, fallback)

    for item in device_rows:
        label_device(item)
    for item in app_rows:
        item['name'], item['source'] = classifier.describe(item['id'])
        item.update(classifier.describe_metadata(item['id']))
        app = item['id']
        item['hosts'] = detail_hosts[app].rows() if app in detail_hosts else []
        item['devices'] = sorted(detail_devices.get(app, {}).values(), key=lambda x: order_total(x, 'mac'))
        for member in item['devices']:
            label_device(member)

    current_hour = now//3600*3600
    first = min(hour_totals, default=current_hour)
    # A wall-clock correction can leave retained buckets ahead of now. An
    # all-history timeline must include them rather than silently drop bytes
    # already included in its totals. Bounded queries filter them in SQL.
    last = max(current_hour, max(hour_totals, default=current_hour))
    step = 3600*max(1, ((last-first)//3600+23)//24)
    while last//step-first//step+1 > 24:
        step += 3600
    timeline = {bucket:{'bucket':bucket,'download':0,'upload':0}
                for bucket in range(first//step*step, last//step*step+1, step)} if hour_totals else {}
    for hour, (upload, download) in hour_totals.items():
        group = timeline[hour//step*step]
        group['upload'] += upload
        group['download'] += download

    if normalized:
        choice_ips = {}
        for mac, ip in device_labels.values():
            choice_ips[mac] = max(choice_ips.get(mac, ''), ip or '')
    else:
        choice_ips = dict(db.execute('SELECT mac,MAX(ip) FROM hourly GROUP BY mac'))
    choices = []
    for mac in sorted(choice_ips):
        ip = latest_ips.get(mac, choice_ips[mac]) or ''
        choices.append({'mac': mac, 'ip': ip, 'name': names.get(mac, names.get(ip, mac))})
    return {'total':total,'classification_coverage':coverage,
            'tunnel_paths':route_totals.get('tunnel_paths', {}),
            'archived_total':archived_total,
            'vpn_total':{key:apps.get('protocol:vpn', {}).get(key, 0) for key in ('upload','download','flows')},
            'history_compacted':bool(has_archive and db.execute('SELECT 1 FROM traffic_archive LIMIT 1').fetchone()),
            'archive_included':bool(include_archive and any(archived_total.values())),
            'app_count':len(apps),'device_count':len(devices),
            'app_page':app_page,'device_page':device_page,'applications':app_rows,
            'devices':device_rows,'device_choices':choices,'timeline':list(timeline.values()),
            'timeline_resolution_seconds':step}
