"""Domain attribution for reporting only; never overwrites native DPI records."""
from functools import lru_cache, partial
import hashlib
import json
from pathlib import Path
import re
import socket

RULE_PATH = Path('/usr/share/netify-stats/community-rules.json')
HOST_NAME = re.compile(r'[a-z0-9_-]+(?:\.[a-z0-9_-]+)+')
IPV4_LITERAL = re.compile(r'(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}')
EVIDENCE_LIMIT = 5
# These are observed protocol names, not port-based application guesses. Keep
# the allowlist explicit: an unfamiliar DPI label must not silently become a
# known application or an inferred traffic category.
PROTOCOL_NAMES = {
    'tls': 'TLS / encrypted traffic', 'quic': 'QUIC', 'dns': 'DNS',
    'http': 'HTTP / web', 'stun': 'STUN / NAT traversal',
    'bittorrent': 'BitTorrent / P2P', 'ssh': 'SSH / remote access',
    'rtp': 'RTP / RTCP',
    'stream': 'RTSP / RTMP',
    'icmp': 'ICMP / ICMPv6',
    'mqtt': 'MQTT',
    'sip': 'SIP',
    'dtls': 'DTLS',
    'proxy': 'HTTP proxy / SOCKS',
    'applepush': 'Apple Push',
    'qq': 'QQ protocol',
    'xiaomi': 'Xiaomi protocol',
    'skype': 'Skype / Teams',
    'remote': 'RDP / VNC',
    'xmpp': 'XMPP',
    'dhcp': 'DHCP',
    'ntp': 'NTP',
    'coap': 'CoAP',
    'webrtc': 'WebRTC',
    'vpn': 'VPN protocol', 'tcp': 'TCP', 'udp': 'UDP',
}
PROTOCOL_ALIASES = {
    'tls': ('tls', 'ssl', 'ssl/tls', 'tls/ssl', 'https',
            'tlsv1', 'tlsv1.0', 'tlsv1.1', 'tlsv1.2', 'tlsv1.3',
            'tls 1.0', 'tls 1.1', 'tls 1.2', 'tls 1.3'),
    'quic': ('quic', 'gquic', 'ietf quic', 'http/3', 'http3'),
    'dns': ('dns', 'mdns', 'dnscrypt', 'doh', 'dot', 'doq',
            'dns-over-https', 'dns over https', 'dns-over-tls', 'dns over tls',
            'dns-over-quic', 'dns over quic'),
    'rtp': ('rtp', 'rtcp', 'srtp', 'srtcp', 'rtp/rtcp', 'rtp/avp'),
    'stream': ('rtsp', 'rtmp', 'rtmps'),
    'icmp': ('icmp', 'icmpv6', 'icmp6'),
    'mqtt': ('mqtt', 'mqtt/s', 'mqtts'),
    'sip': ('sip', 'sips', 'sip/tls'),
    'dtls': ('dtls', 'dtlsv1.2', 'dtlsv1.3'),
    'proxy': ('http/proxy', 'http_proxy', 'http proxy', 'http_connect', 'http connect', 'socks', 'socks4', 'socks5'),
    'applepush': ('apple/push', 'apple push', 'apns'),
    'qq': ('qq',),
    'xiaomi': ('xiaomi',),
    'skype': ('skype/teams',),
    'remote': ('rdp', 'vnc'),
    'xmpp': ('xmpp', 'xmpp/s'),
    'dhcp': ('dhcp', 'dhcpv6', 'dhcp6'),
    'ntp': ('ntp',),
    'coap': ('coap', 'coaps'),
    'webrtc': ('webrtc', 'dtls/srtp'),
    'http': ('http', 'http/s', 'http/1.0', 'http/1.1', 'http/2', 'http2'),
    'stun': ('stun',),
    'bittorrent': ('bittorrent', 'bittorrent dht', 'bittorrent_dht'),
    'ssh': ('ssh',),
    'vpn': ('openvpn', 'wireguard', 'tailscale', 'zerotier', 'ipsec', 'ipsec ike', 'ipsec esp',
            'ipsec ah', 'ike', 'ikev1', 'ikev2', 'esp', 'pptp', 'l2tp', 'sstp'),
    'tcp': ('tcp',),
    'udp': ('udp',),
}
PROTOCOL_LOOKUP = {alias: category for category, aliases in PROTOCOL_ALIASES.items()
                   for alias in aliases}
PROTOCOL_KEYS = {category: 'protocol:' + category for category in PROTOCOL_NAMES}
# A generic provider tag is sufficient to identify infrastructure only.
# Other organizations also run shared services on a subset of their domains.
CLOUD_PROVIDERS = {
    'aws': 'AWS', 'akamai': 'Akamai', 'azure': 'Azure', 'cloudflare': 'Cloudflare',
    'fastly': 'Fastly', 'qcloud': 'Tencent Cloud', 'aliyun': 'Alibaba Cloud',
    'huaweicloud': 'Huawei Cloud', 'volcengine': 'Volcengine', 'cdn77': 'CDN77',
    'cloudinary': 'Cloudinary', 'baishancloud': 'BaishanCloud', 'ucloud': 'UCloud',
    'qingcloud': 'QingCloud', 'jsdelivr': 'jsDelivr',
}
SHARED_SUFFIXES = {
    'baidu': ('bcebos.com',), 'chinamobile': ('cmecloud.cn', '3gppnetwork.org'),
    'google': ('appspot.com', 'googleapis.com'),
}
PROVIDER_NAMES = dict(CLOUD_PROVIDERS, baidu='Baidu Cloud', chinamobile='China Mobile',
                      google='Google infrastructure')
ORGANIZATIONS = frozenset({'tencent', 'bytedance', 'apple', 'huawei', 'xiaomi',
                           'alibaba', 'baidu', 'microsoft', 'google', 'honor'})
NATIVE_PROVIDERS = {'netify.' + tag: tag for tag in CLOUD_PROVIDERS}
NATIVE_PROVIDERS.update({'netify.amazon-cloudfront': 'aws', 'netify.amazon-aws': 'aws',
                         'netify.tencent-cloud': 'qcloud', 'netify.alibaba-cloud': 'aliyun'})
# Only explicit equivalents merge. Preserve unrelated services such as Apple
# Mail and iCloud Private Relay, even when they contact iCloud domains.
REPORT_IDS = {'community:alibabacloud': 'infrastructure:aliyun',
              'community:cloudflare-cn': 'infrastructure:cloudflare',
              'netify.apple-icloud': 'community:icloud', 'netify.apple-itunes': 'community:itunes',
              'netify.ntp': 'protocol:ntp', 'netify.reverse-dns': 'protocol:dns'}
REPORT_IDS.update({key: 'infrastructure:' + tag for key, tag in NATIVE_PROVIDERS.items()})
REPORT_IDS.update({'community:' + tag: 'infrastructure:' + tag for tag in CLOUD_PROVIDERS})
REPORT_IDS.update({prefix + tag: 'organization:' + tag for tag in ORGANIZATIONS
                   for prefix in ('netify.', 'community:')})
WECHAT_DOMAINS = ('weixin.qq.com', 'wx.qq.com', 'wechat.com', 'weixin.com', 'servicewechat.com')

# Translation identifiers are presentation metadata, not replacements for the
# original community labels or the stable application IDs stored in history.
APP_NAME_MSGIDS = {
    'douyin': 'Douyin', 'wechat': 'WeChat', 'tencent': 'Tencent',
    'bilibili': 'Bilibili', 'huawei': 'Huawei', 'xiaomi': 'Xiaomi',
    'jd': 'JD.com', 'taobao': 'Taobao',
}


def native_rank(value):
    if value.strip().casefold() in ('', 'unknown', 'unclassified'):
        return 0
    key = REPORT_IDS.get(value, value)
    return 1 if key.startswith(('infrastructure:', 'organization:', 'protocol:')) else 2


def protocol_rank(value):
    """Retain tunnel evidence even if a later update names its transport."""
    key = value.strip().casefold()
    if key in ('', 'unknown', 'unclassified'):
        return 0
    if key in ('tcp', 'udp'):
        return 1
    return 3 if PROTOCOL_LOOKUP.get(key) == 'vpn' else 2


def valid_domain(host):
    return (len(host) <= 253 and HOST_NAME.fullmatch(host) is not None
            and not host.rsplit('.', 1)[1].isdecimal()
            and all(len(label) <= 63 and not label.startswith('-') and not label.endswith('-')
                    for label in host.split('.')))


def normalized_domain(host):
    if not isinstance(host, str):
        return ''
    value = host.strip().lower().removesuffix('.')
    return value if valid_domain(value) else ''


def host_issue(host):
    if host is None:
        return 'missing_host'
    if not isinstance(host, str):
        return 'invalid_host'
    value = host.strip().lower().removesuffix('.')
    if value in ('', 'unknown'):
        return 'missing_host'
    if ':' in value or IPV4_LITERAL.fullmatch(value):
        try:
            socket.inet_pton(socket.AF_INET6 if ':' in value else socket.AF_INET, value)
            return 'ip_literal'
        except (OSError, ValueError):
            pass
    return 'invalid_host'


def match_domain(rules, host):
    section, matched = 'exact', host
    candidates = rules['exact'].get(host)
    if candidates is None:
        section = 'suffix'
        labels = host.split('.')
        for offset in range(len(labels)-1):
            matched = '.'.join(labels[offset:])
            candidates = rules['suffix'].get(matched)
            if candidates is not None:
                break
    if candidates:
        source = rules.get('rule_sources', {}).get(section, {}).get(
            matched, rules.get('default_rule_source', 'dlc'))
        if len(candidates) == 1:
            tag = candidates[0]
            if tag == 'tencent' and section == 'suffix':
                for suffix in WECHAT_DOMAINS:
                    if (matched == suffix or suffix.endswith('.' + matched)) and (
                            host == suffix or host.endswith('.' + suffix)):
                        return 'community:wechat', 'BetterDPI', 'suffix', suffix
            if any(matched == suffix or matched.endswith('.' + suffix)
                   for suffix in SHARED_SUFFIXES.get(tag, ())):
                return 'infrastructure:' + candidates[0], source, section, matched
            key = 'community:' + tag
            return REPORT_IDS.get(key, key), source, section, matched
        return 'domain:' + host, None, section, matched
    # Keep cache values small: explanations are built only for the bounded
    # community samples or visible domain rows, never every cached hostname.
    return 'domain:' + host, None, None, None


class Classifier:
    def __init__(self, path=RULE_PATH, *, cache_size=32768, evidence=True):
        self.error = ''
        self.app_sources = {}
        # Only community applications and the shared Unknown group need stored
        # evidence. Domain/native explanations can be derived for visible rows,
        # without retaining another object for every observed hostname.
        self.app_evidence = {}
        self.evidence_truncated = set()
        self.evidence = evidence
        self._fallbacks = set()
        self.rules = {'exact': {}, 'suffix': {}, 'labels': {}, 'revision': ''}
        try:
            raw = Path(path).read_bytes()
            self.rules_digest = hashlib.sha256(raw).hexdigest()
            rules = json.loads(raw)
            if not isinstance(rules, dict) or rules.get('schema') != 1 or not all(isinstance(rules.get(k), dict) for k in ('exact', 'suffix', 'labels')):
                raise ValueError('unsupported community rule format')
            if any(not isinstance(v, list) or not v or not all(isinstance(tag, str) and tag for tag in v)
                   for section in ('exact', 'suffix') for v in rules[section].values()):
                raise ValueError('invalid rule candidates')
            if not all(isinstance(v, str) for v in rules['labels'].values()):
                raise ValueError('invalid rule labels')
            sources = rules.get('sources', [])
            if not isinstance(sources, list) or any(not isinstance(source, dict)
                    or not isinstance(source.get('id'), str) or not source['id']
                    or not isinstance(source.get('name'), str) or not source['name']
                    for source in sources):
                raise ValueError('invalid rule sources')
            default_source = rules.get('default_rule_source', 'dlc')
            if not isinstance(default_source, str) or not default_source:
                raise ValueError('invalid default rule source')
            provenance = rules.get('rule_sources', {})
            if not isinstance(provenance, dict) or any(not isinstance(provenance.get(kind, {}), dict)
                    or not all(isinstance(value, str) and value for value in provenance.get(kind, {}).values())
                    for kind in ('exact', 'suffix')):
                raise ValueError('invalid rule provenance')
            self.rules = rules
        except (OSError, ValueError) as exc:
            self.error = str(exc)
        # Bind only the rules, so releasing the classifier also releases the
        # cache immediately without a cycle through a bound method.
        self._classify_domain = lru_cache(maxsize=cache_size)(partial(match_domain, self.rules))

    def export_evidence(self):
        return ({app: sorted(names) for app, names in self.app_sources.items()},
                {app: list(samples.items()) for app, samples in self.app_evidence.items()},
                sorted(self.evidence_truncated))

    def restore_evidence(self, evidence):
        sources, samples, truncated = evidence
        restored = {app: {tuple(key): value for key, value in entries}
                    for app, entries in samples.items()}
        self.app_sources = {app: set(names) for app, names in sources.items()}
        self.app_evidence = restored
        self.evidence_truncated = set(truncated)

    def report_id(self, key):
        canonical = REPORT_IDS.get(key, key)
        if self.evidence and canonical != key and key.startswith('netify.'):
            self.app_sources.setdefault(canonical, set()).add('Netify')
            self._remember_evidence(canonical, 'native_label')
        return canonical

    def classify(self, native, host, protocol='', accept=None):
        """Resolve once. Only selected report rows contribute explanations."""
        observed = protocol.strip() if isinstance(protocol, str) and len(protocol) <= 128 else ''
        category = PROTOCOL_LOOKUP.get(observed.casefold())
        has_native = isinstance(native, str) and native.strip().casefold() not in ('', 'unknown', 'unclassified')
        rule = reason = None
        if category == 'vpn':
            # An endpoint identifies the tunnel, not its inner destination.
            reason = 'vpn_tunnel'
        elif has_native:
            # Only a specific, unambiguous service can refine a generic provider.
            if native in NATIVE_PROVIDERS or native == 'netify.tencent':
                domain = normalized_domain(host)
                if domain:
                    candidate = self._classify_domain(domain)
                    if candidate[0].startswith('community:') and (
                            native in NATIVE_PROVIDERS or candidate[0] == 'community:wechat'):
                        rule = candidate
        else:
            domain = normalized_domain(host)
            if domain:
                rule = self._classify_domain(domain)
            else:
                reason = host_issue(host)

        if rule:
            app, source, section, matched = rule
        elif reason:
            app = PROTOCOL_KEYS.get(category, 'Unknown')
        else:
            app = REPORT_IDS.get(native, native)

        if accept is not None and not accept(app, host):
            return None
        if not self.evidence:
            return app
        if rule:
            if source:
                self.app_sources.setdefault(app, set()).add(source)
                self._remember_evidence(app, app.partition(':')[0], section, matched, source)
        elif reason:
            key = reason, observed
            if key not in self._fallbacks:
                self._remember_evidence(app, reason)
                if category:
                    self._remember_evidence(app, 'protocol', observed_protocol=observed, category=category)
                if len(self._fallbacks) < 64:
                    self._fallbacks.add(key)
        elif app != native:
            self.report_id(native)
        return app

    def _remember_evidence(self, app, reason, section='', matched='', source='',
                           observed_protocol='', category=''):
        samples = self.app_evidence.setdefault(app, {})
        key = (reason, section, matched, source, observed_protocol)
        if key in samples:
            return
        def evidence():
            if reason == 'protocol':
                return {'reason': reason, 'protocol': observed_protocol, 'category': category,
                        'application_identified': False}
            return self._rule_evidence(section, matched, reason) if section else {'reason': reason}
        if len(samples) < EVIDENCE_LIMIT:
            samples[key] = evidence()
        else:
            self.evidence_truncated.add(app)
            # Sampling must not depend on SQL scan order, which can change
            # after a schema migration or a different query plan.
            largest = max(samples)
            if key < largest:
                del samples[largest]
                samples[key] = evidence()

    def _rule_evidence(self, section, matched, reason):
        source = self.rules.get('rule_sources', {}).get(section, {}).get(
            matched, self.rules.get('default_rule_source', 'dlc'))
        names = {item['id']: item['name'] for item in self.rules.get('sources', [])}
        evidence = {'reason': reason, 'matched_domain': matched, 'rule_type': section,
                    'source_id': source, 'source_name': names.get(source, source)}
        if reason == 'ambiguous':
            candidates = self.rules[section][matched]
            evidence.update(candidates=tuple(candidates[:EVIDENCE_LIMIT]),
                            candidate_count=len(candidates))
        return evidence

    def _source_names(self, key):
        names = {item['id']: item['name'] for item in self.rules.get('sources', [])}
        return [names.get(src, src) for src in sorted(self.app_sources.get(key, ()))]

    def describe(self, key):
        if key == 'archive:domain':
            return 'Historical domain traffic', '仅识别域名（明细已归档）'
        if key.startswith('infrastructure:'):
            tag = key.split(':', 1)[1]
            return PROVIDER_NAMES.get(tag, tag), '基础设施归属，应用未识别'
        if key.startswith('organization:'):
            tag = key.split(':', 1)[1]
            return self.rules['labels'].get(tag, tag), '仅识别厂商，应用未识别'
        if key.startswith('community:'):
            tag = key.split(':', 1)[1]
            actual = self._source_names(key)
            detail = '服务归属' if 'Netify' in actual or not actual else '社区域名规则'
            if actual:
                detail += '（' + ' / '.join(actual) + '）'
            return self.rules['labels'].get(tag, tag), detail
        if key.startswith('domain:'):
            return key.split(':', 1)[1], '仅识别域名'
        if key.startswith('protocol:'):
            return PROTOCOL_NAMES.get(key.split(':', 1)[1], key), '仅识别协议，应用未识别'
        if key == 'Unknown':
            return '未识别目标', '未识别'
        return key.removeprefix('netify.').replace('-', ' ').title(), 'Netify 原生识别'

    @staticmethod
    def identification_level(key):
        if key == 'Unknown':
            return 'unknown'
        if key == 'archive:domain' or key.startswith(('domain:', 'infrastructure:', 'organization:')):
            return 'domain'
        if key.startswith('protocol:'):
            return 'protocol'
        return 'application'

    def describe_metadata(self, key):
        """Let each LuCI session translate labels without changing raw data.

        Keep describe() and the API's name/source fields backward-compatible.
        Source names are factual provenance and should never be translated.
        """
        if key == 'archive:domain':
            result = {'name_i18n': 'Historical domain traffic',
                      'source_type': 'archived_domain', 'source_names': []}
        elif key.startswith(('community:', 'organization:', 'infrastructure:')):
            kind, tag = key.split(':', 1)
            actual = self._source_names(key)
            if kind == 'community' and ('Netify' in actual or (
                    not actual and tag in ('icloud', 'itunes'))):
                kind = 'service'
            result = {'name_i18n': APP_NAME_MSGIDS.get(tag, '') if kind != 'infrastructure' else '',
                      'source_type': kind, 'source_names': actual}
        elif key.startswith('domain:'):
            result = {'name_i18n': '', 'source_type': 'domain', 'source_names': []}
        elif key.startswith('protocol:'):
            result = {'name_i18n': PROTOCOL_NAMES.get(key.split(':', 1)[1], ''),
                      'source_type': 'protocol', 'source_names': []}
        elif key == 'Unknown':
            result = {'name_i18n': 'Unknown destination', 'source_type': 'unknown', 'source_names': []}
        else:
            result = {'name_i18n': '', 'source_type': 'native', 'source_names': []}
        samples = self.app_evidence.get(key, {})
        evidence = [samples[item] for item in sorted(samples)]
        if result['source_type'] == 'domain':
            _, _, section, matched = self._classify_domain(key.split(':', 1)[1])
            reason = 'ambiguous' if section and len(self.rules[section][matched]) > 1 else 'community'
            evidence = [self._rule_evidence(section, matched, reason) if section else {
                'reason': 'rules_unavailable' if self.error else 'unmatched_domain'}]
        elif result['source_type'] == 'native':
            evidence = [{'reason': 'native'}]
        # Return independent JSON-ready values: a caller must not be able to
        # mutate cached explanations used by another row or later request.
        result['classification_evidence'] = [
            {field: list(value) if isinstance(value, tuple) else value
             for field, value in item.items()} for item in evidence]
        result['classification_evidence_truncated'] = key in self.evidence_truncated
        result['identification_level'] = self.identification_level(key)
        result['application_identified'] = result['identification_level'] == 'application'
        result['detection_reason'] = {
            'native': 'native_app', 'community': 'community_rule',
            'protocol': 'protocol_fallback', 'unknown': 'insufficient_metadata',
            'infrastructure': 'shared_infrastructure',
            'organization': 'organization_only', 'service': 'service_label',
            'archived_domain': 'archived_domain',
        }.get(result['source_type'], evidence[0]['reason'] if evidence else 'unmatched_domain')
        return result
