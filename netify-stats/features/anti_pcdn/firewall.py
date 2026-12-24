"""Optional, expiring exact-connection leases in an exclusively owned nft table.

Installing a verified rule does not prove packets use the software forward path.
Unsupported/offloaded/proxied paths veto new actions. Never disable acceleration,
change fw4 rules, flush conntrack or turn a connection decision into a host ban.
"""
import errno
import hashlib
import json
import math
import os
import re
import selectors
import shutil
import socket
import subprocess
import time

from . import conntrack, fast, wave
from .fast import (CONTINUING_PATH, EARLY_GROUP_UPLOAD, EARLY_PATH, FRESH_SAMPLE_SECONDS,
                   HANDOFF_PATH, HANDOFF_UPLOAD, MAX_POLL_GAP,
                   MIN_OTHER_RECEIVERS, OPEN_TOTAL, ROTATED_OPEN, SOCKET_OPEN, SOCKET_UPLOAD,
                   STAGGERED, STAGGERED_PEER_UPLOAD, LIVE_GROWTH, LIVE_SOCKET, WAITING_SOCKET, extended_gate,
                   LIVE_SECONDS, LIVE_RECEIVERS, LIVE_REPLY_LIMIT, LIVE_UPLOAD)
from .history import MIN_LIVE_GROWTH, MIN_PEER_UPLOAD

TABLE = "betterdpi_anti_pcdn"
OWNER = "BetterDPI Anti-PCDN leases v1"
MAX_LEASES = 256
MAX_DEVICE_LEASES = 32
MAX_WAVE_LEASES = 24
MAX_SCRIPT_BYTES = 16384
CAPABILITY_TTL = 5
INSPECTION_TTL = 30
MAX_AGE = 15
SCOPED_FORWARD_PRIORITY = 10
DROPPED_UPLOAD = "dropped_upload"
DROPPED_DOWNLOAD = "dropped_download"
GROWTH_GATE_SECONDS = 5
# nft JSON rounds the remaining lifetime down to whole seconds. A 1s
# binding can already read back as zero, which is never a valid lease.
MIN_READBACK_SECONDS = 2
HANDOFF_LEASE_SECONDS = 15
LIVE_LEASE_SECONDS = 24


class FirewallError(RuntimeError):
    pass


def recheck_short_upload(row, resolved, sampled_twice):
    """Confirm current direction and two separate increases on this kernel ID."""
    up, down = resolved.get('upload_bytes'), resolved.get('download_bytes')
    sampled_up, sampled_down = row.get('connection_upload_bytes'), row.get('connection_download_bytes')
    if (any(type(v) is not int or v < 0 for v in (up, down, sampled_up, sampled_down))
            or up < sampled_up or down < sampled_down):
        return 'counter_recheck_incomplete'
    extra_up, extra_down = up - sampled_up, down - sampled_down
    if (row['upload'] + extra_up < 4 * max(1, row['download'] + extra_down)
            or (extra_down >= MIN_LIVE_GROWTH and extra_up < 4 * extra_down)):
        return 'upload_direction_changed'
    if (not sampled_twice or row.get('threshold_basis') == OPEN_TOTAL) and (
            extra_up < MIN_LIVE_GROWTH or extra_up < 4 * extra_down):
        return 'awaiting_upload_growth'
    return ''


def packet_growth_limits(row, resolved):
    """Bounds for the very next upload burst, after a clean but flat exact GET."""
    if (row.get('aggregation') != 'cross_port'
            or row.get('metrics', {}).get('supporting_peers', 0) < MIN_OTHER_RECEIVERS
            or row['upload'] < MIN_LIVE_GROWTH or row['upload'] < 4 * max(1, row['download'])):
        return None
    checked_up, checked_down = resolved['upload_bytes'], resolved['download_bytes']
    sampled_up, sampled_down = row['connection_upload_bytes'], row['connection_download_bytes']
    # A small amount of ACK traffic can still arrive. Even at the maximum
    # allowed download, new upload must dominate since both sample and GET.
    max_down = checked_down + MIN_LIVE_GROWTH // 4
    min_up = max(checked_up + MIN_LIVE_GROWTH,
                 sampled_up + 4 * (max_down - sampled_down), 4 * max_down)
    return (min_up, max_down) if min_up < 2 ** 63 else None


def recheck_rotation(row, resolved, previous=None):
    """A keepalive cannot complete a two-sample upload or an old identity probe."""
    before, reverse = row.get('connection_upload_bytes'), row.get('connection_download_bytes')
    up, down = resolved.get('upload_bytes'), resolved.get('download_bytes')
    sent, received = row.get('upload'), row.get('download')
    last_up, last_down = row.get('latest_upload_bytes'), row.get('latest_download_bytes')
    samples = row.get('upload_observations')
    floor = fast.ROTATION_MINIMUM[row['detection_path']]
    if (any(type(n) is not int or not 0 <= n < 2**63 for n in
            (before, reverse, up, down, sent, received, last_up, last_down, samples))
            or samples < 2 or row.get('required_upload_bytes') != floor
            or not floor <= sent <= before <= up or not last_down <= received <= reverse <= down
            or not 0 < last_up <= sent):
        return 'counter_recheck_incomplete'
    delta_up, delta_down = up - before, down - reverse
    if (sent < 4 * max(1, received) or sent + delta_up < 4 * (received + delta_down)
            or last_up < 4 * last_down or delta_down >= MIN_LIVE_GROWTH and delta_up < 4 * delta_down):
        return 'upload_direction_changed'
    if last_up < MIN_LIVE_GROWTH and delta_up < max(MIN_LIVE_GROWTH, 4 * delta_down):
        return 'awaiting_upload_growth'
    if previous is not None:
        # A delayed dump may merely catch up with the previous GET. Reused
        # identity alone never replaces independently measured progress.
        du, dd = up - previous[0], down - previous[1]
        if min(du, dd) < 0:
            return 'counter_recheck_incomplete'
        if du < 4 * dd:
            return 'upload_direction_changed'
        if du < MIN_LIVE_GROWTH:
            return 'awaiting_upload_growth'
    return ''


def identity_growth_limits(row, resolved):
    """After recheck_rotation, a sparse upload can earn a short, per-packet gate.

    The older counter increase may predate the usual three-second pair.
    Only a new strongly asymmetric increment *after* the exact GET can drop.
    """
    history = row.get('history_metrics', {})
    minima = (('networks', fast.MIN_NETWORKS), ('serving_peers', fast.MIN_NETWORKS),
              ('distributed_upload', fast.MIN_GROUP_UPLOAD), ('active_observations', 3))
    if (row.get('identity_gate_allowed') is not True or not fast.unclassified_udp(row)
            or resolved.get('lan_direction') != 'original' or row.get('aggregation') != 'cross_port'
            or row['upload'] < fast.BALANCED_RATIO * max(1, row['download'])
            or not isinstance(history, dict)
            or any(type(history.get(k)) is not int or history[k] < minimum for k, minimum in minima)):
        return None
    return fast.strong_growth_limits(row['connection_upload_bytes'], row['connection_download_bytes'],
                                     resolved['upload_bytes'], resolved['download_bytes'])


def burst_limits(row, resolved, normal):
    """Alternative gates for a verified UDP upload that pauses between bursts.

    Extra return traffic must be paid for by at least 16 times as much
    additional upload, both since the last sample and since the final GET.
    """
    path = row.get('detection_path')
    rotation = isinstance(path, str) and path in fast.ROTATION_MINIMUM
    if (not normal or (not rotation and path not in (HANDOFF_PATH, CONTINUING_PATH))
            or (path == HANDOFF_PATH and not row.get('anchor_lease'))
            or extended_gate(row) or row.get('guards') or row.get('proto') != 17
            or row.get('decision') != 'block' or not row.get('threshold_met')
            or row.get('evidence_source') != 'conntrack_fast'
            or row.get('aggregation') != 'cross_port'
            or (not rotation and row.get('metrics', {}).get('supporting_peers', 0) < MIN_OTHER_RECEIVERS)):
        return ()
    up, down = resolved.get('upload_bytes'), resolved.get('download_bytes')
    before, reverse = row.get('connection_upload_bytes'), row.get('connection_download_bytes')
    if (any(type(v) is not int or v < 0 for v in (up, down, before, reverse))
            or up < before or down < reverse or up < 16 * max(1, down)
            or before < 16 * max(1, reverse)):
        return ()
    limits = []
    for allowance in (4096, 16384):
        ceiling = down + allowance
        floor = max(normal[0], up + 16*allowance, before + 16*(ceiling-reverse), 16*ceiling)
        if floor < 2**63 and ceiling > normal[1]:
            limits.append((floor, ceiling))
    return tuple(limits)


def fixed_gate(row):
    return row.get('detection_path') == EARLY_PATH and row.get('threshold_basis') in (fast.BALANCED, fast.RESUMED)


def uses_conditional_budget(lease):
    """Reserve half of each device's slots for independently earned rules."""
    return bool(lease.get('handoff_gate') or lease.get('fixed_growth_gate') or lease.get('identity_growth_gate'))


def handoff_growth_limits(row, resolved):
    """The first drop needs new directional bytes after this exact identity check."""
    up, down = resolved.get('upload_bytes'), resolved.get('download_bytes')
    before, reverse = row.get('connection_upload_bytes'), row.get('connection_download_bytes')
    if (any(type(v) is not int or not 0 <= v < 2**63 for v in (up, down, before, reverse))
            or up < before or down < reverse or row.get('aggregation') != 'cross_port'):
        return None
    if fixed_gate(row):
        return fast.balanced_growth_limits(row, resolved)
    if row.get('metrics', {}).get('supporting_peers', 0) < MIN_OTHER_RECEIVERS:
        return None
    basis = row.get('threshold_basis')
    if row.get('detection_path') == wave.PATH:
        metrics = row['metrics']
        if (basis not in ('wave_growth', 'wave_continuation')
                or basis == 'wave_continuation' and not row.get('anchor_lease')
                or not row.get('threshold_met') or row.get('decision') != 'block'
                or metrics.get('networks', 0) < wave.NETWORKS
                or metrics.get('distributed_upload', 0) < wave.MIN_EVIDENCE
                or metrics.get('active_observations', 0) < 3
                or metrics.get('upload', 0) < 8 * max(1, metrics.get('download', 0))
                or len(set(row.get('_support', ()))) < wave.NETWORKS - 1
                or not wave.MIN_GROWTH <= row['upload'] <= before
                or row['upload'] < 8 * max(row['download'], 1) or before < 8 * max(reverse, 1)
                or up < 8 * max(down, 1) or down - reverse > 1024 and up - before < 8*(down - reverse)):
            return None
        # The group authorizes preparation only. An exact member must keep
        # sending after the final GET, even if peers have spent the budget.
        ceiling = down + 2048
        floor = max(up + 16384, before + 8*(ceiling - reverse), 8*ceiling)
        return (floor, ceiling) if floor < 2**63 else None
    if extended_gate(row):
        metrics = row['metrics']
        waiting = basis == WAITING_SOCKET
        if waiting:
            if row.get('detection_path') != HANDOFF_PATH or not row.get('anchor_lease'):
                return None
        elif (metrics.get('networks', 0) < LIVE_RECEIVERS
              or metrics.get('supporting_peers', 0) < LIVE_RECEIVERS
              or metrics.get('distributed_upload', 0) < EARLY_GROUP_UPLOAD):
            return None
        if basis in (LIVE_SOCKET, WAITING_SOCKET):
            if (row.get('proto') != 17 or (not waiting and metrics.get('socket_witnesses', 0) < LIVE_RECEIVERS)
                    or not 0 < before < LIVE_UPLOAD or not 0 < reverse <= LIVE_REPLY_LIMIT):
                return None
        elif (basis != LIVE_GROWTH or not HANDOFF_UPLOAD <= row['upload'] <= before
              or row['upload'] < 8 * max(1, row['download']) or before < 8 * max(1, reverse)):
            return None
        if (down > LIVE_REPLY_LIMIT and up < 8 * down
                or down-reverse > 1024 and up-before < 8 * (down-reverse)):
            return None
        # Grant room for a request, then require a fresh, strongly asymmetric
        # burst after GET. Nothing drops on the basis of a handshake alone.
        ceiling = down + LIVE_UPLOAD // 8
        floor = max(up + LIVE_UPLOAD, 8 * ceiling, before + 8 * (ceiling - reverse))
        return (floor, ceiling) if floor < 2**63 else None
    early = row.get('detection_path') == EARLY_PATH
    if early:
        metrics = row['metrics']
        minimum = STAGGERED_PEER_UPLOAD if basis == STAGGERED else MIN_PEER_UPLOAD
        if (metrics.get('networks', 0) < 4 or metrics.get('distributed_upload', 0) < EARLY_GROUP_UPLOAD
                or row['upload'] < minimum or before < row['upload'] or reverse > before // 8
                or basis not in ('window_growth', STAGGERED)):
            return None
    elif not row.get('anchor_lease'):
        return None
    opening = basis in (SOCKET_OPEN, ROTATED_OPEN)
    if basis == ROTATED_OPEN and (before < HANDOFF_UPLOAD or before < 8 * max(1, reverse)):
        return None
    if not opening and (not early and basis != 'window_growth' or row['upload'] < HANDOFF_UPLOAD
                        or row['upload'] < 8 * max(1, row['download'])):
        return None
    if (down > 1024 and up < 8 * down) or (down - reverse > 1024 and up - before < 8 * (down - reverse)):
        return None
    growth = SOCKET_UPLOAD if opening else HANDOFF_UPLOAD
    # Count growth since the first exact sample once. Even a busy flow must
    # send fresh upload after the final GET before the kernel can drop it.
    max_down = down + MIN_LIVE_GROWTH // 8
    min_up = max(up + MIN_LIVE_GROWTH, before + growth, 8 * max_down, before + 8 * (max_down - reverse))
    return (min_up, max_down) if min_up < 2**63 else None


def run_bounded(args, data=None):
    """A bounded subprocess, including output size (communicate alone is unbounded)."""
    payload = data.encode() if data is not None else None
    if payload is not None and len(payload) > MAX_SCRIPT_BYTES:
        raise FirewallError("firewall command is too large")
    process = subprocess.Popen(args, stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output = bytearray()
    deadline = time.monotonic() + 1.0
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            if payload is not None:
                os.set_blocking(process.stdin.fileno(), False)
                selector.register(process.stdin, selectors.EVENT_WRITE)
                pending = memoryview(payload)
            while True:
                remaining = deadline - time.monotonic()
                ready = selector.select(remaining) if remaining > 0 else ()
                if not ready:
                    raise FirewallError("firewall command timed out")
                if ready[0][0].fileobj is process.stdin:
                    try:
                        pending = pending[os.write(process.stdin.fileno(), pending[:4096]):]
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        pending = b''
                    if not pending:
                        selector.unregister(process.stdin)
                        process.stdin.close()
                    continue
                part = os.read(process.stdout.fileno(), 65536)
                if not part:
                    break
                output.extend(part)
                if len(output) > 262144:
                    raise FirewallError("firewall output exceeds safety limit")
        process.wait(timeout=max(0.001, deadline - time.monotonic()))
        if process.returncode:
            raise FirewallError(output.decode("utf-8", "replace")[:240].strip() or "firewall command failed")
        return output.decode("utf-8", "strict")
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        process.stdout.close()
        if process.stdin and not process.stdin.closed:
            process.stdin.close()


def read_modules():
    with open("/proc/modules", encoding="ascii") as source:
        return source.read(262145)


def objects(document):
    if not isinstance(document, dict) or not isinstance(document.get("nftables"), list):
        raise FirewallError("invalid nft JSON document")
    if any(not isinstance(item, dict) or len(item) != 1 or not isinstance(next(iter(item.values())), dict)
           for item in document["nftables"]):
        raise FirewallError("invalid nft JSON record")
    return document["nftables"]


def owned_table(document):
    matches = [obj["table"] for obj in objects(document) if isinstance(obj, dict)
               and isinstance(obj.get("table"), dict) and obj["table"].get("family") == "inet"
               and obj["table"].get("name") == TABLE]
    if not matches:
        return False
    if len(matches) != 1 or matches[0].get("comment") != OWNER:
        raise FirewallError("Anti-PCDN table name is owned by another ruleset")
    return True


def physical_wan_ifindex(name):
    # A WAN zone can include a tunnel or bridge. In proxy coexistence mode,
    # accept only a standalone netdev backed by a hardware device.
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}", name):
        return None
    path = "/sys/class/net/" + name
    if not os.path.exists(path + "/device") or os.path.lexists(path + "/master"):
        return None
    try:
        return socket.if_nametoindex(name)
    except OSError:
        return None


def pppoe_ifindices(allowed_names, physical_names, interfaces, parents, resolve):
    """Corroborate a netifd PPPoE link using its hardware parent and default route."""
    result = set()
    for obj in interfaces:
        if not isinstance(obj, dict) or obj.get('proto') != 'pppoe' or obj.get('up') is not True:
            continue
        dev, parent = obj.get('l3_device'), obj.get('device')
        if (not isinstance(dev, str) or not isinstance(parent, str) or dev == parent
                or dev not in allowed_names or parent not in physical_names or parent not in parents
                or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}', dev)
                or not any(isinstance(route, dict) and type(route.get('mask')) is int
                           and route['mask'] == 0 and route.get('target') in ('0.0.0.0', '::')
                           for route in obj.get('route', []))):
            continue
        index = resolve(dev)
        if type(index) is int and 0 < index < 2**31:
            result.add(index)
    return result


def _ppp_index(name):
    link = '/sys/class/net/' + name
    try:
        if os.path.lexists(link + '/master'):
            return None
        with open(link + '/type', 'r') as f:
            if f.read(16).strip() != '512':  # ARPHRD_PPP
                return None
        return socket.if_nametoindex(name)
    except OSError:
        return None


def _pppoe_links(names, physical):
    try:
        with open('/proc/net/pppoe', 'r') as f:
            parents = {line.split()[-1] for line in f.read(16384).splitlines()[1:] if line.split()}
        if not parents.intersection(physical):
            return set()
        raw = run_bounded(['ubus', 'call', 'network.interface', 'dump'])
        interfaces = json.loads(raw)['interface']
        return pppoe_ifindices(names, physical, interfaces, parents, _ppp_index)
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        return set()


def wan_ifindices(records, resolve):
    indices = set()
    allowed_names, physical_names = set(), set()
    for item in records:
        rule = item.get("rule", {})
        if (rule.get("family"), rule.get("table"), rule.get("chain")) != ("inet", "fw4", "accept_to_wan"):
            continue
        # Read the ordinary fw4 zone accept rule. Reject conditional rules,
        # wildcards and named sets whose membership has not been resolved.
        expr = rule.get("expr", [])
        if not expr or any(not isinstance(part, dict) or len(part) != 1 for part in expr):
            continue
        matches = [part["match"] for part in expr if "match" in part]
        if (len(matches) != 1 or "accept" not in expr[-1]
                or any(not set(part) <= {"match", "counter", "accept"} for part in expr)):
            continue
        match = matches[0]
        if (not isinstance(match, dict) or match.get("left") != {"meta": {"key": "oifname"}}
                or match.get("op") not in ("==", "in")):
            continue
        value = match.get("right")
        names = value.get("set") if isinstance(value, dict) and set(value) == {"set"} else [value]
        if not isinstance(names, list) or len(names) > 32:
            continue
        for name in names:
            if isinstance(name, str):
                allowed_names.add(name)
                index = resolve(name)
                if type(index) is int and 0 < index < 2**31:
                    indices.add(index)
                    physical_names.add(name)
    if resolve is physical_wan_ifindex and allowed_names - physical_names:
        indices.update(_pppoe_links(allowed_names, physical_names))
    return tuple(sorted(indices))


def capability(document, modules, resolve_wan=physical_wan_ifindex):
    records = objects(document)
    if not any(obj.get("table", {}).get("family") == "inet" and obj.get("table", {}).get("name") == "fw4"
               for obj in records if isinstance(obj, dict)):
        raise FirewallError("only the OpenWrt fw4 forwarding path is supported")
    if not any(obj.get("chain", {}).get("family") == "inet" and obj.get("chain", {}).get("table") == "fw4"
               and obj["chain"].get("hook") == "forward" and obj["chain"].get("type") == "filter"
               and obj["chain"].get("prio") == 0 for obj in records if isinstance(obj, dict)):
        raise FirewallError("the fw4 forward hook is unavailable or has an unsupported priority")
    def features(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key in ("flowtable", "flow", "tproxy", "notrack"):
                    yield key
                yield from features(item)
        elif isinstance(value, list):
            for item in value:
                yield from features(item)
    rules = set(features(records))
    if rules.intersection(("flowtable", "flow", "notrack")):
        raise FirewallError("flow offload or untracked forwarding is not supported")
    if len(modules) > 262144:
        raise FirewallError("module inventory exceeds safety limit")
    names = [line.split()[0].lower() for line in modules.splitlines() if line.split()]
    if any(any(word in name for word in ("shortcut", "fast_classifier", "ecm", "nss", "sfe", "hwnat", "hnat"))
           for name in names):
        raise FirewallError("vendor accelerated forwarding is not supported")
    proxy_modules = {name for name in names if "tproxy" in name}
    if proxy_modules - {"nft_tproxy", "nf_tproxy_ipv4", "nf_tproxy_ipv6"}:
        raise FirewallError("legacy transparent proxy forwarding is not supported")
    indices = wan_ifindices(records, resolve_wan)
    if not indices and "tproxy" not in rules and not proxy_modules:
        return ()
    for item in records:
        chain = item.get("chain", {})
        if (chain.get("hook") == "forward" and chain.get("family") in ("inet", "ip", "ip6")
                and (chain.get("family"), chain.get("table")) != ("inet", TABLE)
                and (type(chain.get("prio")) is not int or chain["prio"] >= SCOPED_FORWARD_PRIORITY)):
            raise FirewallError("a later forward hook could change protected traffic marks")
    if not indices:
        raise FirewallError("TPROXY coexistence requires a verified physical WAN interface")
    return indices


def lease_chain(token, identifier, serial):
    return "lease_" + hashlib.sha256(repr((token, identifier, serial)).encode()).hexdigest()[:24]


def lease_script(name, interface, identity, identifier, seconds, lan_direction="original", wan_index=None,
                 count_connection=False, growth_limits=None, handoff=False, live=False, bursts=()):
    version, proto, src, sport, dst, dport = identity
    family = "ip" if version == 4 else "ip6"
    lines = ["add chain inet %s %s { comment %s; }" % (TABLE, name, json.dumps(OWNER))]
    if lan_direction not in ('original', 'reply') or (handoff and not growth_limits):
        raise FirewallError('missing exact direction or upload limits')
    if live and (not handoff or not wan_index or not count_connection):
        raise FirewallError('live distribution requires a verified direct uplink')
    if bursts and (not growth_limits or not wan_index or not count_connection or live or proto != 17):
        raise FirewallError('burst proof requires a verified direct UDP uplink')
    if handoff:
        lines.append("add set inet %s %s_live { typeof ct id; flags dynamic,timeout; timeout %ss; size 1; }"
                     % (TABLE, name, seconds))
        if not live:
            lines.append("add element inet %s pending_uploads { %d timeout %ss }"
                         % (TABLE, identifier, min(seconds, GROWTH_GATE_SECONDS)))
    # LAN ingress is the only eligible direction, including for peer-initiated
    # connections. Keep the paired audit counters compatible with old journals.
    if count_connection:
        for suffix in ('_up', '_down'):
            lines.append("add counter inet %s %s { comment %s; }" % (TABLE, name+suffix, json.dumps(OWNER)))
    wan_guard = " meta oif %d meta ipsec missing rt ipsec missing" % wan_index if wan_index else ""
    guard = ("add rule inet %s %s meta nfproto ipv%s meta l4proto %s ct direction %s meta iifname %s%s"
             " ct original %s saddr %s ct original proto-src %s ct original %s daddr %s"
             " ct original proto-dst %s meta length >= 256 meta mark 0 ct mark 0" %
             (TABLE, name, version, "tcp" if proto == 6 else "udp", lan_direction,
              json.dumps(interface), wan_guard, family, src, sport, family, dst, dport))
    connection_counter = " counter name " + name + "_up" if count_connection else ""
    verdict = "%s counter name %s drop comment %s" % (connection_counter, DROPPED_UPLOAD,
                                                    json.dumps(name + ":" + lan_direction))
    growth_guard = ""
    if growth_limits is not None:
        reverse = "reply" if lan_direction == "original" else "original"
        growth_guard = " ct %s bytes >= %d ct %s bytes <= %d" % (
            lan_direction, growth_limits[0], reverse, growth_limits[1])
    if handoff:
        # Never renew a lease. A live proof has its own short fixed expiry.
        reversal = " ct %s bytes <= %d" % (reverse, bursts[-1][1]) if bursts else ""
        lines.append(guard + " ct id @%s_live" % name + reversal + verdict)
        growth_guard = (("" if live else " ct id @pending_uploads") + growth_guard
                        + " add @%s_live { ct id timeout %ss }" % (name, seconds))
    lines.append(guard + growth_guard + verdict)
    # The ordinary opening gate keeps its five-second deadline. Only the
    # stricter burst gates can arm during the rest of a confirmed handoff.
    for floor, ceiling in bursts:
        extra = " ct %s bytes >= %d ct %s bytes <= %d" % (lan_direction, floor, reverse, ceiling)
        if handoff:
            extra += " add @%s_live { ct id timeout %ss }" % (name, seconds)
        lines.append(guard + extra + verdict)
    lines.append("add element inet %s by_id { %s timeout %ss : jump %s }" % (TABLE, identifier, seconds, name))
    return "\n".join(lines) + "\n"


def matching_element(document, chain, identifier):
    """Match an owned binding even during its last fractional second."""
    for obj in objects(document):
        record = obj.get("map", {})
        if record.get("family") != "inet" or record.get("table") != TABLE or record.get("name") != "by_id":
            continue
        if (record.get("map") != "verdict" or record.get("comment") != OWNER
                or record.get("type") != {"typeof": {"ct": {"key": "id"}}}
                or "timeout" not in record.get("flags", [])):
            raise FirewallError("kernel map did not preserve the owned expiring conntrack-ID type")
        for entry in record.get("elem", []):
            if not isinstance(entry, list) or len(entry) != 2 or not all(isinstance(item, dict) for item in entry):
                continue
            element = entry[0].get("elem", {})
            if not isinstance(element, dict) or not isinstance(entry[1].get("jump", {}), dict):
                continue
            if (element.get("val") == identifier and type(element.get("val")) is int
                    and entry[1].get("jump", {}).get("target") == chain):
                return element
    return None


def has_element(document, chain, identifier):
    """Only a positive remaining lifetime can validate a new installation."""
    element = matching_element(document, chain, identifier)
    return (element is not None and type(element.get("expires")) in (int, float)
            and element["expires"] > 0)


class Firewall:
    def __init__(self, runner=run_bounded, resolver=conntrack.lookup, neighbours=conntrack.neighbour,
                 modules=read_modules, nft=None, resolve_wan=physical_wan_ifindex, ip=None,
                 audit=None, wall=time.time):
        self.runner, self.resolver, self.neighbours, self.modules = runner, resolver, neighbours, modules
        self.nft = nft or shutil.which("nft") or "/usr/sbin/nft"
        # OpenWrt can keep the BusyBox applet first in PATH even after
        # ip-full is installed. The applet cannot perform an exact JSON GET.
        self.ip = (ip or shutil.which('/usr/libexec/ip-full') or shutil.which('ip-full')
                   or shutil.which('ip') or '/sbin/ip')
        self.resolve_wan = resolve_wan
        self.audit, self.wall = audit, wall
        self.serial = 0
        self.wan_scope = ()
        self.growth_gate_supported = None
        self.handoff_supported = None
        self.leases, self.probes, self.retired = {}, {}, {}
        self.ready = False
        self.last_cleanup = float("-inf")
        self.error = ""
        self.pending_identity = False
        self.install_outcome = None
        self.failed_member = None
        self.attempt_chain = None
        self.checked_at = float("-inf")
        self.inspected_at = float('-inf')
        self.inspection = {}
        self.drops = {direction: {"packets": 0, "bytes": 0} for direction in ("upload", "download")}
        self.drop_baseline = {}
        self.drop_counter_error = ""

    def _json(self, *args):
        try:
            return json.loads(self.runner([self.nft, "-j", *args]))
        except (ValueError, TypeError) as error:
            raise FirewallError("invalid nft JSON readback") from error

    def _apply(self, script):
        return self.runner([self.nft, "-f", "-"], script)

    @staticmethod
    def _counts(counters, name):
        values = tuple(counters[name][key] for key in ("packets", "bytes"))
        if any(type(value) is not int or value < 0 for value in values):
            raise FirewallError("invalid drop counter")
        return values

    def sample_drops(self):
        if not self.ready:
            return False
        try:
            since = self.wall()
            counters = {item["counter"]["name"]: item["counter"]
                        for item in objects(self._json("list", "counters", "inet", TABLE))
                        if "counter" in item and item["counter"].get("table") == TABLE
                        and item["counter"].get("family") == "inet"
                        and item["counter"].get("comment") == OWNER}
            current = {}
            for direction, name in (("upload", DROPPED_UPLOAD), ("download", DROPPED_DOWNLOAD)):
                current[direction] = self._counts(counters, name)
            for direction, values in current.items():
                previous = self.drop_baseline.get(direction, (0, 0))
                for key, value, old in zip(("packets", "bytes"), values, previous):
                    if value >= old:
                        self.drops[direction][key] += value - old
            self.drop_baseline = current
            self.drop_counter_error = ""
            if self.audit is not None:
                seen_at = self.wall()
                for lease in self.leases.values():
                    self._sample_lease(lease, counters, since, seen_at)
                for lease in self.retired.values():
                    if not lease['drop_final']:
                        lease['drop_final'] = self._sample_lease(lease, counters, since, seen_at)
            return True
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
            self.drop_counter_error = str(exc)[:160]
            return False

    def _sample_lease(self, lease, counters, since, seen_at):
        zero, first, last = lease['drop_zero'], lease['drop_first'], lease['drop_last']
        complete = True
        for direction, suffix in (("upload", "_up"), ("download", "_down")):
            try:
                packets, size = self._counts(counters, lease['chain'] + suffix)
            except (KeyError, FirewallError):
                self.drop_counter_error = 'connection drop counter unavailable'
                complete = False
                continue
            last[direction] = (packets, size, seen_at)
            if packets and direction not in first:
                lower = zero.get(direction, lease['submitted_at'])
                if self.audit('first_drop', seen_at, lease, direction=direction, packets=packets,
                              bytes=size, not_before=round(lower, 3) if lower <= seen_at else None):
                    first.add(direction)
                else:
                    complete = False
            elif not packets and direction not in first:
                zero[direction] = since
        return complete

    def _retire_lease(self, lease, reason, detached=False, **fields):
        lease.update(retired_reason=reason, detached=detached)
        self.retired[lease['chain']] = lease
        if self.audit is not None:
            self.audit('lease_retired', self.wall(), lease, reason=reason, **fields)

    def _finish_lease(self, lease, reason):
        if self.audit is not None:
            wall = self.wall()
            counts = {direction: {'packets': packets, 'bytes': size, 'sampled_at': round(at, 3)}
                      for direction, (packets, size, at) in lease['drop_last'].items()}
            self.audit('lease_closed', wall, lease, reason=reason, counts=counts,
                       complete=lease['drop_final'])

    def drop_status(self):
        return {**{key: dict(values) for key, values in self.drops.items()},
                "scope": "worker_session", "error": self.drop_counter_error}

    def inspect(self, now):
        """Read-only platform precheck, including in observation mode.

        Success never claims a particular tuple or hardware path can be blocked.
        This method neither creates the feature table nor probes a connection.
        """
        if not 0 <= now - self.inspected_at < INSPECTION_TTL:
            try:
                document = self._json('-t', 'list', 'ruleset')
                scope = capability(document, self.modules(), self.resolve_wan)
                owned_table(document)
                if self.leases and scope != self.wan_scope:
                    raise FirewallError("WAN forwarding scope changed while leases are active")
                self.inspection = dict(supported=True, reason='', scope='direct_wan' if scope else 'forward')
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                self.inspection = dict(supported=False, reason=str(exc)[:240])
            self.inspected_at = now
        return dict(self.inspection, age_seconds=round(max(0, now-self.inspected_at), 1),
                    read_only=True, connection_checks_complete=False)

    def _prepare(self, now):
        if now - self.checked_at < CAPABILITY_TTL:
            return
        document = self._json("-t", "list", "ruleset")
        scope = capability(document, self.modules(), self.resolve_wan)
        present = owned_table(document)
        if present and self.ready and scope != self.wan_scope:
            if not self.clear('wan_scope_changed'):
                raise FirewallError("changed WAN forwarding scope could not be cleared: " + self.error)
            present = False
        if not present:
            for lease in self.leases.values():
                self._finish_lease(lease, 'kernel_table_missing')
            for lease in self.retired.values():
                self._finish_lease(lease, lease['retired_reason'])
            self.retired.clear()
            self.ready = False
            self.leases.clear()
            self.drop_baseline.clear()
            priority = SCOPED_FORWARD_PRIORITY if scope else -5
            script = ("add table inet %s { comment %s; }\n"
                      "add chain inet %s forward { type filter hook forward priority %d; policy accept; }\n"
                      "add counter inet %s %s { comment %s; }\n"
                      "add counter inet %s %s { comment %s; }\n"
                      "add set inet %s pending_uploads { typeof ct id; flags timeout; gc-interval 1s; size %s; }\n"
                      "add map inet %s by_id { typeof ct id : verdict; flags timeout; gc-interval 1s; size %s; comment %s; }\n"
                      "add rule inet %s forward ct id vmap @by_id comment %s\n") % (
                          TABLE, json.dumps(OWNER), TABLE, priority,
                          TABLE, DROPPED_UPLOAD, json.dumps(OWNER), TABLE, DROPPED_DOWNLOAD, json.dumps(OWNER),
                          TABLE, MAX_LEASES,
                          TABLE, MAX_LEASES, json.dumps(OWNER), TABLE, json.dumps(OWNER))
            self.runner([self.nft, "-c", "-f", "-"], script)
            self._apply(script)
            if not owned_table(self._json("list", "tables")):
                raise FirewallError("owned table creation could not be verified")
            self.ready = True
        elif not self.ready:
            raise FirewallError("leftover Anti-PCDN rules require owned-table cleanup")
        self.wan_scope = scope
        self.checked_at = now

    def _route_wan(self, identity, interface):
        version, proto, source, sport, peer, dport = identity
        args = [self.ip, "-j", "-%d" % version, "route", "get", peer, "from", source,
                "iif", interface, "mark", "0", "ipproto", "tcp" if proto == 6 else "udp",
                "sport", str(sport), "dport", str(dport)]
        routes = json.loads(self.runner(args))
        if (not isinstance(routes, list) or len(routes) != 1 or not isinstance(routes[0], dict)
                or routes[0].get("type", "unicast") != "unicast"):
            raise FirewallError("the candidate has no verified direct WAN route")
        route = routes[0]
        if (route.get('dst', peer) != peer or route.get('from', source) != source
                or route.get('iif', interface) != interface or route.get('mark', 0) not in (0, '0', '0x0')
                or any(field in route for field in ('multipath','nexthops','encap'))):
            raise FirewallError('route does not match the exact unmarked LAN flow')
        dev = route.get('dev')
        index = self.resolve_wan(dev) if isinstance(dev, str) and dev != interface else None
        if (index is None and self.resolve_wan is physical_wan_ifindex and dev != interface
                and isinstance(dev, str) and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}', dev)):
            # Only an ifindex already validated by the current WAN capability
            # check is allowed. A device name alone never proves PPPoE.
            index = _ppp_index(dev)
        if index not in self.wan_scope:
            raise FirewallError("the candidate does not use a verified direct WAN interface")
        return index

    def _defer(self, reason):
        # These outcomes have their own audit entries and retry counters.
        # A deliberate wait or a direction veto is not an executor failure.
        self.pending_identity = True
        self.install_outcome = reason
        self.error = '' if reason in ('identity_wait', 'awaiting_upload_growth', 'upload_direction_changed',
                                      'handoff_expiring', 'handoff_direction_or_evidence_changed') else reason
        return None

    def _stage(self, row, seconds, now):
        """Prepare an exact lease and script, or decline during warmup/veto.

        All times are monotonic. Fresh growth in two kernel samples can satisfy
        the observation requirement. Every installation still resolves the
        exact identity immediately before writing; repeat calls never renew TTL.
        """
        self.pending_identity = False
        self.install_outcome = 'invalid_candidate'
        self.attempt_chain = None
        self.checked_upload = None
        growth_limits = None
        early = row.get('detection_path') == EARLY_PATH
        fixed = fixed_gate(row)
        resumed = fixed and row.get('threshold_basis') == fast.RESUMED
        rotation = isinstance(row.get('detection_path'), str) and row['detection_path'] in fast.ROTATION_MINIMUM
        live = extended_gate(row)
        grouped = row.get('detection_path') == wave.PATH
        handoff = early or live or grouped or row.get('detection_path') == HANDOFF_PATH
        started = time.monotonic()
        try:
            self.expire(now, cleanup=False)
            if row.get("guards") or ((rotation or fixed) and (
                    row.get('closed') or row.get('evidence_source') != 'conntrack_fast'
                    or row.get('threshold_met') is not True or row.get('decision') != 'block')):
                raise FirewallError("protected or incomplete candidate cannot be blocked")
            token = row.get("id")
            if not isinstance(token, str) or not 1 <= len(token) <= 128:
                raise FirewallError("invalid flow identity")
            if token in self.leases:
                if self.leases[token]["state"] != "installed":
                    raise FirewallError("unverified lease awaits cleanup or kernel expiry")
                return self.leases[token], None
            if type(seconds) is not int or not 30 <= seconds <= 600:
                raise FirewallError("block duration must be 30 to 600 seconds")
            observed = row.get("last_observed")
            if (type(observed) not in (int, float) or not math.isfinite(observed)
                    or not 0 <= now - observed <= (FRESH_SAMPLE_SECONDS if rotation or fixed else MAX_AGE)):
                self.install_outcome = 'candidate_stale'
                raise FirewallError("candidate observation is stale or missing")
            birth = row.get("birth")
            if type(birth) not in (int, float) or not math.isfinite(birth) or birth <= 0:
                raise FirewallError("flow birth identity is required")
            interface = row.get("interface", "")
            mac = row.get("mac", "")
            if (not isinstance(interface, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", interface)
                    or interface in (".", "..") or not isinstance(mac, str)
                    or not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac)
                    or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00"):
                raise FirewallError("invalid LAN interface or device MAC")
            identity = conntrack.flow_tuple(row)
            active = conditional = 0
            for lease in self.leases.values():
                if lease['mac'] == mac:
                    active += 1
                    conditional += uses_conditional_budget(lease)
            if len(self.leases) + len(self.retired) >= MAX_LEASES or active >= MAX_DEVICE_LEASES:
                self.install_outcome = 'kernel_lease_limit'
                raise FirewallError("active connection lease limit reached")
            room = conditional < MAX_DEVICE_LEASES // 2
            self.install_outcome = 'platform_check_failed'
            self._prepare(now)
            self.install_outcome = 'neighbour_unverified'
            if self.neighbours(identity[2], interface) != mac:
                raise FirewallError("current neighbour MAC does not match the scored device")
            self.install_outcome = 'conntrack_unverified'
            try:
                resolved = self.resolver(row)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    self.install_outcome = 'connection_ended'
                raise
            identifier = resolved.get("id")
            if row.get('evidence_source') == 'conntrack_fast' and (
                    type(row.get('ct_id')) is not int or identifier != row.get('ct_id')):
                self.install_outcome = 'connection_replaced'
                raise FirewallError('kernel counter identity changed before enforcement')
            lan_direction = resolved.get("lan_direction", "original")
            original = resolved.get("tuple")
            if (type(identifier) is not int or not 1 <= identifier <= 0xffffffff
                    or lan_direction not in ("original", "reply")
                    or original != (identity if lan_direction == "original" else conntrack.reverse(identity))):
                raise FirewallError("invalid exact conntrack identity")
            self.checked_upload = resolved.get('upload_bytes')
            self.install_outcome = 'direct_wan_unverified'
            wan_index = self._route_wan(identity, interface) if self.wan_scope else None
            fingerprint = (identifier, original, lan_direction, interface, mac, birth, wan_index, rotation)
            previous = self.probes.get(token)
            prior = row.get("prior_upload_observed")
            sampled_twice = (row.get("evidence_source") == "conntrack_fast"
                             and type(prior) in (int, float) and 0 < observed - prior <= MAX_POLL_GAP
                             and now - observed <= FRESH_SAMPLE_SECONDS)
            if handoff:
                deadline = observed + HANDOFF_LEASE_SECONDS if early else row.get('handoff_until')
                if resumed:
                    deadline = row.get('_resume_until')
                if type(deadline) in (int, float) and math.isfinite(deadline) and deadline - now < MIN_READBACK_SECONDS:
                    return self._defer('handoff_expiring')
                staggered_growth = (row.get('threshold_basis') == STAGGERED
                                    and row.get('latest_upload_bytes', 0) >= STAGGERED_PEER_UPLOAD)
                if (early and not (sampled_twice or staggered_growth) or row.get('evidence_source') != 'conntrack_fast'
                        or not wan_index or self.audit is None
                        or self.handoff_supported is False or (fixed and self.growth_gate_supported is False)
                        or type(deadline) not in (int, float)
                        or not math.isfinite(deadline)
                        or resumed and deadline > observed + fast.RESUME_WATCH_SECONDS
                        or live and deadline > now + LIVE_SECONDS):
                    return self._defer('handoff_unavailable')
                if not grouped and not room:
                    return self._defer('handoff_capacity')
                growth_limits = handoff_growth_limits(row, resolved)
                if growth_limits is None:
                    return self._defer('handoff_direction_or_evidence_changed')
                seconds = min(seconds, LIVE_LEASE_SECONDS if live else HANDOFF_LEASE_SECONDS, int(deadline - now))
                if grouped:
                    seconds = min(seconds, wave.WINDOW)
                # Fewer receivers or a resumed transfer must keep passing
                # the directional check on every packet. No latched verdict.
                if fixed:
                    handoff = False
                sampled_twice = True  # Authorizes only the kernel's conditional uplink test.
            elif rotation:
                earlier = previous[3] if previous and previous[0] == fingerprint else None
                reason = recheck_rotation(row, resolved, earlier)
                if reason:
                    if reason != 'awaiting_upload_growth' or row['latest_upload_bytes'] < MIN_LIVE_GROWTH:
                        self.probes.pop(token, None)
                    return self._defer(reason)
                if (not sampled_twice and room and wan_index and self.audit is not None
                        and self.growth_gate_supported is not False and self.handoff_supported is not False):
                    growth_limits = identity_growth_limits(row, resolved)
                    sampled_twice = growth_limits is not None
            elif row.get('evidence_source') == 'conntrack_fast' and row.get('detection_path') == CONTINUING_PATH:
                reason = recheck_short_upload(row, resolved, sampled_twice)
                if (reason == 'awaiting_upload_growth' and wan_index and self.audit is not None
                        and self.growth_gate_supported is not False):
                    growth_limits = packet_growth_limits(row, resolved)
                if reason and growth_limits is None:
                    return self._defer(reason)
                # A flat GET authorizes only a conditional uplink rule. It
                # cannot drop a packet until the kernel sees the next growth.
                sampled_twice = True
            if not sampled_twice:
                if previous is None or previous[0] != fingerprint:
                    if len(self.probes) >= MAX_LEASES:
                        self.probes.pop(next(iter(self.probes)))
                    totals = (resolved['upload_bytes'], resolved['download_bytes']) if rotation else None
                    self.probes[token] = (fingerprint, now, observed, totals)
                if (previous is None or previous[0] != fingerprint
                        or now - previous[1] < 2 or observed <= previous[2]):
                    return self._defer('identity_wait')
            self.install_outcome = 'conntrack_unverified'
            key = (identifier, original, interface)
            if any(lease["ct_id"] == identifier for lease in self.leases.values()):
                raise FirewallError("conntrack ID already has a lease under another flow identity")
            max_age = FRESH_SAMPLE_SECONDS if sampled_twice or rotation else MAX_AGE
            if now + time.monotonic() - started - observed > max_age:
                self.install_outcome = 'candidate_stale'
                raise FirewallError("candidate observation became stale during identity checks")
            self.serial += 1
            name = lease_chain(token, identifier, self.serial)
            if growth_limits is not None and not handoff:
                # A sparse transfer can pause longer than the opening gate.
                # All packets must still pass both counter checks until expiry.
                seconds = min(seconds, HANDOFF_LEASE_SECONDS if rotation else GROWTH_GATE_SECONDS)
            if resumed:
                seconds = min(seconds, int(deadline - now - (time.monotonic() - started)))
                if seconds < MIN_READBACK_SECONDS:
                    self.install_outcome = 'candidate_stale'
                    raise FirewallError('resume evidence expires before installation')
            self.attempt_chain = name
            bursts = burst_limits(row, resolved, growth_limits) if wan_index and self.audit is not None else ()
            script = lease_script(name, interface, original, identifier, seconds, lan_direction, wan_index,
                                  count_connection=self.audit is not None, growth_limits=growth_limits,
                                  handoff=handoff, live=live, bursts=bursts)
            support = self.handoff_supported if handoff else self.growth_gate_supported
            if growth_limits is not None and support is None:
                # Fail back to a fresh userspace GET if this kernel cannot
                # compile directional accounting. The check cannot install rules.
                try:
                    self.runner([self.nft, "-c", "-f", "-"], script)
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                    if handoff:
                        self.handoff_supported = False
                    else:
                        self.growth_gate_supported = False
                    self.pending_identity = True
                    self.install_outcome = 'awaiting_upload_growth'
                    self.error = 'packet_growth_check_unavailable'
                    return None
                if handoff:
                    self.handoff_supported = True
                else:
                    self.growth_gate_supported = True
            lease = {"id": token, "mac": mac, "expires": now + seconds, "score": row.get("score", 0),
                     "state": "installed", "key": key, "chain": name, "interface": interface,
                     "ct_id": identifier, "lan_direction": lan_direction, "ip": identity[2], "peer": identity[4],
                     "sport": identity[3], "dport": identity[5], "proto": identity[1],
                     "protocol": row.get("protocol", "")}
            if self.audit is not None:
                lease.update(submitted_at=self.wall(), drop_zero={}, drop_first=set(), drop_last={}, drop_final=False)
            if rotation or fixed:
                # Compiling the packet gate may take the remaining time.
                lease['_submit_by'] = started + observed + FRESH_SAMPLE_SECONDS - now
            if resumed:
                lease['_submit_by'] = min(lease['_submit_by'], started + deadline - now - seconds)
                lease['_expiry_cap'] = deadline
            if growth_limits is not None:
                lease['packet_growth'] = dict(min_upload=growth_limits[0], max_download=growth_limits[1],
                                              seconds=seconds)
                if bursts:
                    lease['packet_growth'].update(burst_limits=bursts, burst_seconds=seconds)
                if rotation:
                    lease['identity_growth_gate'] = True
                if fixed:
                    lease['fixed_growth_gate'] = True
                if handoff:
                    lease['handoff_gate'] = True
                    lease['packet_growth']['arm_seconds'] = seconds if live else min(seconds, GROWTH_GATE_SECONDS)
            lease.update(checked_upload=self.checked_upload, checked_download=resolved.get('download_bytes'))
            if grouped:
                lease.update(wave=row['cohort'], scope=row['scope'], wave_peers=frozenset(row['_support']),
                             derived=bool(row.get('anchor_lease')))
            return lease, script
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            self.error = str(error)[:240]
            # An ended connection never invalidates the platform capability
            # cache. Keep the original TTL and recheck each tuple independently.
            if self.install_outcome not in ('connection_ended','connection_replaced','candidate_stale'):
                self.checked_at = float("-inf")
            return None

    def _commit(self, plans, started):
        """Submit one bounded transaction and check every returned verdict."""
        script = ''.join(text for _, text in plans)
        if len(script.encode()) > MAX_SCRIPT_BYTES:
            self.install_outcome = 'batch_size'
            return False
        for lease, _ in plans:
            lease['submitted_at'] = self.wall()
        if any('_submit_by' in l and time.monotonic() > l['_submit_by'] for l, _ in plans):
            self.install_outcome = 'candidate_stale'
            self.error = 'candidate expired before submission'
            return False
        try:
            self.install_outcome = 'kernel_write_failed'
            self._apply(script)
            if any('_expiry_cap' in l and time.monotonic() > l['_submit_by'] for l, _ in plans):
                self.install_outcome = 'candidate_stale'
                raise FirewallError('resume evidence expired during submission')
            self.install_outcome = 'kernel_verification_failed'
            document = self._json('list', 'map', 'inet', TABLE, 'by_id')
            if not all(has_element(document, l['chain'], l['ct_id']) for l, _ in plans):
                raise FirewallError('kernel lease readback did not match the exact connection')
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            # A timeout may follow a commit. Undo *every* entry, including
            # those already verified, and keep uncertain IDs out of scoring.
            self.error = str(exc)[:240]
            self.checked_at = float('-inf')
            for lease, _ in plans:
                lease['expires'] += math.ceil(time.monotonic() - started)
                if not self._rollback(lease):
                    self.install_outcome = 'rollback_pending'
                    self.error = 'lease verification and rollback failed; kernel TTL still bounds expiry'
                    lease['state'] = 'unverified_cleanup_pending'
                    self.leases[lease['id']] = lease
                    if self.audit is not None:
                        self.audit('rollback_pending', self.wall(), lease, reason=self.install_outcome)
            return False
        self.error, self.install_outcome = '', 'installed'
        for lease, _ in plans:
            lease['expires'] += math.ceil(time.monotonic() - started)
            if '_expiry_cap' in lease:
                lease['expires'] = min(lease['expires'], lease['_expiry_cap'])
            self.leases[lease['id']] = lease
            self.probes.pop(lease['id'], None)
            if self.audit is not None:
                self.audit('lease_installed', self.wall(), lease, connection_upload_bytes_at_check=lease['checked_upload'],
                           connection_download_bytes_at_check=lease['checked_download'], upload_only=True,
                           lan_direction=lease['lan_direction'], submitted_at=round(lease['submitted_at'], 3),
                           **{k: lease[k] for k in ('packet_growth', 'identity_growth_gate', 'fixed_growth_gate')
                              if k in lease})
        return True

    def install(self, row, seconds, now):
        if row.get('detection_path') == wave.PATH:
            return None
        started = time.monotonic()
        plan = self._stage(row, seconds, now)
        if plan and (plan[1] is None or self._commit([plan], started)):
            return plan[0]
        return None

    def install_wave(self, rows, seconds, now, current):
        """Only individual, verified direct-WAN identities enter the batch."""
        self.failed_member = None
        self.install_outcome = 'batch_invalidated'
        if not rows or len(rows) > wave.BATCH or not self.audit or not current():
            return []
        self.expire(now, cleanup=False)
        scope = wave.scope(rows[0])
        count = sum(l['mac'] == scope[1] for l in self.leases.values())
        active = sum(l['mac'] == scope[1] and 'wave' in l for l in self.leases.values())
        if (count + len(rows) > MAX_DEVICE_LEASES or active + len(rows) > MAX_WAVE_LEASES
                or len(self.leases) + len(self.retired) + len(rows) > MAX_LEASES
                or len({r['ct_id'] for r in rows}) != len(rows)
                or len({r['id'] for r in rows}) != len(rows)):
            self.install_outcome = 'batch_capacity'
            return []
        started = time.monotonic()
        plans = []
        for row in rows:
            if (row.get('detection_path') != wave.PATH or wave.scope(row) != scope
                    or row.get('closed') or row['id'] in self.leases or not current()):
                self.install_outcome = 'batch_invalidated'
                return []
            plan = self._stage(row, seconds, now)
            if not plan or not plan[1]:
                self.failed_member = row['id']
                return []
            plans.append(plan)
        if not current() or now + time.monotonic() - started - min(r['last_observed'] for r in rows) > wave.MAX_SAMPLE_GAP:
            self.install_outcome = 'batch_stale'
            return []
        return [l for l, _ in plans] if self._commit(plans, started) else []

    def _rollback(self, lease):
        try:
            self._delete_element(lease)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            if self.audit is None or 'No such file or directory' not in str(error):
                return False
            # A missing object may also mean a partial prior cleanup. Defer
            # removal only after proving no live verdict points at this chain.
            try:
                document = self._json('list', 'map', 'inet', TABLE, 'by_id')
                if matching_element(document, lease['chain'], lease['ct_id']) is not None:
                    return False
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                return False
            self._retire_lease(lease, self.install_outcome)
            return True
        if self.audit is not None:
            self._retire_lease(lease, self.install_outcome, detached=True)
        return True

    def _delete_element(self, lease):
        self._apply("delete element inet %s by_id { %s }\ndelete chain inet %s %s\n" % (TABLE, lease["ct_id"], TABLE, lease["chain"]))

    def release(self, token, now, reason='manual_release', **fields):
        lease = self.leases.get(token)
        if lease is None:
            return False
        try:
            if owned_table(self._json("list", "tables")):
                document = self._json("list", "map", "inet", TABLE, "by_id")
                # A zero in nft's seconds field can still mean 999 ms of
                # actual drops. Withdraw by exact identity, even in that case.
                bound = matching_element(document, lease["chain"], lease["ct_id"]) is not None
                if bound:
                    try:
                        self._delete_element(lease)
                    except FirewallError as error:
                        if 'No such file or directory' not in str(error):
                            raise
                        # Natural expiry can race the delete. Accept that
                        # race only after verifying the binding is gone.
                        current = self._json('list', 'map', 'inet', TABLE, 'by_id')
                        if matching_element(current, lease["chain"], lease["ct_id"]) is not None:
                            raise
                        bound = False
                if not bound or self.audit is not None:
                    self._retire_lease(lease, reason, detached=bound, **fields)
            else:
                self._finish_lease(lease, 'kernel_table_missing')
            self.leases.pop(token, None)
            self.probes.pop(token, None)
            self.error = ""
            return True
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            self.error = str(error)[:240]
            return False

    def expire(self, now, cleanup=True):
        expired = [token for token, lease in self.leases.items() if lease["expires"] <= now]
        for token in expired:
            lease = self.leases.pop(token)
            self._retire_lease(lease, 'ttl_expired')
        if cleanup and self.retired and now - self.last_cleanup >= 3:
            self.last_cleanup = now
            try:
                if owned_table(self._json("list", "tables")):
                    self._reap()
                else:
                    for lease in self.retired.values():
                        self._finish_lease(lease, lease['retired_reason'])
                    self.retired.clear()
                    self.ready = False
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                self.error = "expired chain cleanup pending: " + str(error)[:180]
        self.probes = {token: probe for token, probe in self.probes.items() if now - probe[1] <= 30}
        return expired

    def _reap(self):
        if self.audit is not None and any(not lease['drop_final'] for lease in self.retired.values()):
            self.sample_drops()
        lines = []
        # Keep cleanup chunks small even with one private trigger set per ID.
        chains = list(self.retired)[:14 if self.audit is not None else 32]
        for chain in chains:
            if not self.retired[chain]['detached']:
                lines.append('delete chain inet %s %s\n' % (TABLE, chain))
            if self.retired[chain].get('handoff_gate'):
                lines.append('delete set inet %s %s_live\n' % (TABLE, chain))
            if self.audit is not None:
                lines.extend('delete counter inet %s %s%s\n' % (TABLE, chain, suffix) for suffix in ('_up', '_down'))
        try:
            self._apply(''.join(lines))
        except FirewallError as error:
            if 'No such file or directory' not in str(error):
                raise
            # An unacknowledged transaction may never have created the chain
            # or its counters. Reconcile once using the bounded owned table.
            records = objects(self._json('-t', 'list', 'table', 'inet', TABLE))
            names = {obj[kind].get('name') for obj in records for kind in ('counter', 'chain', 'set') if kind in obj}
            remaining = [line for line in lines if line.split()[-1] in names]
            if remaining:
                self._apply(''.join(remaining))
        for chain in chains:
            lease = self.retired.pop(chain)
            self._finish_lease(lease, lease['retired_reason'])

    def clear(self, reason='worker_cleanup'):
        try:
            present = owned_table(self._json("list", "tables"))
            if present:
                self.sample_drops()
                self._apply("delete table inet %s\n" % TABLE)
            for lease in self.leases.values():
                self._finish_lease(lease, reason if present else 'kernel_table_missing')
            for lease in self.retired.values():
                self._finish_lease(lease, lease['retired_reason'])
            self.leases.clear()
            self.probes.clear()
            self.retired.clear()
            self.ready = False
            self.wan_scope = ()
            self.drop_baseline.clear()
            self.checked_at = float("-inf")
            self.error = ""
            return True
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            self.error = str(error)[:240]
            return False
