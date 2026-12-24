"""Read-only REDIRECT attribution. No payload inspection or proxy API access."""
import re
import os
import errno
import ipaddress
import select
import socket
import struct
import subprocess
import time
from collections import OrderedDict, Counter
from netify_accounting import _attributes, _kernel_get

_ENDPOINTS = re.compile(r'src=(\S+) dst=(\S+) sport=(\d+) dport=(\d+)')


def connection_tuple(flow):
    return (flow.get('ip_protocol'), flow.get('local_ip'), flow.get('local_port'),
            flow.get('other_ip'), flow.get('other_port'))


def _tuples(line):
    fields = line.split(None, 3)
    if len(fields) < 4 or fields[2] not in ('tcp', 'udp'):
        return 0, ()
    sides = _ENDPOINTS.findall(line)
    if len(sides) != 2:
        return 0, ()
    return (6 if fields[2] == 'tcp' else 17), sides



def _event_tuple(raw, family):
    parts = dict(_attributes(raw))
    ip, transport = dict(_attributes(parts[1])), dict(_attributes(parts[2]))
    proto = transport[1][0]
    if proto not in (6, 17) or parts.get(3, b'\0\0') != b'\0\0':
        return None
    first = 1 if family == socket.AF_INET else 3
    return proto, (socket.inet_ntop(family, ip[first]), socket.inet_ntop(family, ip[first+1]),
                   str(struct.unpack('!H', transport[2])[0]), str(struct.unpack('!H', transport[3])[0]))


def connection_events(data):
    """Decode only original/reply tuples from kernel notifications, never counters."""
    offset = 0
    while offset+16 <= len(data):
        size, kind, flags, _, _ = struct.unpack_from('=IHHII', data, offset)
        if size < 16 or offset+size > len(data):
            raise ValueError('Invalid event length')
        body = data[offset+16:offset+size]
        offset += (size+3) & ~3
        if kind not in (0x100, 0x102) or len(body) < 4 or body[0] not in (2, 10):
            continue
        fields = dict(_attributes(body[4:]))
        if fields.get(18, b'\0\0') != b'\0\0' or not {1, 2}.issubset(fields):
            continue
        a = _event_tuple(fields[1], body[0])
        b = _event_tuple(fields[2], body[0])
        if a and b and a[0] == b[0]:
            yield a[0], (a[1], b[1]), kind == 0x102, bool(flags & 0x400)


def local_source(address):
    """Require local delivery plus the exact preferred source for this host route."""
    addr = ipaddress.ip_address(address)
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
        return False
    family = socket.AF_INET if addr.version == 4 else socket.AF_INET6
    body = struct.pack('=BBBBBBBBI', family, addr.max_prefixlen, 0, 0, 0, 0, 0, 0, 0)
    body += struct.pack('=HH', len(addr.packed)+4, 1) + addr.packed
    data = _kernel_get(26, 24, family, body)
    if not data or data[23] != 2:
        return False
    attrs = dict(_attributes(data[28:]))
    return attrs.get(1) == addr.packed and attrs.get(7) == addr.packed


def outbound_socket_snapshot():
    """Bound the extra ownership scan to 150 ms and 512 KiB of output.

    Failure only makes WAN ownership unknown; it must not block capture while
    a router with many local sockets runs a long process listing.
    """
    command = ['netstat', '-antup']
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    deadline = time.monotonic()+.15
    output = bytearray()
    try:
        while True:
            remaining = deadline-time.monotonic()
            if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                raise subprocess.TimeoutExpired(command,.15)
            chunk = os.read(process.stdout.fileno(),65536)
            if not chunk:
                break
            output.extend(chunk)
            if len(output) > 512*1024:
                raise ValueError('Socket ownership snapshot exceeded its limit')
        code = process.wait(timeout=max(.001,deadline-time.monotonic()))
        if code:
            raise subprocess.CalledProcessError(code,command)
        return output.decode('utf-8',errors='replace')
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdout.close()


class RedirectMap:
    def __init__(self):
        self.entries = {}
        self.ports = set()
        self.updated = -100
        self.ports_updated = -100
        self.error = ''
        self.want_egress = False
        self.egress_entries = {}
        self.socket_owners = {}
        self.owners_updated = float('-inf')
        self.clients = OrderedDict()
        self.egress_updated = float('-inf')
        self.egress_error = ''
        self.tunnel_clients = OrderedDict()
        self.tunnel_nat = {}
        self.local_queries = set()
        self.local_pairs = {}
        self.recent = OrderedDict()
        self.event_stats = Counter()
        self.local_addresses = OrderedDict()
        self.event_socket = None
        self.owner_requested = False
        self.bound_services = set()
        self.last_owner_attempt = float('-inf')

    def open_events(self):
        self.close_events()
        try:
            listener = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
            self.event_socket = listener
            listener.setblocking(False)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256*1024)
            listener.bind((0, 7))  # Conntrack NEW, UPDATE and DESTROY.
        except (OSError, AttributeError):
            self.event_stats['unavailable'] += 1
            self.close_events()

    def close_events(self):
        if self.event_socket is not None:
            self.event_socket.close()
        self.event_socket = None
        self.recent.clear()

    def drain_events(self):
        # Do not let a busy conntrack feed starve the Netify stream.
        deadline = time.monotonic()+.003
        for _ in range(96):
            if time.monotonic() >= deadline:
                return
            try:
                buf, _, flags, sender = self.event_socket.recvmsg(65536)
                if sender[0] or flags & socket.MSG_TRUNC:
                    raise ValueError('Incomplete notification')
                for event in connection_events(buf):
                    self.observe_event(*event)
            except BlockingIOError:
                return
            except (KeyError, IndexError, struct.error, ValueError, OSError) as exc:
                self.recent.clear()
                self.event_stats['gaps'] += 1
                if isinstance(exc, OSError) and exc.errno != errno.ENOBUFS:
                    self.close_events()
                return

    def observe_event(self, proto, sides, closed=False, created=False):
        (client, peer, cp, dp), (server, external, sp, ep) = sides
        if (server, sp) != (peer, dp):
            return  # Destination translation is handled by REDIRECT accounting.
        now = time.monotonic()
        self.event_stats['events'] += 1
        original = (proto, client, int(cp), peer, int(dp))
        outside = (proto, external, int(ep), peer, int(dp))
        # Index both directions so that the device can be identified after
        # the kernel event. A changed mapping invalidates the old evidence.
        record = (now, sides, closed)
        for key in {original, outside}:
            prior = self.recent.get(key)
            if prior and now-prior[0] < 35 and prior[1] != sides:
                self.recent[key] = (now, None, True)
            else:
                self.recent[key] = record
            self.recent.move_to_end(key)
            if created:
                self.egress_entries.pop(key, None)
                self.socket_owners.pop(key, None)
        while len(self.recent) > 8192:
            self.recent.popitem(last=False)
            self.event_stats['evictions'] += 1

    def _recent(self, key):
        entry = self.recent.get(key)
        if entry and 0 <= time.monotonic()-entry[0] < (35 if entry[2] else 120):
            return entry
        return None

    def refresh_owners(self, now):
        if not self.owner_requested or now-self.last_owner_attempt < 8:
            return
        self.owner_requested = False
        self.last_owner_attempt = now
        try:
            self._apply_sockets(outbound_socket_snapshot())
            self.ports_updated = self.owners_updated = now
        except (OSError, ValueError, subprocess.SubprocessError):
            self.event_stats['owner_errors'] += 1

    def track_tunnel_client(self, address):
        self.tunnel_clients[address] = None
        self.tunnel_clients.move_to_end(address)
        if len(self.tunnel_clients) > 256:
            self.tunnel_clients.popitem(last=False)

    def _map_tunnel_nat(self, aliases, proto, sides):
        # A remote subnet can initiate a connection to a LAN device. The
        # incoming packet then has the router's SNAT address on the LAN,
        # while the device's outgoing packet still has the original peer.
        (src, dst, sp, dp), (device, gateway, port, translated) = sides
        if (dst not in self.tunnel_clients or dst != device or dp != port
                or src == gateway or len(aliases) >= 2048):
            return
        original = (proto, device, int(port), src, int(sp))
        rewritten = (proto, device, int(port), gateway, int(translated))
        for key, view in ((original, 'original'), (rewritten, 'snat')):
            value = (original, view)
            aliases[key] = value if aliases.get(key, value) == value else None

    def tunnel_alias(self, key):
        proto, ip, port, remote, dp = key
        event = self._recent((proto, remote, dp, ip, port))
        if event:
            if not event[1]:
                return None
            aliases = {}
            self._map_tunnel_nat(aliases, proto, event[1])
            if key in aliases:
                self.event_stats['tunnel_hits'] += 1
            return aliases.get(key)
        if 0 <= time.monotonic()-self.egress_updated < 35:
            return self.tunnel_nat.get(key)

    @staticmethod
    def parse(line, ports):
        proto, sides = _tuples(line)
        return RedirectMap._redirect(sides, ports) if proto == 6 else []

    @staticmethod
    def _redirect(sides, ports):
        (client, remote, cp, rp), (router, reply_client, proxy_port, reply_cp) = sides
        if (client != reply_client or cp != reply_cp or remote == router
                or int(proxy_port) not in ports):
            return []
        identity = (6, client, int(cp), remote, int(rp))
        result = []
        for role, a, ap, b, bp in (('original', client, int(cp), remote, int(rp)),
                                    ('redirect', client, int(cp), router, int(proxy_port))):
            for left, lp, right, rport, local_client in ((a, ap, b, bp, True), (b, bp, a, ap, False)):
                result.append(((6, left, lp, right, rport), {
                    'role': role, 'local_client': local_client, 'client': client,
                    'remote': remote, 'connection': identity}))
        return result

    def observe_client(self, ip, mac):
        if ip and mac:
            self.clients[ip] = (mac, time.monotonic())
            self.clients.move_to_end(ip)
            if len(self.clients) > 4096:
                self.clients.popitem(last=False)

    def _apply_sockets(self, output):
        services = set()
        self.ports, self.socket_owners = self.socket_snapshot(output, services)
        self.bound_services = services

    def local_service(self, key):
        """Called only after a kernel local route and no known tunnel alias.

        A router-originated connection need not have a listening socket.
        Require its exact inverse or a fresh connected socket in that case.
        Neither an ambiguous NAT mapping nor a proxy listener is a local hit.
        """
        proto, client, sport, address, port = key
        if proto == 6 and port in self.ports:
            return False
        reverse = (proto, address, port, client, sport)
        outgoing, incoming = self._recent(key), self._recent(reverse)
        if outgoing or incoming:
            direct = (client, address, str(sport), str(port))
            reply = (address, client, str(port), str(sport))
            if ((outgoing and outgoing[1] != (direct, reply))
                    or (incoming and incoming[1] != (reply, direct))):
                return False
            return 'local_reverse' if incoming else 'local_direct'
        now = time.monotonic()
        if 0 <= now-self.egress_updated < 35:
            if key in self.tunnel_nat:
                return False
            if key in self.local_pairs:
                return self.local_pairs[key]
        if 0 <= now-self.owners_updated < 35:
            if self.socket_owners.get(reverse):
                return 'local_socket'
            if any((proto, ip, port) in self.bound_services
                   for ip in (address, '::' if ':' in address else '0.0.0.0', '*')):
                return 'local_listener'
        # Piggyback on the existing WAN pass. Never retain the full set of
        # local conntrack records or initiate a scan for one unresolved flow.
        if self.want_egress and len(self.local_queries) < 512:
            self.local_queries.add(key)
        return False

    @staticmethod
    def _local_pair(wanted, matched, proto, sides):
        (client, server, cp, sp), (src, dst, rp, dp) = sides
        if (server, client, sp, cp) != (src, dst, rp, dp):
            return
        forward = (proto, client, int(cp), server, int(sp))
        reverse = (proto, server, int(sp), client, int(cp))
        if forward in wanted:
            matched[forward] = 'local_direct'
        if reverse in wanted:
            matched[reverse] = 'local_reverse'

    @staticmethod
    def socket_snapshot(output, services=None):
        ports, owners = set(), {}
        for line in output.splitlines():
            fields = line.split()
            if len(fields) < 6 or fields[0] not in ('tcp', 'tcp6', 'udp', 'udp6'):
                continue
            owner = fields[-1].split('/')[-1]
            if '/' not in fields[-1] or owner == '-':
                continue
            try:
                local, lp = fields[3].rsplit(':', 1)
                remote, rp = fields[4].rsplit(':', 1)
                if services is not None and len(services) < 2048:
                    if fields[0].startswith('udp') and (rp == '*' or rp == '0'):
                        services.add((17, local.strip('[]'), int(lp)))
                    elif fields[0].startswith('tcp') and fields[5] == 'LISTEN':
                        services.add((6, local.strip('[]'), int(lp)))
                if fields[0].startswith('tcp') and len(fields) >= 7 and fields[5] == 'LISTEN':
                    if owner in ('clash', 'mihomo', 'sing-box', 'xray'):
                        ports.add(int(lp))
                    continue
                # A wildcard UDP socket does not prove who owns a particular
                # remote connection. Only keep complete, exact tuples.
                if remote in ('*', '0.0.0.0', '::', '[::]') or rp == '*':
                    continue
                proto = 6 if fields[0].startswith('tcp') else 17
                key = (proto, local.strip('[]'), int(lp), remote.strip('[]'), int(rp))
                if key in owners and owners[key] != owner:
                    owners[key] = None  # Ambiguous ownership is not evidence.
                else:
                    owners[key] = owner[:64]
            except (ValueError, IndexError):
                continue
        return ports, owners

    @staticmethod
    def egress_tuple(line, clients, now):
        proto, sides = _tuples(line)
        return RedirectMap._egress(proto, sides, clients, now) if proto else []

    @staticmethod
    def _egress(proto, sides, clients, now):
        (client, remote, cp, rp), (reply_remote, external, reply_rp, external_cp) = sides
        observed = clients.get(client)
        # Only an observed LAN source plus an exact unretranslated destination
        # proves forwarding here. Do not infer it merely from ip_nat=true.
        if not observed or now-observed[1] > 120 or remote != reply_remote or rp != reply_rp:
            return []
        target = (client, observed[0])
        return [((proto, external, int(external_cp), remote, int(rp)), target),
                ((proto, client, int(cp), remote, int(rp)), target)]

    def refresh(self):
        now = time.monotonic()
        if now-self.updated < 1:
            return
        self.updated = now
        scan_egress = self.want_egress and now-self.egress_updated >= 30
        owner_error = ''
        if scan_egress:
            self.last_owner_attempt = now
            self.owner_requested = False
            try:
                output = outbound_socket_snapshot()
                self._apply_sockets(output)
                self.ports_updated = self.owners_updated = now
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                self.socket_owners = {}
                self.owners_updated = float('-inf')
                owner_error = str(exc)
        try:
            if now-self.ports_updated >= 30:
                # The optional WAN ownership scan must not degrade established
                # LAN REDIRECT attribution if it times out or is unsupported.
                output = subprocess.check_output(['netstat', '-lntp'], text=True,
                                                 timeout=2, stderr=subprocess.PIPE)
                self.ports, _ = self.socket_snapshot(output)
                self.ports_updated = now
            entries, egress, aliases, direct = {}, {}, {}, {}
            scan_started = time.monotonic()
            limited = False
            if self.ports or scan_egress:
                # A REDIRECT reply must originate from a listener. Skip tuple
                # parsing on other rows, but keep the full periodic WAN pass.
                listener = None if scan_egress else re.compile(r'sport=0*(?:' + '|'.join(map(str, self.ports)) + ') ')
                with open('/proc/net/nf_conntrack') as handle:
                    for number, line in enumerate(handle):
                        proto, sides = _tuples(line) if listener is None or listener.search(line) else (0, ())
                        if proto == 6 and self.ports:
                            entries.update(self._redirect(sides, self.ports))
                        if scan_egress and proto:
                            if self.local_queries:
                                self._local_pair(self.local_queries, direct, proto, sides)
                            if self.tunnel_clients:
                                self._map_tunnel_nat(aliases, proto, sides)
                            for key, value in self._egress(proto, sides, self.clients, now):
                                if key in egress and egress[key] != value:
                                    egress[key] = None
                                else:
                                    egress[key] = value
                        if scan_egress and not self.ports and number % 256 == 255 and time.monotonic()-scan_started >= .05:
                            limited = True
                            break
                        if len(entries) >= 32768 or len(egress) >= 32768 or number >= 32767:
                            limited = True
                            break
            self.entries = entries
            self.error = ''
            if scan_egress:
                self.egress_entries = egress
                self.tunnel_nat = aliases if not limited else {}
                self.local_pairs = direct if not limited else {}
                self.local_queries.clear()
                self.egress_updated = now
                self.egress_error = owner_error or ('Connection tracking snapshot reached its limit.' if limited else '')
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            self.entries = {}
            self.error = str(exc)
            if scan_egress:
                self.egress_entries = {}
                self.tunnel_nat = {}
                self.local_pairs.clear()
                self.egress_updated = now
                self.egress_error = '; '.join(value for value in (owner_error,str(exc)) if value)

    def router_origin(self, flow):
        key = connection_tuple(flow)
        event = self._recent(key)
        if not event or not event[1] or key[1] in self.clients:
            return False
        # An exact *original* tuple, its untranslated inverse and a kernel
        # local host route are all required. A WAN IP alone is not proof.
        _, src, sp, dst, dp = key
        if event[1] != ((src, dst, str(sp), str(dp)), (dst, src, str(dp), str(sp))):
            return False
        now = time.monotonic()
        checked, valid = self.local_addresses.get(src, (float('-inf'), False))
        if now-checked >= 15:
            try:
                valid = local_source(src)
            except (OSError, ValueError, TypeError, AttributeError, OverflowError):
                valid = False
            self.local_addresses[src] = (now, valid)
            self.local_addresses.move_to_end(src)
            if len(self.local_addresses) > 128:
                self.local_addresses.popitem(last=False)
        return valid

    def egress_lookup(self, flow):
        key = connection_tuple(flow)
        try:
            now = time.monotonic()
            owner = self.socket_owners.get(key) if now-self.owners_updated < 30 else None
            client = self.egress_entries.get(key) if now-self.egress_updated < 30 else None
            event = self._recent(key)
            if event:
                if not event[1]:
                    return None, None
                client = dict(self._egress(key[0], event[1], self.clients, now)).get(key)
                if client and not owner:
                    self.event_stats['forward_hits'] += 1
            if not owner and not client and key[0] == 6:
                self.owner_requested = True
            if owner and client:
                return None, None
            return owner, client
        except TypeError:
            return None, None

    def lookup(self, key):
        # The map only contains TCP REDIRECT entries. DNS/QUIC/ICMP metadata
        # must not trigger a full conntrack read or a listener subprocess.
        if key[0] != 6:
            return None
        self.refresh()
        try:
            return self.entries.get(key)
        except TypeError:
            return None

    def is_candidate(self, flow, local_macs):
        """Whether an unconfirmed LAN flow could be a proxy REDIRECT leg."""
        if flow.get('ip_protocol') != 6 or flow.get('other_type') != 'local':
            return False
        for side in ('local', 'other'):
            if ((flow.get(side + '_mac') or '').lower() in local_macs
                    and flow.get(side + '_port') in self.ports):
                return True
        return False
