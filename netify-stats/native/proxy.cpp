#include "proxy.hpp"
#include "accounting.hpp"
#include "io.hpp"

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fstream>
#include <sstream>
#include <sys/socket.h>
#if defined(__linux__)
#include <linux/netlink.h>
#endif

namespace bdpi::meter {
namespace {

using Pair=std::pair<Tuple,Tuple>;
struct Observation { double stamp; std::optional<Pair> sides; bool closed; };
struct Client { std::string mac; double observed; };
using Service=std::tuple<int,std::string,int>;
using Route=std::map<Tuple,std::optional<std::string>>;
using Aliases=std::map<Tuple,std::optional<Alias>>;
constexpr double initial=-1e12;

int port(std::string_view value) {
    int n=0;
    auto r=std::from_chars(value.data(),value.data()+value.size(),n);
    return r.ec==std::errc{} && r.ptr==value.data()+value.size() && n>=1 && n<=65535 ? n : 0;
}
std::string_view token(std::string_view& line) {
    auto start=line.find_first_not_of(" \t\r");
    if (start==std::string_view::npos) { line={}; return {}; }
    line.remove_prefix(start);
    auto field=line.substr(0,line.find_first_of(" \t\r"));
    line.remove_prefix(field.size());
    return field;
}
std::string_view field(std::string_view& line,std::string_view name) {
    auto value=token(line);
    return value.substr(0,name.size())==name ? value.substr(name.size()) : std::string_view{};
}
// /proc/net/nf_conntrack supplies the two transport tuples. Ignore packet
// counters here. Only the Netify feed supplies values to the WAN ledger.
bool parse_side(std::string_view& line,Tuple& t) {
    auto pos=line.find(" src=");
    if (pos==std::string_view::npos) return false;
    line.remove_prefix(pos);
    t.src=field(line,"src=");
    t.dst=field(line,"dst=");
    t.sport=port(field(line,"sport="));
    t.dport=port(field(line,"dport="));
    return t.valid();
}
std::optional<Pair> parse_line(std::string_view line) {
    token(line); token(line);
    auto kind=token(line);
    if (kind!="tcp" && kind!="udp") return {};
    Pair sides;
    sides.first.proto=sides.second.proto=kind=="tcp"?6:17;
    if (!parse_side(line,sides.first) || !parse_side(line,sides.second) ||
        line.find(" src=")!=std::string_view::npos) return {};
    return sides;
}
std::pair<std::string,int> endpoint(std::string_view spec) {
    auto pos=spec.rfind(':');
    if (pos==std::string_view::npos) return {};
    auto host=spec.substr(0,pos);
    if (host.size()>=2 && host.front()=='[' && host.back()==']') host=host.substr(1,host.size()-2);
    return {std::string(host),port(spec.substr(pos+1))};
}
bool zero_zone(std::string_view z) {
    return z.empty() || (z.size()==2 && !z[0] && !z[1]);
}
Tuple event_tuple(std::string_view raw,int family) {
    auto outer=attributes(raw);
    if (!zero_zone(attribute(outer,3))) return {};
    auto address=attributes(attribute(outer,1)), transport=attributes(attribute(outer,2));
    auto proto=attribute(transport,1);
    if (proto.size()!=1 || (proto[0]!=6 && proto[0]!=17)) return {};
    auto addr=[&](unsigned tag){
        auto bytes=attribute(address,tag);
        char buf[INET6_ADDRSTRLEN];
        if (bytes.size()!=(family==AF_INET?4u:16u) || !inet_ntop(family,bytes.data(),buf,sizeof(buf)))
            throw std::runtime_error("Incomplete conntrack address");
        return std::string(buf);
    };
    auto port_field=[&](unsigned tag){
        auto bytes=attribute(transport,tag);
        if (bytes.size()!=2) throw std::runtime_error("Incomplete conntrack port");
        return (int(uint8_t(bytes[0]))<<8)|uint8_t(bytes[1]);
    };
    unsigned first=family==AF_INET?1:3;
    return {proto[0],addr(first),addr(first+1),port_field(2),port_field(3)};
}
void put_alias(Aliases& data,const Tuple& key,const Alias& value) {
    auto [it,inserted]=data.try_emplace(key,value);
    if (!inserted && it->second &&
        (it->second->original!=value.original || it->second->snat!=value.snat)) it->second.reset();
}
bool recent(double now,double stamp,double age) { return now>=stamp && now-stamp<age; }

} // namespace

struct Proxy::Impl {
    Paths paths;
    std::function<std::string(bool)> read_sockets;
    Fd listener;
    Counters stats;
    std::string error, egress_error;
    bool want=false, requested=false;
    double redirected=initial, ports_at=initial, scan_at=initial, owners_at=initial, attempt=initial;
    std::set<int> ports;
    std::set<Service> services;
    std::map<Tuple,std::string> owners, local_pairs;
    std::map<Tuple,Redirect> redirects;
    Route external;
    Aliases aliases;
    std::set<Tuple> queries;
    Recent<Tuple,Observation> events;
    Recent<std::string,Client> clients;
    Recent<std::string,bool> tunnel_clients;
    Recent<std::string,std::pair<double,bool>> origins;

    Impl(const Paths& p,const KernelInputs& inputs) : paths(p),read_sockets(inputs.sockets) {
        if (paths.root.empty() && !read_sockets)
            read_sockets=[](bool all){return run({"netstat",all?"-antup":"-lntp"},all?150:500,512*1024);};
    }

    Observation* get(const Tuple& t,double now) {
        auto* ev=events.get(t);
        return ev && recent(now,ev->stamp,ev->closed?35:120) ? ev : nullptr;
    }
    void tunnel(Aliases& result,const Tuple& a,const Tuple& b) {
        if (result.size()>=2048 || !tunnel_clients.get(a.dst) || a.dst!=b.src || a.dport!=b.sport || a.src==b.dst)
            return;
        auto original=a.reverse();
        put_alias(result,original,{original,false});
        put_alias(result,b,{original,true});
    }
    std::string forwarded(const Tuple& a,const Tuple& b,double now) {
        auto* c=clients.get(a.src);
        if (!c || !recent(now,c->observed,120) || a.dst!=b.src || a.dport!=b.sport) return {};
        return c->mac;
    }
    void scan(Proxy& proxy,double now) {
        if (recent(now,redirected,1)) return;
        redirected=now;
        bool inspect=want && !recent(now,scan_at,30);
        std::string owner_error;
        if (inspect) {
            requested=false; attempt=now;
            try {
                if (read_sockets) proxy.sockets(read_sockets(true),now);
            } catch (const std::exception& e) {
                owners.clear();
                owners_at=initial;
                owner_error=e.what();
            }
        }
        if (!recent(now,ports_at,30) && read_sockets) {
            try {
                proxy.sockets(read_sockets(false),now,false);
            } catch (const std::exception& e) {
                ports.clear(); error=e.what();
            }
        }
        std::map<Tuple,Redirect> mapped;
        Route outgoing;
        Aliases tunnel_nat;
        std::map<Tuple,std::string> local;
        bool limited=false;
        if (inspect || !ports.empty()) {
            std::ifstream f(paths("/proc/net/nf_conntrack"));
            if (!f) {
                redirects.clear();
                if (!ports.empty()) error="Conntrack mapping unavailable";
                if (inspect) {
                    external.clear(); aliases.clear(); local_pairs.clear();
                    scan_at=now;
                    egress_error="Conntrack ownership unavailable";
                }
                return;
            }
            double deadline=monotonic()+.05;
            size_t n=0;
            std::string line;
            while (std::getline(f,line)) {
                if (++n>32768 || (n%256==0 && monotonic()>deadline) ||
                    mapped.size()>=32768 || outgoing.size()>=32768) { limited=true; break; }
                if (!inspect && line.find("tcp")==std::string::npos) continue;
                auto sides=parse_line(line);
                if (!sides) continue;
                const auto& [a,b]=*sides;
                if (a.proto==6 && a.src==b.dst && a.sport==b.dport && a.dst!=b.src && ports.count(b.sport)) {
                    mapped[a]={a,false,true};
                    mapped[a.reverse()]={a,false,false};
                    mapped[b]={a,true,false};
                    mapped[b.reverse()]={a,true,true};
                }
                if (!inspect) continue;
                if (!queries.empty() && a.reverse()==b) {
                    if (queries.count(a)) local[a]="local_direct";
                    if (queries.count(b)) local[b]="local_reverse";
                }
                if (!tunnel_clients.empty()) tunnel(tunnel_nat,a,b);
                auto mac=forwarded(a,b,now);
                if (!mac.empty()) for (auto& tuple : {a,b.reverse()}) {
                    auto [it,inserted]=outgoing.try_emplace(tuple,mac);
                    if (!inserted && it->second && *it->second!=mac) it->second.reset();
                }
            }
            if (f.bad()) limited=true;
        }
        redirects=std::move(mapped);
        if (recent(now,ports_at,30)) error=limited ? "Conntrack snapshot reached its limit" : "";
        if (inspect) {
            external=std::move(outgoing);
            if (limited) { aliases.clear(); local_pairs.clear(); }
            else { aliases=std::move(tunnel_nat); local_pairs=std::move(local); }
            queries.clear();
            scan_at=now;
            egress_error=limited ? "Conntrack ownership snapshot reached its limit" : owner_error;
        }
    }
};

Proxy::Proxy(const Paths& p) : Proxy(p,KernelInputs{}) {}
Proxy::Proxy(const Paths& p,const KernelInputs& inputs) : impl_(std::make_unique<Impl>(p,inputs)) {}
Proxy::~Proxy() = default;
int Proxy::event_fd() const { return impl_->listener.get(); }
void Proxy::close_events() {
    // A tuple can be reused during a disconnect. Keep lifetime diagnostics,
    // but never transfer old NAT, device, or process ownership to its successor.
    auto& p=*impl_;
    p.listener.reset();
    p.events.clear();
    p.redirects.clear();
    p.origins.clear();
    p.aliases.clear();
    p.clients.clear();
    p.tunnel_clients.clear();
    p.external.clear();
    p.local_pairs.clear();
    p.queries.clear();
    p.owners.clear();
    p.services.clear();
    p.ports.clear();
    p.redirected=p.ports_at=p.scan_at=p.owners_at=p.attempt=initial;
    p.want=p.requested=false;
}
void Proxy::open_events() {
    close_events();
#if defined(__linux__)
    if (!impl_->paths.root.empty()) return;
    Fd listener(socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_NETFILTER));
    int size=256*1024;
    sockaddr_nl local{};
    local.nl_family=AF_NETLINK;
    local.nl_groups=7; // NEW, UPDATE, DESTROY.
    if (!listener || setsockopt(listener.get(),SOL_SOCKET,SO_RCVBUF,&size,sizeof(size))!=0 ||
        bind(listener.get(),reinterpret_cast<sockaddr*>(&local),sizeof(local))!=0) {
        ++impl_->stats["unavailable"];
        return;
    }
    impl_->listener=std::move(listener);
#endif
}

void Proxy::observe(const Tuple& a,const Tuple& b,bool closed,bool created,double now) {
    if (!a.valid() || !b.valid() || a.proto!=b.proto || a.dst!=b.src || a.dport!=b.sport) return;
    auto& p=*impl_;
    ++p.stats["events"];
    Observation e{now,std::make_pair(a,b),closed};
    auto put=[&](const Tuple& key) {
        auto* prev=p.events.get(key);
        if (prev && recent(now,prev->stamp,35) && prev->sides!=e.sides)
            p.events.put(key,{now,std::nullopt,true});
        else p.events.put(key,e);
        if (created) { p.external.erase(key); p.owners.erase(key); }
    };
    put(a);
    if (a!=b.reverse()) put(b.reverse());
    while (p.events.size()>8192) { p.events.erase(p.events.oldest()); ++p.stats["evictions"]; }
}

void Proxy::events(std::string_view bytes,double now) {
    while (!bytes.empty()) {
        auto msg=next_message(bytes);
        if ((msg.kind!=0x100 && msg.kind!=0x102) || msg.body.size()<4) continue;
        int family=msg.body[0]==2 ? AF_INET : msg.body[0]==10 ? AF_INET6 : 0;
        if (!family) continue;
        auto fields=attributes(msg.body.substr(4));
        if (!zero_zone(attribute(fields,18))) continue;
        auto a=event_tuple(attribute(fields,1),family), b=event_tuple(attribute(fields,2),family);
        observe(a,b,msg.kind==0x102,msg.flags&0x400,now);
    }
}

void Proxy::drain(double now) {
#if defined(__linux__)
    if (!impl_->listener) return;
    double deadline=monotonic()+.003;
    std::array<char,65536> data;
    for (int count=0; count<96 && monotonic()<deadline; ++count) {
        sockaddr_nl source{};
        iovec io{data.data(),data.size()};
        msghdr msg{};
        msg.msg_name=&source; msg.msg_namelen=sizeof(source); msg.msg_iov=&io; msg.msg_iovlen=1;
        ssize_t size=recvmsg(event_fd(),&msg,MSG_DONTWAIT);
        if (size<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return;
        try {
            if (size<=0 || (msg.msg_flags&MSG_TRUNC) || msg.msg_namelen<sizeof(source) ||
                source.nl_family!=AF_NETLINK || source.nl_pid)
                throw std::runtime_error("Incomplete conntrack notification");
            events({data.data(),size_t(size)},now);
        } catch (const std::exception&) {
            impl_->events.clear();
            ++impl_->stats["gaps"];
            if (size<0 && errno!=ENOBUFS) close_events();
            return;
        }
    }
#else
    (void)now;
#endif
}

void Proxy::sockets(const std::string& snapshot,double now,bool owners) {
    auto& p=*impl_;
    p.ports.clear();
    if (owners) {
        p.owners.clear(); p.services.clear();
        p.owners_at=now;
    }
    p.ports_at=now;
    std::istringstream input(snapshot);
    std::string line;
    while (std::getline(input,line)) {
        std::string_view view(line);
        auto protocol=token(view);
        int proto=protocol=="tcp" || protocol=="tcp6" ? 6 : protocol=="udp" || protocol=="udp6" ? 17 : 0;
        if (!proto) continue;
        token(view); token(view);
        auto source=endpoint(token(view)),target=endpoint(token(view));
        auto state=token(view),pid=state;
        while (!view.empty()) {
            auto next=token(view);
            if (!next.empty()) pid=next;
        }
        auto sep=pid.rfind('/');
        if (!source.second || sep==std::string_view::npos || sep+1==pid.size()) continue;
        std::string owner(pid.substr(sep+1,64));
        if (owner=="-") continue;
        bool listening=proto==6 && state=="LISTEN";
        if (owners && p.services.size()<2048 && (listening || (proto==17 && !target.second)))
            p.services.emplace(proto,source.first,source.second);
        if (listening && (owner=="clash" || owner=="mihomo" || owner=="sing-box" || owner=="xray"))
            p.ports.insert(source.second);
        if (!owners || listening || !target.second || target.first.empty() || target.first=="*" ||
            target.first=="0.0.0.0" || target.first=="::") continue;
        Tuple key{proto,source.first,target.first,source.second,target.second};
        auto [it,inserted]=p.owners.try_emplace(key,owner);
        if (!inserted && it->second!=owner) it->second.clear();
    }
}

void Proxy::request_wan(bool tcp) { impl_->want=true; impl_->requested|=tcp; }
void Proxy::request_owner() { impl_->requested=true; }
void Proxy::refresh(double now) {
    auto& p=*impl_;
    if (p.want && !recent(now,p.scan_at,30)) p.scan(*this,now);
    if (!p.requested || recent(now,p.attempt,8) || !p.read_sockets) return;
    p.requested=false; p.attempt=now;
    try { sockets(p.read_sockets(true),now); }
    catch (...) { ++p.stats["owner_errors"]; }
}
void Proxy::client(const std::string& ip,const std::string& mac,double now) {
    if (ip.empty() || mac.empty()) return;
    impl_->clients.put(ip,{mac,now});
    impl_->clients.limit(4096);
}
void Proxy::track_tunnel(const std::string& ip) {
    impl_->tunnel_clients.put(ip,true);
    impl_->tunnel_clients.limit(256);
}
bool Proxy::listening(int port) const { return impl_->ports.count(port); }
bool Proxy::candidate(const Json& f,const std::set<std::string>& router_macs) const {
    if (num(f,"ip_protocol")!=6 || str(f,"other_type")!="local") return false;
    for (std::string prefix : {"local","other"}) {
        auto mac=str(f,prefix+"_mac");
        std::transform(mac.begin(),mac.end(),mac.begin(),[](unsigned char x){return char(std::tolower(x));});
        if (router_macs.count(mac) && listening(int(num(f,prefix+"_port")))) return true;
    }
    return false;
}
std::optional<Redirect> Proxy::lookup(const Tuple& key,double now) {
    if (key.proto!=6) return {};
    auto& p=*impl_;
    p.scan(*this,now);
    auto it=p.redirects.find(key);
    return it!=p.redirects.end() ? std::optional<Redirect>(it->second) : std::nullopt;
}
std::optional<Alias> Proxy::tunnel_alias(const Tuple& key,double now) {
    auto& p=*impl_;
    if (auto* e=p.get(key.reverse(),now)) {
        if (!e->sides) return {};
        Aliases result;
        p.tunnel(result,e->sides->first,e->sides->second);
        auto it=result.find(key);
        if (it==result.end()) return {};
        ++p.stats["tunnel_hits"];
        return it->second;
    }
    if (recent(now,p.scan_at,35)) {
        auto it=p.aliases.find(key);
        if (it!=p.aliases.end()) return it->second;
    }
    return {};
}
std::string Proxy::local_service(const Tuple& key,double now) {
    auto& p=*impl_;
    if (key.proto==6 && listening(key.dport)) return {};
    auto reverse=key.reverse();
    auto* a=p.get(key,now);
    auto* b=p.get(reverse,now);
    if (a || b) {
        if ((a && a->sides!=std::make_pair(key,reverse)) || (b && b->sides!=std::make_pair(reverse,key))) return {};
        return b ? "local_reverse" : "local_direct";
    }
    if (recent(now,p.scan_at,35) && p.aliases.count(key)) return {};
    if (recent(now,p.scan_at,35)) {
        auto it=p.local_pairs.find(key);
        if (it!=p.local_pairs.end()) return it->second;
    }
    if (recent(now,p.owners_at,35)) {
        auto it=p.owners.find(reverse);
        if (it!=p.owners.end() && !it->second.empty()) return "local_socket";
        for (auto& ip : {key.dst,key.dst.find(':')!=std::string::npos ? std::string("::") : std::string("0.0.0.0"),std::string("*")})
            if (p.services.count({key.proto,ip,key.dport})) return "local_listener";
    }
    if (p.want && p.queries.size()<512) p.queries.insert(key);
    return {};
}
Owner Proxy::egress(const Tuple& key,double now) {
    auto& p=*impl_;
    auto socket=p.owners.find(key);
    std::string owner, client;
    if (socket!=p.owners.end() && recent(now,p.owners_at,30)) owner=socket->second;
    if (auto* e=p.get(key,now)) {
        if (!e->sides) return {};
        client=p.forwarded(e->sides->first,e->sides->second,now);
        if (!client.empty() && owner.empty()) ++p.stats["forward_hits"];
    } else if (recent(now,p.scan_at,30)) {
        auto match=p.external.find(key);
        if (match!=p.external.end() && match->second) client=*match->second;
    }
    if (!owner.empty() && !client.empty()) return {};
    if (owner.empty() && client.empty() && key.proto==6) p.requested=true;
    return {owner,client};
}
bool Proxy::router_origin(const Tuple& key,double now) {
    auto& p=*impl_;
    auto* e=p.get(key,now);
    if (!e || !e->sides || p.clients.get(key.src) || e->sides->first!=key || e->sides->second!=key.reverse()) return false;
    auto* hit=p.origins.get(key.src,true);
    if (!hit || !recent(now,hit->first,15)) {
        hit=&p.origins.put(key.src,{now,p.paths.root.empty() && local_source(key.src)});
        p.origins.limit(128);
    }
    return hit->second;
}
void Proxy::report(Json& out) const {
    out["proxy_error"]=impl_->error;
    out["wan"]["attribution_error"]=impl_->egress_error;
    out["connection_events"]=impl_->stats;
    out["connection_events"]["subscribed"]=bool(impl_->listener);
}
} // namespace bdpi::meter
