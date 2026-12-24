#include "accounting.hpp"
#include "storage.hpp"
#include "io.hpp"

#include <arpa/inet.h>
#include <array>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#if defined(__linux__)
#include <linux/netlink.h>
#endif

namespace bdpi::meter {
namespace {
template<typename T> T read_num(std::string_view s, size_t off=0) {
    if (s.size()<off+sizeof(T)) throw std::invalid_argument("Short netlink field");
    T value{};
    std::memcpy(&value,s.data()+off,sizeof(value));
    return value;
}
template<typename T> void append(std::string& s, const T& x) {
    s.append(reinterpret_cast<const char*>(&x),sizeof(x));
}
std::string_view take(std::string_view& s, size_t header, size_t length) {
    if (length<header || length>s.size()) throw std::invalid_argument("Invalid netlink length");
    auto result=s.substr(header,length-header);
    s.remove_prefix(std::min(s.size(),(length+3)&~size_t(3)));
    return result;
}
std::string address(const std::string& ip) {
    if (ip.empty() || ip.size()>=INET6_ADDRSTRLEN || ip.find('\0')!=std::string::npos) return {};
    std::string result(ip.find(':')==std::string::npos ? 4 : 16,0);
    return inet_pton(result.size()==4?AF_INET:AF_INET6,ip.c_str(),result.data())==1 ? result : std::string{};
}

#if defined(__linux__)
void put(std::string& data,uint16_t id,std::string_view value) {
    append(data,uint16_t(value.size()+4));
    append(data,id);
    data+=value;
    data.resize((data.size()+3)&~size_t(3),0);
}
Fd request(uint16_t kind,uint16_t flags,const std::string& payload) {
    Fd fd(socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_ROUTE));
    if (!fd) io_error("Opening route netlink");
    sockaddr_nl dest{};
    dest.nl_family=AF_NETLINK;
    std::string message;
    append(message,uint32_t(payload.size()+16)); append(message,kind); append(message,flags);
    append(message,uint32_t(1)); append(message,uint32_t(0));
    message+=payload;
    if (sendto(fd.get(),message.data(),message.size(),0,reinterpret_cast<sockaddr*>(&dest),sizeof(dest))
        !=static_cast<ssize_t>(message.size())) io_error("Reading route netlink");
    return fd;
}
std::string_view receive(int fd, char* buffer, size_t size, int timeout) {
    struct pollfd p{fd,POLLIN,0};
    if (poll(&p,1,timeout)<=0) throw std::runtime_error("Route query timeout");
    sockaddr_nl from{};
    iovec io{buffer,size};
    msghdr msg{};
    msg.msg_name=&from; msg.msg_namelen=sizeof(from); msg.msg_iov=&io; msg.msg_iovlen=1;
    auto bytes=recvmsg(fd,&msg,0);
    if (bytes<=0 || (msg.msg_flags&MSG_TRUNC) || msg.msg_namelen<sizeof(from)
        || from.nl_pid || from.nl_family!=AF_NETLINK)
        throw std::runtime_error("Incomplete route reply");
    return {buffer,size_t(bytes)};
}
std::string query(uint16_t kind,const std::string& data) {
    auto fd=request(kind,1,data);
    char bytes[8192];
    auto rest=receive(fd.get(),bytes,sizeof(bytes),5);
    auto reply=next_message(rest);
    if (!rest.empty() || reply.kind!=kind-2 || reply.sequence!=1 || (reply.flags&2)
        || reply.body.size()<12 || reply.body[0]!=data[0]) return {};
    return std::string(reply.body);
}
std::string route(const std::string& target,const std::string& source={},unsigned input=0) {
    std::string data(12,0);
    data[0]=target.size()==4 ? AF_INET : AF_INET6;
    data[1]=static_cast<char>(8*target.size());
    data[2]=static_cast<char>(8*source.size());
    put(data,1,target);
    if (!source.empty()) {
        put(data,2,source);
        put(data,3,{reinterpret_cast<const char*>(&input),sizeof(input)});
    }
    return query(26,data);
}
Links discover() {
    static const std::set<std::string> types={"wireguard","tun","gre","gretap","ip6gre","ip6gretap","ipip",
        "sit","ip6tnl","vti","vti6","xfrm","vxlan","geneve"};
    Links found;
    double end=monotonic()+.1;
    auto fd=request(18,0x301,std::string(16,0));
    std::array<char,65536> bytes;
    for (int n=0; n<128; ++n) {
        int timeout=int((end-monotonic())*1000);
        if (timeout<1) break;
        auto rest=receive(fd.get(),bytes.data(),bytes.size(),timeout);
        while (!rest.empty()) {
            auto r=next_message(rest);
            if (r.sequence!=1) continue;
            if ((r.flags&0x10) || r.kind==2) throw std::runtime_error("Interrupted interface inventory");
            if (r.kind==3) {
                if (r.body.size()>=4 && read_num<int32_t>(r.body)) throw std::runtime_error("Interface inventory failed");
                return found;
            }
            if (r.kind!=16) continue;
            auto attrs=attributes(r.body.substr(16));
            auto name=attribute(attrs,3), detail=attribute(attrs,18);
            if (name.empty() || detail.empty()) continue;
            auto type=attribute(attributes(detail),1);
            while (!name.empty() && !name.back()) name.remove_suffix(1);
            while (!type.empty() && !type.back()) type.remove_suffix(1);
            auto index=read_num<int32_t>(r.body,4);
            if (index>0 && types.count(std::string(type)) && valid_interface(name)) {
                found[std::string(name)]={std::string(type),unsigned(index)};
                if (found.size()>64) throw std::runtime_error("Tunnel interface limit");
            }
        }
    }
    throw std::runtime_error("Incomplete tunnel inventory");
}
#else
Links discover() { return {}; }
#endif

int output_index(const std::string& iface,const Tuple& t) {
#if defined(__linux__)
    if (!valid_interface(iface) || !usable_address(t.src) || !usable_address(t.dst)) return -1;
    auto source=address(t.src), target=address(t.dst);
    unsigned input=if_nametoindex(iface.c_str());
    if (!input || source.size()!=target.size() || source==target) return -1;
    auto data=route(target,source,input);
    if (data.empty()) return -1;
    if (data[7]==2) return 0;  // RTN_LOCAL differs from a failed lookup.
    if (data[7]!=1) return -1;
    auto out=attribute(attributes(std::string_view(data).substr(12)),4);
    if (out.size()!=4) return -1;
    int index=read_num<int32_t>(out);
    return index>0 && unsigned(index)!=input ? index : -1;
#else
    (void)iface; (void)t;
    return -1;
#endif
}

std::string strip(std::string s) {
    while (!s.empty() && (s.back()=='\n' || s.back()=='\r' || s.back()==' ')) s.pop_back();
    return s;
}
I sys_counter(const std::string& file) {
    auto s=strip(read_file(file,64));
    I value=0;
    auto result=std::from_chars(s.data(),s.data()+s.size(),value);
    if (result.ec!=std::errc{} || result.ptr!=s.data()+s.size() || value<0)
        throw std::runtime_error("Invalid interface counter");
    return value;
}
} // namespace

NetMessage next_message(std::string_view& bytes) {
    auto size=read_num<uint32_t>(bytes);
    return {read_num<uint16_t>(bytes,4),read_num<uint16_t>(bytes,6),read_num<uint32_t>(bytes,8),take(bytes,16,size)};
}
NetAttributes attributes(std::string_view data) {
    NetAttributes result;
    while (!data.empty()) {
        auto length=read_num<uint16_t>(data);
        unsigned key=read_num<uint16_t>(data,2)&0x3fff;
        result.emplace_back(key,take(data,4,length));
    }
    return result;
}
std::string_view attribute(const NetAttributes& attrs,unsigned id) {
    std::string_view result;
    for (const auto& item : attrs) {
        if (item.first!=id) continue;
        if (result.data()!=nullptr) throw std::invalid_argument("Ambiguous netlink attribute");
        result=item.second;
    }
    return result;
}

bool usable_address(const std::string& ip) {
    auto raw=address(ip);
    if (raw.empty()) return false;
    auto* a=reinterpret_cast<const unsigned char*>(raw.data());
    if (raw.size()==4) return a[0]!=127 && (a[0]&240)!=224 && (a[0]!=169 || a[1]!=254) &&
                              (a[0] || a[1] || a[2] || a[3]);
    if (a[0]==255 || (a[0]==254 && (a[1]&192)==128)) return false;
    return std::any_of(a,a+15,[](unsigned char b){return b!=0;}) || a[15]>1;
}
std::string numeric_address(const std::string& ip) {
    auto raw=address(ip);
    char buffer[INET6_ADDRSTRLEN];
    if (raw.empty() || !inet_ntop(raw.size()==4?AF_INET:AF_INET6,raw.data(),buffer,sizeof(buffer))) return {};
    return buffer;
}
bool local_source(const std::string& addr) {
#if defined(__linux__)
    try {
        if (!usable_address(addr)) return false;
        auto raw=address(addr), data=route(raw);
        if (data.empty() || data[7]!=2) return false;
        auto attrs=attributes(std::string_view(data).substr(12));
        return attribute(attrs,1)==raw && attribute(attrs,7)==raw;
    } catch (...) { return false; }
#else
    (void)addr; return false;
#endif
}

struct Interfaces::Impl {
    const Paths paths;
    Sql& sql;
    KernelInputs inputs;
    Links tunnels;
    double discovered=-1e12;
    I route_second=-1;
    int route_requests=0;
    std::string error, search_error, sample_error;
    using RouteKey = std::tuple<std::string,std::string,std::string>;
    struct Route { double at; int index; std::string name; };
    struct Evidence {
        std::string original, snat, mac;
        double when[2]={-1e12,-1e12};
        double checked=-1e12;
    };
    Recent<RouteKey,Route> routes;
    Recent<std::pair<std::string,Tuple>,Evidence> legs;

    Impl(const Paths& p, Sql& s, const KernelInputs& in) : paths(p), sql(s), inputs(in) { refresh(monotonic()); }

    void refresh(double now) {
        if (now>=discovered && now-discovered<30) return;
        discovered=now;
        routes.clear();
        try {
            tunnels=inputs.links ? inputs.links() : paths.root.empty() ? discover() : Links{};
            search_error.clear();
        } catch (const std::exception& e) { tunnels.clear(); search_error=e.what(); }
    }

    void record(const std::string& name,const std::string& identity,I down,I up,I wall) {
        auto q=sql.rows("SELECT identity,download,upload,sampled FROM interface_baseline WHERE name=?",name);
        if (q.next()) {
            bool reset=identity!=q.text(0) || down<q.n(1) || up<q.n(2);
            I d=reset?0:down-q.n(1),u=reset?0:up-q.n(2);
            sql.change("INSERT INTO interface_hourly VALUES(?,?,?,?,?,?,?) ON CONFLICT(bucket,name) DO UPDATE SET "
                       "download=download+excluded.download,upload=upload+excluded.upload,"
                       "since=MIN(since,excluded.since),until=MAX(until,excluded.until),resets=resets+excluded.resets",
                       hour(wall),name,d,u,std::min(q.n(3),wall),wall,int(reset));
        }
        sql.change("INSERT OR REPLACE INTO interface_baseline VALUES(?,?,?,?,?)",name,identity,down,up,wall);
    }
};

Interfaces::Interfaces(const Paths& p,Sql& sql,const KernelInputs& in) : impl_(std::make_unique<Impl>(p,sql,in)) {}
Interfaces::~Interfaces() = default;
void Interfaces::reconnect(double now) {
    impl_->routes.clear();
    impl_->legs.clear();
    impl_->refresh(now);
}

bool Interfaces::available(const std::string& iface) const {
    return !impl_->tunnels.empty() && !impl_->tunnels.count(iface);
}

std::string Interfaces::tunnel(const std::string& iface,const Tuple& t,double now) {
    if (!available(iface)) return {};
    auto& s=*impl_;
    auto key=std::make_tuple(iface,t.src,t.dst);
    if (auto* hit=s.routes.get(key,true); hit && now>=hit->at && now-hit->at<15) return hit->name;
    if (s.route_second!=I(now)) { s.route_second=I(now); s.route_requests=0; }
    if (s.route_requests>=64) return {};
    ++s.route_requests;
    try {
        int index=s.inputs.route ? s.inputs.route(iface,t) : output_index(iface,t);
        std::string found;
        for (const auto& [name,info] : s.tunnels)
            if (index>0 && info.second==unsigned(index) && (s.inputs.links || info.second==if_nametoindex(name.c_str()))) found=name;
        s.routes.put(key,{now,index,found});
        s.routes.limit(1024);
        return found;
    } catch (const std::exception&) { return {}; }
}
bool Interfaces::local(const std::string& iface,const Tuple& t,double now) const {
    auto* hit=impl_->routes.get(std::make_tuple(iface,t.src,t.dst));
    return hit && now>=hit->at && now-hit->at<15 && hit->index==0;
}
std::string Interfaces::routed_mac(const std::string& iface,const Tuple& t,bool snat,
                                   const std::string& observed,double now) {
    auto& legs=impl_->legs;
    auto key=std::make_pair(iface,t);
    auto* e=legs.get(key,true);
    if (!e) {
        e=&legs.put(key,{});
        legs.limit(256);
    }
    (snat ? e->snat : e->original) = observed;
    e->when[snat]=now;
    const auto& other=snat ? e->original : e->snat;
    if (other.empty() || other==observed || now<e->when[!snat] || now-e->when[!snat]>=60) return observed;
    if (now<e->checked || now-e->checked>=15) {
        e->checked=now;
        e->mac=neighbour_mac(iface,t.src);
    }
    return e->mac==other || e->mac==observed ? e->mac : observed;
}

void Interfaces::sample(I wall,double now,const Json& settings) {
    auto& s=*impl_;
    s.refresh(now);
    s.sample_error.clear();
    s.error.clear();
    try {
        auto boot=strip(read_file(s.paths("/proc/sys/kernel/random/boot_id"),256));
        if (boot.empty()) throw std::runtime_error("Missing boot id");
        if (!settings.contains("interface") || !settings.at("interface").is_string())
            throw std::runtime_error(str(settings,"config_error","Invalid interface setting"));
        auto selected=str(settings,"interface");
        std::map<std::string,std::pair<std::string,unsigned>> sources;
        if (!selected.empty()) sources[selected]={selected,0};
        for (const auto& [name,info] : s.tunnels) sources["tunnel/"+info.first+"/"+name]={name,info.second};
        std::vector<std::string> stale;
        {
            auto q=s.sql.rows("SELECT name FROM interface_baseline");
            while (q.next()) if (!sources.count(q.text(0))) stale.push_back(q.text(0));
        }
        for (auto& name : stale) s.sql.change("DELETE FROM interface_baseline WHERE name=?",name);
        std::map<std::string,std::array<I,3>> readings;
        for (auto& [key,source] : sources) {
            auto& name=source.first;
            try {
                if (!valid_interface(name)) throw std::invalid_argument("Invalid interface name");
                if (!readings.count(name)) {
                    auto base=s.paths("/sys/class/net/"+name+"/");
                    I index=sys_counter(base+"ifindex"), down=sys_counter(base+"statistics/rx_bytes"),
                        up=sys_counter(base+"statistics/tx_bytes");
                    if (index!=sys_counter(base+"ifindex")) throw std::runtime_error("Interface changed during sampling");
                    readings[name]={index,down,up};
                }
                auto [index,down,up]=readings.at(name);
                if (source.second && source.second!=index) throw std::runtime_error("Tunnel interface changed");
                s.record(key,boot+":"+std::to_string(index),down,up,wall);
            } catch (const std::exception& e) {
                s.sql.change("DELETE FROM interface_baseline WHERE name=?",key);
                auto& err=source.second ? s.sample_error : s.error;
                err+=(err.empty()?"":", ")+name+" "+e.what();
            }
        }
    } catch (const std::exception& e) { s.error=e.what(); }
}
void Interfaces::report(Json& out) const {
    out["interface_error"]=impl_->error;
    out["tunnel_error"]=impl_->search_error.empty()?impl_->sample_error:impl_->search_error;
    Json links=Json::array();
    for (auto& [name,info] : impl_->tunnels) links.push_back({{"name",name},{"kind",info.first}});
    out["tunnel_interfaces"]=std::move(links);
}
} // namespace bdpi::meter

namespace bdpi {
std::string neighbour_mac(const std::string& interface,const std::string& client) {
#if defined(__linux__)
    using namespace meter;
    try {
        if (!valid_interface(interface,IF_NAMESIZE-1)) return {};
        unsigned index=if_nametoindex(interface.c_str());
        std::string raw=address(client);
        if (!index || raw.empty()) return {};
        std::string body(12,0);
        body[0]=raw.size()==4 ? AF_INET : AF_INET6;
        std::memcpy(body.data()+4,&index,4);
        put(body,1,raw);
        auto result=query(30,body);
        if (result.empty() || read_num<unsigned>(result,4)!=index || if_nametoindex(interface.c_str())!=index) return {};
        auto state=read_num<uint16_t>(result,8);
        if (state!=2 && state!=4 && state!=8 && state!=16 && state!=128) return {};
        auto fields=attributes(std::string_view(result).substr(12));
        auto mac=attribute(fields,2);
        if (mac.size()!=6 || (mac[0]&1) || attribute(fields,1)!=raw ||
            std::all_of(mac.begin(),mac.end(),[](char c){return !c;})) return {};
        auto* p=reinterpret_cast<const unsigned char*>(mac.data());
        char value[18]{};
        std::snprintf(value,sizeof(value),"%02x:%02x:%02x:%02x:%02x:%02x",p[0],p[1],p[2],p[3],p[4],p[5]);
        return value;
    } catch (const std::exception&) { return {}; }
#else
    (void)interface; (void)client;
    return {};
#endif
}
} // namespace bdpi
