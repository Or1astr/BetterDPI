#include "detection.hpp"
#include <arpa/inet.h>
#include <array>
#include <cctype>
#include <cstring>
#include <numeric>
#include <tuple>

namespace bdpi::pcdn {
namespace {
constexpr size_t MaxSamples = 16384, MaxGroups = 512, DeviceLimit = 32;
constexpr size_t MaxIgnored = 4096, MaxClosed = 4096, MaxMissing = 256, MaxHolds = 512;
const Set generic{"", "unknown", "unclassified", "tcp", "udp"};
const Set protected_names{
    "vpn","wireguard","openvpn","ipsec","ipsecvpn","ipsecike","ipsecesp","ipsecah",
    "ike","ikev1","ikev2","isakmp","esp","ah","pptp","l2tp","sstp","tailscale","zerotier",
    "rtp","rtcp","srtp","srtcp","rtprtcp","rtsp","rtmp","rtmps","sip","sips","siptls",
    "h323","webrtc","dtlssrtp","stun","turn","facetime","applefacetime","zoom","zoomus",
    "googlemeet","microsoftteams","webex","tencentmeeting","voip","webrtcaudio","webrtcvideo",
    "rtpaudio","rtpvideo","rtpsrtp","rtmpt","rtpavp","hls","httplivestreaming","mpegdash","dashvideo","livekit"};
const Set proxies{"httpproxy","httpconnect","socks","socks4","socks4a","socks5","shadowsocks"};

Str trimmed(Str s) {
    auto i=s.find_first_not_of(" \r\n\t\v\f");
    return i==Str::npos ? Str{} : s.substr(i,s.find_last_not_of(" \r\n\t\v\f")-i+1);
}
bool ascii_alnum(char c) {
    return (c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9');
}
bool mac_ok(const Str& mac) {
    if (mac.size()!=17 || mac=="00:00:00:00:00:00" || Str("02468ace").find(mac[1])==Str::npos) return false;
    for (size_t i=0;i<mac.size();++i) {
        if (i%3==2 ? mac[i]!=':' : !std::isxdigit(static_cast<unsigned char>(mac[i]))) return false;
    }
    return true;
}
Str key_name(Str s) {
    s=lower(std::move(s));
    s.erase(std::remove_if(s.begin(),s.end(),[](char c){return !ascii_alnum(c);}),s.end());
    return s;
}
Str transport(const Json& raw) {
    auto a=str(raw,"attribution");
    if (flag(raw,"proxy") || a=="proxy" || a=="redirect" || a=="tunnel") return "unsupported_proxy";
    if (flag(raw,"shared_transport")) return "shared_transport";
    for (auto key: {"detected_protocol_name","detected_application_name"}) {
        auto v=lower(trimmed(str(raw,key)));
        if (v.size()>128) continue;
        if (v.compare(0,7,"netify.")==0) v.erase(0,7);
        auto label=key_name(v);
        if (protected_names.count(label)) return "protected_transport";
        if (proxies.count(label)) return "unsupported_proxy";
    }
    return {};
}
bool permitted(const Json& raw, const Json& cfg) {
    const auto& names=cfg.at("allow_domains");
    return !names.empty() && (domain_matches(normalize_domain(str(raw,"host_server_name")),names)
                          || domain_matches(normalize_domain(str(raw,"dns_host_name")),names));
}

// Hash the same tuple representation as 0.5.x so a same-boot checkpoint
// can be reused. No site-specific identifier is part of the binary.
Str quoted_id(const Str& s) {
    char q=s.find('\'')!=Str::npos && s.find('"')==Str::npos ? '"' : '\'';
    Str out(1,q);
    const char* hex="0123456789abcdef";
    for (unsigned char c:s) {
        if (c==q || c=='\\') {out+='\\';out+=c;}
        else if (c=='\t') out+="\\t";
        else if (c=='\r') out+="\\r";
        else if (c=='\n') out+="\\n";
        else if (c<32 || c==127) {out+="\\x";out+=hex[c>>4];out+=hex[c&15];}
        else out+=c;
    }
    return out+q;
}
Str device_key(const AntiFlow& f) {
    return "("+quoted_id(f.interface)+", "+quoted_id(f.mac)+", "+quoted_id(f.ip)+", "+std::to_string(f.proto);
}
Str cohort_key(const Flow& f) {
    auto app=key_name(f.application);
    Str label= !generic.count(app) ? "'application', "+quoted_id(app) :
               !f.host.empty() ? "'host', "+quoted_id(f.host) : "'protocol', "+quoted_id(key_name(f.protocol));
    return compact_id(device_key(f)+", ("+label+"))");
}
Str unique_key(const AntiFlow& f) {return f.mac+'|'+tuple(f); }

void guard(Flow& f, const Str& reason) {
    if (reason.empty() || has(f.guards,reason)) return;
    f.guards.push_back(reason);
    std::sort(f.guards.begin(),f.guards.end());
}

struct Reasons {
    int score=0;
    Json items=Json::array();
    void add(const Json& w, const Str& key, const Str& label={}, int limit=100) {
        int points=std::min<int>(num(w,key),limit);
        if (points<=0) return;
        items.push_back({{"id",label.empty()?key:label},{"points",points}});
        score=std::min(100,score+points);
    }
    void apply(Json& row, const Json& cfg) const {
        bool met=score>=num(cfg,"threshold");
        row["score"]=score;
        row["reasons"]=items;
        row["threshold_met"]=met;
        row["decision"]=met && field(row,"guards").empty() && flag(cfg,"enabled") &&
                         str(cfg,"mode")=="auto" ? "block" : "observe";
    }
};
Reasons regular(const Json& m, const Json& weights, bool hint=false) {
    Reasons r;
    auto peers=num(m,"peers");
    if (peers>=20) r.add(weights,"fanout",{},peers>=80?40:peers>=40?35:25);
    if (num(m,"serving_peers")>=8) r.add(weights,"serving_peers");
    if (num(m,"upload_minutes")>=3) r.add(weights,"sustained");
    if (num(m,"upload")>=4*static_cast<int64_t>(MiB) && num(m,"upload")/3>=num(m,"download"))
        r.add(weights,"upload_ratio");
    if (hint) r.add(weights,"domain");
    return r;
}
bool reserved4(const uint8_t* a) {
    if (a[0]==0 || a[0]==10 || a[0]==127 || a[0]>=224) return true;
    if (a[0]==100 && (a[1]&0xc0)==64) return true;
    if (a[0]==169 && a[1]==254) return true;
    if (a[0]==172 && (a[1]&0xf0)==16) return true;
    if (a[0]==192 && (a[1]==168 || (a[1]==0 && (a[2]==0 || a[2]==2))
                       || (a[1]==88 && a[2]==99))) return true;
    if (a[0]==198 && (a[1]==18 || a[1]==19 || (a[1]==51 && a[2]==100))) return true;
    return a[0]==203 && a[1]==0 && a[2]==113;
}
bool global6(const uint8_t* a) {
    if ((a[0]&0xe0)!=0x20) return false;
    if (a[0]==0x20 && (a[1]==0x02 || (a[1]==1 && (a[2]<2 || (a[2]==0xd && a[3]==0xb8))))) return false;
    return !(a[0]==0x3f && (a[1]&0xf0)==0xf0);
}
Str masked(const Str& peer, bool net) {
    auto address=peer.substr(0,peer.find('/'));
    const bool v6=address.find(':')!=Str::npos;
    if (!v6 && !net) return address;
    const int family=v6?AF_INET6:AF_INET;
    uint8_t bytes[16]{};
    int prefix=v6?(net?6:8):3;
    char txt[INET6_ADDRSTRLEN]{};
    if (inet_pton(family,address.c_str(),bytes)!=1) return {};
    std::memset(bytes+prefix,0,sizeof bytes-prefix);
    if (!inet_ntop(family,bytes,txt,sizeof txt)) return {};
    return Str(txt)+"/"+std::to_string(prefix*8);
}
} // namespace

Str lower(Str value) {
    for (char& c:value) if (c>='A' && c<='Z') c=static_cast<char>(c+32);
    return value;
}
Str normalize_domain(const Str& raw) {
    if (raw.empty() || raw.size()>254) return {};
    Str s=lower(trimmed(raw));
    while(!s.empty() && s.back()=='.') s.pop_back();
    if (s.empty() || s.size()>253 || s.find('.')==Str::npos) return {};
    size_t n=0;
    for (size_t i=0;i<s.size();i++) {
        if (s[i]=='.') {
            if (!n || s[i-1]=='-') return {};
            n=0;
        } else if (!(ascii_alnum(s[i]) || (s[i]=='-' && n>0)) || ++n>63) return {};
    }
    in_addr addr{};
    if (s.back()=='-' || inet_pton(AF_INET,s.c_str(),&addr)==1) return {};
    return s;
}
bool domain_matches(const Str& host,const Json& names) {
    if (host.empty()) return false;
    for (const auto& name:names) {
        const auto& item=name.get_ref<const Str&>();
        if (host==item || (host.size()>item.size() && host[host.size()-item.size()-1]=='.'
                           && !host.compare(host.size()-item.size(),item.size(),item))) return true;
    }
    return false;
}
Str ip_text(const Str& s,bool remote) {
    if (s.empty() || s.size()>=INET6_ADDRSTRLEN || s.find('\0')!=Str::npos) return {};
    const bool v6=s.find(':')!=Str::npos;
    int af=v6?AF_INET6:AF_INET;
    uint8_t bytes[16]{};
    char text[INET6_ADDRSTRLEN]{};
    if (inet_pton(af,s.c_str(),bytes)!=1) return {};
    if (v6) {
        if (remote ? !global6(bytes) : (bytes[0]==255 || (std::all_of(bytes,bytes+15,[](auto b){return !b;}) && bytes[15]<2))) return {};
    } else if (remote ? reserved4(bytes) : ((bytes[0]&0xf0)==0xe0 || bytes[0]==127 ||
                  !(bytes[0]|bytes[1]|bytes[2]|bytes[3]))) return {};
    return inet_ntop(af,bytes,text,sizeof text) ? Str(text) : Str{};
}
Str peer_key(const Str& peer) { return masked(peer,false); }
Str network(const Str& peer) { return masked(peer,true); }
Str compact_id(const Str& repr) { return sha256(repr).substr(0,24); }
Str endpoint(const Str& peer,int port,int proto) { return std::to_string(proto)+"|"+peer+"|"+std::to_string(port); }
Str socket_key(const Str& ip,int port,int proto) { return endpoint(ip,port,proto); }
Str tuple(const Str& ip,const Str& peer,int sport,int dport,int proto) {
    return socket_key(ip,sport,proto)+"|"+peer+"|"+std::to_string(dport);
}
bool orient(const AntiFlow& f,const AntiCT& ct,Traffic& bytes) {
    if (ct.excluded || !ct.id || ct.upload>INT64_MAX || ct.download>INT64_MAX || f.proto!=ct.proto) return false;
    if (ct.ip==f.ip && ct.peer==f.peer && ct.sport==f.sport && ct.dport==f.dport) bytes={ct.upload,ct.download};
    else if (ct.ip==f.peer && ct.peer==f.ip && ct.sport==f.dport && ct.dport==f.sport) bytes={ct.download,ct.upload};
    else return false;
    return true;
}
bool protected_reason(const Str& g) {
    return g=="protected_transport" || g=="allowlisted" || g=="unsupported_proxy" || g=="shared_transport" || g=="identity_changed";
}
bool protected_flow(const AntiFlow& f) {
    return std::any_of(f.guards.begin(),f.guards.end(),protected_reason);
}
bool generic_service(const AntiFlow& f) {
    static const std::set<int> protected_ports{1194,1701,3389,3478,3479,3480,3481,4500,5060,5061,5349,41641,51820};
    auto plain=[](Str name){name=lower(trimmed(std::move(name)));return name.empty() || name=="udp" || name=="unknown" || name=="unclassified";};
    return f.sport>=1024 && f.sport<=65535 && f.dport>=1024 && f.dport<=65535
        && !protected_ports.count(f.sport) && !protected_ports.count(f.dport)
        && plain(f.protocol) && plain(f.application);
}
bool plain_udp(const AntiFlow& f) {
    return f.proto==17 && !f.closed && f.guards.empty() && f.host.empty() && generic_service(f);
}
void fast_score(Json& row,const Json& cfg,bool historical) {
    const auto& w=cfg.at("weights");
    Reasons reasons;
    reasons.add(w,"fanout",historical ? "historical_peers":"upload_diversity");
    reasons.add(w,"serving_peers",historical ? "historical_distribution":"serving_peers");
    reasons.add(w,"sustained","active_distribution");
    reasons.add(w,"upload_ratio");
    if (domain_matches(str(row,"host"),cfg.at("pcdn_domains"))) reasons.add(w,"domain");
    reasons.apply(row,cfg);
    row["device_score"]=reasons.score;
}
Json proposal(const AntiFlow& f,const Json& cfg,uint32_t id,double now,Traffic bytes,const Str& path,bool historical) {
    Json r=f.json();
    r.update(Json{{"group",f.cohort},{"ct_id",id},{"last_observed",now},{"wait_seconds",0},
                  {"evidence_source","conntrack_fast"},{"aggregation","cross_port"},{"detection_path",path},
                  {"connection_upload_bytes",bytes.up},{"connection_download_bytes",bytes.down}});
    fast_score(r,cfg,historical);
    return r;
}
void rank(Rows& rows) {
    // Ranking reads each field once. Sorting JSON directly would repeat
    // allocations and lookups for every comparator invocation.
    using Order=std::tuple<bool,int64_t,int64_t,Str,size_t>;
    std::vector<Order> order;
    order.reserve(rows.size());
    for (const auto& row:rows)
        order.emplace_back(!flag(row,"threshold_met") || !field(row,"guards").empty(),
                           -num(row,"score"),-num(row,"upload"),str(row,"id"),order.size());
    std::sort(order.begin(),order.end());
    Rows result;
    result.reserve(rows.size());
    for (const auto& entry:order) result.push_back(std::move(rows[std::get<4>(entry)]));
    rows.swap(result);
}
} // namespace bdpi::pcdn

namespace bdpi {
Json AntiFlow::json() const {
    return {{"id",id},{"interface",interface},{"mac",mac},{"ip",ip},{"peer",peer},
            {"proto",proto},{"sport",sport},{"dport",dport},{"scope",scope},{"group",group},{"cohort",cohort},
            {"protocol",protocol.empty()?(proto==6?"TCP":"UDP"):protocol},{"application",application},
            {"host",host},{"birth",birth},{"closed",closed},{"guards",guards}};
}

Json validate_anti(const Json& input) {
    using namespace pcdn;
    Json defaults={{"enabled",false},{"mode","observe"},{"interface","br-lan"},{"threshold",80},{"ban_seconds",120},
        {"allow_devices",Json::array()},{"allow_domains",Json::array()},{"pcdn_domains",Json::array()},
        {"weights",{{"fanout",25},{"serving_peers",20},{"sustained",20},{"upload_ratio",15},{"domain",20}}}};
    if (!input.is_object()) throw std::invalid_argument("Settings must be an object.");
    for (auto it=input.begin();it!=input.end();++it)
        if (!defaults.contains(it.key())) throw std::invalid_argument("Unknown Anti-PCDN setting.");
    Json cfg=defaults;
    cfg.update(input);
    if (!cfg.at("enabled").is_boolean()) throw std::invalid_argument("enabled must be boolean.");
    auto mode=str(cfg,"mode"),iface=str(cfg,"interface");
    if (mode!="auto" && mode!="observe") throw std::invalid_argument("mode must be observe or auto.");
    if (iface.empty() || !ascii_alnum(iface[0]) || iface.size()>15 ||
        !std::all_of(iface.begin(),iface.end(),[](char c){return ascii_alnum(c)||c=='_'||c=='-'||c=='.';}))
        throw std::invalid_argument("Use a valid LAN interface name of at most 15 characters.");
    if (num(cfg,"threshold")<1 || num(cfg,"threshold")>100)
        throw std::invalid_argument("threshold must be an integer from 1 to 100.");
    if (num(cfg,"ban_seconds")<30 || num(cfg,"ban_seconds")>600)
        throw std::invalid_argument("ban_seconds must be an integer from 30 to 600.");
    for (Str name: {"allow_devices","allow_domains","pcdn_domains"}) {
        auto& values=cfg[name];
        if (!values.is_array() || values.size()>128) throw std::invalid_argument(name+" must be a list of at most 128 entries.");
        Set seen;
        Json normalized=Json::array();
        for (auto& item:values) {
            if (!item.is_string()) throw std::invalid_argument("Expected a text entry.");
            Str s=item.get<Str>();
            if (name=="allow_devices") {
                s=lower(s);
                if (!mac_ok(s)) throw std::invalid_argument("Allowed devices must use valid, colon-separated unicast MAC addresses.");
            } else {
                s=normalize_domain(s);
                if (s.empty()) throw std::invalid_argument("Enter a DNS name without URL, IP address or wildcard.");
            }
            if (seen.insert(s).second) normalized.push_back(s);
        }
        values=std::move(normalized);
    }
    auto& weights=cfg["weights"];
    if (!weights.is_object() || weights.size()!=5) throw std::invalid_argument("Provide all five score weights.");
    int total=0;
    for (auto& item:defaults["weights"].items()) {
        auto v=num(weights,item.key(),-1);
        if (v<0 || v>40) throw std::invalid_argument("Every score weight must be between 0 and 40.");
        total+=static_cast<int>(v);
    }
    if (total!=100) throw std::invalid_argument("Score weights must total 100.");
    return cfg;
}
} // namespace bdpi

namespace bdpi::pcdn {
namespace {
template<class M, class P>
void remove_if_map(M& m,P predicate) {
    for (auto it=m.begin(); it!=m.end();) {
        if (predicate(it->second)) it=m.erase(it);
        else ++it;
    }
}

void erase_link(Map<Str>& index, const Str& key, const Str& value) {
    auto p=index.find(key);
    if (p!=index.end() && p->second==value) index.erase(p);
}

bool irrelevant(const Json& raw,double wall,Counts& c) {
    auto u=num(raw,"local_bytes",-1), d=num(raw,"other_bytes",-1), t=num(raw,"last_seen_at");
    if (u<0 || d<0) return false;
    if (u==0 && d==0) {++c["zero_delta_events"];return true;}
    if (t>0 && t<(wall-Retention-Bucket)*1000) {++c["expired_delta_events"];return true;}
    return false;
}

} // namespace

Engine::Engine(const Json& settings,const std::vector<Str>& macs,Changed on_change,Veto on_veto)
    : cfg(settings),changed(std::move(on_change)),veto(std::move(on_veto)) {
    for (const auto& mac:macs) routers.insert(lower(mac));
}

const Flow* Engine::find(const Str& id) const {
    auto it=flows.find(id);
    return it==flows.end()?nullptr:&it->second;
}

View Engine::current() const {
    View result;
    result.reserve(by_tuple.size());
    for (const auto& entry:by_tuple) {
        auto f=find(entry.second);
        if (f) result.push_back(f);
    }
    return result;
}

void Engine::prune(Flow& f,double now) {
    const double since=now-(groups.count(f.group)?Window:Recent)-Bucket;
    auto end=std::find_if(f.samples.begin(),f.samples.end(),[&](const Sample& s){return s.t>=since;});
    samples-=static_cast<size_t>(end-f.samples.begin());
    f.samples.erase(f.samples.begin(),end);
}

void Engine::forget_closed(const Str& digest) {
    auto it=closed.find(digest);
    if (it!=closed.end()) {
        erase_link(closed_by_tuple,it->second.tuple_key,digest);
        closed.erase(it);
    }
}

void Engine::drop_flow(const Str& id,bool remember) {
    auto it=flows.find(id);
    if (it==flows.end()) return;
    auto& f=it->second;
    if (remember) {
        if (closed.size()>=MaxClosed) {++counters["closed_cursor_capacity"];return;}
        // Only the latest birth may own the digest replay cursor.
        auto d=digests.find(f.digest);
        if (d!=digests.end() && d->second==id) {
            closed[f.digest]={f.birth,f.total,f.seen,f.touched+Retention,f.tuple_key,f.group};
            auto alias=closed_by_tuple.find(f.tuple_key);
            if (alias==closed_by_tuple.end() || closed.at(alias->second).birth<=f.birth)
                closed_by_tuple[f.tuple_key]=f.digest;
        }
        ++counters["closed_identities_compacted"];
    }
    f.closed=true;
    changed(f,Change::erase);
    samples-=f.samples.size();
    auto group=members.find(f.group);
    if (group!=members.end()) {
        group->second.erase(id);
        if (group->second.empty()) members.erase(group);
    }
    erase_link(digests,f.digest,id);
    erase_link(by_tuple,f.tuple_key,id);
    flows.erase(it);
}

void Engine::tick(double now) {
    if (started==Never) {started=now; incomplete=now+Window;sweep_at=now;}
    if (now<last) {
        ++counters["clock_gaps"];
        incomplete=now+Window;
        for (auto& entry:flows) {
            auto& f=entry.second;
            f.samples.clear();f.observed=Never;f.touched=now;f.next_promotion=now;
            if (f.suppressed>last) f.suppressed=now+f.suppressed-last;
            f.valid_after=std::max(now,f.suppressed)+Window;
        }
        samples=0;
        closed.clear();closed_by_tuple.clear();missing.clear();wan.clear();
        for (auto& g:groups) g.second={now,now+Window,now};
        for (auto& h:holds) h.second=std::max(0.,h.second-last)+now;
        sweep_at=now;offset=Never;
    }
    last=now;
    if (now-sweep_at<Bucket) return;
    sweep_at=now;
    remove_if_map(protections,[&](const auto& x){return now>=x.expires;});
    remove_if_map(wan,[&](const auto& x){return now-x.when>120;});
    remove_if_map(ignored,[&](const auto& x){return now>x.expires;});
    remove_if_map(missing,[&](const auto& x){return now-x.when>=Window;});
    remove_if_map(holds,[&](double expiry){return now-expiry>Window;});
    for (auto it=closed.begin();it!=closed.end();) {
        auto& item=*it++;
        if (item.second.expires<now) forget_closed(item.first);
    }
    for (auto it=flows.begin();it!=flows.end();) {
        auto& f=(it++)->second;
        prune(f,now);
        if (now-f.touched>Retention) drop_flow(f.id,false);
        else if (f.closed && f.samples.empty()) drop_flow(f.id,true);
    }
    for (auto it=groups.begin();it!=groups.end();) {
        auto& g=it->second;
        auto m=members.find(it->first);
        if (m!=members.end()) for (const auto& id:m->second) {
            auto& f=flows.at(id);
            if (f.closed) continue;
            Bytes u=0;
            for (auto& s:f.samples) if (s.t>=now-Recent) u+=s.bytes.up;
            if (u>=64*KiB) {g.last=now;break;}
        }
        if (m==members.end() || now-g.last>Window) {
            it=groups.erase(it);++counters["groups_reclaimed"];
        } else ++it;
    }
}

void Engine::gap(const Str& reason,double now) {
    if (!std::isfinite(now) || now<0) return;
    tick(now);
    incomplete=std::max(incomplete,now+Window);
    ++counters["gaps"];
    gap_reason=reason.substr(0,120);last_gap=now;gap_scope="global";
    wan.clear();
}

void Engine::mark_group(const Str& key,double now,const Str& reason) {
    auto it=groups.find(key);
    if (it!=groups.end()) it->second.valid=std::max(it->second.valid,now+Window);
    gap_reason=reason;last_gap=now;gap_scope="group";
}

void Engine::invalidate(Flow& f,double now,const Str& reason) {
    ++counters[reason];
    f.valid_after=std::max(f.valid_after,now+Window);
    mark_group(f.group,now,reason);
}

void Engine::missing_metadata(const Str& key,const Json& raw,double now) {
    ++counters["missing_metadata"];
    Missing m{now,num(raw,"first_seen_at",-1),num(raw,"total_bytes",-1),num(raw,"last_seen_at",-1)};
    auto it=missing.find(key);
    if (it!=missing.end()) {
        auto& old=it->second;
        if (m.total>=0 && m.seen>0 && m.total==old.total && m.seen==old.seen && m.birth==old.birth) {
            ++counters["duplicate_missing_events"];return;
        }
    } else {
        if (missing.size()>=MaxMissing) {++counters["recovery_capacity"];gap("recovery_capacity",now);return;}
        ++counters["gaps"];
    }
    missing[key]=m;gap_reason="missing_metadata";last_gap=now;gap_scope="unresolved";
}

void Engine::resolve(const Str& key,const Str& group) {
    auto it=missing.find(key);
    if (it==missing.end()) return;
    if (!group.empty()) mark_group(group,it->second.when,"missing_metadata");
    missing.erase(it);++counters["metadata_resolved"];
}

void Engine::close(Flow& f,bool replacement) {
    if (f.closed) return;
    f.closed=true;
    changed(f,replacement?Change::replace:Change::close);
    f.detached=true;
}

void Engine::omit(const Str& digest,double now,const Str& group) {
    resolve(digest);
    Str blocked=group;
    auto it=digests.find(digest);
    if (it!=digests.end()) {
        auto& f=flows.at(it->second);
        invalidate(f,now,"attribution_changes");
        guard(f,"identity_changed");f.closed=true;
        changed(f,Change::update);f.detached=true;blocked=f.group;
    }
    if (ignored.count(digest) || ignored.size()<MaxIgnored) ignored[digest]={now+Retention,blocked};
    else {++counters["capacity_drops"];++counters["exclusion_capacity"];}
    ++counters["ignored_events"];
}

void Engine::activate(Flow& f,double now) {
    if (groups.count(f.group) || now<f.next_promotion || f.closed || !f.guards.empty()) return;
    Bytes up=0;
    for (const auto& s:f.samples) if (s.t>=now-Recent) up+=s.bytes.up;
    if (up<64*KiB) return;
    f.next_promotion=now+Bucket;
    size_t used=0;
    for (const auto& g:groups) {
        auto m=members.find(g.first);
        if (m!=members.end() && !m->second.empty() && flows.at(*m->second.begin()).mac==f.mac) ++used;
    }
    if (groups.size()>=MaxGroups || used>=DeviceLimit) {
        Str reason=groups.size()>=MaxGroups?"group_capacity":"device_group_capacity";
        ++counters["capacity_drops"];++counters[reason];mark_group(f.group,now,reason);return;
    }
    auto first=f.created;
    for (const auto& id:members.at(f.group)) first=std::min(first,flows.at(id).created);
    groups[f.group]={first,now+Window,now};++counters["groups_activated"];
}

bool Engine::enrich(Flow& f,const Json& raw,bool identity) {
    auto count=f.guards.size();
    bool reclassify=false;
    if (permitted(raw,cfg)) guard(f,"allowlisted");
    guard(f,transport(raw));
    if (identity) {
        for (auto type:{"protocol","application"}) {
            auto& value=type[0]=='p'?f.protocol:f.application;
            auto label=str(raw,Str("detected_")+type+"_name");
            if (!label.empty() && label.size()<=128 && label!=value &&
                (generic.count(key_name(value)) || !generic.count(key_name(label)))) {
                value=std::move(label);reclassify=true;
            }
        }
        auto host=normalize_domain(str(raw,"host_server_name"));
        if (!host.empty() && f.host!=host) {
            if (!f.host.empty()) guard(f,"shared_transport");
            f.host=host;reclassify=true;
        }
    }
    if (reclassify || f.cohort.empty()) f.cohort=cohort_key(f);
    if (!f.id.empty() && (count!=f.guards.size() || reclassify)) {
        changed(f,Change::update);
        return true;
    }
    return false;
}

void Engine::metadata(const Str& digest,const Json& raw,double now,bool seed) {
    Flow f;
    f.digest=digest;f.mac=lower(str(raw,"local_mac"));f.birth=num(raw,"first_seen_at");
    f.ip=ip_text(str(raw,"local_ip"),false);f.peer=ip_text(str(raw,"other_ip"),true);
    if (!mac_ok(f.mac) || routers.count(f.mac) || str(raw,"other_type")!="remote"
            || f.ip.empty() || f.peer.empty() || (f.ip.find(':')==Str::npos)!=(f.peer.find(':')==Str::npos)) {
        omit(digest,now);return;
    }
    auto proto=num(raw,"ip_protocol"),sport=num(raw,"local_port"),dport=num(raw,"other_port");
    if (f.birth<=0 || (proto!=6 && proto!=17) || sport<1 || sport>65535 || dport<1 || dport>65535) {
        ++counters["invalid_events"];omit(digest,now);return;
    }
    f.proto=static_cast<int>(proto);f.sport=static_cast<int>(sport);f.dport=static_cast<int>(dport);
    f.interface=str(cfg,"interface");
    f.tuple_key=unique_key(f);
    f.group=compact_id(device_key(f)+", "+std::to_string(f.sport)+")");
    resolve(digest,f.group);
    auto retired=closed.find(digest);
    bool reused=retired!=closed.end();
    if (reused) {
        if (f.birth<=retired->second.birth) {++counters["closed_metadata"];return;}
        forget_closed(digest);
    }
    if (auto old=closed_by_tuple.find(f.tuple_key);old!=closed_by_tuple.end()) {
        if (f.birth<=closed.at(old->second).birth) {
            omit(digest,now);++counters["duplicate_identities"];return;
        }
        reused=true;
    }
    if (auto it=digests.find(digest);it!=digests.end()) {
        auto& old=flows.at(it->second);
        if (f.birth<old.birth) {++counters["old_metadata"];return;}
        if (f.birth==old.birth) {
            if (f.tuple_key!=old.tuple_key) {
                guard(old,"identity_changed");invalidate(old,now,"attribution_changes");changed(old,Change::update);
            } else {
                enrich(old,raw);
                if (old.recheck && !old.closed && !seed && now>=old.suppressed) {
                    old.recheck=false;
                    if (!protected_flow(old)) changed(old,Change::update);
                }
            }
            return;
        }
        close(old,true);
        ++counters["birth_changes"];++counters["incarnations_retained"];reused=true;
    }
    if (auto alias=by_tuple.find(f.tuple_key);alias!=by_tuple.end()) {
        auto& old=flows.at(alias->second);
        if (f.birth<=old.birth) {
            omit(digest,now);++counters["duplicate_identities"];
            if (f.birth==old.birth) enrich(old,raw,false);
            return;
        }
        close(old,true);++counters["birth_changes"];reused=true;
    }
    ignored.erase(digest);
    if (flows.size()>=MaxFlows) {
        ++counters["capacity_drops"];++counters["flow_capacity"];mark_group(f.group,now,"flow_capacity");
        omit(digest,now,f.group);return;
    }
    f.receiver=peer_key(f.peer);f.socket=socket_key(f.ip,f.sport,f.proto);f.destination=endpoint(f.peer,f.dport,f.proto);
    f.created=f.touched=now;
    if (auto h=holds.find(f.tuple_key);h!=holds.end()) f.suppressed=h->second;
    f.valid_after=f.suppressed+Window;
    if (reused || seed) f.valid_after=std::max(f.valid_after,now+Window);
    if (std::find(cfg.at("allow_devices").begin(),cfg.at("allow_devices").end(),f.mac)!=cfg.at("allow_devices").end())
        guard(f,"allowlisted");
    enrich(f,raw);
    if (auto g=protections.find(f.destination);g!=protections.end() && g->second.expires>now) guard(f,g->second.reason);
    f.scope=compact_id("("+quoted_id(f.interface)+", "+quoted_id(f.mac)+", "+std::to_string(f.proto)+")");
    f.id=compact_id("(("+quoted_id(f.interface)+", "+quoted_id(digest)+"), "+std::to_string(f.birth)+")");
    auto token=f.id;
    if (flows.count(token)) {omit(digest,now,f.group);++counters["duplicate_identities"];return;}
    by_tuple[f.tuple_key]=digests[digest]=token;
    members[f.group].insert(token);
    auto& stored=flows.emplace(token,std::move(f)).first->second;
    changed(stored,!reused && !seed && now>=stored.valid_after?Change::open:Change::update);
}

void Engine::remote(const Json& msg,const Json& raw,double now) {
    auto iface=str(msg,"interface"),digest=str(raw,"digest");
    if (iface.empty() || iface.size()>64 || digest.empty() || digest.size()>128) return;
    auto key=iface+'\0'+digest;
    auto birth=num(raw,"first_seen_at",-1);
    auto proto=num(raw,"ip_protocol"),port=num(raw,"other_port");
    auto peer=ip_text(str(raw,"other_ip"),true);
    bool explicit_endpoint=(proto==6 || proto==17) && port>0 && port<=65535 && !peer.empty() && str(raw,"other_type")=="remote";
    auto it=wan.find(key);
    if (it!=wan.end()) {
        const auto& p=it->second;
        if (now<p.when || now-p.when>120) wan.erase(it);
        else if (raw.contains("first_seen_at") && p.birth>=0 && birth!=p.birth) {
            if (birth<p.birth) return;
            wan.erase(it);
        } else if ((!raw.contains("other_type") || str(raw,"other_type")=="remote") &&
              (!raw.contains("ip_protocol") || proto==p.proto) &&
              (!raw.contains("other_port") || port==p.port) &&
              (!raw.contains("other_ip") || peer==p.peer)) {
            port=p.port;proto=p.proto;peer=p.peer;
            if (birth<0) birth=p.birth;
        } else if (!explicit_endpoint) return;
    } else if (!explicit_endpoint) return;
    if (str(msg,"type")=="flow_purge") wan.erase(key);
    else if (explicit_endpoint) {
        if (wan.size()>=1024 && !wan.count(key)) {
            auto older=std::min_element(wan.begin(),wan.end(),[](const auto& a,const auto& b){return a.second.when<b.second.when;});
            wan.erase(older);
        }
        wan[key]={peer,static_cast<int>(port),static_cast<int>(proto),birth,now};
    } else if (peer.empty() || !proto || !port) return;
    Str reason=permitted(raw,cfg)?"allowlisted":transport(raw);
    if (reason.empty()) return;
    auto dest=endpoint(peer,static_cast<int>(port),static_cast<int>(proto));
    if (!protections.count(dest) && protections.size()>=512) {
        auto older=std::min_element(protections.begin(),protections.end(),[](const auto& a,const auto& b){
            return a.second.expires<b.second.expires;});
        protections.erase(older);++counters["peer_guard_evictions"];
    }
    bool active=protections.count(dest) && protections.at(dest).expires>now;
    protections[dest]={now+Recent,reason};
    if (active) return;
    veto(dest,reason);
    for (auto& item:flows) if (item.second.destination==dest) {
        guard(item.second,reason);
        changed(item.second,Change::update);
    }
}

void Engine::consume(const Json& msg,double now,double wall) {
    if (!flag(cfg,"enabled")) return;
    if (!std::isfinite(now) || now<0) {++counters["invalid_clock"];return;}
    tick(now);
    if (!std::isfinite(wall)) {gap("invalid_wall_clock",now);return;}
    if (offset!=Never && std::abs(wall-now-offset)>5) {gap("wall_clock_jump",now);++counters["clock_gaps"];}
    offset=wall-now;
    auto kind=str(msg,"type");
    if (kind!="flow" && kind!="flow_stats" && kind!="flow_purge" && kind!="flow_seed") return;
    const auto& raw=field(msg,"flow");
    if (!raw.is_object()) {++counters["invalid_events"];return;}
    if (field(msg,"internal").is_boolean() && !flag(msg,"internal")) {remote(msg,raw,now);return;}
    if (!flag(msg,"internal") || str(msg,"interface")!=str(cfg,"interface")) {++counters["ignored_events"];return;}
    auto digest=str(raw,"digest");
    if (digest.empty() || digest.size()>128) {++counters["invalid_events"];return;}
    // Never hold a copy of the event envelope or arbitrary extension data.
    for (auto name:{"local_mac","local_ip","other_ip","other_type","host_server_name","dns_host_name",
                     "detected_application_name","detected_protocol_name","attribution","proxy","shared_transport"}) {
        auto& v=field(raw,name);
        if (v.is_structured() || (v.is_string() && v.get_ref<const Str&>().size()>512)) {
            omit(digest,now);gap("oversized_or_invalid_flow",now);return;
        }
    }
    if (kind=="flow") {metadata(digest,raw,now);return;}
    if (kind=="flow_seed") {recover(msg,now,wall);return;}
    bool purge=kind=="flow_purge";
    if (auto it=closed.find(digest);it!=closed.end()) {
        auto& old=it->second;
        if (raw.contains("first_seen_at") && num(raw,"first_seen_at")!=old.birth) {
            if (!irrelevant(raw,wall,counters)) missing_metadata(digest,raw,now);
        } else if (old.total>=0 && num(raw,"total_bytes",-1)==old.total) ++counters["duplicates"];
        else {++counters["closed_cursor_conflicts"];mark_group(old.group,now,"closed_cursor_conflicts");}
        return;
    }
    auto known=digests.find(digest);
    auto reject=ignored.find(digest);
    if (known==digests.end() && irrelevant(raw,wall,counters)) {
        if (purge && reject!=ignored.end() && reject->second.group.empty()) {
            ignored.erase(reject);++counters["excluded_identities_released"];
        }
    } else if (reject!=ignored.end()) {
        reject->second.expires=now+Retention;
        ++counters["ignored_events"];
        if (!reject->second.group.empty()) mark_group(reject->second.group,now,"omitted_flow");
        else if (purge) {ignored.erase(reject);++counters["excluded_identities_released"];}
    } else if (known==digests.end()) missing_metadata(digest,raw,now);
    else update(flows.at(known->second),raw,now,wall,purge);
}

void Engine::recover(const Json& snapshot,double now,double wall) {
    if (missing.empty() || !flag(cfg,"enabled")) return;
    const auto seed=[&](const Json& raw){
        auto digest=str(raw,"digest");
        auto it=missing.find(digest);
        if (it==missing.end()) return;
        auto birth=num(raw,"first_seen_at"),total=num(raw,"total_bytes",-1),seen=num(raw,"last_seen_at");
        auto& req=it->second;
        if (birth<=0 || total<0 || seen<birth || seen>(wall+5)*1000 || (req.birth>0 && req.birth!=birth)
                || (req.total>=0 && req.total>total) || req.seen>seen || (req.seen>0 && req.seen<birth)) {
            ++counters["recovery_rejected"];return;
        }
        metadata(digest,raw,now,true);
        auto id=digests.find(digest);
        if (id==digests.end()) return;
        auto& f=flows.at(id->second);
        if (f.birth!=birth || f.total>=0) return;
        f.total=total;f.seen=seen;f.touched=now;f.valid_after=now+Window;f.seeded=true;
        mark_group(f.group,now,"metadata_recovered");++counters["metadata_recovered"];
    };
    auto iface=str(cfg,"interface");
    if (str(snapshot,"type")=="flow_seed" && flag(snapshot,"internal") && str(snapshot,"interface")==iface) {
        seed(field(snapshot,"flow"));return;
    }
    if (str(field(field(snapshot,"interfaces"),iface),"role")!="LAN") return;
    const auto& rows=field(field(snapshot,"flows"),iface);
    if (!rows.is_array()) return;
    for (const auto& row:rows) {
        if (row.is_object()) seed(row);
        if (missing.empty()) break;
    }
}

void Engine::update(Flow& f,const Json& raw,double now,double wall,bool purge) {
    if (raw.contains("first_seen_at") && num(raw,"first_seen_at")!=f.birth) {
        guard(f,"identity_changed");invalidate(f,now,"identity_mismatches");changed(f,Change::update);return;
    }
    auto u=num(raw,"local_bytes",-1),d=num(raw,"other_bytes",-1),total=num(raw,"total_bytes",-1),seen=num(raw,"last_seen_at");
    if (u<0 || d<0 || total<0 || seen<f.birth || u>INT64_MAX-d) {
        enrich(f,raw,false);invalidate(f,now,"invalid_events");return;
    }
    const bool notified=enrich(f,raw);
    if (total==f.total) {
        ++counters["duplicates"];if (purge && seen>=f.seen) close(f);
        return;
    }
    if (f.seeded && total<f.total && seen<=f.seen) {++counters["recovery_overlap"];return;}
    if (f.closed || total<f.total || seen<f.seen) {invalidate(f,now,"regressions");return;}
    auto prior=f.total, previous=f.seen<0 ? f.birth:f.seen;
    f.total=total; f.seen=seen;f.touched=now;
    if (purge) close(f);
    if ((prior<0 && total<u+d) || (prior>=0 && total-prior!=u+d)) {invalidate(f,now,"counter_gaps");return;}
    if (!(u+d)) {++counters["zero_delta_events"];return;}
    auto age=wall-seen/1000.,duration=(seen-previous)/1000.;
    if (age>15 || age< -5 || duration>60) {invalidate(f,now,"delayed_events");return;}
    auto end=std::min(now,now-age),start=end-duration;
    if (start<f.suppressed || now<f.suppressed) {++counters["suppressed_events"];return;}
    if (!sample(f,start,end,{static_cast<Bytes>(u),static_cast<Bytes>(d)},now)) {
        invalidate(f,now,"sample_drops");return;
    }
    if (f.recheck && !f.closed) {
        f.recheck=false;
        if (!protected_flow(f)) changed(f,Change::update);
    } else if (!notified && !f.closed && f.guards.empty()) {
        // An opening may race CT confirmation and exhaust the immediate
        // retry budget. A real new delta permits a later exact lookup.
        changed(f,Change::activity);
    }
    f.observed=now;
    activate(f,now);
    ++counters["accepted_events"];
}

bool Engine::sample(Flow& f,double start,double end,Traffic bytes,double now) {
    prune(f,now);
    int64_t a=std::llround(start*1000),b=std::llround(end*1000);
    if (a>=b) {a=floor_bucket(end,Bucket)*1000;b=a+1;}
    constexpr int64_t width=1000*Bucket;
    std::array<Sample,8> parts{};
    size_t n=0,extra=0;
    Traffic assigned{};
    for (auto k=floor_bucket(static_cast<double>(a),width);k<b;k+=width) {
        if (n>=parts.size()) return false;
        auto progress=[&](Bytes total){
            // Exact proportional division with no floating-point byte loss.
            Bytes elapsed=static_cast<Bytes>(std::min(b,k+width)-a),duration=static_cast<Bytes>(b-a);
            return (total/duration)*elapsed + (total%duration)*elapsed/duration;
        };
        Traffic current{progress(bytes.up),progress(bytes.down)};
        parts[n++]={k/1000.,{current.up-assigned.up,current.down-assigned.down}};
        assigned=current;
        if (std::none_of(f.samples.begin(),f.samples.end(),[&](auto& s){return s.t==parts[n-1].t;})) ++extra;
    }
    if (samples+extra>MaxSamples) return false;
    for (size_t i=0;i<n;++i) {
        auto& part=parts[i];
        auto position=std::lower_bound(f.samples.begin(),f.samples.end(),part.t,[](auto& s,double t){return s.t<t;});
        if (position!=f.samples.end() && position->t==part.t) position->bytes.add(part.bytes);
        else {f.samples.insert(position,part);++samples;}
    }
    return true;
}

void Engine::suppress(const Str& token,double until) {
    auto it=flows.find(token);
    if (it==flows.end()) return;
    auto& f=it->second;
    f.suppressed=std::max(f.suppressed,until);f.valid_after=f.suppressed+Window;
    samples-=f.samples.size();f.samples.clear();f.observed=Never;
    if (holds.size()<MaxHolds || holds.count(f.tuple_key)) holds[f.tuple_key]=f.suppressed;
    else {incomplete=std::max(incomplete,f.valid_after);++counters["capacity_drops"];}
    ++counters["suppressions"];
}

double Engine::wait_until() const {
    double result=incomplete;
    for (const auto& m:missing) result=std::max(result,m.second.when+Window);
    return result;
}

Json Engine::coverage(double now) const {
    const auto resource=[](size_t used,size_t limit) {return Json{{"used",used},{"limit",limit}};};
    return {{"engine_revision",5},{"global_wait_seconds",tenths(std::max(0.,wait_until()-now))},
        {"unresolved_metadata",missing.size()},{"last_gap",gap_reason},{"last_gap_scope",gap_scope},
        {"last_gap_age_seconds",last_gap==Never?Json(nullptr):Json(tenths(std::max(0.,now-last_gap)))},
        {"resources",{{"flow_identities",resource(flows.size(),MaxFlows)},
             {"closed_cursors",resource(closed.size(),MaxClosed)},{"active_groups",resource(groups.size(),MaxGroups)},
             {"samples",resource(samples,MaxSamples)},{"ignored_identities",resource(ignored.size(),MaxIgnored)},
             {"recovery_requests",resource(missing.size(),MaxMissing)}}},
        {"per_device_group_limit",DeviceLimit},{"group_flow_limit",MaxFlows},{"candidate_count",last_count}};
}

Rows Engine::candidates(double now,bool display_only) {
    tick(now);
    struct Share {
        const Flow* flow;
        Traffic bytes;
    };
    struct Aggregate {
        double first=Idle,valid=Never;
        bool complete=true;
        std::vector<Share> members;
        Map<Traffic> peers;
        std::map<int64_t,Bytes> minutes;
        Traffic bytes;
        std::set<int> ports;
        int score=0;
        Json summary;
        Reasons base,hinted;
        Json metrics() const {
            size_t serving=0,active=0;
            for (const auto& kv:peers) if (kv.second.serves(64*KiB,3)) ++serving;
            for (const auto& kv:minutes) if (kv.first>=first && kv.second>=MiB) ++active;
            return {{"peers",peers.size()},{"serving_peers",serving},{"upload",bytes.up},
                    {"download",bytes.down},{"upload_minutes",active}};
        }
    };
    Map<Aggregate> totals,per_port;
    auto minute=floor_bucket(now,60);
    // Share one walk of all counters for the device and per-port views.
    for (auto& item:flows) {
        auto& f=item.second;
        auto& device=totals[f.scope+f.ip];
        auto& group=per_port[f.group];
        device.first=std::min(device.first,f.created);
        device.valid=std::max(device.valid,f.valid_after);
        device.ports.insert(f.sport);
        if (auto g=groups.find(f.group);g!=groups.end()) {
            group.first=g->second.since;group.valid=g->second.valid;
            device.valid=std::max(device.valid,g->second.valid);
        } else {
            group.first=std::min(group.first,f.created);
            if (!f.samples.empty()) device.complete=false;
        }
        if (device.members.empty()) device.members.push_back({&f,{}});
        Traffic own;
        bool allowed=!f.excluded(now);
        for (const auto& s:f.samples) {
            if (s.t>=now-Recent) own.add(s.bytes);
            int64_t stamp=floor_bucket(s.t,60);
            if (allowed && stamp>=minute-Window && stamp<minute) {
                for (auto* g:{&group,&device}) {
                    auto& up=g->minutes[stamp];
                    up+=std::min<Bytes>(s.bytes.up,MiB-up);
                }
            }
        }
        if (allowed && (own.up || own.down)) {
            for (auto* g:{&group,&device}) {
                g->bytes.add(own);g->peers[f.receiver].add(own);
            }
        }
        if (!f.closed && now>=f.observed && now-f.observed<=15) group.members.push_back({&f,own});
    }
    const auto& weights=cfg.at("weights");
    auto global=wait_until();
    devices.clear();
    for (auto& item:totals) {
        auto& a=item.second;
        if (!(a.bytes.up || a.bytes.down)) continue;
        auto& f=*a.members.front().flow;
        auto m=a.metrics();
        auto score=regular(m,weights);
        auto wait=std::max({global,a.first+Window,a.valid});
        a.score=score.score;
        devices.push_back({{"id",compact_id(device_key(f)+")")},{"mac",f.mac},{"ip",f.ip},{"proto",f.proto},
            {"metrics",m},{"ports",a.ports.size()},{"score",score.score},{"reasons",std::move(score.items)},
            {"observation_only",true},{"complete",a.complete && now>=wait},
            {"wait_seconds",tenths(std::max(0.,wait-now))}});
    }
    std::sort(devices.begin(),devices.end(),[](const Json& a,const Json& b){
        const auto order=[](const Json& v){return std::make_tuple(-num(v,"score"),-num(v.at("metrics"),"upload"),str(v,"id"));};
        return order(a)<order(b);
    });
    if (devices.size()>20) devices.resize(20);
    struct Pending {
        const Flow* flow;
        const Aggregate* group;
        Traffic bytes;
        const Reasons* reasons;
        double wait;
        bool active,uploading,guarded;
    };
    std::vector<Pending> order;
    order.reserve(flows.size());
    const auto threshold=num(cfg,"threshold");
    for (auto& item:per_port) {
        auto& a=item.second;
        if (a.members.empty()) continue;
        bool active=groups.count(item.first);
        a.summary=a.metrics();
        a.base=regular(a.summary,weights);
        if (!cfg.at("pcdn_domains").empty()) a.hinted=regular(a.summary,weights,true);
        auto& device=*a.members.front().flow;
        a.score=totals.at(device.scope+device.ip).score;
        for (const auto& share:a.members) {
            auto& f=*share.flow;
            const auto& reasons=domain_matches(f.host,cfg.at("pcdn_domains"))?a.hinted:a.base;
            auto wait=std::max({global,active?a.valid:a.first+Window,f.valid_after});
            bool uploading=share.bytes.serves(64*KiB,3);
            bool guarded=!uploading || f.excluded(now) || now<a.first+Window || now<wait || !active;
            order.push_back({&f,&a,share.bytes,&reasons,wait,active,uploading,guarded});
        }
    }
    std::sort(order.begin(),order.end(),[threshold](const auto& a,const auto& b) {
        auto key=[threshold](const auto& item){
            return std::make_tuple(item.guarded || item.reasons->score<threshold,
                -item.reasons->score, -static_cast<int64_t>(item.bytes.up),
                std::string_view(item.flow->id));
        };
        return key(a)<key(b);
    });
    last_count=order.size();
    Rows result;
    // The automatic journal ignores non-uploaders. Materialize all actionable
    // evidence, but allocate detailed JSON for only the visible neutral rows.
    result.reserve(display_only?std::min<size_t>(order.size(),50):order.size());
    for (const auto& item:order) {
        if (display_only && result.size()>=50 && !item.uploading) continue;
        auto& f=*item.flow;
        Json row=f.json();
        auto guards=f.guards;
        if (now<item.group->first+Window) guards.push_back("warming_up");
        if (now<item.wait || f.recheck) guards.push_back("incomplete_window");
        if (!item.active) guards.push_back("short_window_only");
        if (now<f.suppressed) guards.push_back("suppressed");
        if (!item.uploading) guards.push_back("not_uploading");
        std::sort(guards.begin(),guards.end());
        row["device_score"]=item.group->score;
        row["guards"]=guards;
        row["metrics"]=item.group->summary;
        row["upload"]=item.bytes.up;row["download"]=item.bytes.down;
        row["last_observed"]=f.observed;row["wait_seconds"]=tenths(std::max(0.,item.wait-now));
        item.reasons->apply(row,cfg);
        result.push_back(std::move(row));
    }
    return result;
}
} // namespace bdpi::pcdn
