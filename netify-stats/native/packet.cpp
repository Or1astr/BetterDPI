#include "packet.hpp"
#include "detection.hpp"
#include "io.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <map>
#include <net/if.h>
#include <arpa/inet.h>
#include <poll.h>
#include <set>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unordered_map>

#include "../egress_queue.h"
namespace {
// R12 does not require libnetfilter_queue. Bind its optional ABI only when
// the operator enables inline processing on a verified direct-WAN path.
using Verdict=int (*)(void*,uint32_t,uint32_t,uint32_t,const uint8_t*);
Verdict verdict_fn=nullptr;
}
extern "C" int nfq_set_verdict(void* handle,uint32_t id,uint32_t verdict,uint32_t length,const uint8_t* data) {
    return verdict_fn ? verdict_fn(handle,id,verdict,length,data) : -1;
}
namespace bdpi {
namespace {
constexpr uint16_t queue_id=13013;
constexpr char hook[]="betterdpi_r13", owner[]="BetterDPI R13 verified uplink";
constexpr char dir[]="/tmp/betterdpi-anti-pcdn/";
#define QUEUE_NAME(index, name) name,
constexpr const char* stats_names[]={BETTERDPI_QUEUE_COUNTERS(QUEUE_NAME)};
#undef QUEUE_NAME
constexpr const char* fields[]={
    "generation","first_ms","last_ms","before","after","late","uncertain","denied","packets","flows",
    "rechecks","assisted","first_ct","last_ct","last_start_ms","last_hold_ms","start_ms","after60",
    "late60","uncertain60","pass_unconfirmed","pass_expired","pass_small","pass_reversed","pass_ratio",
    "pass_warmup","pass_recheck","first_proof","last_proof","pre_late"
};
struct Receipt { uint64_t values[std::size(fields)]; uint8_t label[12], pad[4]; };
static_assert(sizeof(Receipt)==256);
bool own_hook() {return owns_table(nft_read({"list","tables"}),hook,owner);}
std::string renew(const std::vector<int>& wan) {
    if(wan.empty() || wan.size()>16) throw std::runtime_error("no_wan");
    std::string s="flush set inet betterdpi_r13 live\nadd element inet betterdpi_r13 live { ";
    for(auto index:wan) {
        if(index<=0) throw std::runtime_error("invalid_uplink");
        s+=std::to_string(index)+" timeout 5s, ";
    }
    s.resize(s.size()-2);return s+" }\n";
}
Json queue_depth() {
    std::istringstream input(read_file("/proc/net/netfilter/nfnetlink_queue",32768));
    std::string line;
    while(std::getline(input,line)) {
        std::istringstream row(line);
        uint64_t id,port,n,mode,range,lost,user,seq;
        if(row>>id>>port>>n>>mode>>range>>lost>>user>>seq && id==queue_id)
            return {{"depth",n},{"kernel_lost",lost},{"user_lost",user}};
    }
    throw std::runtime_error("queue_absent");
}
void store_be(std::string& target,uint64_t value,unsigned length) {
    while(length) target.push_back(static_cast<char>(value>>(8*(--length))));
}
std::string decode_hex(const std::string& s) {
    if(s.size()!=24) throw std::runtime_error("invalid_label");
    std::string b;
    for(size_t i=0;i<24;i+=2) {
        unsigned v=0;
        auto p=s.data()+i;
        auto r=std::from_chars(p,p+2,v,16);
        if(r.ec!=std::errc{} || r.ptr!=p+2) throw std::runtime_error("invalid_label");
        b.push_back(static_cast<char>(v));
    }
    return b;
}
std::string key(const AntiFlow& row,uint32_t id) {
    bool v6=row.ip.find(':')!=std::string::npos;
    std::string result;
    result.push_back(v6?6:4);result.push_back(row.proto);
    store_be(result,id,4);store_be(result,row.sport,2);store_be(result,row.dport,2);
    if(!unicast_mac(row.mac)) throw std::runtime_error("invalid_mac");
    for(unsigned k=0;k<6;++k) {
        unsigned value=0;auto p=row.mac.data()+3*k;
        std::from_chars(p,p+2,value,16);result.push_back(static_cast<char>(value));
    }
    for(const auto* a:{&row.ip,&row.peer}) {
        char buf[16]{};
        if(inet_pton(v6?AF_INET6:AF_INET,a->c_str(),buf)!=1) throw std::runtime_error("invalid_address");
        result.append(buf,sizeof buf);
    }
    return result;
}
bool protected_port(int port) {
    switch(port) {
    case 1194:case 1701:case 3478:case 3479:case 3480:case 3481:case 4500:case 5060:
    case 5061:case 5349:case 41641:case 51820:return true;
    default:return port<1024;
    }
}

#ifndef BETTERDPI_PACKET_POLICY_TEST
class Channel {
    using Callback=int(*)(void*,void*,void*,void*);
    void *lib_=nullptr,*handle_=nullptr,*queue_=nullptr;
    int (*destroy_)(void*)=nullptr;
    int (*close_)(void*)=nullptr;
    template<class Fn> Fn resolve(const char* name) {
        auto p=dlsym(lib_,name);
        if(!p) throw std::runtime_error("nfqueue_abi");
        return reinterpret_cast<Fn>(p);
    }
    Fd input_,worker_;
    std::atomic<bool> ended_{true};
    std::thread thread_;
    std::vector<uint32_t> outputs_;
public:
    Channel()=default;
    ~Channel(){stop();}
    bool alive() const {return input_ && !ended_.load();}
    void start(int lan,const std::vector<int>& wan) {
        stop();
        try {
            lib_=dlopen("libnetfilter_queue.so.1",RTLD_NOW|RTLD_LOCAL);
            if(!lib_) throw std::runtime_error("missing_libnetfilter_queue");
            verdict_fn=resolve<Verdict>("nfq_set_verdict");
            destroy_=resolve<int(*)(void*)>("nfq_destroy_queue");
            close_=resolve<int(*)(void*)>("nfq_close");
            handle_=resolve<void*(*)()>("nfq_open")();
            if(!handle_) throw std::runtime_error("nfq_open");
            auto cb=+[](void*,void*,void*,void*)->int {return 0;};
            queue_=resolve<void*(*)(void*,uint16_t,Callback,void*)>("nfq_create_queue")(handle_,queue_id,cb,nullptr);
            if(!queue_) throw std::runtime_error("queue_busy");
            if(resolve<int(*)(void*,uint8_t,uint32_t)>("nfq_set_mode")(queue_,2,1) ||
               resolve<int(*)(void*,uint32_t)>("nfq_set_queue_maxlen")(queue_,128) ||
               resolve<int(*)(void*,uint32_t,uint32_t)>("nfq_set_queue_flags")(queue_,3,3))
                throw std::runtime_error("queue_flags");
            int fd=resolve<int(*)(void*)>("nfq_fd")(handle_);
            if(fd<0 || fcntl(fd,F_SETFD,FD_CLOEXEC)<0) io_error("nfqueue fd");
            nonblocking(fd);
            int buflen=512*1024;
            setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&buflen,sizeof(buflen));
            int pair[2];
            if(socketpair(AF_UNIX,SOCK_DGRAM,0,pair)) io_error("queue channel");
            input_.reset(pair[0]);worker_.reset(pair[1]);
            if(fcntl(pair[0],F_SETFD,FD_CLOEXEC) || fcntl(pair[1],F_SETFD,FD_CLOEXEC)) io_error("channel flags");
            nonblocking(pair[0]);outputs_.assign(wan.begin(),wan.end());
            ended_=false;
            thread_=std::thread([this,fd,lan]{
                run_queue(fd,queue_,worker_.get(),queue_id,lan,outputs_.data(),outputs_.size());
                ended_=true;
                // Drop the listener even if the policy worker is delayed.
                // The expiring hook is configured for kernel queue bypass.
                destroy_(queue_);close_(handle_);
            });
        } catch(...) {stop();throw;}
    }
    void send(const std::string& msg) {
        if(!alive() || ::send(input_.get(),msg.data(),msg.size(),MSG_DONTWAIT)!=static_cast<ssize_t>(msg.size()))
            throw std::runtime_error("queue_control_failed");
    }
    template<typename T> void request(char op,T& buf) {
        send(std::string(1,op));
        pollfd p{input_.get(),POLLIN,0};
        if(poll(&p,1,250)<=0 || !(p.revents&POLLIN) ||
           recv(input_.get(),&buf,sizeof(buf),MSG_TRUNC)!=ssize_t(sizeof(buf))) throw std::runtime_error("queue_ack_failed");
    }
    void stop() {
        if(thread_.joinable()) {
            if(alive()) {
                char op=STOP;
                if(::send(input_.get(),&op,1,MSG_DONTWAIT)!=1) shutdown(worker_.get(),SHUT_RDWR);
            }
            thread_.join();
        } else {
            if(queue_) destroy_(queue_);
            if(handle_) close_(handle_);
        }
        ended_=true;
        worker_.reset();input_.reset();queue_=nullptr;handle_=nullptr;verdict_fn=nullptr;
        if(lib_) {dlclose(lib_);lib_=nullptr;}
    }
};
#endif
} // namespace

std::string packet_rules(int lan,const std::vector<int>& wan,const Json& allow,bool replace) {
    if(lan<=0 || !allow.is_array()) throw std::invalid_argument("interfaces");
    std::string text=replace?"delete table inet betterdpi_r13\n":"";
    text+="create table inet betterdpi_r13 { comment "+json_text(owner)+"; }\n"
          "add set inet betterdpi_r13 live { typeof meta oif; flags timeout; gc-interval 1s; }\n"
          "add chain inet betterdpi_r13 uplink { type filter hook forward priority 9; policy accept; }\n";
    const std::string prefix="add rule inet betterdpi_r13 uplink ";
    text+=prefix+"meta iif != "+std::to_string(lan)+" return\n";
    if(!allow.empty()) {
        text+=prefix+"ether saddr { ";
        for(auto& mac:allow) {
            if(!mac.is_string() || !unicast_mac(mac.get<std::string>())) throw std::runtime_error("invalid_allowlist");
            text+=mac.get<std::string>()+", ";
        }
        text.resize(text.size()-2);text+=" } counter return\n";
    }
    text+=prefix+"ct status dnat return\n"+prefix+
        "meta l4proto { tcp, udp } th dport { 1194, 1701, 3478-3481, 4500, 5060, 5061, 5349, 41641, 51820 } return\n"+
        prefix+"meta oif @live meta l4proto { tcp, udp } th dport >= 1024 ct direction original ct reply bytes <= 262144 "
               "meta mark 0 ct mark 0 meta ipsec missing rt ipsec missing limit rate 20000/second burst 256 packets "
               "counter queue flags bypass to "+std::to_string(queue_id)+"\n"+renew(wan);
    return text;
}

struct PacketPath::Impl {
    struct Binding {
        std::string key,label,socket,endpoint;
        int64_t birth;
        double renewed;
    };
    struct Saved {Receipt value;double written;};
    const Json cfg;
    const std::string folder;
    const bool requested;
    std::function<const AntiFlow*(const std::string&)> find;
    Channel channel;
    std::vector<int> wan;
    std::unordered_map<std::string,Binding> bound;
    std::unordered_map<std::string,std::string> owners,protected_tokens;
    std::unordered_map<std::string,double> protected_until;
    std::unordered_map<std::string,std::pair<double,int>> pending;
    std::unordered_map<std::string,int64_t> vetoes;
    std::map<uint64_t,Saved> saved;
    std::string session=random_hex(6),err,sent_proof;
    double started=0,heartbeat=0,next_renew=0,next_hook=0,next_status=0,next_attempt=0,last_clear=0;
    unsigned lan=0;
    uint64_t written=0,errors=0;
    bool active=false,removed=false;
    Json stats=Json::object(),depth=Json::object();
    std::map<std::string,int64_t> policy;
    Impl(const Paths& paths,const Json& settings,bool enabled,decltype(find) fn)
        : cfg(settings),folder(paths(dir)),requested(enabled && flag(cfg,"enabled") && str(cfg,"mode")=="auto"),
          find(std::move(fn)) {}

    void suspend(const std::string& reason) {
        if(channel.alive()) {
            try {channel.send(std::string(1,FLUSH));report(true);} catch(...) {}
        }
        bool old=active;
        channel.stop();
        active=false;
        bound.clear();owners.clear();protected_tokens.clear();protected_until.clear();
        pending.clear();vetoes.clear();sent_proof.clear();saved.clear();
        err=reason;
        if(!removed) {
            try {
                if(own_hook()) nft_write("delete table inet betterdpi_r13\n");
                removed=true;
            } catch(...) {err="hook_cleanup";}
        }
        if(old || requested || access((folder+"inline.json").c_str(),F_OK)==0) publish();
    }
    void publish() {
        Json state={{"active",active},{"timestamp",wall_time()},{"revision",14},{"patch",betterdpi_inline_patch()},
                    {"session",session},{"started",started},{"queue",queue_id},{"wan_count",wan.size()},
                    {"mode",str(cfg,"mode")},{"stats",stats},{"depth",depth},{"error",err},{"bound",bound.size()},
                    {"audit",{{"written",written},{"errors",errors}}},{"policy",policy}};
        atomic_write(folder+"inline.json",json_text(state));
    }
    void pulse() {
        std::array<uint64_t,std::size(stats_names)> raw{};
        channel.request(PULSE,raw);
        for(size_t i=0;i<raw.size();++i) stats[stats_names[i]]=raw[i];
    }
    void start(const ForwardPath& path,double now) {
        lan=if_nametoindex(str(cfg,"interface").c_str());
        if(!lan || !path.direct()) throw std::runtime_error("no_wan");
        wan=path.uplinks;
        channel.start(lan,wan);
        pulse();
        auto script=packet_rules(static_cast<int>(lan),wan,cfg.at("allow_devices"),own_hook());
        nft_write(script,true);
        removed=false;
        nft_write(script);
        if(!own_hook()) throw std::runtime_error("hook_readback_failed");
        started=wall_time();session=random_hex(6);
        last_clear=now;
        written=errors=0;policy.clear();err.clear();
        heartbeat=now+.30;next_renew=now+1;next_hook=now+2;next_status=now;
        active=true;
    }
    void flush() {
        if(active) channel.send(std::string(1,FLUSH));
        bound.clear();owners.clear();pending.clear();sent_proof.clear();vetoes.clear();
        last_clear=monotonic();policy["assisted_groups"]=0;
    }
    void remove(const std::string& token,bool veto) {
        pending.erase(token);
        auto it=bound.find(token);
        if(it==bound.end()) return;
        if(veto) {
            if(vetoes.size()>=1024) {flush();return;}
            vetoes[it->second.label]=static_cast<int64_t>(monotonic()*1000);
        }
        channel.send(std::string(1,veto?VETO:CLOSE_FLOW)+it->second.key);
        owners.erase(it->second.key);
        bound.erase(it);policy[veto?"vetoed":"closed"]++;
    }
    void protect(const AntiFlow& f,double now,const std::string& sock) {
        if((!protected_until.count(sock) && protected_until.size()>=2048) ||
           (!f.closed && !protected_tokens.count(f.id) && protected_tokens.size()>=2048))
            throw std::runtime_error("protection_capacity");
        protected_until[sock]=now+4;
        if(!f.closed) protected_tokens[f.id]=sock;
        const auto peer=f.mac+'|'+f.ip+'|'+pcdn::endpoint(f.peer,f.dport,f.proto);
        std::vector<std::string> affected;
        for(auto& [token,b]:bound) if(b.socket==sock || b.endpoint==peer || token==f.id) affected.push_back(token);
        for(auto& token:affected) remove(token,true);
        pending.erase(f.id);
    }
    bool guarded(const AntiFlow& f) const {
        const auto& devices=cfg.at("allow_devices");
        const auto& domains=cfg.at("allow_domains");
        return !f.guards.empty() || std::find(devices.begin(),devices.end(),f.mac)!=devices.end() ||
            (!domains.empty() && (f.host.empty() || pcdn::domain_matches(f.host,domains)));
    }
    void enroll(const AntiFlow& f,double now,int attempt=0) {
        if(!active) return;
        const auto sock=pcdn::socket_key(f.ip,f.sport,f.proto);
        if(guarded(f)) {
            protect(f,now,sock);
            if(f.closed) protected_tokens.erase(f.id);
            return;
        }
        protected_tokens.erase(f.id);
        if(f.closed) {remove(f.id,false);return;}
        if(f.interface!=str(cfg,"interface") || protected_port(f.dport) ||
           !unicast_mac(f.mac) || f.birth<=0 || f.id.empty()) {
            remove(f.id,true);return;
        }
        if(auto blocked=protected_until.find(sock);blocked!=protected_until.end()) {
            remove(f.id,true);
            // A missing hostname is a temporary veto. Keep a short grace
            // after identification, without extending it on every update.
            if(pending.size()<64) pending[f.id]={std::max(now+.1,blocked->second),0};
            return;
        }
        auto old=bound.find(f.id);
        const bool new_binding=old==bound.end();
        if(old!=bound.end()) {
            if(old->second.label!=f.cohort || old->second.birth!=f.birth) {remove(f.id,true);return;}
            if(now-old->second.renewed<1.8) return;
        } else if(bound.size()>=1024) {policy["capacity"]++;return;}
        const auto& weights=cfg.at("weights");
        auto expected=100-num(weights,"domain");
        if(expected<num(cfg,"threshold",80) && !pcdn::domain_matches(f.host,cfg.at("pcdn_domains"))) {
            remove(f.id,true);return;
        }
        AntiCT ct;
        if(!ct_lookup(f,ct,.004)) {
            bool first=old==bound.end();
            remove(f.id,errno!=ENOENT);
            if(first && attempt<2 && pending.size()<64) pending[f.id]={now+(attempt?.024:.006),attempt+1};
            policy["lookup_miss"]++;return;
        }
        if(ct.excluded || direction(f,ct)!=Direction::Original) {remove(f.id,true);return;}
        auto packed=key(f,ct.id);
        if(old!=bound.end() && old->second.key!=packed) {remove(f.id,true);return;}
        auto owner_it=owners.find(packed);
        if(owner_it!=owners.end() && owner_it->second!=f.id) {
            const auto previous=owner_it->second;
            if(f.birth<=bound.at(previous).birth) {protect(f,now,sock);return;}
            remove(previous,true);policy["replaced"]++;
        }
        std::string msg=std::string(1,BIND_FLOW)+packed+decode_hex(f.cohort);
        store_be(msg,static_cast<uint64_t>(f.birth),8);
        channel.send(msg);
        pending.erase(f.id);
        if(new_binding) {
            policy["authorized"]++;
            auto delay=wall_time()*1000-f.birth;
            if(delay<0 || delay>5000) ++policy["late_or_existing"];
            else for(int limit:{5,10,30,100,500,5000})
                if(delay<=limit) {++policy["ready_le_"+std::to_string(limit)];break;}
        }
        owners[packed]=f.id;
        bound[f.id]={packed,f.cohort,sock,f.mac+'|'+f.ip+'|'+pcdn::endpoint(f.peer,f.dport,f.proto),f.birth,now};
    }
    void update(double now) {
        std::vector<std::pair<std::string,int>> work;
        for(auto& [token,p]:pending) if(p.first<=now) work.emplace_back(token,p.second);
        if(now>=next_renew) {
            next_renew=now+1;
            for(auto it=protected_tokens.begin();it!=protected_tokens.end();) {
                auto* f=find(it->first);
                if(!f || f->closed || !guarded(*f)) it=protected_tokens.erase(it);
                else {protected_until[it->second]=now+4;++it;}
            }
            for(auto it=protected_until.begin();it!=protected_until.end();)
                it=it->second<=now?protected_until.erase(it):std::next(it);
            for(auto& [token,b]:bound) if(now-b.renewed>=1.8) work.emplace_back(token,0);
        }
        for(auto& [token,attempt]:work) {
            auto* row=find(token);
            if(row) enroll(*row,monotonic(),attempt);
            else remove(token,false);
            if(monotonic()-now>.08) {next_renew=std::min(next_renew,monotonic()+.01);break;}
        }
    }
    void support(const Json& rows) {
        if(!active) return;
        auto now=static_cast<int64_t>(monotonic()*1000);
        for(auto it=vetoes.begin();it!=vetoes.end();) it=now-it->second>45000?vetoes.erase(it):std::next(it);
        std::string packet(1,SUPPORT);
        if(rows.is_array() && rows.size()<=32) for(auto& item:rows) {
            if(!item.is_array() || item.size()!=3 || !item[0].is_string() ||
               !item[1].is_number_integer() || !item[2].is_number_integer()) continue;
            auto name=item[0].get<std::string>();
            auto start=item[1].get<int64_t>(),end=item[2].get<int64_t>();
            if(start<=static_cast<int64_t>(last_clear*1000) || start>now || end<=now ||
               end-start>45000 || end-now>5000 || (vetoes.count(name)&&vetoes.at(name)>=start)) continue;
            packet+=decode_hex(name);
            store_be(packet,end,8);
        }
        if(packet!=sent_proof) {
            channel.send(packet);
            sent_proof=packet;
            policy["assisted_groups"]=(packet.size()-1)/20;
        }
    }
    void report(bool force=false) {
        std::array<Receipt,32> current{};
        channel.request(REPORT,current);
        auto now=monotonic(),wall=wall_time();
        std::set<uint64_t> present;
        std::string lines;
        std::map<uint64_t,Saved> updates;
        for(auto& r:current) {
            auto id=r.values[0];
            if(!id) continue;
            present.insert(id);
            if(auto it=saved.find(id);it!=saved.end()) {
                auto& old=it->second.value;
                if(!std::memcmp(&old,&r,sizeof(r))) continue;
                if(!force && now-it->second.written<10 && old.values[9]==r.values[9] &&
                   old.values[10]==r.values[10] && old.values[11]==r.values[11]) continue;
            }
            Json row={{"revision",14},{"patch",betterdpi_inline_patch()},{"timestamp",wall},
                      {"monotonic_ms",int64_t(now*1000)},{"session",session}};
            std::string label;
            for(uint8_t b:r.label) {
                label.push_back("0123456789abcdef"[b>>4]);label.push_back("0123456789abcdef"[b&15]);
            }
            row["group"]=label;
            for(size_t n=0;n<std::size(fields);++n) row[fields[n]]=r.values[n];
            lines+=json_text(row)+"\n";
            updates.emplace(id,Saved{r,now});
        }
        if(!lines.empty()) try {
            std::string path=folder+"inline-actions.jsonl";
            auto log=open_private(path,O_WRONLY|O_CREAT|O_APPEND);
            struct stat info{};
            if(fstat(log.get(),&info)) io_error("Queue journal");
            if(info.st_size && size_t(info.st_size)+lines.size()>512*1024) {
                if(rename(path.c_str(),(path+".1").c_str())) io_error("Queue journal rotation");
                log=open_private(path,O_WRONLY|O_CREAT|O_APPEND);
                info.st_size=0;
            }
            try {write_all(log.get(),lines);}
            catch(...) {if(ftruncate(log.get(),info.st_size)) io_error("Queue journal recovery");throw;}
            for(auto& [id,value]:updates) saved[id]=value;
            written+=updates.size();
        } catch(const std::exception&) {++errors;}
        for(auto it=saved.begin();it!=saved.end();) it=present.count(it->first)?std::next(it):saved.erase(it);
    }
    void tick(double now,bool healthy,const ForwardPath& path) {
        if(!requested || !healthy || !path.direct() || (active && path.uplinks!=wan)) {
            if(active || (!removed && now>=next_attempt)) {
                suspend(!requested?"policy_inactive":"path_unavailable");next_attempt=now+2;
            }
            return;
        }
        if(!active && now>=next_attempt) start(path,now);
        if(!active) return;
        if(!channel.alive()) throw std::runtime_error("queue_exit");
        if(now>=heartbeat) {pulse();heartbeat=now+.30;}
        if(now>=next_hook) {
            if(lan!=if_nametoindex(str(cfg,"interface").c_str()) || !own_hook())
                throw std::runtime_error("scope_changed");
            nft_write(renew(wan));next_hook=now+2;
        }
        if(now>=next_status) {
            depth=queue_depth();report();publish();next_status=now+2;
        }
        update(now);
    }
    void fail(const std::string& reason) {
        next_attempt=monotonic()+3;
        try {suspend(reason.substr(0,120));} catch(...) {}
    }
};
PacketPath::PacketPath(const Paths& p,const Json& cfg,bool enabled,decltype(Impl::find) find)
    : p_(std::make_unique<Impl>(p,cfg,enabled,std::move(find))) {}
PacketPath::~PacketPath() {stop();}
void PacketPath::stop() {
    if(p_ && (p_->active || !p_->removed)) p_->fail("stopped");
}
void PacketPath::metadata(const AntiFlow& row,double now) {
    try {p_->enroll(row,now);}
    catch(const std::exception& e) {p_->fail(e.what());}
}
void PacketPath::activity(const std::string& token,double now) {
    if(!p_->active || p_->bound.count(token) || p_->pending.count(token) ||
       p_->protected_tokens.count(token)) return;
    // CT may have been unconfirmed on all three initial GETs. Only a fresh
    // real increment on the current incarnation earns another bounded retry.
    if(auto* f=p_->find(token)) metadata(*f,now);
}
void PacketPath::forget(const std::string& token) {
    p_->protected_tokens.erase(token);
    try {p_->remove(token,true);} catch(const std::exception& e){p_->fail(e.what());}
}
void PacketPath::support(const Json& rows) {
    try {p_->support(rows);} catch(const std::exception& e) {p_->fail(e.what());}
}
void PacketPath::tick(double now,bool healthy,const ForwardPath& path) {
    try {p_->tick(now,healthy,path);} catch(const std::exception& e) {p_->fail(e.what());}
}
void PacketPath::reset(const std::string&) {
    try {p_->flush();} catch(const std::exception& e) {p_->fail(e.what());}
}
double PacketPath::due() const {
    if(!p_->active) return 1e30;
    double at=std::min({p_->heartbeat,p_->next_renew,p_->next_hook,p_->next_status});
    for(auto& [id,item]:p_->pending) at=std::min(at,item.first);
    return at;
}
bool PacketPath::active() const {return p_->active;}
} // namespace bdpi
