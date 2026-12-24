#include "history.hpp"
#include <sys/stat.h>
#include <tuple>

namespace bdpi::pcdn {
namespace {
constexpr int Period=1800, SlotSeconds=20;
constexpr size_t MaxPeers=4096, MaxBuckets=65536, GroupPeers=512, GroupBuckets=8192;
constexpr size_t MaxSaved=8*MiB;
constexpr Bytes Credit=512*KiB, RecentCredit=384*KiB;

void latest(std::vector<Witness>& votes) {
    std::sort(votes.begin(),votes.end(),[](const auto& a,const auto& b) {
        return std::tie(a.stamp,a.net,a.address)>std::tie(b.stamp,b.net,b.address);
    });
    if (votes.size()>8) votes.resize(8);
}
void stamp(std::vector<double>& stamps,double now,bool keep_first=false) {
    if (!stamps.empty() && now<=stamps.back()) return;
    if (stamps.size()==3) stamps.erase(stamps.begin()+(keep_first?1:0));
    stamps.push_back(now);
}
// 0.5.x used json.dumps(sort_keys=True) for the restart policy. The
// delimiter spaces are significant and may not be inserted inside strings.
Str policy_hash(const Paths& paths,const Json& settings,std::vector<Str> macs) {
    struct stat info{};
    Json version=nullptr;
    if (!stat(paths("/etc/betterdpi-anti-pcdn.json").c_str(),&info)) {
#ifdef __APPLE__
        auto mt=info.st_mtimespec;
#else
        auto mt=info.st_mtim;
#endif
        version=Json::array({info.st_ino,static_cast<int64_t>(mt.tv_sec)*1000000000LL+mt.tv_nsec,info.st_size});
    }
    std::sort(macs.begin(),macs.end());
    auto raw=Json::array({FastRevision,0,settings,macs,version}).dump(-1,' ',true);
    Str encoded;
    bool quoted=false,escaped=false;
    for (char c:raw) {
        encoded+=c;
        if (escaped) {escaped=false;continue;}
        if (c=='\\') escaped=true;
        if (c=='"') quoted=!quoted;
        if (!quoted && (c==',' || c==':')) encoded+=' ';
    }
    return sha256(encoded);
}

} // namespace

Distribution distribution(const Map<Receiver>& peers) {
    Distribution result;
    Map<Str> representatives;
    for (auto& p:peers) {
        if (p.second.ticks.empty() || !p.second.bytes.serves(128*KiB,8)) continue;
        auto& receiver=representatives[network(p.first)];
        if (receiver.empty() || p.second.bytes.up>peers.at(receiver).bytes.up ||
            (p.second.bytes.up==peers.at(receiver).bytes.up && p.first<receiver)) receiver=p.first;
    }
    if (representatives.size()<4) return {};
    std::set<double> stamps,arrivals;
    std::set<std::pair<int,int>> ports;
    for (auto& pair:representatives) {
        auto& r=peers.at(pair.second);
        result.distributed+=std::min(RecentCredit,r.bytes.up);
        stamps.insert(r.ticks.begin(),r.ticks.end());
        arrivals.insert(*r.ticks.begin());
        int sport=0;
        for (auto& p:r.ports) {
            if (sport==0) sport=p.first;
            else if (sport!=p.first) sport=-1;
            ports.insert(p);
        }
        result.witnesses.push_back({pair.first,pair.second,r.latest(),std::max(sport,0)});
    }
    if (result.distributed<MiB || ports.size()<3 || stamps.size()<3) return {};
    result.staggered=arrivals.size()>=3 && *arrivals.rbegin()-*arrivals.begin()>=12;
    result.first=*stamps.begin();result.last=*stamps.rbegin();
    result.observations=static_cast<int>(stamps.size());
    latest(result.witnesses);
    return result;
}

Json Learned::metrics() const {
    return {{"peers",peers},{"serving_peers",serving.size()},{"networks",networks},
            {"upload",bytes.up},{"download",bytes.down},{"serving_upload",served.up},
            {"serving_download",served.down},{"distributed_upload",distributed},
            {"active_observations",observations}};
}
int Learned::support(const Str& receiver) const {
    if (recent.size()<3) return 0;
    int others=static_cast<int>(recent.size()-recent.count(receiver));
    if (others>=3 && (fresh.size()<=fresh.count(receiver) || sole.count(receiver))) return 0;
    return others;
}

void History::configure(const Paths& paths,const Json& cfg,const std::vector<Str>& macs,double now,double wall) {
    path=paths("/tmp/betterdpi-anti-pcdn/distribution-history.json");
    policy=policy_hash(paths,cfg,macs);
    last_checkpoint=now;
    try {
        boot=read_file(paths("/proc/sys/kernel/random/boot_id"),128);
        while (!boot.empty() && std::isspace(static_cast<unsigned char>(boot.back()))) boot.pop_back();
    } catch (...) {boot.clear();}
    if (boot.empty()) return;
    try {restore(now,wall);}
    catch (const std::exception&) {checkpoint_error="invalid distribution checkpoint";}
}

void History::restore(double now,double wall) {
    struct stat info{};
    if (stat(path.c_str(),&info) || info.st_size==0) return;
    // Consume each peer cursor as its JSON row closes. The large 30-minute
    // history never occupies both a full DOM and a second typed copy.
    Map<Group> parsed;
    size_t count=0, identities=0;
    auto check=[](bool valid){if (!valid) throw std::invalid_argument("invalid distribution history");};
    Str top;
    auto parse=[&](int depth,Json::parse_event_t event,Json& row) {
        check(depth<=7);
        if (depth==1 && event==Json::parse_event_t::key) top=row.get<Str>();
        if (top!="peers" || depth!=2 || event!=Json::parse_event_t::array_end) return true;
        check(++identities<=MaxPeers && row.is_array() && row.size()==3 && row[0].is_string()
              && row[1].is_string() && row[2].is_array() && !row[2].empty() && row[2].size()<=Period/60+1);
        Str key=row[0],peer=row[1];
        check(hex_id(key) && !peer.empty() && ip_text(peer,true)==peer);
        auto& group=parsed[key];
        check(!group.entries.count(peer) && group.entries.size()<GroupPeers);
        auto& entry=group.entries[peer];
        entry.receiver=peer_key(peer);
        double prior=Never;
        for (const auto& m:row[2]) {
            check(m.is_array() && m.size()==3 && natural(m[0]) && natural(m[1]) && natural(m[2]));
            auto t=m[0].get<int64_t>();
            check(t<=now && t>prior && t%60==0 && ++group.buckets<=GroupBuckets && ++count<=MaxBuckets);
            entry.samples.push_back({static_cast<double>(t),{m[1].get<Bytes>(),m[2].get<Bytes>()}});
            prior=t;
        }
        return false;
    };
    auto data=Json::parse(read_file(path,MaxSaved),parse);
    if (num(data,"schema")!=2 || str(data,"boot")!=boot || str(data,"policy")!=policy ||
        std::abs(real(data,"offset")-(wall-now))>5) return;
    const auto& records=field(data,"peers");
    const auto& owners=field(data,"owners");
    const auto& progress=field(data,"progress");
    check(records.is_array() && records.empty() && owners.is_object() && owners.size()==parsed.size() &&
          progress.is_object() && progress.size()<=MaxPeers);
    for (auto& group:parsed) {
        group.second.scope=str(owners,group.first);
        check(hex_id(group.second.scope));
    }
    for (const auto& kv:progress.items()) {
        auto& stamps=kv.value();
        check(stamps.is_array() && stamps.size()<=3 && hex_id(kv.key()));
        double prior=Never;
        for (const auto& v:stamps) {
            check(v.is_number());
            double t=v.get<double>();
            check(t>=0 && t<=now && t>prior);
            if (auto it=parsed.find(kv.key());it!=parsed.end()) it->second.ticks.push_back(t);
            prior=t;
        }
    }
    peers=identities;buckets=count;groups.swap(parsed);
    dirty=false;restored=true;last_prune=-1;prune(now);
}

Str History::snapshot(double now,double wall) const {
    Json meta={{"schema",2},{"boot",boot},{"policy",policy},{"offset",wall-now},
               {"owners",Json::object()},{"progress",Json::object()}};
    for (const auto& g:groups) {
        meta["owners"][g.first]=g.second.scope;
        if (!g.second.ticks.empty()) meta["progress"][g.first]=g.second.ticks;
    }
    auto out=meta.dump();
    out.pop_back();
    out+=",\"peers\":[";
    out.reserve(std::min<size_t>(MaxSaved,out.size()+peers*48+buckets*32));
    bool comma=false;
    for (const auto& g:groups) for (const auto& p:g.second.entries) {
        if (comma) out+=',';
        comma=true;
        out+="[\""+g.first+"\",\""+p.first+"\",[";
        bool sep=false;
        for (const auto& s:p.second.samples) {
            if (sep) out+=',';
            sep=true;
            out+='[';out+=std::to_string(static_cast<int64_t>(s.t));
            out+=',';out+=std::to_string(s.bytes.up);out+=',';out+=std::to_string(s.bytes.down);
            out+=']';
        }
        out+="]]";
    }
    out+="]}";
    return out;
}

void History::checkpoint(double now,double wall,bool force) {
    if (path.empty() || boot.empty() || (!force && now-last_checkpoint<30)) return;
    last_checkpoint=now;
    if (!dirty) return;
    try {
        prune(now);
        auto content=snapshot(now,wall);
        if (content.size()>MaxSaved) throw std::runtime_error("distribution checkpoint size limit");
        atomic_write(path,content);
        dirty=false;checkpoint_error.clear();
    } catch (const std::exception&) {checkpoint_error="distribution checkpoint failed";}
}

void History::clear(bool full) {
    recent_since=last_recent=Never;
    if (full) {
        groups.clear();peers=buckets=0;last_prune=-1;dirty=true;restored=false;
    } else for (auto& g:groups) for (auto& p:g.second.entries) p.second.recent.clear();
}

void History::prune(double now) {
    if (last_recent==Never || now-last_recent>=120) recent_since=now;
    last_recent=now;
    auto current=floor_bucket(now,60);
    if (current==last_prune) return;
    last_prune=current;
    auto cutoff=current-Period+60;
    for (auto it=groups.begin();it!=groups.end();) {
        auto& g=it->second;
        for (auto p=g.entries.begin();p!=g.entries.end();) {
            auto& v=p->second.samples;
            auto pos=std::find_if(v.begin(),v.end(),[&](const auto& s){return s.t>=cutoff;});
            auto n=static_cast<size_t>(pos-v.begin());
            if (n) {dirty=true;buckets-=n;g.buckets-=n;v.erase(v.begin(),pos);}
            if (v.empty()) {p=g.entries.erase(p);--peers;} else ++p;
        }
        if (g.entries.empty()) it=groups.erase(it);
        else {
            g.ticks.erase(std::remove_if(g.ticks.begin(),g.ticks.end(),[&](double t){return t<cutoff;}),g.ticks.end());
            ++it;
        }
    }
}

void History::record(const std::vector<Delta>& updates,double now) {
    prune(now);
    error.clear();
    if (updates.empty()) return;
    auto minute=floor_bucket(now,60),slot=floor_bucket(now,SlotSeconds);
    Map<Map<Delta>> changes;
    for (const auto& d:updates) {
        auto& value=changes[d.cohort][d.peer];
        value.scope=d.scope;value.bytes.add(d.bytes);
        if (d.bytes.serves(4*KiB,8)) {value.sport=d.sport;value.dport=d.dport;}
    }
    std::vector<Str> order;
    for (const auto& g:changes) if (groups.count(g.first)) order.push_back(g.first);
    for (const auto& g:changes) if (!groups.count(g.first)) order.push_back(g.first);
    for (const auto& key:order) {
        auto& g=groups[key];
        for (auto& delta:changes.at(key)) {
            const auto& peer=delta.first;
            auto& update=delta.second;
            g.scope=update.scope;
            auto& entry=g.entries[peer];
            if (entry.samples.empty()) {++peers;entry.receiver=peer_key(peer);}
            if (entry.samples.empty() || entry.samples.back().t!=minute) {
                ++buckets;++g.buckets;entry.samples.push_back({static_cast<double>(minute),{}});
            }
            dirty=true;
            if (peers>MaxPeers || buckets>MaxBuckets || g.entries.size()>GroupPeers || g.buckets>GroupBuckets) {
                peers-=g.entries.size();buckets-=g.buckets;groups.erase(key);
                ++counters["capacity_resets"];error="distribution history cohort capacity";
                break;
            }
            entry.samples.back().bytes.add(update.bytes);
            auto& recent=entry.recent;
            auto live=std::find_if(recent.begin(),recent.end(),[&](const auto& b){return b.start>slot-6*SlotSeconds;});
            recent.erase(recent.begin(),live);
            if (recent.empty() || recent.back().start!=slot) {
                recent.emplace_back();recent.back().start=slot;
            }
            auto& b=recent.back();
            b.bytes.add(update.bytes);
            if (update.bytes.serves(4*KiB,4)) {
                if (update.sport) {b.sport=update.sport;b.dport=update.dport;}
                stamp(b.ticks,now,true);
            }
            if (update.bytes.up) stamp(g.ticks,now);
        }
    }
}

void History::revoke(const Str& scope,const Str& peer,const Str& cohort) {
    for (auto it=groups.begin();it!=groups.end();) {
        auto& g=it->second;
        if (cohort.empty()?g.scope==scope:it->first==cohort) {
            if (auto p=g.entries.find(peer);p!=g.entries.end()) {
                dirty=true;
                g.buckets-=p->second.samples.size();buckets-=p->second.samples.size();--peers;
                g.entries.erase(p);g.ticks.clear();++counters["revoked_peers"];
            }
        }
        if (g.entries.empty()) it=groups.erase(it);
        else ++it;
    }
}

Learned History::summarize(const Group& g,double now,bool include_rotation) const {
    struct Stats {
        Traffic total,recent;
        double last=Never;
        Set qualified;
        Receiver live;
    };
    // IPv4 records are already unique. Only IPv6 needs an intermediate
    // receiver index to merge addresses in a shared /64 before scoring.
    Map<Stats> ipv6;
    Map<Str> recent;
    Map<Witness> votes;
    Map<Receiver> receivers;
    Set nets;
    Learned l;
    const auto slot=floor_bucket(now,SlotSeconds);
    auto emit=[&](const Str& address,Stats& s) {
        bool serving=s.total.serves(),active=s.recent.serves(64*KiB);
        if (!serving && !active) return;
        Str net=network(address);
        if (active) {
            l.recent.insert(address);
            if (!recent.emplace(net,address).second) recent[net].clear();
            if (now-s.last<=15) l.fresh.insert(address);
        }
        if (!serving) return;
        l.served.add(s.total);l.serving.insert(address);
        l.distributed+=std::min(Credit,s.total.up);
        if (address.find(':')==Str::npos) l.qualified.insert(address);
        else l.qualified.insert(s.qualified.begin(),s.qualified.end());
        nets.insert(net);
        if (active && now-s.last<=60) {
            auto& current=votes[net];
            if (std::tie(s.last,address)>std::tie(current.stamp,current.address))
                current={net,address,s.last,0};
        }
        if (include_rotation && !s.live.ticks.empty()) receivers.emplace(address,std::move(s.live));
    };
    for (const auto& p:g.entries) {
        Stats single;
        bool shared=p.first.find(':')!=Str::npos;
        auto& s=shared?ipv6[p.second.receiver]:single;
        Traffic total;
        for (const auto& sample:p.second.samples) total.add(sample.bytes);
        l.bytes.add(total);++l.peers;
        if (!shared && total.up<64*KiB) continue;
        s.total.add(total);
        if (shared && total.serves()) s.qualified.insert(p.first);
        for (const auto& b:p.second.recent) {
            if (b.start<=slot-6*SlotSeconds) continue;
            if (include_rotation) {
                s.live.bytes.add(b.bytes);
                s.live.ticks.insert(b.ticks.begin(),b.ticks.end());
                if (b.sport) s.live.ports.emplace(b.sport,b.dport);
            }
            if (b.start<=slot-3*SlotSeconds) continue;
            s.recent.add(b.bytes);
            if (!b.ticks.empty()) s.last=std::max(s.last,b.ticks.back());
        }
        if (!shared) emit(p.first,s);
    }
    for (auto& entry:ipv6) emit(entry.first,entry.second);
    for (auto& v:votes) l.witnesses.push_back(std::move(v.second));
    latest(l.witnesses);
    l.observations=static_cast<int>(g.ticks.size());l.networks=static_cast<int>(nets.size());
    l.ready=l.serving.size()>=4 && nets.size()>=3 && l.distributed>=2*MiB && l.observations>=3;
    if (recent.size()==3) for (auto& p:recent) if (!p.second.empty()) l.sole.insert(p.second);
    if (!l.ready || recent.size()<3 || l.fresh.empty() || g.ticks[0]<std::max(recent_since,double(slot-2*SlotSeconds))) l.recent.clear();
    if (include_rotation && l.serving.size()>=4 && l.observations>=3) {
        l.rotation=distribution(receivers);
        if (l.rotation) {
            auto& r=l.rotation;
            l.live=now>=r.last && now-r.last<=15 && std::count_if(r.witnesses.begin(),r.witnesses.end(),
                [&](const auto& w){return now-w.stamp<=30;})>=2;
            r.staggered=r.staggered && now-r.last<=30;
        }
    }
    return l;
}

Map<Learned> History::summaries(double now,bool include_rotation) {
    prune(now);
    Map<Learned> out;
    for (auto& g:groups) out.emplace(g.first,summarize(g.second,now,include_rotation));
    return out;
}

std::vector<Witness> History::continuation(const Str& cohort,double after,double now,const Set& excluded) const {
    std::vector<Witness> result;
    auto group=groups.find(cohort);
    if (group==groups.end()) return result;
    Map<Receiver> receivers;
    auto slot=floor_bucket(now,SlotSeconds);
    for (const auto& p:group->second.entries) {
        const auto& identity=p.second.receiver;
        if (excluded.count(identity)) continue;
        for (auto& b:p.second.recent) if (b.start>slot-6*SlotSeconds && b.start>after) {
            auto& r=receivers[identity];
            r.bytes.add(b.bytes);r.ticks.insert(b.ticks.begin(),b.ticks.end());
        }
    }
    Map<Witness> newest;
    for (auto& r:receivers) if (r.second.bytes.serves(64*KiB,8) && !r.second.ticks.empty()) {
        auto net=network(r.first);
        auto t=r.second.latest();
        if (t>newest[net].stamp) newest[net]={net,r.first,t,0};
    }
    for (auto& item:newest) result.push_back(item.second);
    latest(result);
    if (result.size()<4 || now-result.front().stamp>15) return {};
    std::set<double> ticks;
    for (auto& w:result) {
        const auto& r=receivers.at(w.address);
        ticks.insert(r.ticks.begin(),r.ticks.end());
    }
    return ticks.size()>=3?result:std::vector<Witness>{};
}

Json History::status(double now) {
    prune(now);
    size_t ready=0;
    for (auto& g:groups) if (summarize(g.second,now,false).ready) ++ready;
    return {{"window_seconds",Period},{"peers",peers},{"cohorts",groups.size()},
        {"qualified_cohorts",ready},{"min_serving_peers",4},{"min_networks",3},
        {"min_distributed_upload_bytes",2*MiB},{"max_peer_contribution_bytes",Credit},
        {"max_cohort_peers",GroupPeers},{"max_cohort_buckets",GroupBuckets},
        {"counters",counters},{"error",error}};
}

} // namespace bdpi::pcdn
