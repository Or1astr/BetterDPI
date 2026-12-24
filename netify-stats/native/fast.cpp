#include "fast.hpp"
#include "detection.hpp"

namespace bdpi::pcdn {
namespace {
constexpr char Early[]="early_distribution", Live[]="live_distribution", Handoff[]="confirmed_group_handoff";
constexpr char Continuing[]="continuing_distribution", Wave[]="wave_upload";
constexpr char Balanced[]="balanced_growth", Resumed[]="resumed_growth", Staggered[]="staggered_growth";
constexpr char Waiting[]="confirmed_waiting_socket", LiveSocket[]="witnessed_udp_socket";
constexpr char Same[]="same_socket_open", Rotated[]="rotated_socket_open", Open[]="new_connection_total";

Bytes rotation_floor(const Str& path) {
    if (path=="rotating_peers") return 512*KiB;
    if (path=="returning_peer") return 32*KiB;
    if (path=="current_distribution") return 128*KiB;
    return 0;
}

struct Minimum { Bytes peer,cap,total,distributed; };
constexpr Minimum First{128*KiB,512*KiB,2*MiB,1152*KiB}, Resume{64*KiB,128*KiB,384*KiB,256*KiB};

struct Member {
    Str receiver;
    int sport=0,dport=0;
    Traffic traffic;
    Json json() const { return Json::array({receiver,sport,dport,traffic.up,traffic.down}); }
};

Json three_networks(const std::vector<Member>& peers,Minimum floor) {
    if (peers.size()!=3) return nullptr;
    Set networks;
    std::set<int> ports;
    Traffic total;
    Bytes distributed=0;
    for (const auto& p:peers) {
        AntiFlow generic;
        generic.sport=p.sport;generic.dport=p.dport;
        auto address=p.receiver.substr(0,p.receiver.find('/'));
        if (ip_text(address,true).empty() || !generic_service(generic) ||
            !p.traffic.down || !p.traffic.serves(floor.peer,16)) return nullptr;
        networks.insert(network(p.receiver));
        ports.insert(p.dport);
        total.add(p.traffic);
        distributed+=std::min(p.traffic.up,floor.cap);
    }
    if (networks.size()!=3 || ports.size()!=3 || total.up<floor.total || distributed<floor.distributed) return nullptr;
    return {{"upload",total.up},{"download",total.down},{"distributed_upload",distributed},
            {"networks",3},{"peers",3},{"serving_peers",3},{"supporting_peers",2}};
}

bool verify_three(const Json& row,const AntiFlow& f,Traffic before,Traffic own,Traffic latest,bool resumed) {
    auto floor=resumed?Resume:First;
    if (!plain_udp(f) || resumed!=!str(row,"anchor_lease").empty() ||
        !latest.serves(16*KiB,16) || latest.up>own.up || latest.down>own.down ||
        own.up>before.up || own.down>before.down ||
        num(row,"upload_observations")<2 || num(row,"required_upload_bytes")!=static_cast<int64_t>(floor.peer)) return false;
    const auto& support=field(row,"_support");
    if (!support.is_array() || support.size()!=2) return false;
    std::vector<Member> members{{peer_key(f.peer),f.sport,f.dport,own}};
    for (const auto& witness:support) {
        if (!witness.is_array() || witness.size()!=5 || !witness[0].is_string() ||
            !natural(witness[1],true) || !natural(witness[2],true) || witness[1]>65535 || witness[2]>65535 ||
            !natural(witness[3],true) || !natural(witness[4],true) || (resumed && witness[1]!=f.sport)) return false;
        members.push_back({witness[0].get<Str>(),witness[1].get<int>(),witness[2].get<int>(),
                           {witness[3].get<Bytes>(),witness[4].get<Bytes>()}});
    }
    const auto& metrics=field(row,"metrics");
    auto proof=three_networks(members,floor);
    if (proof.is_null() || num(metrics,"active_observations")<3) return false;
    for (const auto& p:proof.items()) if (num(metrics,p.key(),-1)!=p.value()) return false;
    return true;
}

bool upload_fields(const Json& row,Traffic& bytes,const char* up="upload",const char* down="download") {
    auto u=num(row,up,-1),d=num(row,down,-1);
    if (u<0 || d<0) return false;
    bytes={static_cast<Bytes>(u),static_cast<Bytes>(d)};
    return true;
}
bool increasing(Traffic current,Traffic former) {return current.up>=former.up && current.down>=former.down;}

// Every conditional rule is checked against both the last complete sample
// and the later exact GET. Widening reverse room must raise the upload floor.
using Wide=__uint128_t;
std::pair<Bytes,Bytes> growth(Traffic sample,Traffic exact,Bytes required,Bytes room,
                              unsigned ratio,Bytes since_sample=0,Bytes floor=0) {
    Wide cap=static_cast<Wide>(exact.down)+room;
    Wide min=std::max<Wide>({static_cast<Wide>(exact.up)+required,
        static_cast<Wide>(sample.up)+since_sample, sample.up+(cap-sample.down)*ratio,
        cap*ratio,floor});
    if (min>INT64_MAX || cap>INT64_MAX) return {};
    return {static_cast<Bytes>(min),static_cast<Bytes>(cap)};
}
bool set_limit(GrowthLimits& limits,Traffic sample,Traffic exact,Bytes required,Bytes room,
               unsigned ratio,Bytes since=0) {
    auto g=growth(sample,exact,required,room,ratio,since);
    limits.min_upload=g.first;limits.max_download=g.second;
    return g.first!=0;
}
bool asymmetric(Traffic before,Traffic exact,unsigned ratio,Bytes allowance=KiB) {
    return before.serves(0,ratio) && exact.serves(0,ratio)
        && (exact.down-before.down<=allowance || (exact.up-before.up)/ratio>=exact.down-before.down);
}
} // namespace
} // namespace bdpi::pcdn

namespace bdpi {
Json GrowthLimits::fields() const {
    Json result=Json::object();
    if (!min_upload || !reason.empty()) return result;
    Json gate={{"min_upload",min_upload},{"max_download",max_download},{"seconds",seconds}};
    if (!bursts.empty()) {gate["burst_limits"]=bursts;gate["burst_seconds"]=seconds;}
    if (fixed) result["fixed_growth_gate"]=true;
    if (identity) result["identity_growth_gate"]=true;
    if (handoff) {
        result["handoff_gate"]=true;
        gate["arm_seconds"]=live?seconds:std::min(5,seconds);
    }
    result["packet_growth"]=std::move(gate);
    return result;
}

GrowthLimits GrowthVerifier::check(const Json& row,const AntiCT& exact,double now,int ban_seconds,
                                   int wan_index,bool room,bool growth_ok,bool handoff_ok) {
    using namespace pcdn;
    auto reject=[](const Str& reason) {GrowthLimits out;out.reason=reason;return out;};
    if (!std::isfinite(now) || ban_seconds<30 || ban_seconds>600 || str(row,"decision")!="block" ||
        !flag(row,"threshold_met") || flag(row,"closed") || !field(row,"guards").is_array() ||
        !field(row,"guards").empty()) return reject("invalid_candidate");
    const auto path=str(row,"detection_path"),basis=str(row,"threshold_basis");
    const bool from_ct=str(row,"evidence_source")=="conntrack_fast";
    const bool rotation=rotation_floor(path)>0, early=path==Early, wave=path==Wave;
    const bool assisted=path==Handoff, handoff=early || assisted || path==Live || wave;
    const bool resumed=early && basis==Resumed, fixed=early && (resumed || basis==Balanced);
    const bool live=path==Live || (assisted && basis==Waiting);
    const bool continued=path==Continuing;
    const double observed=real(row,"last_observed"),prior=real(row,"prior_upload_observed");
    if (!std::isfinite(observed) || observed>now || now-observed>(wave?.6:from_ct?Fresh:15))
        return reject("candidate_stale");
    if (from_ct && num(row,"ct_id")!=exact.id) return reject("connection_replaced");
    if ((!from_ct && !path.empty()) || (from_ct && (!rotation && !handoff && !continued && path!="burst")))
        return reject("invalid_candidate");
    AntiFlow f;
    f.id=str(row,"id");f.ip=str(row,"ip");f.peer=str(row,"peer");f.mac=str(row,"mac");
    f.interface=str(row,"interface");f.proto=num(row,"proto");f.sport=num(row,"sport");f.dport=num(row,"dport");
    f.application=str(row,"application");f.protocol=str(row,"protocol");f.host=str(row,"host");f.birth=num(row,"birth");
    Traffic current,before,own,latest;
    if (f.id.empty() || f.birth<1 || f.mac.empty() || !orient(f,exact,current)) return reject("conntrack_unverified");
    if (from_ct && (!upload_fields(row,before,"connection_upload_bytes","connection_download_bytes") ||
                    !increasing(current,before) || !upload_fields(row,own) ||
                    own.up>before.up || own.down>before.down)) return reject("counter_recheck_incomplete");
    const bool original=exact.ip==f.ip && exact.sport==f.sport;
    const auto& metric=field(row,"metrics");
    auto support=num(metric,"supporting_peers");
    const auto extra=Traffic{current.up-before.up,current.down-before.down};
    auto twice=from_ct && prior>=0 && observed>prior && observed-prior<=3;
    const auto fingerprint=tuple(exact)+'|'+std::to_string(exact.id)+'|'+f.interface+'|'+f.mac+'|'+
        std::to_string(f.birth)+'|'+std::to_string(num(row,"_generation"))+'|'+std::to_string(wan_index)+(rotation?"r":"n")+(original?"o":"i");
    for (auto it=probes.begin();it!=probes.end();) {
        if (now<it->second.now || now-it->second.now>30) it=probes.erase(it);
        else ++it;
    }
    auto it=probes.find(f.id);
    const Probe* previous=it!=probes.end() && it->second.key==fingerprint?&it->second:nullptr;
    GrowthLimits result;
    result.seconds=ban_seconds;
    result.submit_by=observed+(wave?.6:from_ct?Fresh:15);
    if (handoff) {
        const auto failure="handoff_direction_or_evidence_changed";
        double deadline=resumed?real(row,"_resume_until"):early?observed+15:real(row,"handoff_until");
        if (std::isfinite(deadline) && deadline-now<2) return reject("handoff_expiring");
        if (!from_ct || wan_index<=0 || !handoff_ok || (fixed && !growth_ok) ||
            !std::isfinite(deadline) || (resumed && deadline>observed+180) || (live && deadline>now+30) ||
            (early && !twice && !(basis==Staggered && num(row,"latest_upload_bytes")>=64*1024)))
            return reject("handoff_unavailable");
        if (!wave && !room) return reject("handoff_capacity");
        if (str(row,"aggregation")!="cross_port" || (!fixed && support<3)) return reject(failure);
        if (fixed) {
            if (!original || !upload_fields(row,latest,"latest_upload_bytes","latest_download_bytes") ||
                !verify_three(row,f,before,own,latest,resumed) || !asymmetric(before,current,16) ||
                !set_limit(result,before,current,16*KiB,KiB,16)) return reject(failure);
        } else if (wave) {
            const auto& witnesses=field(row,"_support");
            if ((basis!="wave_growth" && basis!="wave_continuation") ||
                (basis=="wave_continuation" && str(row,"anchor_lease").empty()) ||
                num(metric,"networks")<4 || num(metric,"distributed_upload")<static_cast<int64_t>(MiB) ||
                num(metric,"active_observations")<3 || num(metric,"upload")/8<std::max<int64_t>(1,num(metric,"download")) ||
                !witnesses.is_array() || witnesses.size()<3 || !own.serves(8*KiB,8) || !asymmetric(before,current,8) ||
                !set_limit(result,before,current,16*KiB,2*KiB,8)) return reject(failure);
            Set nets;
            for (auto& w:witnesses) if (w.is_string()) {
                auto n=network(w.get<Str>());
                if (!n.empty() && n!=network(f.peer)) nets.insert(n);
            }
            if (nets.size()<3) return reject(failure);
        } else if (live) {
            if (basis==Waiting) {
                if (!assisted || str(row,"anchor_lease").empty()) return reject(failure);
            } else if (num(metric,"networks")<4 || support<4 || num(metric,"distributed_upload")<static_cast<int64_t>(MiB))
                return reject(failure);
            if (basis==LiveSocket || basis==Waiting) {
                if (f.proto!=17 || (basis!=Waiting && num(metric,"socket_witnesses")<4)
                    || !before.up || before.up>=24*KiB || !before.down || before.down>2*KiB) return reject(failure);
            } else if (basis!="new_peer_growth" || !own.serves(8*KiB,8) || !before.serves(0,8)) return reject(failure);
            if ((current.down>2*KiB && current.up/8<current.down) || (extra.down>KiB && extra.up/8<extra.down)
                || !set_limit(result,before,current,24*KiB,3*KiB,8)) return reject(failure);
        } else {
            bool opening=basis==Same || basis==Rotated;
            if (early) {
                if ((basis!="window_growth" && basis!=Staggered) || num(metric,"networks")<4 ||
                    num(metric,"distributed_upload")<static_cast<int64_t>(MiB) ||
                    own.up<(basis==Staggered?64:128)*KiB || before.up/8<before.down) return reject(failure);
            } else if (str(row,"anchor_lease").empty()) return reject(failure);
            if ((basis==Rotated && !before.serves(8*KiB,8)) ||
                (!opening && ((!early && basis!="window_growth") || !own.serves(8*KiB,8))) ||
                (current.down>KiB && current.up/8<current.down) || (extra.down>KiB && extra.up/8<extra.down)
                || !set_limit(result,before,current,4*KiB,KiB/2,8,opening?16*KiB:8*KiB)) return reject(failure);
        }
        result.handoff=!fixed;result.fixed=fixed;result.live=live;
        int seconds=std::min({ban_seconds,live?24:wave?12:fixed?5:15,
            static_cast<int>(std::min(600.,deadline-now))});
        if (seconds<2) return reject("handoff_expiring");
        result.seconds=seconds;
        if (resumed) {
            result.expiry_cap=deadline;
            result.submit_by=std::min(result.submit_by,deadline-seconds);
        }
        twice=true;
    } else if (rotation) {
        if (!upload_fields(row,latest,"latest_upload_bytes","latest_download_bytes") ||
            num(row,"upload_observations")<2 || num(row,"required_upload_bytes")!=static_cast<int64_t>(rotation_floor(path))
            || own.up<rotation_floor(path) || !latest.up || !increasing(own,latest)) {
            forget(f.id);return reject("counter_recheck_incomplete");
        }
        if (!own.serves(0,4) || (own.up+extra.up)/4<own.down+extra.down ||
            latest.up/4<latest.down || (extra.down>=4*KiB && extra.up/4<extra.down)) {
            forget(f.id);return reject("upload_direction_changed");
        }
        if (latest.up<4*KiB && !extra.serves(4*KiB,4)) {forget(f.id);return reject("awaiting_upload_growth");}
        if (previous) {
            if (current.up<previous->up || current.down<previous->down) {
                forget(f.id);return reject("counter_recheck_incomplete");
            }
            auto du=current.up-previous->up,dd=current.down-previous->down;
            if (du/4<dd) {forget(f.id);return reject("upload_direction_changed");}
            if (du<4*KiB) return reject("awaiting_upload_growth");
        }
        const auto& history=field(row,"history_metrics");
        if (!twice && room && wan_index>0 && growth_ok && handoff_ok && original &&
            flag(row,"identity_gate_allowed") && plain_udp(f) && str(row,"aggregation")=="cross_port"
            && own.serves(0,16) && num(history,"networks")>=4 && num(history,"serving_peers")>=4
            && num(history,"distributed_upload")>=2*1024*1024 && num(history,"active_observations")>=3
            && asymmetric(before,current,16) && set_limit(result,before,current,16*KiB,KiB,16)) {
            twice=result.identity=true;
            result.seconds=std::min(15,ban_seconds);
        }
    } else if (continued) {
        if ((own.up+extra.up)/4<std::max<Bytes>(1,own.down+extra.down) ||
            (extra.down>=4*KiB && extra.up/4<extra.down)) return reject("upload_direction_changed");
        if ((!twice || basis==Open) && !extra.serves(4*KiB,4)) {
            if (wan_index<=0 || !growth_ok || str(row,"aggregation")!="cross_port" ||
                support<3 || !own.serves(4*KiB,4) || !set_limit(result,before,current,4*KiB,KiB,4))
                return reject("awaiting_upload_growth");
            result.seconds=std::min(5,ban_seconds);
        }
        twice=true;
    }
    if (!twice) {
        if (!previous) {
            if (probes.size()>=256) probes.erase(probes.begin());
            probes[f.id]={fingerprint,now,observed,current.up,current.down};
            return reject("identity_wait");
        }
        if (now-previous->now<2 || observed<=previous->observed) return reject("identity_wait");
    }
    if (result.min_upload && !live && !fixed && f.proto==17 && (rotation || assisted || continued)
        && (rotation || support>=3) && before.serves(0,16) && current.serves(0,16)) {
        for (Bytes allowance:{4*KiB,16*KiB}) {
            auto limit=growth(before,current,allowance*16,allowance,16,0,result.min_upload);
            if (limit.first && limit.second>result.max_download) result.bursts.push_back(limit);
        }
    }
    return result;
}
} // namespace bdpi

namespace bdpi::pcdn {

namespace {
constexpr size_t MaxProofs=64;
constexpr int InlineSeconds=45, ResumeSeconds=180;
bool allow_early(const Flow& flow,const Json& cfg) {
    return !flow.closed && flow.guards.empty() && (cfg.at("allow_domains").empty() || !flow.host.empty());
}
bool subset(const Set& values,const Set& all) {
    return std::all_of(values.begin(),values.end(),[&](const Str& value){return all.count(value);});
}
template<class M,class F> void discard(M& map,F check) {
    for (auto i=map.begin();i!=map.end();) {
        if (check(i->second)) i=map.erase(i); else ++i;
    }
}
Str prepared_id(const Str& id,uint32_t ct) {return id+'|'+std::to_string(ct);}
}

Lease::Lease(const Json& row,const Json& verified)
    : kernel(verified),id(str(row,"id")),cohort(str(row,"cohort")),scope(str(row,"scope")),
      socket(socket_key(str(row,"ip"),num(row,"sport"),num(row,"proto"))),
      dest(endpoint(str(row,"peer"),num(row,"dport"),num(row,"proto"))),
      chain(str(verified,"chain")),receiver(peer_key(str(row,"peer"))),
      ct(num(verified,"ct_id")),expires(real(verified,"expires")) {
    const auto path=str(row,"detection_path"),basis=str(row,"threshold_basis");
    strict=flag(verified,"fixed_growth_gate") || flag(verified,"identity_growth_gate");
    conditional=strict || flag(verified,"handoff_gate");
    live=path==Live || basis==Waiting || strict;
    early=path==Early || path==Live;
    wave=path==Wave;
    derived=!str(row,"anchor_lease").empty() || strict;
    for (auto key:{"id","mac","ip","peer","sport","dport","proto","interface","protocol","score","birth","group"})
        if (row.contains(key)) kernel[key]=row[key];
    kernel["state"]="installed";
    if (wave) {
        for (const auto& addr:field(row,"_support")) if (addr.is_string()) dependencies.insert(addr.get<Str>());
        sports.insert(num(row,"sport"));
    }
    if (strict) {
        dependencies.insert(receiver);
        sports.insert(num(row,"sport"));dports.insert(num(row,"dport"));
        for (const auto& w:field(row,"_support")) if (w.is_array() && w.size()==5) {
            dependencies.insert(w[0].get<Str>());
            sports.insert(w[1].get<int>());dports.insert(w[2].get<int>());
        }
    }
}

SocketProtection::SocketProtection(const View& current) {
    for (auto* f:current) {
        if (protected_flow(*f)) blocked.insert(f->socket);
        else if (f->proto==17 && !f->closed) {
            if (!generic_service(*f)) blocked.insert(f->socket);
            else if (!f->host.empty()) {
                auto& n=names[f->socket];
                if (!n.mac.empty() && n.mac!=f->mac) blocked.insert(f->socket);
                n.mac=f->mac;n.cohorts.insert(f->cohort);n.networks.insert(network(f->peer));n.ports.insert(f->dport);
            }
        }
    }
}
bool SocketProtection::excludes(const Str& ip,const Str& mac,const Str& cohort,const Set& receivers,
                                const std::set<int>& sports,const std::set<int>& dports) const {
    for (auto port:sports) {
        auto key=socket_key(ip,port,17);
        if (blocked.count(key)) return true;
        auto it=names.find(key);
        if (it==names.end()) continue;
        const auto& n=it->second;
        if (n.mac!=mac || n.cohorts.count(cohort)) return true;
        for (auto dport:dports) if (n.ports.count(dport)) return true;
        for (auto& addr:receivers) if (n.networks.count(network(addr))) return true;
    }
    return false;
}
bool SocketProtection::excludes(const AntiFlow& f) const {
    if (f.proto!=17) return true;
    auto key=socket_key(f.ip,f.sport,f.proto);
    if (blocked.count(key)) return true;
    auto it=names.find(key);
    if (it==names.end()) return false;
    const auto& n=it->second;
    return n.mac!=f.mac || n.cohorts.count(f.cohort) || n.ports.count(f.dport) || n.networks.count(network(f.peer));
}
bool SocketProtection::excludes(const Lease& l) const {
    return l.strict && excludes(str(l.kernel,"ip"),str(l.kernel,"mac"),l.cohort,l.dependencies,l.sports,l.dports);
}

void Fast::initialize(const Paths& paths,const std::vector<Str>& macs,double now,double wall) {
    history.configure(paths,cfg,macs,now,wall);
}
const Learned& Fast::stats(const Str& cohort) const {
    static const Learned empty{};
    auto it=learned.find(cohort);
    return it==learned.end()?empty:it->second;
}

void Fast::invalidate() {
    openings.clear();handoffs.clear();primable.clear();hints.clear();
    learned.clear();confirmed.clear();withdrawn.clear();
    urgent=burst_pending=false;
    ++generation;candidate_count=0;
}
void Fast::reset(const Str& reason) {
    invalidate();
    entries.clear();probes.clear();prepared.clear();
    history.clear(reason=="disabled" || reason=="manual_release" || reason=="invalid_clock");
    sample_count=0;
    last_poll=last_good=last_early=balanced_since=Never;
    ++counters["resets"];error=reason;
}

void Fast::uncouple(const Str& scope,const Str& receiver) {
    const auto matches=[&](const auto& p){return p.scope==scope && p.receivers.count(receiver);};
    discard(confirmed,matches);discard(hints,matches);
}
void Fast::revoke(const Flow& f,bool scope) {
    uncouple(f.scope,f.receiver);
    if (f.proto==17) discard(hints,[&](auto& h){return f.ip==h.ip && f.sport==h.sport;});
    history.revoke(f.scope,f.peer,scope?Str{}:f.cohort);
    entries.erase(f.id);openings.erase(f.id);handoffs.erase(f.id);
}
void Fast::changed(const Flow& f,Change change) {
    if (change==Change::replace) {
        // A new DPI incarnation may still name the same kernel tuple. Its
        // previous owner must have no remaining authority or pending grants.
        revoke(f,false);
        learned.erase(f.cohort);confirmed.erase(f.cohort);hints.erase(f.cohort);primable.erase(f.cohort);
        discard(handoffs,[&](const auto& h){return h.opened.cohort==f.cohort;});
        return;
    }
    if (change==Change::erase) {
        entries.erase(f.id);openings.erase(f.id);handoffs.erase(f.id);
        return;
    }
    if (protected_flow(f)) {revoke(f);return;}
    if (auto it=entries.find(f.id);it!=entries.end() && f.cohort!=it->second.cohort) {
        history.revoke(f.scope,f.peer,it->second.cohort);
        uncouple(f.scope,f.receiver);
        entries.erase(it);openings.erase(f.id);handoffs.erase(f.id);
    }
    if (f.closed) {openings.erase(f.id);handoffs.erase(f.id);}
}

void Fast::queue_handoff(const Flow& f,const Opening& open) {
    auto proof=confirmed.find(f.cohort);
    if (proof==confirmed.end() || open.at>=proof->second.expires || f.ip!=proof->second.ip ||
        !allow_early(f,cfg) || f.suppressed>open.at) return;
    bool same=f.sport==proof->second.sport;
    if ((open.total.down>KiB && !open.total.serves(0,8)) || (!same && !open.total.serves(8*KiB,8))) return;
    discard(handoffs,[&](const auto& h){return open.at-h.opened.at>Fresh;});
    if (handoffs.size()<16 && !handoffs.count(f.id)) {
        handoffs[f.id]={proof->second.anchor,same?Same:Rotated,open};urgent=true;
    }
}

void Fast::prime(const Flow& f,double now,double wall) {
    if ((!primable.count(f.cohort) && !confirmed.count(f.cohort)) || f.closed || f.excluded(now)
         || !valid(now) || !hooks.lookup || openings.count(f.id)) return;
    while (!probes.empty() && now-probes.front().first>=1) probes.pop_front();
    double budget=.025;
    for (const auto& p:probes) budget-=p.second;
    bool armed=confirmed.count(f.cohort) && now<confirmed.at(f.cohort).expires && f.ip==confirmed.at(f.cohort).ip;
    size_t limit=armed?8:4;
    if (probes.size()>=limit || openings.size()>=limit || budget<.001) {
        ++counters["open_probe_budget"];burst_pending|=armed;return;
    }
    AntiCT ct;
    Traffic total;
    double start=monotonic();
    bool ok=hooks.lookup(f,ct,std::min(.010,budget/2));
    probes.emplace_back(now,std::max(0.,monotonic()-start));
    if (!ok || !orient(f,ct,total)) {++counters["open_probe_unavailable"];burst_pending|=armed;return;}
    double age=wall-f.birth/1000.;
    auto& open=openings[f.id];
    open={f.cohort,ct.id,now,total,age>=0 && age<=3,ct.ip==f.ip};
    ++counters["open_baselines"];
    if (open.young) {
        queue_handoff(f,open);
        if (stats(f.cohort).live && total.up && total.down) urgent=true;
    }
}
bool Fast::wants_poll(double now) const {
    if (now-last_poll>=1) return true;
    return (!openings.empty() || burst_pending) && error.empty() && last_good!=Never &&
        now-last_good>=std::max(.25,read_ms*.003) && now-last_early>=(burst_pending?.75:2) &&
        read_ms<=(burst_pending?150:100);
}

void Fast::poll(const View& current,double now,double wall,bool active_rules) {
    if (!std::isfinite(now) || now<last_poll) {reset("invalid_clock");return;}
    if (last_good!=Never && now-last_good>3) {reset("counter_poll_gap");++counters["long_gaps"];}
    if (now-last_poll<1) {last_early=now;++counters["early_polls"];}
    last_poll=now;
    if (!active_rules && entries.empty() && openings.empty() && confirmed.empty() &&
        std::none_of(current.begin(),current.end(),[&](auto* f){return !f->closed && !f->excluded(now);})) {
        last_good=Never;matches=untracked=0;candidate_count=0;
        ++counters["idle_skips"];history.checkpoint(now,wall);return;
    }
    auto started=monotonic();
    std::vector<AntiCT> records;
    if (!hooks.dump || !hooks.dump(records)) {
        ++failures["unavailable"];++counters["read_failures"];read_failed=true;
        invalidate();error="counter snapshot unavailable";
    } else {
        try {
            sample(records,current,now,wall);
            if (read_failed) {balanced_since=now;++counters["recovered_reads"];}
            read_failed=false;error.clear();last_good=now;
        } catch (const std::exception&) {reset("invalid_snapshot");++counters["invalid_updates"];}
    }
    read_ms=std::round((monotonic()-started)*100000)/100;
    max_read_ms=std::max(max_read_ms,read_ms);
    history.checkpoint(now,wall);
}

void Fast::sample(const std::vector<AntiCT>& records,const View& current,double now,double wall) {
    Map<const Flow*> indexed;
    withdrawn.clear();
    Set local,masked,touched;
    for (auto* f:current) {
        local.insert(f->ip);
        auto pair=indexed.emplace(tuple(*f),f);
        if (!pair.second) pair.first->second=nullptr;
        if (protected_flow(*f)) masked.insert(f->scope+'|'+f->peer);
    }
    for (auto* f:current) {
        if (!indexed.at(tuple(*f))) {
            withdrawn[f->scope].insert(f->receiver);
            revoke(*f);
        }
        // Previously protected flows were invalidated on the transition.
        // Avoid rescanning all historical groups for each such flow per poll.
        else if (f->excluded(now)) entries.erase(f->id);
    }
    if (last_good==Never) history.clear(false);
    auto historic=history.summaries(now,false);
    matches=untracked=sample_count=0;
    std::vector<Delta> changes;
    for (auto& ct:records) {
        bool direct=local.count(ct.ip);
        if (!direct && !local.count(ct.peer)) {++untracked;continue;}
        auto it=indexed.find(direct?tuple(ct):reverse(ct));
        if (it==indexed.end() || !it->second) {++untracked;continue;}
        const auto& f=*it->second;
        ++matches;
        if (ct.excluded) {
            withdrawn[f.scope].insert(f.receiver);
            ++counters["kernel_exclusions"];masked.insert(f.scope+'|'+f.peer);revoke(f);continue;
        }
        if (f.excluded(now) || masked.count(f.scope+'|'+f.peer)) continue;
        if (!touched.insert(f.id).second) throw std::runtime_error("ambiguous kernel identity");
        Traffic total;
        if (!orient(f,ct,total)) throw std::runtime_error("invalid traffic counters");
        auto existing=entries.find(f.id);
        if (f.closed && existing==entries.end()) continue;
        auto old=historic.find(f.cohort);
        const auto* previous=old==historic.end()?nullptr:&old->second;
        auto& cursor=entries[f.id];
        bool is_new=cursor.id!=ct.id || cursor.cohort!=f.cohort || cursor.original!=direct;
        if (is_new) {
            bool had=cursor.id!=0;
            cursor={};cursor.flow=&f;cursor.id=ct.id;cursor.original=direct;cursor.cohort=f.cohort;
            cursor.first=cursor.last=now;cursor.total=total;cursor.present=!f.closed;
            cursor.established=previous && previous->ready;
            cursor.returning=cursor.established && previous->qualified.count(f.peer);
            auto opening=openings.find(f.id);
            if (!had && opening!=openings.end()) {
                auto& o=opening->second;
                if (o.id==ct.id && o.cohort==f.cohort && o.original==direct && increasing(total,o.total)
                    && now>o.at && now-o.at<=3) {
                    cursor.first=o.at;cursor.total=o.total;cursor.young=o.young;cursor.primed=true;
                    ++counters["open_baselines_matched"];
                }
            }
            cursor.initial=cursor.total.up;
            ++counters["baselines"];
            if (wall>=f.birth/1000. && wall-f.birth/1000.<=3) queue_handoff(f,{f.cohort,ct.id,now,total,true,direct});
            if (!cursor.primed) continue;
        }
        cursor.prior=previous && !read_failed && last_good!=Never ? previous->support(f.receiver):0;
        if (!cursor.present) cursor.balanced_since=now;
        cursor.last=now;cursor.present=!f.closed;
        auto prior=cursor.total;cursor.total=total;
        if (!increasing(total,prior)) {
            withdrawn[f.scope].insert(f.receiver);
            cursor.samples.clear();handoffs.erase(f.id);uncouple(f.scope,f.receiver);
            history.revoke(f.scope,f.peer,f.cohort);
            cursor.first=now;cursor.observed=Never;cursor.prior=0;
            cursor.returning=cursor.established=cursor.primed=cursor.young=false;
            cursor.initial=total.up;cursor.balanced_since=now;
            masked.insert(f.scope+'|'+f.peer);
            ++counters["counter_resets"];continue;
        }
        Traffic delta{total.up-prior.up,total.down-prior.down};
        if (delta.up || delta.down) {
            cursor.samples.push_back({now,delta});
            changes.push_back({f.cohort,f.scope,f.peer,delta,f.sport,f.dport});
            if (delta.up) cursor.observed=now;
            ++counters["increments"];
        }
    }
    for (auto it=entries.begin();it!=entries.end();) {
        auto& c=it->second;
        auto& f=*c.flow;
        if (masked.count(f.scope+'|'+f.peer) || (!touched.count(f.id) && now-c.last>60)) {
            it=entries.erase(it);continue;
        }
        if (!touched.count(f.id)) c.present=false;
        auto alive=std::find_if(c.samples.begin(),c.samples.end(),[&](auto& s){return now-s.t<60;});
        c.samples.erase(c.samples.begin(),alive);
        sample_count+=c.samples.size();++it;
    }
    if (sample_count>65536) throw std::runtime_error("sample capacity");
    if (!masked.empty()) changes.erase(std::remove_if(changes.begin(),changes.end(),[&](auto& d){
        return masked.count(d.scope+'|'+d.peer);
    }),changes.end());
    history.record(changes,now);
    for (const auto& d:changes) {
        if (d.bytes.down<4*KiB || d.bytes.up/8>=d.bytes.down) continue;
        auto addr=peer_key(d.peer);
        if (hints.count(d.cohort) && hints.at(d.cohort).receivers.count(addr)) {
            hints.erase(d.cohort);++counters["resume_reversals"];
        }
        auto anchor=confirmed.find(d.cohort);
        if (anchor!=confirmed.end() && anchor->second.renewals && anchor->second.receivers.count(addr)) {
            withdrawn[d.scope].insert(addr);
            confirmed.erase(anchor);++counters["continuation_reversals"];
        }
    }
    counters["unrelated_skipped"]+=untracked;
    openings.clear();burst_pending=false;
    ++counters["snapshots"];
}

void Fast::refresh(double now) {
    for (auto i=confirmed.begin();i!=confirmed.end();) {
        auto& proof=i->second;
        if (now>=proof.expires) {i=confirmed.erase(i);continue;}
        if (proof.expires-now<=20 && now-proof.last_review>=2) {
            proof.last_review=now;
            if (subset(proof.serving,stats(i->first).serving)) {
                auto votes=history.continuation(i->first,proof.observed,now,proof.receivers);
                if (!votes.empty()) {
                    proof.observed=votes.front().stamp;proof.expires=proof.observed+60;
                    proof.receivers=proof.initial;
                    for (const auto& w:votes) proof.receivers.insert(w.address);
                    ++proof.renewals;++counters["continuation_refreshes"];
                }
            }
        }
        ++i;
    }
}
int Fast::support(const Flow& f,const Proof& proof,double now) const {
    const auto& h=stats(f.cohort);
    if (now>=proof.expires || f.ip!=proof.ip || f.excluded(now) || !allow_early(f,cfg)) return 0;
    if (!h.ready && !(proof.early && h.observations>=3 && subset(proof.serving,h.serving))) return 0;
    auto net=network(f.peer);
    return static_cast<int>(std::count_if(proof.others.begin(),proof.others.end(),[&](const auto& w){
        return w.net!=net && h.serving.count(w.address);
    }));
}
Json Fast::handoff(const Flow& f,const Proof& proof,double t,uint32_t ct,Traffic total,Traffic delta,
                   int others,const Str& basis,Json metrics) const {
    auto row=proposal(f,cfg,ct,t,total,Handoff,true);
    metrics["supporting_peers"]=others;
    row.update(Json{{"anchor_lease",proof.anchor},{"handoff_until",proof.expires},{"threshold_basis",basis},
        {"upload",delta.up},{"download",delta.down},{"required_upload_bytes",basis=="window_growth"?8*KiB:16*KiB},
        {"metrics",metrics}});
    if (proof.renewals) row["continuation_refreshes"]=proof.renewals;
    return row;
}

void Fast::collect(const Str& cohort,const std::vector<Cursor*>& members,double at,
                   const SocketProtection& veto,Rows& rows,const Incomplete& audit) {
    // One pass computes all per-flow and per-receiver totals; these are CT
    // increments only. Absolute counters are used for final direction guards.
    const double now=last_good;
    struct Summary {
        Cursor* c;
        Traffic window,young;
        int observations=0;
        Sample latest{Never,{}};
        double prior=Never;
    };
    std::vector<Summary> summaries;
    Map<Traffic> peers;
    std::set<double> stamps;
    Traffic all;
    for (auto* c:members) {
        Summary s{c,{},{}};
        for (const auto& v:c->samples) {
            s.window.add(v.bytes);
            if (v.t>now-12) s.young.add(v.bytes);
            if (v.bytes.up) {++s.observations;s.prior=s.latest.t;s.latest=v;stamps.insert(v.t);}
        }
        peers[c->flow->receiver].add(s.window);
        all.add(s.window);
        summaries.push_back(s);
    }
    Set nets;
    size_t serving=0;
    Bytes distributed=0;
    for (const auto& p:peers) if (p.second.serves()) {
        ++serving;distributed+=std::min<Bytes>(p.second.up,512*KiB);
        nets.insert(network(p.first));
    }
    const bool wide=serving>=8 && nets.size()>=2 && stamps.size()>=3;
    const bool burst=wide && all.serves(2*MiB),diverse=!burst && wide && distributed>=2*MiB;
    const auto& h=stats(cohort);
    auto anchor=confirmed.find(cohort);
    auto hint=hints.find(cohort);
    const auto& rotation=h.rotation;
    Distribution early;
    if (!burst && serving>=4 && h.observations>=3 && all.up>=MiB && (!h.ready || all.serves(0,8))) {
        Map<Receiver> recent;
        for (auto* c:members) for (auto it=c->samples.rbegin();it!=c->samples.rend() && it->t>now-12;++it)
            recent[c->flow->receiver].add(it->bytes,it->t,c->flow->sport,c->flow->dport);
        early=distribution(recent);
        if (early) learned.at(cohort).witnesses=early.witnesses;
    }
    bool staggered=rotation && rotation.staggered;
    bool cold=!burst && !h.ready && !early && !staggered && anchor==confirmed.end();
    bool resume=hint!=hints.end() && !burst && now>=hint->second.after && at<hint->second.expires
                && peers.size()>=3 && all.up>=Resume.total;
    bool first=cold && serving>=3 && all.up>=First.total;

    auto balanced=[&](const Hint* watch) {
        Map<Json> out;
        const auto floor=watch?Resume:First;
        std::vector<Member> witnesses;
        struct Target {Cursor* c;size_t index;int n;Sample last;double prior;};
        std::vector<Target> targets;
        std::set<double> activity;
        Set receivers;
        std::set<int> sports,dports;
        Bytes reverse=0;
        for (auto* c:members) {
            const auto& f=*c->flow;
            double cutoff=std::max({now-12,balanced_since,c->balanced_since});
            bool eligible=c->present && c->original && c->last==now && plain_udp(f) && !veto.excludes(f);
            if (watch && (c->first<watch->after || f.sport!=watch->sport || f.ip!=watch->ip ||
                          f.scope!=watch->scope || watch->networks.count(network(f.peer)))) eligible=false;
            Traffic recent;
            std::vector<Sample> ticks;
            for (auto it=c->samples.rbegin();it!=c->samples.rend() && it->t>cutoff;++it) {
                reverse+=it->bytes.down;
                recent.add(it->bytes);
                if (it->bytes.down>=4*KiB && it->bytes.up/8<it->bytes.down) eligible=false;
                if (it->bytes.serves(16*KiB,16)) ticks.push_back(*it);
            }
            if (!eligible || !recent.down || !recent.serves(floor.peer,16) || !c->total.serves(0,16) || ticks.empty()) continue;
            if (witnesses.size()>=3) return out;
            if (ticks.size()>=2 && ticks[0].t==now && now>ticks[1].t && now-ticks[1].t<=3)
                targets.push_back({c,witnesses.size(),static_cast<int>(ticks.size()),ticks[0],ticks[1].t});
            witnesses.push_back({f.receiver,f.sport,f.dport,recent});
            receivers.insert(f.receiver);sports.insert(f.sport);dports.insert(f.dport);
            for (const auto& t:ticks) activity.insert(t.t);
        }
        if (targets.empty() || activity.size()<3 || now-*activity.begin()<1) return out;
        auto metrics=three_networks(witnesses,floor);
        if (metrics.is_null() || static_cast<Bytes>(num(metrics,"upload"))/8<reverse) return out;
        const auto& f=*targets.front().c->flow;
        if (watch) receivers.insert(watch->receivers.begin(),watch->receivers.end());
        if (veto.excludes(f.ip,f.mac,cohort,receivers,sports,dports)) return out;
        metrics["active_observations"]=activity.size();
        for (const auto& t:targets) {
            auto& member=witnesses[t.index];
            auto row=proposal(*t.c->flow,cfg,t.c->id,now,t.c->total,Early);
            row.update(Json{{"threshold_basis",watch?Resumed:Balanced},{"upload",member.traffic.up},
                {"download",member.traffic.down},{"required_upload_bytes",floor.peer},{"upload_observations",t.n},
                {"latest_upload_bytes",t.last.bytes.up},{"latest_download_bytes",t.last.bytes.down},
                {"prior_upload_observed",t.prior},{"metrics",metrics}});
            row["_support"]=Json::array();
            for (size_t k=0;k<witnesses.size();++k) if (t.index!=k) row["_support"].push_back(witnesses[k].json());
            if (watch) {row["anchor_lease"]=watch->lease;row["_resume_until"]=watch->expires;}
            out.emplace(t.c->flow->id,std::move(row));
        }
        return out;
    };
    Map<Json> fallback;
    if ((resume || first) && h.observations>=3 && cfg.at("allow_domains").empty()) {
        if (resume) fallback=balanced(&hint->second);
        if (first && fallback.empty()) fallback=balanced(nullptr);
    }
    if (cold && !fallback.empty()) {
        for (auto& p:fallback) rows.push_back(std::move(p.second));
        return;
    }
    if (cold && (!audit || all.up<2*MiB || peers.size()<3)) return;
    Json metrics={{"peers",peers.size()},{"serving_peers",serving},{"upload",all.up},{"download",all.down},
                  {"upload_minutes",0},{"active_observations",stamps.size()}};
    if (diverse) metrics["distributed_upload"]=distributed;
    for (const auto& s:summaries) {
        auto& c=*s.c;
        auto& f=*c.flow;
        if (!c.present || f.closed || c.observed!=now || s.latest.t!=now || !s.window.serves(1) || f.excluded(at)) continue;
        auto incomplete=[&](const Str& reason,Bytes minimum,int support) {
            if (!audit) return;
            auto row=f.json();
            row.update(Json{{"group",cohort},{"ct_id",c.id},{"upload",s.window.up},{"download",s.window.down},
                {"connection_upload_bytes",c.total.up},{"metrics",metrics},{"history_metrics",h.metrics()},
                {"evidence_source","conntrack_fast"}});
            if (minimum) {
                row["metrics"]["supporting_peers"]=support;
                row.update(Json{{"required_upload_bytes",minimum},{"upload_observations",s.observations},
                    {"initial_upload_bytes",c.initial},{"baseline_source",c.primed?"flow_open":"poll"}});
            }
            audit(row,reason);
        };
        if (cold) {
            if (s.window.serves()) incomplete("distribution_evidence_incomplete",0,0);
            continue;
        }
        int others=c.prior>=3 && now-c.first<=60 ? std::min(c.prior,h.support(f.receiver)):0;
        Str path=burst?"burst":c.returning && h.qualified.count(f.peer)?"returning_peer":
            diverse && c.established && peers[f.receiver].serves()?"current_distribution":"rotating_peers";
        Bytes minimum=burst?128*KiB:rotation_floor(path);
        bool from_open=others>=3 && c.young && now-c.first<=3 && s.window.up>=4*KiB &&
            s.window.up<std::min<Bytes>(64*KiB,minimum) && c.total.serves(64*KiB);
        if (others>=3 && (from_open || (s.window.up<minimum && minimum>64*KiB) ||
                          (s.observations==1 && s.window.up>=64*KiB))) {path=Continuing;minimum=64*KiB;}
        bool partial=(!burst && !h.ready) || (s.window.up<minimum && !from_open) ||
                     (path!="burst" && path!=Continuing && s.observations<2);
        if (anchor!=confirmed.end() && (partial || (path!=Continuing && s.observations==1)) &&
            s.window.serves(8*KiB,8) && c.total.serves(0,8) && s.latest.bytes.serves(4*KiB,8)) {
            int votes=support(f,anchor->second,at);
            if (votes>=3) {
                auto row=handoff(f,anchor->second,now,c.id,c.total,s.window,votes,"window_growth",metrics);
                row.update(Json{{"latest_upload_bytes",s.latest.bytes.up},{"upload_observations",s.observations},
                    {"observed_seconds",millis(now-c.first)}});
                rows.push_back(std::move(row));continue;
            }
        }
        bool twice=s.observations>=2 && now>s.prior && now-s.prior<=3;
        if (partial && (early || staggered) && c.total.serves(0,8) && s.latest.bytes.serves(4*KiB,8)
            && allow_early(f,cfg) && s.young.serves(64*KiB,8)) {
            const Distribution* proof=nullptr;
            if (early && twice && s.young.up>=128*KiB) proof=&early;
            else if (staggered) {
                auto net=network(f.peer);
                double last=Never;int votes=0;
                for (auto& w:rotation.witnesses) if (w.net!=net) {++votes;last=std::max(last,w.stamp);}
                if (votes>=3 && at-last<=30 && (twice || s.latest.bytes.up>=64*KiB)) proof=&rotation;
            }
            if (proof) {
                auto row=proposal(f,cfg,c.id,now,c.total,Early);
                auto m=metrics;
                m.update(Json{{"networks",proof->witnesses.size()},{"distributed_upload",proof->distributed},
                               {"supporting_peers",proof->witnesses.size()-1}});
                row.update(Json{{"threshold_basis",proof==&early?"window_growth":Staggered},{"metrics",m},
                    {"upload",s.young.up},{"download",s.young.down},{"required_upload_bytes",proof==&early?128*KiB:64*KiB},
                    {"latest_upload_bytes",s.latest.bytes.up},{"upload_observations",s.observations}});
                if (twice) row["prior_upload_observed"]=s.prior;
                rows.push_back(std::move(row));continue;
            }
        }
        if (partial) {
            if (auto it=fallback.find(f.id);it!=fallback.end()) rows.push_back(std::move(it->second));
            else if (s.window.up>=32*KiB) incomplete("connection_evidence_incomplete",minimum,others);
            continue;
        }
        auto row=proposal(f,cfg,c.id,now,c.total,path,!burst);
        row.update(Json{{"metrics",metrics},{"history_metrics",h.metrics()},{"upload",s.window.up},
                {"download",s.window.down},{"required_upload_bytes",minimum},{"latest_upload_bytes",s.latest.bytes.up},
                {"latest_download_bytes",s.latest.bytes.down},{"upload_observations",s.observations},
                {"observed_seconds",millis(now-c.first)}});
        if (path==Continuing) {
            row["metrics"]["supporting_peers"]=others;
            row.update(Json{{"initial_upload_bytes",c.initial},{"baseline_source",c.primed?"flow_open":"poll"},
                        {"threshold_basis",from_open?Open:"window_growth"}});
        } else if (rotation_floor(path)) {
            row["identity_gate_allowed"]=cfg.at("allow_domains").empty() && !veto.excludes(f);
        }
        if (twice) row["prior_upload_observed"]=s.prior;
        rows.push_back(std::move(row));
    }
}

void Fast::live(const Engine& engine,const View& current,double now,double wall,Rows& rows) {
    Set earned,blocked;
    Map<size_t> positions;
    Map<const Flow*> unique;
    for (auto* f:current) {
        auto found=unique.emplace(tuple(*f),f);
        if (!found.second) found.first->second=nullptr;
        if (protected_flow(*f)) blocked.insert(f->socket);
    }
    for (auto& row:rows) earned.insert(str(row,"id"));
    for (auto& h:handoffs) {
        auto& open=h.second.opened;
        auto f=engine.find(h.first);auto proof=confirmed.find(open.cohort);
        if (!f || f->cohort!=open.cohort || f->excluded(now) || f->closed || earned.count(f->id) ||
             unique[tuple(*f)]!=f || proof==confirmed.end() || h.second.anchor!=proof->second.anchor ||
             now<open.at || now-open.at>Fresh || blocked.count(f->socket)) continue;
        int count=support(*f,proof->second,now);
        if (count<3) continue;
        auto p=handoff(*f,proof->second,open.at,open.id,open.total,{},count,h.second.basis,
                       Json{{"serving_peers",stats(f->cohort).serving.size()}});
        if (h.second.basis==Same) positions[f->id]=rows.size();
        else earned.insert(f->id);
        rows.emplace_back(std::move(p));
    }
    auto consider=[&](const Flow& f,uint32_t id,double time,Traffic total,Traffic delta) {
        auto& h=stats(f.cohort);
        const auto& proof=h.rotation;
        if (earned.count(f.id) || f.excluded(now) || !allow_early(f,cfg) ||
            now<time || now-time>Fresh || blocked.count(f.socket) || unique[tuple(f)]!=&f) return;
        bool tiny=f.proto==17 && total.up && total.up<24*KiB && total.down && total.down<=2*KiB;
        if (tiny && prepared.count(prepared_id(f.id,id))) return;
        auto put=[&](Json row) {
            auto pos=positions.find(f.id);
            if (pos==positions.end()) rows.push_back(std::move(row));
            else if (tiny) rows[pos->second]=std::move(row);
            earned.insert(f.id);
        };
        double age=wall-f.birth/1000.;
        if (tiny && age>3) {
            auto a=confirmed.find(f.cohort);
            if (a!=confirmed.end() && a->second.sport==f.sport && !a->second.receivers.count(f.receiver)) {
                int votes=support(f,a->second,now);
                if (votes>=3) {
                    auto gate=handoff(f,a->second,time,id,total,delta,votes,Waiting,Json{{"serving_peers",votes}});
                    gate["handoff_until"]=std::min(a->second.expires,time+30);
                    gate["required_upload_bytes"]=24*KiB;
                    put(std::move(gate));return;
                }
            }
            if (age>15 && !delta.up && !delta.down) return;
        }
        if (!h.live || now<proof.last || now-proof.last>15) return;
        int sockets=0;
        auto net=network(f.peer);
        for (auto& w:proof.witnesses) {
            if (w.net==net) return;
            if (w.sport==f.sport) ++sockets;
        }
        if (!(tiny && sockets>=4) && !(delta.serves(8*KiB,8) && total.serves(0,8))) return;
        auto row=proposal(f,cfg,id,time,total,Live);
        row.update(Json{{"threshold_basis",tiny && sockets>=4?LiveSocket:"new_peer_growth"},
            {"handoff_until",proof.last+30},{"upload",delta.up},{"download",delta.down},{"required_upload_bytes",24*KiB},
            {"metrics",{{"networks",proof.witnesses.size()},{"serving_peers",proof.witnesses.size()},
                        {"supporting_peers",proof.witnesses.size()},{"socket_witnesses",sockets},
                        {"distributed_upload",proof.distributed}}}});
        put(std::move(row));
    };
    for (auto& o:openings) {
        auto* f=engine.find(o.first);
        auto& v=o.second;
        if (f && v.young && f->cohort==v.cohort) consider(*f,v.id,v.at,v.total,{});
    }
    for (const auto& c:entries) {
        auto& e=c.second;auto& f=*e.flow;
        if (!e.present || (!stats(f.cohort).live && !confirmed.count(f.cohort))) continue;
        if (!e.samples.empty() && e.samples.back().t==e.last) consider(f,e.id,e.last,e.total,e.samples.back().bytes);
        else if (f.proto==17 && e.total.up<24*KiB && e.total.down<=2*KiB &&
               ((wall>=f.birth/1000. && wall-f.birth/1000.<=15) || (confirmed.count(f.cohort) && e.last>e.first)))
            consider(f,e.id,e.last,e.total,{});
    }
}
Rows Fast::candidates(const Engine& engine,const View& current,double now,double wall,const Incomplete& audit) {
    urgent=false;candidate_count=0;
    if (!valid(now)) return {};
    discard(handoffs,[&](auto& h){return now-h.opened.at>Fresh;});
    learned=history.summaries(now);
    for (auto it=hints.begin();it!=hints.end();) {
        if (it->second.expires<=now || !learned.count(it->first)) it=hints.erase(it);
        else ++it;
    }
    refresh(now);
    primable.clear();
    bool live_groups=false;
    size_t live_count=0;
    for (auto& group:learned) {
        auto& h=group.second;
        if (h.live && ++live_count>MaxProofs) h.live=false;
        if (!h.recent.empty() || h.rotation.staggered || h.live) primable.insert(group.first);
        live_groups|=h.live;
        if (!h.ready) h.witnesses.clear();
    }
    Map<std::vector<Cursor*>> members;
    for (auto& e:entries) if (!e.second.samples.empty()) members[e.second.cohort].push_back(&e.second);
    Rows result;
    SocketProtection veto(current);
    for (auto& group:members) collect(group.first,group.second,now,veto,result,audit);
    if (live_groups || !confirmed.empty()) live(engine,current,now,wall,result);
    candidate_count=result.size();
    rank(result);
    return result;
}

void Fast::installed(const Json& row,Lease& lease,bool direct,double now) {
    auto path=str(row,"detection_path"),basis=str(row,"threshold_basis");
    auto id=lease.id;
    if (lease.wave) {
        // Add only the exact suffix up to the final GET, never a replay of
        // bytes already counted in the ordinary full snapshot.
        auto c=entries.find(id);
        Traffic start,checked;
        bool settle=false;
        if (c!=entries.end() && c->second.id==lease.ct && c->second.present && now-c->second.last<=3) {
            start=c->second.total;settle=true;
        } else if (c==entries.end() && last_good!=Never && real(row,"_opened")>last_good) {
            auto sent=num(row,"connection_upload_bytes")-num(row,"upload");
            auto received=num(row,"connection_download_bytes")-num(row,"download");
            if (sent>=0 && received>=0) {start={static_cast<Bytes>(sent),static_cast<Bytes>(received)};settle=true;}
        }
        if (settle && error.empty() && upload_fields(lease.kernel,checked,"checked_upload","checked_download") &&
            increasing(checked,start) && (checked.up!=start.up || checked.down!=start.down)) {
            history.record({{lease.cohort,lease.scope,str(row,"peer"),{checked.up-start.up,checked.down-start.down},
                           static_cast<int>(num(row,"sport")),static_cast<int>(num(row,"dport"))}},now);
            ++counters["settled_connections"];
        }
    }
    entries.erase(id);openings.erase(id);handoffs.erase(id);
    lease.generation=generation;
    if (basis==LiveSocket || basis==Waiting || basis==Same) {
        if (prepared.size()>=MaxFlows) prepared.erase(prepared.begin());
        prepared.insert(prepared_id(lease.id,lease.ct));
    }
    if (!direct || lease.wave || str(row,"evidence_source")!="conntrack_fast") return;
    if (basis==Balanced || basis==Resumed) {
        if (basis==Resumed) {
            auto h=hints.find(lease.cohort);
            if (h==hints.end() || h->second.lease!=str(row,"anchor_lease")) lease.invalid=true;
            else lease.dependencies.insert(h->second.receivers.begin(),h->second.receivers.end());
        }
        return;
    }
    if (path==Handoff) {
        auto anchor=confirmed.find(lease.cohort);
        if (anchor==confirmed.end() || anchor->second.anchor!=str(row,"anchor_lease")) lease.invalid=true;
        else {
            lease.dependencies.insert(anchor->second.receivers.begin(),anchor->second.receivers.end());
            lease.derived=true;
        }
        return;
    }
    const auto& h=stats(lease.cohort);
    auto* source=&h.witnesses;
    if (path==Live || basis==Staggered || (source->size()<4 && h.rotation.staggered)) source=&h.rotation.witnesses;
    auto peer_net=network(lease.receiver);
    auto proof=std::make_unique<Proof>();
    for (const auto& w:*source) {
        if (w.net!=peer_net) proof->others.push_back(w);
        proof->serving.insert(w.address);proof->receivers.insert(w.address);
    }
    if (proof->others.size()<3) {if (lease.early) lease.invalid=true;return;}
    proof->scope=lease.scope;proof->cohort=lease.cohort;proof->ip=str(row,"ip");
    proof->sport=num(row,"sport");proof->proto=num(row,"proto");proof->generation=generation;
    proof->observed=real(row,"last_observed");proof->early=lease.early;proof->anchor=lease.chain;
    proof->receivers.insert(lease.receiver);proof->initial=proof->receivers;
    lease.proof=std::move(proof);
}
bool Fast::revoked(Lease& lease) const {
    if (lease.invalid || ((lease.live || lease.early || lease.derived) && lease.generation!=generation)) return true;
    auto scope=withdrawn.find(lease.scope);
    if (scope==withdrawn.end()) return false;
    auto denied=[&](const Str& peer){return scope->second.count(peer)!=0;};
    if (denied(lease.receiver) || std::any_of(lease.dependencies.begin(),lease.dependencies.end(),denied)) return true;
    if (lease.proof && std::any_of(lease.proof->receivers.begin(),lease.proof->receivers.end(),denied)) {
        lease.proof.reset();
        return lease.early || lease.live;
    }
    return false;
}
void Fast::confirm(const Lease& lease,double now) {
    if (!lease.proof || lease.invalid || lease.proof->generation!=generation || !error.empty()) return;
    const auto& p=*lease.proof;
    if (now<p.observed || now-p.observed>15 || now>=lease.expires) return;
    auto current=confirmed.find(p.cohort);
    if ((current==confirmed.end() && confirmed.size()>=MaxProofs) ||
        (current!=confirmed.end() && current->second.observed>p.observed)) return;
    auto& value=confirmed[p.cohort];
    value=p;value.expires=p.observed+60;
    hints.erase(p.cohort);
    if (p.proto==17 && str(lease.kernel,"lan_direction")=="original" && hints.size()<MaxProofs) {
        Set nets;
        for (const auto& addr:p.receivers) nets.insert(network(addr));
        if (nets.size()>=4) hints[p.cohort]={p.anchor,p.scope,p.ip,p.receivers,std::move(nets),p.sport,
                                           p.observed+InlineSeconds,p.observed+ResumeSeconds};
    }
    ++counters["groups_with_upload_hit"];
}

Json Fast::inline_support(double now) const {
    Json result=Json::array();
    if (!valid(now) || str(cfg,"mode")!="auto" || !flag(cfg,"enabled")) return result;
    for (const auto& group:confirmed) {
        auto& p=group.second;
        if (p.proto!=17 || p.renewals || p.anchor.empty() || now<p.observed || now-p.observed>=InlineSeconds
            || now>=p.expires || p.generation!=generation || p.others.size()<3) continue;
        Set nets;
        for (const auto& receiver:p.initial) nets.insert(network(receiver));
        if (nets.size()<4) continue;
        result.push_back(Json::array({group.first,static_cast<int64_t>(p.observed*1000),
            static_cast<int64_t>(std::min({now+4.5,p.observed+InlineSeconds,p.expires})*1000)}));
        if (result.size()>=32) break;
    }
    return result;
}

Json Fast::status(double now) {
    size_t live=0;
    for (auto& h:learned) if (h.second.live) ++live;
    return {{"revision",FastRevision},{"patch",FastPatch},{"poll_seconds",1},{"window_seconds",60},
        {"live_groups",live},{"confirmed_groups",confirmed.size()},{"resume_hints",hints.size()},{"upload_only",true},
        {"min_upload_bytes",2*MiB},{"min_serving_peers",8},{"min_peer_upload_bytes",128*KiB},
        {"tracked",entries.size()},{"matched",matches},{"unattributed",untracked},{"samples",sample_count},
        {"candidates",candidate_count},{"error",error},{"counters",counters},{"failure_reasons",failures},
        {"last_read_ms",read_ms},{"max_read_ms",max_read_ms},{"history",history.status(now)},
        {"history_restored",history.loaded()},{"checkpoint_error",history.checkpoint_error},
        {"evidence_source","conntrack_fast"}};
}
} // namespace bdpi::pcdn
