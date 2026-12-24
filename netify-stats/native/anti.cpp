#include "wave.hpp"
#include "io.hpp"
#include <fcntl.h>
#include <sys/stat.h>
#include <tuple>

namespace bdpi::pcdn {
namespace {
constexpr auto Root="/tmp/betterdpi-anti-pcdn";
constexpr size_t MaxPending=256, MaxPendingBytes=64*KiB, MaxSeen=512;
const Str blocked="block";

Json pick(const Json& source,std::initializer_list<const char*> keys) {
    Json result=Json::object();
    for (auto key:keys) if (auto it=source.find(key);it!=source.end()) result[key]=*it;
    return result;
}

Json identity(const Json& row) {
    return pick(row,{"id","ct_id","mac","ip","peer","sport","dport","proto","group"});
}

bool guarded(const Json& row) {
    for (const auto& v:field(row,"guards"))
        if (v.is_string() && v!="identity_changed" && protected_reason(v.get_ref<const Str&>())) return true;
    return false;
}
bool has_guard(const Json& row,const Str& reason) {
    const auto& g=field(row,"guards");
    return g.is_array() && std::find(g.begin(),g.end(),reason)!=g.end();
}
bool conditional(const Json& row) {
    auto path=str(row,"detection_path");
    return path=="early_distribution" || path=="live_distribution" ||
           path=="confirmed_group_handoff" || path=="wave_upload";
}
bool eligible(const Json& row) {
    return str(row,"decision")==blocked && flag(row,"threshold_met") && field(row,"guards").empty() && !flag(row,"closed");
}

void append_lines(const Str& path,const Str& payload,size_t limit) {
    Fd file=open_private(path,O_WRONLY|O_CREAT|O_APPEND);
    struct stat info{};
    if (fstat(file.get(),&info)) io_error(path);
    off_t baseline=info.st_size;
    if (baseline && static_cast<size_t>(baseline)+payload.size()>limit) {
        if (rename(path.c_str(),(path+".1").c_str())) io_error(path);
        file=open_private(path,O_WRONLY|O_CREAT|O_EXCL|O_APPEND);
        baseline=0;
    }
    try {write_all(file.get(),payload);}
    catch (...) {
        if (ftruncate(file.get(),baseline)<0) io_error(path);
        throw;
    }
}

// Keep entry limits, reserve half the buffer for actual kernel events, and
// retry failed writes without pretending a partial line was recorded.
class Journal {
    struct Seen {double time;Str key,result;};
    Str path,session,error,payload;
    Map<Seen> seen;
    std::deque<Str> waiting;
    std::deque<Json> recent;
    size_t pending=0;
    uint64_t written=0,dropped=0,deferred_dropped=0,deferred=0,protected_count=0;
    bool automatic;
    const Json& cfg;
    void remember(const Str& token,const Seen& info) {
        if (seen.size()>=MaxSeen && !seen.count(token)) {
            auto oldest=std::min_element(seen.begin(),seen.end(),[](auto& a,auto& b){return a.second.time<b.second.time;});
            seen.erase(oldest);
        }
        seen[token]=info;
    }
public:
    Journal(const Str& root,const Json& settings)
        :session(random_hex(6)),automatic(str(settings,"mode")=="auto"),cfg(settings) {
        path=root+(automatic?"/auto-actions.jsonl":"/observations.jsonl");
    }
    bool event(Json event,double wall) {
        if (!automatic) return false;
        bool watch=str(event,"kind")=="deferred";
        event["schema"]=1;event["session"]=session;
        event["timestamp"]=millis(real(event,"timestamp",wall));
        if (event.contains("chain")) {
            if (!event.contains("lease")) event["lease"]=event.at("chain");
            event.erase("chain");
        }
        auto line=json_text(event)+'\n';
        size_t divisor=watch?2:1;
        if (line.size()>1536 || payload.size()+line.size()>MaxPendingBytes/divisor || pending>=MaxPending/divisor) {
            ++dropped;deferred_dropped+=watch;return false;
        }
        payload+=line;++pending;return true;
    }
    void decision(const Json& row,double wall,const Str& kind,const Str& reason,Json extra=Json::object()) {
        if (!automatic || guarded(row)) return;
        Str key=str(row,"id")+":"+std::to_string(num(row,"ct_id"));
        auto prior=seen.find(key);
        if (kind=="deferred" && !extra.contains("lease") && prior!=seen.end() && prior->second.key==kind &&
            prior->second.result==reason && wall>=prior->second.time && wall-prior->second.time<60) return;
        Json record=identity(row);
        record.update(pick(row,{"score","upload","download","birth","connection_upload_bytes","connection_download_bytes",
            "observed_seconds","evidence_source","detection_path","required_upload_bytes","upload_observations",
            "initial_upload_bytes","baseline_source","threshold_basis","anchor_lease","continuation_refreshes",
            "identity_gate_allowed"}));
        for (auto name:{"metrics","history_metrics"}) if (row.contains(name)) {
            record[name]=pick(row.at(name),{"serving_peers","peers","upload","download","upload_minutes",
                "distributed_upload","networks","active_observations","supporting_peers","socket_witnesses"});
        }
        record["kind"]=kind;record["reason"]=reason;record["threshold"]=cfg.at("threshold");
        record.update(extra);
        if (event(std::move(record),wall)) remember(key,{wall,kind,reason});
    }
    void observe(const Rows& rows,double now,double wall,Json coverage) {
        if (automatic) return;
        protected_count=0;
        Set groups;
        std::array<std::vector<const Json*>,4> order;
        auto material=[](const Json& row){
            auto path=str(row,"detection_path");
            auto minimum=path=="returning_peer"?32*KiB:64*KiB;
            if (path=="continuing_distribution" && str(row,"threshold_basis")=="new_connection_total") minimum=4*KiB;
            return num(row,"upload")>=static_cast<int64_t>(minimum) && !has_guard(row,"not_uploading");
        };
        for (auto& row:rows) {
            if (guarded(row)) {++protected_count;continue;}
            auto rank=!material(row)?3:!flag(row,"threshold_met")?2:field(row,"guards").empty()?0:1;
            order[rank].push_back(&row);
        }
        for (auto& group:order) for (const auto* ptr:group) {
            const auto& row=*ptr;
            bool fast=str(row,"evidence_source")=="conntrack_fast",condition=fast && conditional(row);
            bool uploading=material(row);
            if (!condition && !uploading && num(field(row,"metrics"),"peers")<40) continue;
            Json guards=field(row,"guards");
            if (!condition && !uploading && !has_guard(row,"not_uploading")) guards.push_back("not_uploading");
            bool threshold=flag(row,"threshold_met");
            bool individual=fast && (condition || uploading) && threshold && guards.empty();
            auto key=str(row,"group");
            if (individual) key+=":"+str(row,"id")+":"+std::to_string(num(row,"ct_id"));
            if (!groups.insert(key).second) continue;
            Str outcome=!threshold?"below_threshold":!guards.empty()?"evidence_incomplete":condition?"would_arm":"would_block";
            Str signature=std::to_string(num(row,"score"))+"|"+json_text(guards)+"|"+str(row,"detection_path");
            if (auto previous=seen.find(key);previous!=seen.end()) {
                auto& old=previous->second;
                if (outcome==old.result && now>=old.time && now-old.time<(old.key==signature?300:30)) continue;
            }
            if (waiting.size()>=512) {++dropped;continue;}
            Json entry=identity(row);
            entry.update(pick(row,{"protocol","host","interface","score","device_score","reasons","wait_seconds",
                "upload","download","metrics","evidence_source","observed_seconds","connection_upload_bytes",
                "connection_download_bytes","detection_path","aggregation","history_metrics","required_upload_bytes",
                "initial_upload_bytes","baseline_source","threshold_basis"}));
            entry.update(Json{{"schema",1},{"timestamp",millis(wall)},{"mode","observe"},{"outcome",outcome},
                {"sample_scope",individual?"connection":"group"},{"engine_revision",5},{"score_revision",5},
                {"sample_type",condition?"conditional_upload":uploading?"upload":"fanout_watch"},
                {"guards",guards},{"executed",false},{"enforcement_checked",false},{"threshold",cfg.at("threshold")},
                {"weights",cfg.at("weights")},{"proposed_ban_seconds",cfg.at("ban_seconds")},
                {"coverage",pick(coverage,{"global_wait_seconds","unresolved_metadata","last_gap","last_gap_scope",
                                          "resources","execution_readiness"})}});
            auto line=json_text(entry)+'\n';
            if (line.size()>4096) {++dropped;continue;}
            waiting.push_back(std::move(line));
            remember(key,{now,signature,outcome});
        }
        if (waiting.size()>8) deferred+=waiting.size()-8;
        flush();
    }
    void flush() {
        try {
            if (automatic && !payload.empty()) {
                append_lines(path,payload,2*MiB);
                written+=pending;pending=0;payload.clear();error.clear();
            } else if (!automatic && !waiting.empty()) {
                auto count=std::min<size_t>(waiting.size(),8);
                Str bytes;
                for (size_t k=0;k<count;++k) bytes+=waiting[k];
                append_lines(path,bytes,4*MiB);
                for (size_t k=0;k<count;++k) {
                    if (recent.size()==20) recent.pop_front();
                    recent.push_back(parse_json(waiting.front()));waiting.pop_front();++written;
                }
                error.clear();
            }
        } catch (const std::exception&) {error="Unable to write local action log";}
    }
    Json status() const {
        Json data={{"path",path},{"written",written},{"dropped",dropped},{"error",error}};
        if (automatic) data.update(Json{{"session",session},{"deferred_dropped",deferred_dropped},
            {"action_dropped",dropped-deferred_dropped},{"pending",pending},{"pending_bytes",payload.size()},
            {"max_file_bytes",4*MiB},{"max_pending_bytes",MaxPendingBytes}});
        else data.update(Json{{"recent",recent},{"score_revision",5},{"protected_connections",protected_count},
            {"deferred",deferred},{"pending",waiting.size()},{"max_pending",512},{"max_bytes",8*MiB},
            {"reboot_persistent",false}});
        return data;
    }
};

} // namespace
} // namespace bdpi::pcdn

namespace bdpi {
using namespace pcdn;
struct Anti::Impl {
    Paths paths;
    Json cfg;
    std::vector<Str> routers;
    AntiHooks hooks;
    bool enabled,automatic,on=false,initialized=false,healthy=true,shutting_down=false;
    double now=0,wall=0,regular=Never,review=Never,next_eval=Idle,next_refresh=Idle,clock_start=0;
    double next_flush=Idle,wave_refill=Never,tokens=2,last_live=Never,last_export=Never;
    Str error,last_wave;
    Counts counters;
    Journal journal;
    Engine engine;
    Fast fast;
    Waves waves;
    Map<Lease> leases;
    // A retired rule can still report the last sampled counters, but it
    // cannot issue proof. Keep only bounded, immutable audit identities.
    Map<Json> release_guards,retired;
    std::deque<Json> events;
    std::deque<std::pair<double,Str>> actions;
    Map<std::pair<double,bool>> retries;
    Rows shown;
    Json platform=Json::object(),published=Json::array();
    Str policy;
    Set* recovering=nullptr;
    uint64_t generation=0;
    explicit Impl(const Paths& p,Json settings,std::vector<Str> macs,AntiHooks h)
        :paths(p),cfg(validate_anti(settings)),routers(std::move(macs)),hooks(std::move(h)),
          enabled(flag(cfg,"enabled")),automatic(enabled && str(cfg,"mode")=="auto"),
          journal(paths(Root),cfg),engine(cfg,routers,[this](const Flow& f,Change change){metadata(f,change);},
                [this](const Str& peer,const Str& why){remote(peer,why);}),
          fast(cfg,hooks),waves(cfg,hooks),policy(compact_id(cfg.dump(-1,' ',true))) {}

    bool current() const {return !hooks.current || hooks.current();}
    bool packet_guard(const Flow& f) const {
        return protected_flow(f) || (!cfg.at("allow_domains").empty() && f.host.empty());
    }
    bool direct() const {return flag(platform,"supported") && str(platform,"scope")=="direct_wan";}
    bool executable() const {
        return enabled && automatic && healthy && on && !shutting_down && error.empty() && flag(platform,"supported");
    }
    void event(const Str& kind,Json item=Json::object()) {
        item["kind"]=kind;item["timestamp"]=millis(wall);
        if (events.size()>=50) events.pop_front();
        events.push_back(std::move(item));
    }
    void initialize(double t,double w) {
        bool rollback=initialized && t<now;
        now=t;wall=w;
        if (rollback) {
            reset("invalid_clock",true);
            regular=next_flush=now;
            last_export=Never;
        }
        if (initialized || !enabled) return;
        private_directory(paths(Root));
        fast.initialize(paths,routers,now,wall);
        engine.gap("startup",now);
        journal.event({{"kind","session_started"},{"threshold",cfg.at("threshold")},
                       {"duration_seconds",cfg.at("ban_seconds")}},wall);
        initialized=true;next_flush=regular=now;
        platform=hooks.platform?hooks.platform():Json::object();
    }
    void archive(const Lease& lease) {
        if (retired.size()>=256 && !retired.count(lease.chain)) retired.erase(retired.begin());
        auto& old=retired[lease.chain];
        old=identity(lease.kernel);old["upload_hit"]=lease.hit;
    }
    void clear(const Str& reason) {
        for (const auto& entry:leases) archive(entry.second);
        leases.clear();
        if (hooks.clear && !hooks.clear(reason)) {
            healthy=false;error="Feature cleanup could not be confirmed.";
            event("cleanup_failed",{{"reason",reason}});
        }
    }
    void reset(const Str& reason,bool all) {
        ++generation;
        fast.reset(reason);waves.reset();engine.gap(reason,now);
        // Flush removed packet grants. A previously open id can rejoin only
        // after a fresh matching tuple or a continuous nonzero counter report.
        engine.require_fresh_identities();
        actions.clear();retries.clear();shown.clear();next_eval=Idle;next_refresh=Idle;
        last_live=Never;last_wave.clear();tokens=2;wave_refill=now;
        if (all && !leases.empty()) clear(reason);
        if (!published.empty()) publish_support(Json::array(),reason);
        if (hooks.inline_clear) hooks.inline_clear(reason);
    }
    bool release(const Str& token,const Str& reason,const std::vector<Str>& guards={}) {
        auto it=leases.find(token);
        if (it==leases.end()) return false;
        auto chain=it->second.chain;
        auto record=identity(it->second.kernel);
        if (!guards.empty()) {
            if (release_guards.size()>=256) release_guards.erase(release_guards.begin());
            release_guards[chain]=guards;
        }
        bool ok=hooks.release && hooks.release(token,reason);
        if (ok) {
            auto current=leases.find(token);
            if (current!=leases.end() && current->second.chain==chain) {
                archive(current->second);leases.erase(current);
            }
            if (reason=="protection_updated") {
                ++counters["protected_leases_released"];
                event("protection_released",{{"id",token}});
            }
            return true;
        }
        record.update(Json{{"kind","release_failed"},{"lease",chain},{"reason",reason}});
        journal.event(std::move(record),wall);
        clear("protection_cleanup");
        return false;
    }
    void remote(const Str& destination,const Str& reason) {
        std::vector<Str> targets;
        for (const auto& kv:leases) if (kv.second.dest==destination) targets.push_back(kv.first);
        if (!targets.empty()) ++counters["wan_protection_updates"];
        for (auto& token:targets) release(token,"protection_updated",{reason});
    }
    void metadata(const Flow& f,Change change) {
        if (change==Change::activity) {
            if (automatic && hooks.inline_activity && !packet_guard(f)) hooks.inline_activity(f.id,now);
            return;
        }
        fast.changed(f,change);
        waves.changed(f,engine,change);
        bool protected_now=protected_flow(f),replace=change==Change::replace;
        if (replace && automatic && hooks.inline_forget) {
            if (recovering) recovering->erase(f.id);
            hooks.inline_forget(f.id);
        } else if (automatic && hooks.inline_metadata && !(change==Change::erase && f.detached)
                   && (!f.recheck || protected_now || f.closed)) {
            bool veto=packet_guard(f);
            if (recovering && !veto && !f.closed) recovering->insert(f.id);
            else {
                if (recovering) recovering->erase(f.id);
                hooks.inline_metadata(f,now);
            }
        }
        if (!leases.empty() && (replace || protected_now || change==Change::open || change==Change::update)) {
            std::vector<Str> affected;
            SocketProtection extra({&f});
            for (auto& kv:leases) {
                auto& lease=kv.second;
                bool owner=lease.id==f.id;
                bool same=lease.socket==f.socket && lease.dest==f.destination;
                bool invalidate=owner && (lease.live || lease.wave || lease.derived || lease.early) && lease.cohort!=f.cohort;
                if (replace && lease.cohort==f.cohort) {
                    invalidate|=owner || lease.live || lease.wave || lease.derived || lease.early;
                    lease.proof.reset();
                }
                if (protected_now) {
                    invalidate|=owner || same || ((lease.wave || lease.live) && lease.socket==f.socket);
                    if (lease.scope==f.scope && lease.dependencies.count(f.receiver)) invalidate=true;
                    if (lease.proof && lease.proof->scope==f.scope && lease.proof->receivers.count(f.receiver)) {
                        if (lease.early) invalidate=true;
                        else lease.proof.reset();
                    }
                }
                if ((lease.strict && extra.excludes(lease)) || invalidate) affected.push_back(kv.first);
            }
            for (auto& target:affected)
                release(target,"protection_updated",protected_now?f.guards:std::vector<Str>{"identity_changed"});
        }
        if (change==Change::open && on && !f.closed && !f.excluded(now)) {
            waves.opened(f,engine,now);fast.prime(f,now,wall);
        }
        if ((protected_now || replace) && !published.empty()) {
            publish_support(Json::array(),replace?"identity_changed":"protection_updated");
            next_refresh=now;
        }
    }

    void expire() {
        for (auto it=leases.begin();it!=leases.end();) {
            if (it->second.expires<=now) {archive(it->second);it=leases.erase(it);}
            else ++it;
        }
    }

    void check_leases(const View& view) {
        if (leases.empty()) return;
        std::vector<Str> affected;
        SocketProtection veto(view);
        for (auto& kv:leases) if (fast.revoked(kv.second) || veto.excludes(kv.second)) affected.push_back(kv.first);
        for (auto& token:affected) release(token,"protection_updated",{"identity_changed"});
    }

    void kernel_event(Json record) {
        auto kind=str(record,"kind"),token=str(record,"id"),chain=str(record,"lease",str(record,"chain"));
        if (!automatic || !initialized || kind.empty() || chain.empty()) return;
        record["lease"]=chain;
        if (kind=="lease_retired") {
            auto guards=release_guards.find(chain);
            if (guards!=release_guards.end()) {
                record["guards"]=std::move(guards->second);release_guards.erase(guards);
            }
        }
        auto it=leases.find(token);
        bool matches=it!=leases.end() && it->second.chain==chain && num(record,"ct_id")==it->second.ct;
        if (kind=="lease_retired" || kind=="lease_closed") {
            if (matches) {
                if (kind=="lease_retired") archive(it->second);
                leases.erase(it);
            }
            if (kind=="lease_closed") {release_guards.erase(chain);retired.erase(chain);}
        }
        if (kind!="first_drop") {journal.event(std::move(record),wall);return;}
        auto direction=str(record,"direction");
        if (direction!="upload" && direction!="download") return;
        if (num(record,"packets")<=0 || num(record,"bytes")<=0) return;
        auto old=retired.find(chain);
        if (!matches && old==retired.end()) return;
        const auto& original=matches?it->second.kernel:old->second;
        for (auto key:{"id","ct_id","ip","peer","mac","sport","dport","proto","group"}) {
            if (record.contains(key) && record.at(key)!=field(original,key)) return;
        }
        if (direction=="upload" && (matches?it->second.hit:flag(original,"upload_hit"))) return;
        if (!journal.event(record,wall)) return;
        if (direction=="upload") {
            if (!matches) old->second["upload_hit"]=true;
            else {
                auto& lease=it->second;
                lease.hit=true;
                if (on && direct() && healthy && !shutting_down) {
                    auto at=now+std::max(0.,real(record,"timestamp",wall)-wall);
                    fast.confirm(lease,at);waves.confirm(lease,at);next_refresh=now;
                }
            }
        }
        ++counters[direction+"_hit_leases"];
    }

    void publish_support(Json current_rows,const Str& reason) {
        Map<int64_t> prior,latest;
        for (auto& r:published) prior[r[0].get<Str>()]=r[1].get<int64_t>();
        for (auto& r:current_rows) latest[r[0].get<Str>()]=r[1].get<int64_t>();
        if (prior!=latest) {
            ++counters["inline_change_reviews"];
            for (const auto& p:prior) if (!latest.count(p.first)) {
                ++counters["inline_withdrawals"];
                journal.event({{"kind","support_withdrawn"},{"group",p.first},{"reason",reason}},wall);
            }
            for (const auto& r:current_rows) {
                auto key=r[0].get<Str>();
                if (!prior.count(key) || prior.at(key)!=r[1]) {
                    ++counters["inline_publications"];
                    journal.event({{"kind","support_published"},{"group",key},{"observed_ms",r[1]},{"expires_ms",r[2]}},wall);
                }
            }
        }
        if (hooks.inline_support && (!published.empty() || !current_rows.empty())) hooks.inline_support(current_rows);
        published=std::move(current_rows);
    }

    void refresh_support() {
        if (!automatic || now<next_refresh) return;
        if (published.empty() && !fast.has_proofs()) {next_refresh=Idle;return;}
        Str reason;
        if (!executable() || !direct()) reason="not_ready";
        else if (!current()) reason="pending_observations";
        else if (!fast.valid(now)) reason="stale_sample";
        auto values=reason.empty()?fast.inline_support(now):Json::array();
        if (reason.empty()) reason=values.empty()?"no_current_proof":"proof_changed";
        publish_support(std::move(values),reason);
        next_refresh=now+.4;
    }
    void watch(const Json& row) {
        if (guarded(row) || has_guard(row,"suppressed") || has_guard(row,"not_uploading")) return;
        bool met=flag(row,"threshold_met");
        if ((met && !field(row,"guards").empty()) ||
            (!met && num(row,"upload")>=128*1024 && num(field(row,"metrics"),"peers")>=8)) {
            journal.decision(row,wall,"deferred",field(row,"guards").empty()?"below_score":"evidence_incomplete",
                             {{"guards",field(row,"guards")}});
        }
    }

    void observe(const Rows& rows) {
        auto coverage=engine.coverage(now);
        coverage["execution_readiness"]=pick(platform,{"supported","scope","age_seconds","read_only","reason","connection_checks_complete"});
        journal.observe(rows,now,wall,std::move(coverage));
    }

    void deferred(const Json& row,const Json& result,bool wave,double at) {
        auto code=str(result,"reason","install_failed");
        auto token=str(row,"id");
        Json detail={{"kernel_outcome",code},{"action_finished_at",millis(at)}};
        if (result.contains("checked_upload")) detail["connection_upload_bytes_at_check"]=result["checked_upload"];
        if (result.contains("chain")) detail["lease"]=result["chain"];
        journal.decision(row,wall,"deferred",code,detail);
        if (wave) return;
        ++counters["actions_deferred"];
        static const Set retry{"identity_wait","awaiting_upload_growth","handoff_expiring","handoff_capacity",
            "handoff_direction_or_evidence_changed","upload_direction_changed","counter_recheck_incomplete",
            "handoff_unavailable"};
        bool waiting=retry.count(code);
        if (waiting) ++counters[code=="identity_wait"?"identity_wait":"evidence_deferred"];
        else if (code=="pending_observations" || code=="observations_updated") {
            next_eval=now+.1;++counters["queue_rescores"];return;
        } else if (code=="connection_ended" || code=="connection_replaced" || code=="candidate_stale") ++counters[code];
        else {
            ++counters["action_errors"];
            if (code=="direct_wan_unverified") ++counters["direct_wan_unverified"];
        }
        retries[token]={now+(waiting?1:60),waiting};
    }

    bool installed(const Json& row,const Json& result,double finished) {
        Str token=str(row,"id"),chain=str(result,"chain");
        auto expiry=real(result,"expires");
        if (str(result,"id")!=token || chain.empty() || num(result,"ct_id")<=0 || !std::isfinite(expiry) ||
            expiry<=now || (row.contains("ct_id") && num(row,"ct_id")!=num(result,"ct_id")) || leases.count(token)) {
            ++counters["verification_failed"];clear("kernel_verification_failed");return false;
        }
        auto& lease=leases.emplace(token,Lease(row,result)).first->second;
        auto verified=identity(lease.kernel);
        verified.update(pick(result,{"chain","lan_direction","submitted_at","packet_growth",
                                      "identity_growth_gate","fixed_growth_gate","upload_only"}));
        verified["kind"]="lease_installed";
        if (result.contains("checked_upload")) verified["connection_upload_bytes_at_check"]=result.at("checked_upload");
        if (result.contains("checked_download")) verified["connection_download_bytes_at_check"]=result.at("checked_download");
        Json fields={{"lease",chain},{"action_result","installed"},{"action_finished_at",millis(finished)}};
        if (result.contains("checked_upload")) fields["connection_upload_bytes_at_check"]=result.at("checked_upload");
        journal.decision(row,wall,"decision",result.contains("packet_growth")?"armed_for_upload_growth":"rule_verified",fields);
        bool recorded=journal.event(std::move(verified),finished);
        fast.installed(row,lease,direct() && recorded,now);
        engine.suppress(token,lease.expires);
        waves.suppress(lease.cohort,token);
        ++counters["verified_leases"];
        if (str(row,"evidence_source")=="conntrack_fast") ++counters["fast_leases_installed"];
        if (lease.wave) ++counters["wave_leases"];
        ++counters["leases_installed"];
        retries.erase(token);
        event("lease_installed",{{"id",token},{"score",row.at("score")},{"mac",row.at("mac")}});
        return true;
    }

    void wave_review(const View& view) {
        auto proposals=waves.sample(view,engine,now);
        if (proposals.empty()) return;
        if (!automatic) {observe(proposals);return;}
        if (!executable() || !direct() || (!hooks.install && !hooks.install_batch)) return;
        if (!current()) {++counters["wave_queue_deferred"];return;}
        if (wave_refill!=Never) tokens=std::min(2.,tokens+4*std::max(0.,now-wave_refill));
        wave_refill=now;
        if (tokens<1) {++counters["wave_budget"];return;}
        std::map<Str,Rows> batches;
        for (auto& row:proposals) if (eligible(row) && !leases.count(str(row,"id"))) {
            Str key=str(row,"cohort");
            batches[key].push_back(std::move(row));
        }
        if (batches.empty()) return;
        auto it=batches.upper_bound(last_wave);
        if (it==batches.end()) it=batches.begin();
        for (size_t n=0;n<batches.size();++n) {
            auto& list=it->second;
            auto mac=str(list.front(),"mac");
            int active=0,wave=0;
            for (auto& entry:leases) if (str(entry.second.kernel,"mac")==mac) {
                ++active;wave+=entry.second.wave;
            }
            int room=std::min({hooks.install_batch?8:1,128-static_cast<int>(leases.size()),32-active,24-wave});
            if (room>0) {
                std::sort(list.begin(),list.end(),[](const auto& a,const auto& b) {
                    return num(a,"latest_upload_bytes")>num(b,"latest_upload_bytes");
                });
                if (list.size()>static_cast<size_t>(room)) list.resize(room);
                last_wave=it->first;tokens-=1;
                auto submitting=now+(monotonic()-clock_start);
                auto results=hooks.install_batch?hooks.install_batch(list,submitting):Rows{hooks.install(list.front(),submitting)};
                auto finished=wall+(monotonic()-clock_start);
                if (!results.empty() && results.size()!=list.size()) {
                    ++counters["wave_rollback_failed"];clear("invalid_batch_result");return;
                }
                if (results.empty() || std::any_of(results.begin(),results.end(),[](auto& r){return !flag(r,"ok");})) {
                    ++counters["wave_deferred"];
                    for (size_t k=0;k<list.size();++k)
                        deferred(list[k],results.empty()?Json{{"reason","batch_invalidated"}}:results[k],true,finished);
                    return;
                }
                ++counters["wave_transactions"];
                for (size_t k=0;k<list.size();++k) if (!installed(list[k],results[k],finished)) break;
                return;
            }
            if (++it==batches.end()) it=batches.begin();
        }
        ++counters["wave_capacity"];
    }

    void evaluate(const View& view,bool full) {
        Rows rows=full?engine.candidates(now,automatic):Rows{};
        auto fast_rows=fast.candidates(engine,view,now,wall,automatic?Incomplete([this](const Json& r,const Str& why){
            journal.decision(r,wall,"deferred",why);
        }):Incomplete{});
        if (!fast_rows.empty()) {
            Set selected;
            for (auto& row:fast_rows) selected.insert(str(row,"id"));
            rows.erase(std::remove_if(rows.begin(),rows.end(),[&](const auto& row){return selected.count(str(row,"id"));}),rows.end());
            for (auto& row:fast_rows) rows.push_back(std::move(row));
            rank(rows);
        }
        shown.clear();
        for (size_t k=0;k<std::min<size_t>(50,rows.size());++k) {
            auto row=rows[k];
            for (auto it=row.begin();it!=row.end();) {
                if (!it.key().empty() && it.key().front()=='_') it=row.erase(it);else ++it;
            }
            shown.push_back(std::move(row));
        }
        if (!automatic) {observe(rows);return;}
        std::vector<const Json*> proposals;
        Set ids;
        for (const auto& row:rows) {
            if (eligible(row) && !leases.count(str(row,"id"))) {
                proposals.push_back(&row);ids.insert(str(row,"id"));
            } else watch(row);
        }
        for (auto it=retries.begin();it!=retries.end();) {
            if (!ids.count(it->first)) it=retries.erase(it);else ++it;
        }
        if (!executable() || !hooks.install) {
            for (auto* row:proposals) journal.decision(*row,wall,"deferred",healthy?"platform_unsupported":"cleanup_pending");
            return;
        }
        auto priority=[&](const Json& r){
            auto basis=str(r,"threshold_basis");
            auto retry=retries.find(str(r,"id"));
            return std::make_tuple(basis=="witnessed_udp_socket" || basis=="confirmed_waiting_socket",
                !conditional(r),retry==retries.end() || !retry->second.second,
                -num(r,"score"),-num(r,"latest_upload_bytes"),-num(r,"upload"));
        };
        std::stable_sort(proposals.begin(),proposals.end(),[&](auto* a,auto* b){return priority(*a)<priority(*b);});
        while (!actions.empty() && now-actions.front().first>=1) actions.pop_front();
        Map<int> active,gates,live;
        for (auto& kv:leases) {
            auto mac=str(kv.second.kernel,"mac");
            ++active[mac];gates[mac]+=kv.second.conditional;live[mac]+=kv.second.live;
        }
        // One slow series of kernel transactions must not starve protection
        // updates or the packet reader. Re-evaluate remaining candidates
        // against fresh state on the next turn instead of queueing decisions.
        auto slice_end=monotonic()+.30;
        for (auto* candidate:proposals) {
            auto& row=*candidate;
            auto basis=str(row,"threshold_basis"),mac=str(row,"mac"),id=str(row,"id");
            if (basis=="confirmed_waiting_socket" &&
                (num(row,"upload")<4096 || num(row,"upload")/8<std::max<int64_t>(1,num(row,"download")))) {
                ++counters["idle_watch_only"];continue;
            }
            if (!current()) {
                ++counters["actions_interrupted"];next_eval=now+.1;++counters["queue_rescores"];
                journal.decision(row,wall,"deferred","pending_observations");break;
            }
            if (monotonic()>=slice_end) {
                ++counters["action_budget_deferred"];
                next_eval=now+.05;
                if (full) regular=next_eval;
                journal.decision(row,wall,"deferred","action_budget");break;
            }
            bool gate=conditional(row);
            if (actions.size()>=(gate?6u:4u)) {
                ++counters["action_budget_deferred"];
                journal.decision(row,wall,"deferred","action_budget");continue;
            }
            if (leases.size()>=128 || active[mac]>=32 || (gate && gates[mac]>=16)) {
                ++counters["action_limit"];
                journal.decision(row,wall,"deferred",leases.size()>=128?"global_lease_limit":
                                 active[mac]>=32?"device_lease_limit":"handoff_capacity");continue;
            }
            if (auto it=retries.find(id);it!=retries.end() && now<it->second.first) continue;
            if (str(row,"detection_path")=="live_distribution" || basis=="confirmed_waiting_socket") {
                if (live[mac]>=12 || now-last_live<1) {++counters["live_arm_budget"];continue;}
                last_live=now;
            }
            actions.emplace_back(now,id);++counters["action_attempts"];
            auto start=monotonic();
            // Bind identity probes to this observation generation. A delayed
            // GET before a disconnect cannot witness a new decision.
            Json request=row;
            request["_generation"]=generation;
            auto result=hooks.install(request,now+(start-clock_start));
            auto finished=wall+(monotonic()-clock_start);
            if (!flag(result,"ok")) deferred(row,result,false,finished);
            else {
                if (!installed(row,result,finished)) return;
                auto& l=leases.at(id);
                ++active[mac];live[mac]+=l.live;gates[mac]+=l.conditional;
            }
        }
    }

    void tick(double t,double w) {
        if (!enabled || !std::isfinite(t) || !std::isfinite(w)) return;
        clock_start=monotonic();
        initialize(t,w);
        expire();
        if (hooks.platform) {
            platform=hooks.platform();
            if (!flag(platform,"supported") && !leases.empty()) clear("platform_unsupported");
            if (flag(platform,"supported") && !healthy) {healthy=true;error.clear();}
        }
        bool full=now>=regular;
        bool poll=on && fast.wants_poll(now);
        bool invoke=full || poll || fast.urgent_review() || now>=next_eval;
        bool wave=on && waves.due()<=now+1e-8;
        if (on && (invoke || wave)) {
            if (!current()) {
                ++counters["evaluation_queue_deferred"];next_eval=now+.05;
            } else {
                engine.maintain(now);
                const auto view=engine.current();
                if (wave) wave_review(view);
                if (poll) fast.poll(view,now,wall,!leases.empty());
                if (invoke) {
                    if (full) regular=now+1;
                    next_eval=Idle;
                    check_leases(view);
                    if (current()) evaluate(view,full);
                    else {next_eval=now+.05;++counters["evaluation_queue_deferred"];}
                }
            }
        } else if (!on) regular=now+1;
        refresh_support();
        if (now>=next_flush) {
            if (automatic) journal.flush();
            next_flush=now+1;
        }
    }

    Json status() {
        Json active=Json::array();
        for (const auto& entry:leases) {
            auto& l=entry.second;
            auto j=pick(l.kernel,{"id","mac","ip","peer","sport","dport","proto","protocol","score","state"});
            double remaining=std::max(0.,l.expires-now);
            j.update(Json{{"remaining",tenths(remaining)},{"expires_at",wall+remaining},
                          {"conditional",l.kernel.contains("packet_growth")},{"upload_hit",l.hit}});
            active.push_back(std::move(j));
        }
        Json state={{"timestamp",wall},{"enabled",enabled && !shutting_down},{"mode",cfg.at("mode")},
            {"connected",on && !shutting_down},{"interface",cfg.at("interface")},{"candidates",shown},
            {"leases",active},{"counters",counters},{"engine_counters",engine.counters},
            {"error",error},{"executor_error",str(platform,"error")},{"metadata_error",""},
            {"execution_readiness",pick(platform,{"supported","scope","reason","age_seconds","read_only","connection_checks_complete"})},
            {"events",events},{"queue_depth",num(platform,"queue_depth")},{"coverage",engine.coverage(now)},
            {"devices",on?engine.devices:Rows{}}};
        if (platform.contains("drop_counters")) state["drop_counters"]=platform.at("drop_counters");
        if (enabled) {
            if (automatic) journal.flush();
            state[automatic?"auto_audit":"observations"]=journal.status();
            state["fast_path"]=fast.status(now);
            state["fast_path"]["wave"]=waves.status();
        }
        if (!published.empty()) state["inline_support"]={{"policy",policy},{"rows",published}};
        if (json_text(state).size()>256*KiB) {
            state["candidates"]=Json::array();state["events"]=Json::array();state["error"]="status_size_limit";
            state.erase("inline_support");
            if (state.contains("observations")) state["observations"]["recent"]=Json::array();
        }
        return state;
    }
};

Anti::Anti(const Paths& paths,Json settings,std::vector<std::string> macs,AntiHooks hooks)
    :impl_(std::make_unique<Impl>(paths,std::move(settings),std::move(macs),std::move(hooks))) {}

Anti::~Anti() {
    auto& p=*impl_;
    if (!p.initialized) return;
    p.shutting_down=true;
    try {
        p.fast.checkpoint(p.now,p.wall,true);
        p.journal.flush();
    } catch (...) {} // No exception may escape shutdown.
}

void Anti::connected(bool on,double now,double wall) {
    auto& p=*impl_;
    p.initialize(now,wall);
    if (p.on && !on && p.enabled) p.reset("collector_disconnected",true);
    if (!p.on && on) p.regular=now;
    p.on=on;
}

void Anti::gap(const std::string& reason,double now,double wall) {
    auto& p=*impl_;
    if (!p.enabled) return;
    p.initialize(now,wall);
    p.reset(reason,true);
}

void Anti::consume(const Json& msg,double now,double wall) {
    auto& p=*impl_;
    if (!p.enabled || !p.on) return;
    p.initialize(now,wall);
    if (flag(msg,"internal") && str(msg,"interface")==str(p.cfg,"interface")) ++p.counters["observed_events"];
    p.engine.consume(msg,now,wall);
}

bool Anti::need_export(double now) const {
    auto& p=*impl_;
    return p.enabled && p.on && p.engine.has_missing() && now-p.last_export>=3;
}
std::vector<std::string> Anti::wanted_digests() const {return impl_->engine.wanted_digests();}
void Anti::recover(const Json& snapshot,double now,double wall) {
    auto& p=*impl_;
    if (!p.enabled || !p.on) return;
    p.initialize(now,wall);
    p.last_export=now;
    // Export ordering is not evidence. Apply every guard and closure first,
    // then re-read each remaining identity exactly once from its owner.
    Set pending;
    p.recovering=&pending;
    try {p.engine.recover(snapshot,now,wall);}
    catch (...) {p.recovering=nullptr;throw;}
    p.recovering=nullptr;
    if (pending.empty()) return;
    Set blocked;
    for (auto* f:p.engine.current()) {
        if (!f->closed && p.packet_guard(*f)) blocked.insert(f->socket);
    }
    for (const auto& token:pending) {
        auto* f=p.engine.find(token);
        if (f && !f->closed && !f->excluded(now) && !p.packet_guard(*f) && !blocked.count(f->socket))
            p.hooks.inline_metadata(*f,now);
    }
}
void Anti::rebind(double now) {
    auto& p=*impl_;
    if (!p.automatic || !p.on || !p.hooks.inline_metadata) return;
    auto view=p.engine.current();
    Set blocked;
    for (auto* f:view) if (p.packet_guard(*f)) {
        p.hooks.inline_metadata(*f,now);
        if (!f->closed) blocked.insert(f->socket);
    }
    for (auto* f:view) if (!f->closed && !f->recheck && !p.packet_guard(*f) && !blocked.count(f->socket))
        p.hooks.inline_metadata(*f,now);
    if (p.hooks.inline_support) p.hooks.inline_support(p.fast.inline_support(now));
}

void Anti::event(const Json& e) {impl_->kernel_event(e);}

void Anti::release_request(const Json& request,double now,double wall) {
    auto& p=*impl_;
    p.initialize(now,wall);
    auto id=str(request,"id"),request_id=str(request,"request_id");
    auto stamp=real(request,"timestamp");
    Str error;
    auto valid=[](const auto& token){return token.find_first_not_of("0123456789abcdef")==Str::npos;};
    if (!p.automatic || (id.size()!=24 && id.size()!=32) || !valid(id)) error="invalid_lease_id";
    else if (request_id.size()!=32 || !valid(request_id)) error="invalid_request_id";
    else if (!std::isfinite(stamp) || wall<stamp || wall-stamp>30) error="expired_release_request";
    else if (p.leases.count(id)) {
        if (!p.release(id,"manual_release")) error="release_failed";
    } else {
        // Cleanup debt has no scoring authority. It still needs the same
        // request ID, expiry and acknowledgement as a verified lease.
        auto platform=p.hooks.platform?p.hooks.platform():Json::object();
        const auto& pending=field(platform,"cleanup_pending");
        if (!pending.is_array() || std::none_of(pending.begin(),pending.end(),[&](const Json& entry){
                return str(entry,"id")==id && str(entry,"state")=="unverified_cleanup_pending";
            })) error="lease_no_longer_present";
        else if (!p.hooks.release || !p.hooks.release(id,"manual_release")) {
            p.clear("manual_release");
            error="release_failed";
        }
    }
    if (!error.empty()) {
        p.event("release_failed",{{"request_id",request_id.substr(0,64)},{"error",error}});
        return;
    }
    p.reset("manual_release",false);
    p.check_leases(p.engine.current());
    p.fast.checkpoint(now,wall,true);
    p.event("released",{{"id",id},{"request_id",request_id}});
}

void Anti::tick(double now,double wall) {impl_->tick(now,wall);}
const AntiFlow* Anti::find(const std::string& id) const {return impl_->engine.find(id);}
Json Anti::status() const {return impl_->status();}
double Anti::due() const {
    const auto& p=*impl_;
    if (!p.enabled) return Idle;
    if (!p.initialized || p.fast.urgent_review()) return 0;
    return std::min({p.regular,p.next_eval,p.next_flush,p.next_refresh,p.waves.due()});
}

} // namespace bdpi
