#include "executor.hpp"
#include "accounting.hpp"
#include "io.hpp"
#include <algorithm>
#include <cmath>
#include <limits>
#include <sstream>
#include <set>
#include <unordered_set>

namespace bdpi {
namespace {
constexpr size_t MAX_ACTIVE=128, MAX_DEVICE=32, MAX_WAVE=24;
const std::string table="inet "+std::string(table_id);
std::string base_rules(bool direct) {
    const auto label=json_text(table_owner);
    return "create table "+table+" { comment "+label+"; }\n"
        "add chain "+table+" forward { type filter hook forward priority "+(direct?"10":"-5")+"; policy accept; }\n"
        "add counter "+table+" dropped_upload { comment "+label+"; }\n"
        "add counter "+table+" dropped_download { comment "+label+"; }\n"
        "add set "+table+" pending_uploads { typeof ct id; flags timeout; gc-interval 1s; size 256; }\n"
        "add map "+table+" by_id { typeof ct id : verdict; flags timeout; gc-interval 1s; size 256; comment "+label+"; }\n"
        "add rule "+table+" forward ct id vmap @by_id comment "+label+"\n";
}
bool own_table() {return owns_table(nft_read({"list","tables"}),table_id,table_owner);}
Json bindings() {return nft_read({"list","map","inet",table_id,"by_id"});}
AntiFlow flow_from(const Json& r) {
    AntiFlow f;
    f.id=str(r,"id");f.interface=str(r,"interface");f.mac=str(r,"mac");
    f.ip=str(r,"ip");f.peer=str(r,"peer");f.birth=num(r,"birth");f.proto=num(r,"proto");
    f.sport=num(r,"sport");f.dport=num(r,"dport");
    return f;
}
std::string detach(uint32_t id,const std::string& chain) {
    return "delete element "+table+" by_id { "+std::to_string(id)+" }\ndelete chain "+table+" "+chain+"\n";
}
Json counts(Counter c) {return {{"packets",c.packets},{"bytes",c.bytes}};}
} // namespace

std::string lease_rules(const AntiFlow& f,const AntiCT& c,const GrowthLimits& gate,int wan,
                        const std::string& name) {
    auto dir=direction(f,c);
    if(!gate.reason.empty() || gate.seconds<2 || gate.seconds>600 || !c.id || c.excluded ||
       !(c.proto==6 || c.proto==17) || dir==Direction::Other ||
       !canonical_ip(c.ip) || !canonical_ip(c.peer) || !valid_interface(f.interface,15) ||
       !unicast_mac(f.mac) || name.size()>48 || !valid_interface(name,48) ||
       (gate.handoff && !gate.min_upload) || (!wan && (gate.handoff||gate.fixed||gate.identity)) ||
       (gate.live && !gate.handoff) || (!gate.bursts.empty() && (!wan || c.proto!=17 || gate.live)))
        throw std::invalid_argument("Unverified kernel rule");
    const std::string direction_name=dir==Direction::Original?"original":"reply";
    const char* reverse=dir==Direction::Original?"reply":"original";
    const auto version=c.ip.find(':')==std::string::npos?4:6;
    const char* family=version==4?"ip":"ip6";
    const auto owner=json_text(table_owner);
    std::ostringstream out;
    out<<"add chain "<<table<<" "<<name<<" { comment "<<owner<<"; }\n";
    if(gate.handoff) {
        out<<"add set "<<table<<" "<<name<<"_live { typeof ct id; flags dynamic,timeout; timeout "
           <<gate.seconds<<"s; size 1; }\n";
        if(!gate.live) out<<"add element "<<table<<" pending_uploads { "<<c.id<<" timeout "
                          <<std::min(gate.seconds,5)<<"s }\n";
    }
    // Download is never a target. Keep its zero counter for schema compatibility.
    for(auto suffix:{"_up","_down"})
        out<<"add counter "<<table<<" "<<name<<suffix<<" { comment "<<owner<<"; }\n";
    std::ostringstream match;
    match<<"add rule "<<table<<" "<<name<<" meta nfproto ipv"<<version
         <<" meta l4proto "<<(c.proto==6?"tcp":"udp")<<" ct direction "<<direction_name
         <<" meta iifname "<<json_text(f.interface);
    if(wan) match<<" meta oif "<<wan<<" meta ipsec missing rt ipsec missing";
    match<<" ct original "<<family<<" saddr "<<c.ip<<" ct original proto-src "<<c.sport
         <<" ct original "<<family<<" daddr "<<c.peer<<" ct original proto-dst "<<c.dport
         <<" meta length >= 256 meta mark 0 ct mark 0";
    std::string base=match.str(), verdict=" counter name "+name+"_up counter name dropped_upload drop comment "+
                                          json_text(name+":"+direction_name)+"\n";
    if(gate.handoff) {
        out<<base<<" ct id @"<<name<<"_live";
        if(!gate.bursts.empty()) out<<" ct "<<reverse<<" bytes <= "<<gate.bursts.back().second;
        out<<verdict;
    }
    auto line=[&](uint64_t lower,uint64_t upper,bool initial) {
        out<<base;
        if(initial && gate.handoff && !gate.live) out<<" ct id @pending_uploads";
        if(lower) out<<" ct "<<direction_name<<" bytes >= "<<lower<<" ct "<<reverse<<" bytes <= "<<upper;
        if(gate.handoff) out<<" add @"<<name<<"_live { ct id timeout "<<gate.seconds<<"s }";
        out<<verdict;
    };
    line(gate.min_upload,gate.max_download,true);
    for(auto& pair:gate.bursts) line(pair.first,pair.second,false);
    out<<"add element "<<table<<" by_id { "<<c.id<<" timeout "<<gate.seconds<<"s : jump "<<name<<" }\n";
    return out.str();
}

bool mapped(const Json& document,const std::string& chain,uint32_t id,bool require_live) {
    for(auto& obj:document.at("nftables")) {
        if(!obj.contains("map")) continue;
        const auto& map=obj.at("map");
        if(str(map,"family")!="inet" || str(map,"table")!=table_id || str(map,"name")!="by_id") continue;
        if(str(map,"comment")!=table_owner || str(map,"map")!="verdict" ||
           map.at("type")!=Json{{"typeof",{{"ct",{{"key","id"}}}}}} ||
           std::find(map.at("flags").begin(),map.at("flags").end(),"timeout")==map.at("flags").end())
            throw std::runtime_error("Incompatible kernel lease map");
        if(!map.contains("elem")) return false;
        for(const auto& pair:map.at("elem")) {
            if(!pair.is_array() || pair.size()!=2 || !pair[0].contains("elem") || !pair[1].contains("jump")) continue;
            const auto& obj=pair[0].at("elem");
            if(num(obj,"val")!=id || str(pair[1].at("jump"),"target")!=chain) continue;
            return !require_live || (obj.contains("expires") && obj.at("expires").is_number() &&
                obj.at("expires").get<double>()>0);
        }
        return false;
    }
    throw std::runtime_error("Missing kernel lease map");
}

Executor::Executor(const Json& cfg,std::function<bool()> current,std::function<bool()> postcheck)
    : current_(std::move(current)),postcheck_(std::move(postcheck)),seconds_(num(cfg,"ban_seconds",120)),
      enabled_(flag(cfg,"enabled") && str(cfg,"mode")=="auto") {}
Executor::~Executor() {clear("worker_stopping");}

void Executor::emit(const Lease& item,const std::string& kind,Json extra) {
    Json e={{"kind",kind},{"timestamp",wall_time()},{"lease",item.name},{"chain",item.name},{"ct_id",item.id}};
    for(auto k:{"id","mac","ip","peer","sport","dport","proto","group"}) if(item.record.contains(k)) e[k]=item.record.at(k);
    if(extra.is_object()) e.update(extra);
    events_.push_back(std::move(e));
}
void Executor::retire(Lease&& lease,const std::string& reason,bool detached) {
    lease.detached=detached;lease.reason=reason;
    // A timed-out verdict is no longer active, but nf_tables can keep its
    // reference until the next one-second GC pass. Never delay a veto.
    lease.reap_after=monotonic()+(detached?0:1.25);
    emit(lease,"lease_retired",{{"reason",reason},{"detached",detached}});
    retired_.push_back(std::move(lease));
}

bool Executor::clear(const std::string& reason) {
    try {
        if(owned_ && (!leases_.empty() || !retired_.empty())) sample(monotonic());
        if(own_table()) nft_write("delete table "+table+"\n");
        owned_=false;clean_=true;baseline_={}; verifier_.reset();
        for(auto& [key,l]:leases_) retire(std::move(l),reason,true);
        leases_.clear();
        for(auto& l:retired_) {
            auto up=counts(l.last);up["sampled_at"]=l.observed;
            emit(l,"lease_closed",{{"reason",l.reason},{"counts",{{"upload",up},{"download",counts({})}}},
                                   {"complete",l.observed>0 && counter_error_.empty()}});
        }
        retired_.clear();
        error_.clear();counter_error_.clear();
        return true;
    } catch(const std::exception& e) {
        clean_=false; error_=e.what();return false;
    }
}
void Executor::inspect(double now,bool force) {
    if(!force && now-inspected_<5) return;
    inspected_=now;
    try {
        auto doc=nft_read({"-t","list","ruleset"});
        auto path=inspect_path(doc,read_file("/proc/modules",262144));
        bool present=owns_table(doc,table_id,table_owner);
        if(owned_ && (!present || !path.supported || !(path==path_))) {
            if(!clear("wan_scope_changed")) path.supported=false;
        }
        if(!owned_ && present && clean_ && path.supported && path==path_)
            throw std::runtime_error("Unexpected active kernel table");
        path_=std::move(path);
    } catch(const std::exception& e) {
        if(owned_) clear("platform_unsupported");
        path_={{},false,e.what()};
    }
}
void Executor::prepare(double now) {
    inspect(now);
    if(!enabled_ || !clean_ || !path_.supported) throw std::runtime_error("Forwarding not ready");
    if(owned_) return;
    auto script=base_rules(path_.direct());
    // A dry run that registers and rolls back a forward hook can retire
    // packets already in NFQUEUE. Create the empty table atomically, with
    // exclusive ownership and readback, before installing any lease.
    nft_write(script);
    owned_=own_table();
    if(!owned_) throw std::runtime_error("Kernel table verification failed");
}
void Executor::sample(double now) {
    sampled_=now;
    if(!owned_) return;
    double begin=wall_time();
    try {
        auto data=nft_read({"list","counters","inet",table_id});
        std::unordered_map<std::string,Counter> counters;
        for(auto& row:data.at("nftables")) {
            if(!row.contains("counter")) continue;
            auto& c=row.at("counter");
            if(str(c,"family")!="inet" || str(c,"table")!=table_id || str(c,"comment")!=table_owner) continue;
            int64_t packets=num(c,"packets",-1),bytes=num(c,"bytes",-1);
            if(packets<0 || bytes<0) throw std::runtime_error("Invalid kernel counter");
            counters.emplace(str(c,"name"),Counter{uint64_t(packets),uint64_t(bytes)});
        }
        counter_error_.clear();
        auto received=counters.at("dropped_upload");
        if(received.packets>=baseline_.packets && received.bytes>=baseline_.bytes) {
            total_.packets+=received.packets-baseline_.packets;
            total_.bytes+=received.bytes-baseline_.bytes;
        }
        baseline_=received;
        if(counters.at("dropped_download").packets)
            throw std::runtime_error("Unexpected downstream counter");
        auto update=[&](Lease& lease) {
            auto it=counters.find(lease.name+"_up");
            if(it==counters.end() || !counters.count(lease.name+"_down")) {
                counter_error_="Connection drop counter unavailable";
                return;
            }
            lease.last=it->second;
            lease.observed=wall_time();
            if(!lease.hit && lease.last.packets) {
                auto extra=counts(lease.last);
                extra["direction"]="upload";
                extra["not_before"]=lease.lower<=lease.observed?Json(lease.lower):Json(nullptr);
                emit(lease,"first_drop",std::move(extra));
                lease.hit=true;
            } else if(!lease.hit) lease.lower=begin;
        };
        for(auto& [key,lease]:leases_) update(lease);
        for(auto& lease:retired_) update(lease);
    } catch(const std::exception& e) {counter_error_=e.what();}
}
void Executor::finish(double now) {
    if(retired_.empty() || !owned_ || now-cleaned_<3) return;
    size_t n=0;
    while(n<14 && n<retired_.size() && retired_[n].reap_after<=now) ++n;
    if(!n) return;
    cleaned_=now;
    if(now-sampled_>.01) sample(now);
    std::string script;
    for(size_t k=0;k<n;++k) {
        auto& lease=retired_[k];
        if(!lease.detached) script+="delete chain "+table+" "+lease.name+"\n";
        if(flag(lease.record,"handoff_gate")) script+="delete set "+table+" "+lease.name+"_live\n";
        for(auto suffix:{"_up","_down"}) script+="delete counter "+table+" "+lease.name+suffix+"\n";
    }
    try {
        nft_write(script);
        for(size_t k=0;k<n;++k) {
            auto& lease=retired_.front();
            auto up=counts(lease.last);up["sampled_at"]=lease.observed;
            emit(lease,"lease_closed",{{"reason",lease.reason},{"counts",{{"upload",up},{"download",counts({})}}},
                                      {"complete",lease.observed>0 && counter_error_.empty()}});
            retired_.pop_front();
        }
        error_.clear();
    } catch(const std::exception& e) {
        if(std::string(e.what()).find("Resource busy")!=std::string::npos &&
           now-retired_.front().reap_after<6) return;
        error_=e.what();
        if(error_.find("No such file")!=std::string::npos || retired_.size()>=128)
            clear("cleanup_required");
    }
}
void Executor::tick(double now) {
    if(!clean_ && now-attempted_>=10) {attempted_=now;clear("startup_cleanup");}
    inspect(now);
    bool early=false;
    for(auto it=leases_.begin();it!=leases_.end();) {
        auto& lease=it->second;
        if(lease.expires<=now) {
            retire(std::move(lease),"ttl_expired");
            it=leases_.erase(it);
        } else {
            early|=!lease.hit && wall_time()-lease.record.at("submitted_at").get<double>()<5;
            ++it;
        }
    }
    if(owned_ && (!leases_.empty() || !retired_.empty()) && now-sampled_>=(early?.75:3.0))
        sample(now);
    finish(now);
}
bool Executor::pending(const std::string& id) const {
    auto it=leases_.find(id);
    return it!=leases_.end() && str(it->second.record,"state")=="unverified_cleanup_pending";
}
Json Executor::platform() const {
    Json debt=Json::array();
    if(!clean_) for(auto& [token,l]:leases_) if(pending(token))
        debt.push_back(l.record);
    return {{"supported",ready()},{"cleanup_pending",std::move(debt)},{"scope",path_.direct()?"direct_wan":"forward"},
            {"age_seconds",std::max(0.,monotonic()-inspected_)},{"reason",!clean_?error_:path_.error},
            {"read_only",true},{"connection_checks_complete",false},{"error",error_},
            {"drop_counters",{{"upload",counts(total_)},{"download",counts({})},{"scope","worker_session"},
                              {"error",counter_error_}}}};
}
bool Executor::release(const std::string& token,const std::string& reason) {
    auto it=leases_.find(token);
    if(it==leases_.end()) return true;
    auto& lease=it->second;
    try {
        bool bound=owned_ && mapped(bindings(),lease.name,lease.id,false);
        if(bound) {
            try {nft_write(detach(lease.id,lease.name));}
            catch(const std::exception& e) {
                if(std::string(e.what()).find("No such file")==std::string::npos ||
                    mapped(bindings(),lease.name,lease.id,false)) throw;
                bound=false;
            }
        }
        retire(std::move(lease),reason,bound);
        leases_.erase(it);
        verifier_.forget(token);error_.clear();
        return true;
    } catch(const std::exception& e) {error_=e.what();return false;}
}

std::vector<Json> Executor::install(const std::vector<Json>& rows,double now) {
    if(rows.empty() || rows.size()>8) return {};
    std::vector<Lease> staged;
    std::string script,reason="platform_unsupported";
    size_t index=0;
    uint64_t checked=0;
    bool submitted=false;
    auto reject=[&](const std::string& why) {
        std::vector<Json> result;
        for(size_t n=0;n<rows.size();++n) {
            Json r={{"ok",false},{"reason",n==index||submitted?why:"batch_member_unverified"}};
            if(n==index && checked) r["checked_upload"]=checked;
            if(submitted && n<staged.size()) r["chain"]=staged[n].name;
            result.push_back(std::move(r));
        }
        return result;
    };
    try {
        if(!current_()) return reject("pending_observations");
        if(leases_.size()+rows.size()>MAX_ACTIVE || leases_.size()+rows.size()+retired_.size()>256)
            return reject("kernel_lease_limit");
        prepare(now);
        std::unordered_set<uint32_t> ids;
        std::unordered_set<std::string> tokens;
        std::map<std::string,size_t> active,conditional,waves;
        for(auto& [id,l]:leases_) {
            auto mac=str(l.record,"mac");
            ++active[mac];
            if(l.conditional) ++conditional[mac];
            if(l.record.contains("wave")) ++waves[mac];
            ids.insert(l.id);tokens.insert(id);
        }
        double submit_by=std::numeric_limits<double>::infinity();
        for(index=0;index<rows.size();++index) {
            const auto& row=rows[index];checked=0;
            auto f=flow_from(row);
            if(!tokens.insert(f.id).second || f.id.empty() || !valid_interface(f.interface,15) ||
               !unicast_mac(f.mac) || f.birth<=0 || !row.contains("guards") ||
               !row.at("guards").empty() || str(row,"decision")!="block") return reject("invalid_candidate");
            bool wave=str(row,"detection_path")=="wave_upload";
            if(++active[f.mac]>MAX_DEVICE || (wave&&++waves[f.mac]>MAX_WAVE)) return reject("device_lease_limit");
            reason="neighbour_unverified";
            if(neighbour_mac(f.interface,f.ip)!=f.mac) return reject(reason);
            AntiCT ct;
            if(!ct_lookup(f,ct,.08)) return reject(errno==ENOENT?"connection_ended":"conntrack_unverified");
            auto dir=direction(f,ct);
            if(dir==Direction::Other || ct.excluded) return reject("connection_replaced");
            if(!ids.insert(ct.id).second) return reject("duplicate_identity");
            checked=dir==Direction::Original?ct.upload:ct.download;
            reason="direct_wan_unverified";
            const int wan=direct_route(f,path_);
            auto gate=verifier_.check(row,ct,monotonic(),seconds_,wan,conditional[f.mac]<MAX_DEVICE/2);
            if(!gate.reason.empty()) return reject(gate.reason);
            if(gate.submit_by>0) submit_by=std::min(submit_by,gate.submit_by);
            Lease l;
            l.id=ct.id;
            l.name="lease_"+session_+"_"+std::to_string(++serial_);
            l.conditional=gate.identity||gate.handoff||gate.fixed;
            if(l.conditional) ++conditional[f.mac];
            l.seconds=gate.seconds;
            Json& rec=l.record;
            rec={{"ok",true},{"chain",l.name},{"ct_id",ct.id},{"state","installed"},
                 {"lan_direction",dir==Direction::Original?"original":"reply"},
                 {"checked_upload",checked},{"checked_download",dir==Direction::Original?ct.download:ct.upload},
                 {"upload_only",true}};
            for(auto k:{"id","interface","mac","ip","peer","proto","sport","dport","group","protocol","score"})
                if(row.contains(k)) rec[k]=row.at(k);
            if(wave) rec["wave"]=str(row,"cohort");
            rec.update(gate.fields());
            if(gate.expiry_cap>0) rec["_expiry_cap"]=gate.expiry_cap;
            reason="invalid_candidate";
            script+=lease_rules(f,ct,gate,wan,l.name);
            if(script.size()>16384) return reject("batch_size");
            staged.emplace_back(std::move(l));
        }
        index=rows.size()-1;
        if(!current_()) return reject("pending_observations");
        auto submitted_wall=wall_time();
        if(monotonic()>submit_by) return reject("candidate_stale");
        for(auto& l:staged) {
            l.lower=submitted_wall;
            l.record["submitted_at"]=submitted_wall;
        }
        reason="kernel_write_failed";
        submitted=true;
        nft_write(script);
        const auto applied=monotonic();
        reason="kernel_verification_failed";
        auto map=bindings();
        for(auto& l:staged) {
            if(!mapped(map,l.name,l.id,true)) throw std::runtime_error("Exact kernel readback failed");
            l.expires=applied+l.seconds;
            if(l.record.contains("_expiry_cap")) {
                if(l.expires>l.record.at("_expiry_cap").get<double>()) {
                    reason="candidate_stale";throw std::runtime_error(reason);
                }
                l.record.erase("_expiry_cap");
            }
            l.record["expires"]=l.expires;
        }
        if(!(postcheck_ ? postcheck_() : current_())) {
            reason="pending_observations";
            throw std::runtime_error("Evidence changed during installation");
        }
        std::vector<Json> result;
        for(auto& l:staged) {
            auto token=str(l.record,"id");
            verifier_.forget(token);
            result.push_back(l.record);
            leases_.emplace(token,std::move(l));
        }
        error_.clear();
        return result;
    } catch(const std::exception& e) {
        error_=reason=="pending_observations"?"":e.what();
        if(submitted) {
            // A failed or timed-out commit may have taken effect. Do not
            // adopt an uncertain binding or delete a different target.
            try {
                auto map=bindings();std::string rollback;
                for(auto& l:staged) if(mapped(map,l.name,l.id,false)) rollback+=detach(l.id,l.name);
                if(!rollback.empty()) nft_write(rollback);
                for(auto& l:staged) if(mapped(map,l.name,l.id,false)) {
                    // Keep the attempted chain in the decision log too.
                    Lease detached=l;
                    retire(std::move(detached),reason,true);
                }
            } catch(...) {
                if(!clear("rollback_pending")) {
                    // No successful readback means no proof. Keep the exact
                    // cleanup target until deletion or its maximum lifetime.
                    for(auto& l:staged) if(!l.name.empty()) {
                        l.expires=monotonic()+l.seconds;
                        l.record["expires"]=l.expires;
                        l.record["state"]="unverified_cleanup_pending";
                        l.record["ok"]=false;
                        leases_[str(l.record,"id")]=l;
                        emit(l,"rollback_pending");
                    }
                    return reject("rollback_pending");
                }
            }
        }
        return reject(reason);
    }
}
} // namespace bdpi
