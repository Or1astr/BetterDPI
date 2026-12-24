#include "wave.hpp"

namespace bdpi::pcdn {

namespace {
constexpr double MaxGap=.6;
constexpr size_t GroupLimit=32, MemberLimit=48, MaxProbes=16, ProbeRate=128;
constexpr double ActiveSeconds=1.2;
bool eligible(const Flow& f,const Json& settings) {
    return !f.closed && f.guards.empty() && (settings.at("allow_domains").empty() || !f.host.empty());
}
}

bool Waves::Cursor::observe(const Flow& f,const AntiCT& record,double now) {
    Traffic value;
    if (!orient(f,record,value) || (ct && (ct!=record.id || value.up<total.up || value.down<total.down))) return false;
    bool contiguous=ct && now>last && now-last<=MaxGap;
    Traffic previous=total;
    ct=record.id;total=value;last=now;latest=0;
    if (!contiguous) {samples.clear();return true;}
    Traffic delta{value.up-previous.up,value.down-previous.down};
    if (!delta.up && !delta.down) return true;
    changed=now;
    if (samples.empty() || now-samples.back().start>=2) {
        if (samples.size()==15) samples.erase(samples.begin());
        samples.push_back({now,{},{}});
    }
    auto& bin=samples.back();
    bin.bytes.add(delta);
    if (delta.serves(4*KiB,8)) {
        latest=delta.up;
        if (bin.ticks.size()==3) bin.ticks.erase(bin.ticks.begin()+1);
        bin.ticks.push_back(now);
    }
    return true;
}
Receiver Waves::Cursor::window(const Flow& f,double now) {
    Receiver r;
    auto begin=std::find_if(samples.begin(),samples.end(),[&](auto& sample){return now-sample.start<30;});
    samples.erase(samples.begin(),begin);
    for (const auto& sample:samples) {
        r.bytes.add(sample.bytes);r.ticks.insert(sample.ticks.begin(),sample.ticks.end());
    }
    if (!r.ticks.empty()) r.ports.emplace(f.sport,f.dport);
    return r;
}
void Waves::Group::cancel() {
    confirmed={};confirmed_bytes={};confirmed_until=Never;anchor.clear();
}
bool Waves::Group::expired(double now) const {
    return now>=confirmed_until && now-std::max(last_open,active)>=12;
}
void Waves::reset() {groups.clear();next=Idle;last=Never;}
void Waves::opened(const Flow& f,const Engine& engine,double now) {
    if (!hooks.lookup || f.excluded(now) || !eligible(f,cfg)) return;
    if (!groups.count(f.cohort) && groups.size()>=GroupLimit) {
        auto it=std::min_element(groups.begin(),groups.end(),[](auto& a,auto& b) {
            return std::max(a.second.last_visit,a.second.last_open)<std::max(b.second.last_visit,b.second.last_open);
        });
        groups.erase(it);++counters["group_evictions"];
    }
    auto& group=groups[f.cohort];
    if (group.expired(now)) group=Group{};
    if (group.members.count(f.id)) return;
    if (group.members.size()>=MemberLimit) {
        for (auto it=group.members.begin();it!=group.members.end();) {
            if (now-std::max(it->second.created,it->second.changed)>=30) it=group.members.erase(it);else ++it;
        }
        if (group.members.size()>=MemberLimit) {group=Group{};++counters["cohort_resets"];}
    }
    group.ip=f.ip;group.scope=f.scope;
    group.members[f.id].created=group.last_open=now;
    auto net=network(f.receiver);
    bool concurrent=bool(group.proof)||bool(group.confirmed);
    for (const auto& m:group.members) {
        if (concurrent) break;
        auto* prior=engine.find(m.first);
        if (prior && now-m.second.created<=12 && net!=network(prior->receiver)) concurrent=true;
    }
    if (concurrent) {
        group.due=std::min(group.due,now);
        next=std::max(last+.01,std::min(next,now));
    }
}

void Waves::changed(const Flow& f,const Engine& engine,Change change) {
    if (change==Change::close && !protected_flow(f)) {suppress(f.cohort,f.id);return;}
    if (change==Change::open && !protected_flow(f)) return;
    for (auto it=groups.begin();it!=groups.end();) {
        auto& g=it->second;
        bool veto=g.members.count(f.id) && (change==Change::erase || change==Change::replace || f.cohort!=it->first ||
            protected_flow(f) || (!cfg.at("allow_domains").empty() && f.host.empty()));
        if (protected_flow(f) && g.ip==f.ip) {
            for (const auto& v:g.members) {
                auto* owner=engine.find(v.first);
                if (owner && (f.socket==owner->socket || (owner->scope==f.scope && f.receiver==owner->receiver))) {
                    veto=true;break;
                }
            }
            for (const auto& w:g.confirmed.witnesses) if (g.scope==f.scope && w.address==f.receiver) veto=true;
        }
        if (veto) it=groups.erase(it);else ++it;
    }
}

void Waves::evaluate(const Engine& engine,Group& group,double now,Rows& output) {
    Map<Receiver> receivers;
    Map<Receiver> own;
    Traffic total;
    for (auto& m:group.members) {
        const auto* f=engine.find(m.first);
        if (!f) continue;
        auto value=m.second.window(*f,now);
        if (!value.bytes.up && !value.bytes.down) continue;
        auto& peer=receivers[f->receiver];
        peer.bytes.add(value.bytes);total.add(value.bytes);
        peer.ticks.insert(value.ticks.begin(),value.ticks.end());
        peer.ports.insert(value.ports.begin(),value.ports.end());
        if (m.second.last==now && !m.second.retired && m.second.latest>=4*KiB) own.emplace(m.first,std::move(value));
    }
    bool cancel=now>=group.confirmed_until || (total.down>=8*KiB && total.up/8<total.down);
    for (const auto& w:group.confirmed.witnesses) {
        auto it=receivers.find(w.address);
        if (it!=receivers.end() && it->second.bytes.down>=8*KiB && it->second.bytes.up/8<it->second.bytes.down)
            cancel=true;
    }
    if (cancel) group.cancel();
    auto p=distribution(receivers);
    if (!p || !total.serves(0,8) || p.last-p.first<.1-1e-6 || now-p.last>12 ||
        std::count_if(p.witnesses.begin(),p.witnesses.end(),[&](auto& w){return now-w.stamp<=15;})<2) p={};
    group.bytes=total;group.proof=std::move(p);
    bool continuation=!group.proof;
    auto& proof=continuation?group.confirmed:group.proof;
    if (!proof) return;
    auto bytes=continuation?group.confirmed_bytes:total;
    for (auto& item:own) {
        const auto& f=*engine.find(item.first);
        auto& cursor=group.members.at(f.id);
        auto& r=item.second;
        if (!r.bytes.serves(8*KiB,8) || !cursor.total.serves(0,8) || r.ticks.empty()) continue;
        if (continuation && f.sport!=group.port && (r.bytes.up<16*KiB || r.ticks.size()<2)) continue;
        auto net=network(f.receiver);
        std::vector<Str> support;
        for (const auto& w:proof.witnesses) if (w.net!=net) support.push_back(w.address);
        if (support.size()<3) continue;
        auto row=proposal(f,cfg,cursor.ct,now,cursor.total,"wave_upload");
        row.update(Json{{"threshold_basis",continuation?"wave_continuation":"wave_growth"},
            {"upload",r.bytes.up},{"download",r.bytes.down},{"latest_upload_bytes",cursor.latest},
            {"required_upload_bytes",8*KiB},{"upload_observations",r.ticks.size()},
            {"handoff_until",continuation?group.confirmed_until:proof.last+12},
            {"metrics",{{"networks",proof.witnesses.size()},{"peers",proof.witnesses.size()},
                        {"serving_peers",proof.witnesses.size()},{"supporting_peers",support.size()},
                        {"distributed_upload",proof.distributed},{"active_observations",proof.observations},
                        {"upload",bytes.up},{"download",bytes.down}}},{"_support",support},{"_opened",cursor.created}});
        if (continuation) row["anchor_lease"]=group.anchor;
        output.push_back(std::move(row));
    }
}

Rows Waves::sample(const View& current,const Engine& engine,double now) {
    if (now<last) {reset();return {};}
    if (!hooks.lookup || now<next) return {};
    last=now;next=Idle;
    Set blocked;
    Map<int> tuples;
    for (auto* f:current) {
        if (protected_flow(*f)) blocked.insert(f->socket);
        ++tuples[tuple(*f)];
    }
    while (!cost.empty() && now-cost.front().first>=1) cost.pop_front();
    double budget=.05;
    for (auto& x:cost) budget-=x.second;
    size_t spent=0;
    Rows rows;
    std::vector<Str> order;
    for (auto it=groups.begin();it!=groups.end();) {
        if (it->second.expired(now)) it=groups.erase(it);
        else {
            auto& g=it->second;
            if (now-std::max(g.active,g.last_open)>ActiveSeconds) g.due=Idle;
            if (g.due<=now) order.push_back(it->first);else next=std::min(next,g.due);
            ++it;
        }
    }
    std::sort(order.begin(),order.end(),[&](const auto& a,const auto& b){return groups.at(a).last_visit<groups.at(b).last_visit;});
    for (const auto& cohort:order) {
        auto& g=groups.at(cohort);
        std::vector<const Flow*> fresh;
        bool complete=true;
        for (auto& m:g.members) {
            auto* f=engine.find(m.first);
            if (!f || f->cohort!=cohort || blocked.count(f->socket) || tuples[tuple(*f)]!=1 ||
                protected_flow(*f) || (!cfg.at("allow_domains").empty() && f->host.empty())) {
                complete=false;break;
            }
            if (f->closed || f->excluded(now)) m.second.retired=true;
            if (!m.second.retired && now-std::max(m.second.changed,m.second.created)<=ActiveSeconds) fresh.push_back(f);
        }
        if (!complete) {groups.erase(cohort);continue;}
        std::sort(fresh.begin(),fresh.end(),[&](const auto* a,const auto* b) {
            return g.members.at(a->id).last<g.members.at(b->id).last;
        });
        bool opening=false,young=false;
        Bytes rate=0;
        for (const auto* f:fresh) {
            if (spent>=MaxProbes || cost.size()>=ProbeRate || budget<.001) {++counters["probe_limit"];break;}
            auto& cursor=g.members.at(f->id);
            double begin=monotonic();
            AntiCT ct;
            bool ok=hooks.lookup(*f,ct,std::min(.004,budget/2));
            double elapsed=std::max(0.,monotonic()-begin);
            ++spent;budget-=elapsed;cost.emplace_back(now,elapsed);
            g.last_visit=now;
            if (!ok || !cursor.observe(*f,ct,now)) {
                complete=false;++counters["probe_failed"];break;
            }
            if (cursor.latest) g.active=now;
            opening|=cursor.created==now;young|=now-cursor.created<=.1;
            rate+=std::min<Bytes>(cursor.latest,MiB);
        }
        std::unordered_set<uint32_t> ids;
        for (auto& member:g.members) {
            auto& cur=member.second;
            if (cur.ct && !cur.retired && !ids.insert(cur.ct).second) {
                complete=false;++counters["ambiguous_ids"];break;
            }
        }
        // Never retain a partial cohort that lost negative direction evidence.
        if (!complete) {groups.erase(cohort);continue;}
        evaluate(engine,g,now,rows);
        double interval=.05;
        if ((g.proof || g.confirmed) && opening) interval=.01;
        else if (g.proof || g.confirmed || rate>=MiB/4) interval=.025;
        if (!rate && !young) interval=.2;
        if ((cost.size()>=ProbeRate || budget<.001) && !cost.empty())
            interval=std::max(interval,cost.front().first+1-now);
        g.due=fresh.empty()?Idle:now+interval;
        next=std::min(next,g.due);
    }
    counters["probes"]+=spent;
    return rows;
}

void Waves::suppress(const Str& cohort,const Str& id) {
    auto g=groups.find(cohort);
    if (g!=groups.end()) {
        auto m=g->second.members.find(id);
        if (m!=g->second.members.end()) m->second.retired=true;
    }
}
void Waves::confirm(const Lease& lease,double now) {
    if (!lease.wave || lease.derived || lease.invalid || now>=lease.expires) return;
    auto g=groups.find(lease.cohort);
    if (g==groups.end() || !g->second.proof || g->second.confirmed_until>now) return;
    auto& group=g->second;
    auto c=group.members.find(lease.id);
    if (c==group.members.end() || c->second.ct!=lease.ct || now<c->second.last || now-c->second.last>12) return;
    for (const auto& addr:lease.dependencies) {
        if (std::none_of(group.proof.witnesses.begin(),group.proof.witnesses.end(),
            [&](const auto& w){return w.address==addr;})) return;
    }
    group.confirmed=group.proof;group.confirmed_bytes=group.bytes;
    group.confirmed_until=c->second.last+60;group.anchor=lease.chain;
    group.port=num(lease.kernel,"sport");
    ++counters["confirmed"];
}
Json Waves::status() const {
    Json v=counters;
    v["groups"]=groups.size();
    return v;
}

} // namespace bdpi::pcdn
