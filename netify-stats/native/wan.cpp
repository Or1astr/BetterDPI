#include "wan.hpp"
#include "proxy.hpp"
#include "accounting.hpp"
#include "classify.hpp"

#include <array>
#include <charconv>
#include <cstring>

namespace bdpi::meter {

I counter(const Json& flow,const char* field,bool loose,I missing) {
    auto it=flow.find(field);
    if (it==flow.end() || (it->is_null() && (loose || missing<0))) return missing;
    if (loose && it->is_string()) {
        const auto& value=it->get_ref<const std::string&>();
        if (value.empty()) return 0;
        if (value.size()<=19 && value[0]>='0' && value[0]<='9') {
            I n=0;
            auto r=std::from_chars(value.data(),value.data()+value.size(),n);
            if (r.ec==std::errc{} && r.ptr==value.data()+value.size()) return n;
        }
    }
    if (it->is_number_integer()) {
        I n=it->get<I>();
        if (n>=0) return n;
    }
    throw std::invalid_argument("Invalid byte counter or timestamp");
}

Check check(const Delta& d,const std::optional<Cursor>& old) {
    if (d.seen && d.birth && d.seen<d.birth) return {"counter_regressions"};
    if (d.total>=0 && d.total<d.size()) throw std::invalid_argument("Delta exceeds cumulative bytes");
    if (!old) return {};
    if (d.birth && old->birth && d.birth!=old->birth)
        return d.birth<old->birth ? Check{"counter_regressions"} : Check{};
    if (d.seen && old->seen && d.seen<old->seen) return {"counter_regressions"};
    if (d.total<0) return {};
    if (d.total==old->total) return {"duplicates"};
    if (d.total<old->total) return {"counter_regressions"};
    I gap=d.total-old->total-d.size();
    if (gap<0) return {"overlapping_events"};
    return {"",gap};
}

I when(const Delta& d,const std::optional<Cursor>& old,Counters& stats) {
    if (!d.seen || minute(d.seen/1000)>=minute(d.arrival)) return d.arrival;
    auto n=d.size();
    I start=old && d.birth && old->birth==d.birth && d.total>=0 && d.total-old->total==n ?
        old->seen : (d.birth && d.total==n ? d.birth : 0);
    bool certain=start>0 && start<=d.seen && start/60000==d.seen/60000 && d.arrival-d.seen/1000<=max_age;
    std::string key=certain ? "time_corrected" : "time_uncertain";
    ++stats[key];
    auto& bytes=stats[key+"_bytes"];
    bytes+=std::min(max_i-bytes,n);
    return certain ? d.seen/1000 : d.arrival;
}

namespace {
struct Metadata {
    Tuple tuple;
    std::string protocol, type;
    I birth=0;
};
struct Attribution {
    std::string category, evidence, device, peer, protocol;
};
struct Guard {
    I latest=0;
    std::array<uint8_t,131072> bits{};
};
std::array<unsigned,3> positions(const Key& key,const std::string& generation) {
    auto raw=blake2b(key.first+'\0'+key.second+'\0'+generation,12);
    std::array<unsigned,3> out{};
    for (size_t i=0; i<3; ++i) {
        std::memcpy(&out[i],raw.data()+4*i,4);
        out[i]&=(1u<<20)-1;
    }
    return out;
}
} // namespace

struct Wan::Impl {
    Sql& sql;
    Proxy& proxy;
    Recent<Key,Metadata> known;
    Recent<Key,I> missing;
    Recent<Key,bool> closed;
    std::map<I,Guard> guards;
    I guard_hour=0, cursor_count=0;
    Counters counts;
    std::optional<Counters> before;

    Impl(Sql& s,Proxy& p) : sql(s),proxy(p) {
        for (auto name : {"events","recovered_metadata","duplicates","counter_regressions","overlapping_events",
                          "missing_delta_bytes","no_cumulative_events","metadata_evictions","cursor_evictions",
                          "capacity_omitted_events","stale_events","clock_events","delayed_events",
                          "max_report_delay_seconds","last_event"}) counts[name]=0;
    }

    Attribution category(const Metadata* m,double now) {
        if (!m) return {"unattributed","missing_metadata","","",""};
        auto peer=numeric_address(m->tuple.dst);
        const auto& proto=m->protocol;
        if (m->type!="remote") return {"unattributed","direction_unconfirmed","",peer,proto};
        Owner owner=proxy.egress(m->tuple,now);
        if (protocol_category(proto)=="vpn" || m->tuple.proto==50 || m->tuple.proto==51)
            return {"tunnel","observed_vpn_protocol",owner.mac,peer,proto};
        if (!owner.process.empty()) {
            static const std::set<std::string> proxies={"clash","mihomo","sing-box","xray","v2ray","trojan","ss-local","ss-redir"};
            static const std::set<std::string> tunnels={"tailscaled","openvpn","charon","strongswan"};
            auto name=proxies.count(owner.process)?"proxy":tunnels.count(owner.process)?"tunnel":"router";
            return {name,"socket:"+owner.process,"",peer,proto};
        }
        if (!owner.mac.empty()) return {"forwarded","conntrack_lan_tuple",owner.mac,peer,proto};
        if (proxy.router_origin(m->tuple,now)) return {"router","conntrack_local_tuple","",peer,proto};
        return {"unattributed","ownership_unconfirmed","",peer,proto};
    }

    void roll(I wall) {
        guard_hour=std::max(guard_hour,wall/3600);
        while (!guards.empty() && guards.begin()->first<guard_hour-3) guards.erase(guards.begin());
    }

    bool omitted(const Key& key,I birth) {
        if (guards.empty()) return false;
        bool possible=false;
        for (auto& pair : guards) if (!birth || birth<=pair.second.latest) possible=true;
        if (!possible) { ++counts["capacity_fresh_identities"]; return false; }
        for (auto generation : (birth?std::vector<std::string>{std::to_string(birth),"0"}:
                                      std::vector<std::string>{"any"})) {
            auto pos=positions(key,generation);
            for (const auto& item : guards) {
                const auto& guard=item.second;
                if (birth && birth>guard.latest) continue;
                if (std::all_of(pos.begin(),pos.end(),[&](auto i) { return guard.bits[i/8]&(1u<<(i%8)); }))
                    return true;
            }
        }
        return false;
    }
    void remember(const Key& key,I birth,I seen) {
        auto& guard=guards[guard_hour];
        guard.latest=std::max(guard.latest,seen);
        for (const auto& gen : {std::string("any"),std::to_string(birth)})
            for (auto pos : positions(key,gen)) guard.bits[pos/8]|=1u<<(pos%8);
    }
};

Wan::Wan(Sql& s,Proxy& proxy) : impl_(std::make_unique<Impl>(s,proxy)) {}
Wan::~Wan() = default;
void Wan::reconnect() {
    // Deduplication cursors stay in SQLite. Ownership and labels need
    // fresh metadata even if a digest reappears on the same interface.
    impl_->known.clear();
    impl_->closed.clear();
    impl_->missing.clear();
}

void Wan::metadata(const Key& key,const Json& f) {
    auto& v=*impl_;
    auto* old=v.known.get(key);
    I birth=num(f,"first_seen_at");
    if (old && birth && old->birth && birth<old->birth) return;
    Metadata data;
    if (old && old->birth==birth) data=*old;
    auto copy=[&](const char* field,std::string& dest) {
        auto item=f.find(field);
        if (item!=f.end() && item->is_string() && item->get_ref<const std::string&>().size()<=128)
            dest=item->get<std::string>();
    };
    copy("local_ip",data.tuple.src); copy("other_ip",data.tuple.dst); copy("other_type",data.type);
    data.tuple.proto=int(num(f,"ip_protocol",data.tuple.proto));
    data.tuple.sport=int(num(f,"local_port",data.tuple.sport));
    data.tuple.dport=int(num(f,"other_port",data.tuple.dport));
    data.birth=birth;
    auto protocol=str(f,"detected_protocol_name");
    if (protocol.size()<=128 && protocol_rank(protocol)>=protocol_rank(data.protocol))
        data.protocol=std::move(protocol);
    v.proxy.request_wan(data.tuple.proto==6 && data.type=="remote");
    v.known.put(key,std::move(data));
    v.missing.erase(key);
    v.closed.erase(key);
    if (v.known.size()>1024 && !v.closed.empty()) {
        v.known.erase(v.closed.oldest());
        v.closed.erase(v.closed.oldest());
        ++v.counts["closed_evictions"];
    }
    if (v.known.size()>1024) {
        v.known.erase(v.known.oldest());
        ++v.counts["metadata_evictions"];
    }
}

void Wan::consume(const Key& key,Delta d,double now) {
    auto& v=*impl_;
    if (!v.before) v.before=v.counts;
    auto& stats=v.counts;
    v.proxy.request_wan(false);
    auto* m=v.known.get(key,!d.empty());
    auto reject=[&](const std::string& why) { skip(stats,why,d.up,d.down); };
    if (m && m->birth && ((d.birth && d.birth!=m->birth) || (d.seen>0 && d.seen<m->birth)))
        return reject("counter_regressions");
    if (d.purge && m) v.closed.put(key,true);
    if (d.empty()) return;
    d.birth=m?m->birth:0;
    if (d.seen<0 || d.seen>(d.arrival+5)*1000) return reject("clock_events");
    if (d.seen<(d.arrival-max_age)*1000) return reject("stale_events");
    if (d.total<0) return reject("no_cumulative_events");
    std::optional<Cursor> old;
    auto& sql=v.sql;
    {
        auto q=sql.rows("SELECT birth,total,seen FROM temp.wan_cursors WHERE interface=? AND digest=?",
                        key.first,key.second);
        if (q.next()) old=Cursor{q.n(0),q.n(1),q.n(2)};
    }
    v.roll(d.arrival);
    if (!old && v.omitted(key,d.birth)) return reject("capacity_omitted_events");
    auto checked=check(d,old);
    if (!checked.reason.empty()) return reject(checked.reason);
    I stamp=when(d,old,stats);
    if (!m && !d.purge) { v.missing.put(key,d.seen); v.missing.limit(512); }
    auto data=v.category(m,now);
    std::vector<std::tuple<Key,I,I>> evictions;
    Savepoint event(sql);
    if (!sql.change("INSERT INTO wan_hourly VALUES (?,?,?,?,?,?,?,?,?,?,?) "
               "ON CONFLICT(bucket,interface,category,evidence,device,peer,protocol) DO UPDATE SET "
               "upload=upload+excluded.upload,download=download+excluded.download,events=events+1,"
               "reported_seen=MAX(reported_seen,excluded.reported_seen) WHERE typeof(upload+excluded.upload)='integer'"
               " AND typeof(download+excluded.download)='integer' AND typeof(events+1)='integer'",
               hour(stamp),key.first,data.category,data.evidence,data.device,data.peer,data.protocol,d.up,d.down,1,d.seen/1000))
        throw std::overflow_error("WAN counter overflow");
    if (!old && v.cursor_count>=32768) {
        {
            auto q=sql.rows("SELECT interface,digest,birth,seen FROM temp.wan_cursors ORDER BY updated LIMIT 256");
            while (q.next()) evictions.emplace_back(Key{q.text(0),q.text(1)},q.n(2),q.n(3));
        }
        for (const auto& e : evictions) {
            const auto& k=std::get<0>(e);
            sql.change("DELETE FROM temp.wan_cursors WHERE interface=? AND digest=?",k.first,k.second);
        }
    }
    sql.change("INSERT INTO temp.wan_cursors VALUES (?,?,?,?,?,?) ON CONFLICT(interface,digest) DO UPDATE SET "
               "birth=MAX(birth,excluded.birth),total=excluded.total,updated=excluded.updated,seen=excluded.seen",
               key.first,key.second,d.birth,d.total,d.arrival-(d.purge?180:0),d.seen);
    event.release();
    v.cursor_count+=I(!old)-I(evictions.size());
    for (auto& [k,birth,seen] : evictions) v.remember(k,birth,seen);
    stats["cursor_evictions"]+=I(evictions.size());
    stats["missing_delta_bytes"]+=std::min(max_i-stats["missing_delta_bytes"],checked.missing);
    I delay=std::max<I>(0,d.arrival-d.seen/1000);
    stats["max_report_delay_seconds"]=std::max(stats["max_report_delay_seconds"],delay);
    stats["delayed_events"]+=delay>30;
    ++stats["events"];
    stats["last_event"]=std::max(stats["last_event"],d.arrival);
}

bool Wan::missing() const { return !impl_->missing.empty(); }
void Wan::wanted(std::vector<std::string>& digests) const {
    impl_->missing.each([&](const Key& key, I){ digests.push_back(key.second); });
}
void Wan::recover(const std::string& iface,const Json& f,I wall) {
    Key key{iface,str(f,"digest")};
    auto* reported=impl_->missing.get(key);
    auto birth=num(f,"first_seen_at"),seen=num(f,"last_seen_at");
    if (reported && birth>0 && birth<=*reported && birth<=seen && seen<=(wall+5)*1000 &&
        std::abs(seen-*reported)<=60000 && *reported>=(wall-90)*1000 && str(f,"other_type")=="remote") {
        metadata(key,f);
        ++impl_->counts["recovered_metadata"];
    }
}
void Wan::recovered() { impl_->missing.clear(); }
void Wan::committed() { impl_->before.reset(); }
void Wan::rollback() {
    auto& v=*impl_;
    if (v.before) { v.counts=std::move(*v.before); v.before.reset(); }
    v.cursor_count=v.sql.value("SELECT COUNT(*) FROM temp.wan_cursors");
}
Json Wan::status() const { return impl_->counts; }
} // namespace bdpi::meter
