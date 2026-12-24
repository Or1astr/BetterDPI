#include "collector.hpp"
#include "accounting.hpp"
#include "classify.hpp"
#include "io.hpp"
#include "minute.hpp"
#include "proxy.hpp"
#include "storage.hpp"
#include "wan.hpp"

#include <cctype>
#include <cmath>
#include <list>
#include <sys/stat.h>
#include <utility>

namespace bdpi {
using namespace meter;
namespace {
constexpr size_t metadata_limit = 8192, correction_limit = 16384, waiting_limit = 4096;
constexpr size_t label_limit = 1024, tunnel_limit = 512;
constexpr int recovery_seconds = 60;

std::string db_name(const Paths& paths) {
    auto path=paths("/tmp/netify-stats/stats.db");
    secure_database(path,true);
    return path;
}
std::string lower(std::string value) {
    for (auto& c : value) if (c>='A' && c<='Z') c+=32;
    return value;
}

Key validate(const std::string& iface,const Json& flow) {
    auto digest=str(flow,"digest");
    if (!flow.is_object() || digest.empty() || digest.size()>128 || iface.empty() || iface.size()>64)
        throw std::invalid_argument("Invalid flow identity");
    for (auto field : {"local_mac","other_mac","local_ip","other_ip","other_type",
                       "detected_application_name","detected_protocol_name","host_server_name","dns_host_name"}) {
        auto it=flow.find(field);
        if (it!=flow.end() && !it->is_null() && (!it->is_string() || it->get_ref<const std::string&>().size()>512))
            throw std::invalid_argument("Invalid flow metadata");
    }
    for (auto field : {"ip_protocol","local_port","other_port"}) {
        auto it=flow.find(field);
        if (it!=flow.end() && !it->is_null()) {
            auto value=num(flow,field,-1);
            if (value<0 || value>(field[0]=='i'?255:65535)) throw std::invalid_argument("Invalid flow transport");
        }
    }
    return {iface,std::move(digest)};
}

struct Tunnel {
    Tuple client;
    bool reverse=false, local=false;
    Tuple original() const { return reverse ? client.reverse() : client; }
    bool operator==(const Tunnel& b) const {
        return client==b.client && reverse==b.reverse && local==b.local;
    }
    bool operator!=(const Tunnel& b) const { return !(*this==b); }
};

struct Seen {
    I kind=0;
    std::string identity;
    bool operator==(const Seen& b) const {return kind==b.kind && identity==b.identity;}
};
struct Flow {
    std::string mac,ip,app,protocol,host;
    int app_rank=0,proto_rank=0,host_rank=0;
    I birth=0;
    std::optional<Redirect> redirect;
    std::optional<Tunnel> tunnel;
    std::optional<Tuple> probe;
    I bucket=-1, generation=-1;
    Seen counted;
    std::optional<Cursor> cursor;
    I cursor_epoch=-1;
};
struct Label {
    double expires;
    I birth;
    Row row;
    Counts counts;
};
struct OriginalRow {
    I up=0,flows=0;
    std::map<std::pair<I,I>,I> minutes;
};
struct Original {
    Key digest;
    I birth=0;
    double updated=0;
    I pruned=0;
    std::map<Row,OriginalRow> rows;
};
using OriginalKey = std::pair<std::string,Tuple>;
struct Pending {
    Key key;
    Delta d;
    double expires;
};
struct TunnelPending {
    Delta d;
    double expires;
    std::string mac,ip;
    bool reverse;
};
struct Totals {
    I up=0,down=0,events=0,proxy_up=0,proxy_down=0,last_event=0;
};
std::string fallback(int proto) {
    switch (proto) {
        case 6: return "TCP";
        case 17: return "UDP";
        case 50: return "IPsec ESP";
        case 51: return "IPsec AH";
        default: return "Unknown";
    }
}
bool mac_valid(const std::string& mac) {
    if (mac.size()!=17 || mac=="00:00:00:00:00:00" || std::string("02468ace").find(mac[1])==std::string::npos)
        return false;
    for (size_t i=0; i<17; ++i)
        if (i%3==2 ? mac[i]!=':' : !std::isxdigit(static_cast<unsigned char>(mac[i]))) return false;
    return true;
}
} // namespace

struct Collector::Impl {
    const Paths paths;
    const std::string dbpath;
    Database db;
    Sql sql;
    Storage store;
    Minutes minutes;
    Interfaces interfaces;
    Proxy proxy;
    Wan wan;
    std::set<std::string> local_macs;
    Recent<Key,Flow> flows;
    Recent<Key,I> excluded;
    Recent<Key,Label> labels;
    Recent<OriginalKey,Original> originals;
    std::map<I,double> protected_hours;
    std::map<Key,std::list<uint64_t>> by_key;
    std::map<uint64_t, Pending> pending;
    Recent<Key,std::pair<double,Json>> waiting;
    Recent<Key,std::list<TunnelPending>> tunnels;
    std::map<std::string,std::pair<I,std::string>> latest_in_batch;
    Counters lan;
    std::set<I> seen;
    size_t corrections=0, tunnel_count=0;
    uint64_t sequence=0;
    I cursor_count=0, cursor_epoch=0, generation=0, latest=0, correction_minute=-1, dedup=0;
    I invalid=0, missing=0, recovered=0, unresolved_up=0, unresolved_down=0;
    I evicted=0, excluded_evicted=0;
    bool online=false, vacuum=false;
    double last_commit=-1e12, next_wan=-1e12, last_export=-1e12;
    I time=0;
    I cutoff_ms=0;
    Totals total;
    std::optional<Totals> batch;
    std::string export_error,error;
    struct stat config_revision{};
    Json config;
    Impl(const Paths& p,const KernelInputs& in) : paths(p),dbpath(db_name(paths)),db(dbpath),sql(db),
        store(paths,sql),minutes(sql),interfaces(paths,sql,in),proxy(paths,in),wan(sql,proxy) {
        if (db.scalar("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='history_reset')"))
            cutoff_ms=db.scalar("SELECT cutoff_ms FROM history_reset");
        for (auto& mac : router_macs(paths)) if (!mac.empty()) local_macs.insert(std::move(mac));
        time=I(wall_time());
    }

    const Json& settings() {
        struct stat st{};
        if (lstat(paths("/etc/netify-stats.json").c_str(),&st)!=0) {
            if (errno==ENOENT) {
                if (config.is_null() || config_revision.st_ino || !str(config,"config_error").empty())
                    config=settings_snapshot(Json::object());
                config_revision={};
                return config;
            }
            config_revision={};
            config=read_settings(paths);
            return config;
        }
#ifdef __APPLE__
        auto mtime=[](const struct stat& s){return s.st_mtimespec;};
#else
        auto mtime=[](const struct stat& s){return s.st_mtim;};
#endif
        if (st.st_dev!=config_revision.st_dev || st.st_ino!=config_revision.st_ino ||
            st.st_size!=config_revision.st_size || mtime(st).tv_sec!=mtime(config_revision).tv_sec ||
            mtime(st).tv_nsec!=mtime(config_revision).tv_nsec || config.is_null() ||
            !str(config,"config_error").empty()) {
            config=read_settings(paths);
            config_revision=st;
        }
        return config;
    }

    std::optional<Tunnel> tunnel_probe(const std::string& iface,const Json& f) {
        if (!interfaces.available(iface)) return {};
        auto type=str(f,"other_type");
        if (type!="local" && type!="remote") return {};
        Tuple tuple=Tuple::from(f);
        if (!tuple.valid() || tuple.src==tuple.dst) return {};
        std::string client=lower(str(f,"local_mac")),gateway=lower(str(f,"other_mac"));
        bool reverse=local_macs.count(client);
        if (reverse) {
            if (type!="local") return {};
            std::swap(client,gateway);
            tuple=tuple.reverse();
        }
        if (!mac_valid(client) || local_macs.count(client) || !local_macs.count(gateway)) return {};
        if (type=="local") {
            if (!usable_address(tuple.src) || !usable_address(tuple.dst)) return {};
            proxy.track_tunnel(tuple.src);
        }
        return Tunnel{std::move(tuple),reverse,type=="local"};
    }

    std::optional<Flow> normalize(const std::string& iface,const Json& raw,double now) {
        Flow flow;
        auto tuple=Tuple::from(raw);
        flow.redirect=proxy.lookup(tuple,now);
        if (!flow.redirect) flow.tunnel=tunnel_probe(iface,raw);
        if (str(raw,"other_type")!="remote" && !flow.redirect &&
            (!flow.tunnel || proxy.candidate(raw,local_macs))) return {};
        bool local=flow.redirect ? flow.redirect->client_first : !(flow.tunnel && flow.tunnel->reverse);
        flow.mac=lower(str(raw,local?"local_mac":"other_mac"));
        flow.ip=local?tuple.src:tuple.dst;
        if (flow.mac.empty() || flow.mac=="00:00:00:00:00:00" || local_macs.count(flow.mac)) return {};
        flow.app=str(raw,"detected_application_name");
        if (flow.app.empty()) flow.app="Unknown";
        flow.app_rank=native_rank(flow.app);
        flow.protocol=str(raw,"detected_protocol_name");
        if (!protocol_rank(flow.protocol)) flow.protocol=fallback(tuple.proto);
        flow.proto_rank=protocol_rank(flow.protocol);
        auto server=str(raw,"host_server_name"),dns=str(raw,"dns_host_name");
        flow.host_rank=!normalized_domain(server).empty()?2:!normalized_domain(dns).empty()?1:0;
        flow.host=flow.host_rank==2?server:flow.host_rank==1?dns:!server.empty()?server:dns;
        if (flow.host.empty()) flow.host=flow.redirect?flow.redirect->connection.dst:local?tuple.dst:tuple.src;
        flow.host=lower(flow.host.empty()?"Unknown":flow.host);
        if (!flow.redirect && tuple.proto==6 && tuple.valid() && (!flow.tunnel || !flow.tunnel->local))
            flow.probe=std::move(tuple);
        return flow;
    }

    void forget(const Key& key) {
        // A capacity eviction may pass a reference to the key in flows.
        labels.erase(key);
        flows.erase(key);
    }
    void drop_original(const OriginalKey& key) {
        if (auto* orig=originals.get(key)) {
            for (const auto& row : orig->rows) corrections-=row.second.minutes.size();
            originals.erase(key);
        }
    }
    void expire_originals(double now) {
        while (!originals.empty()) {
            const auto& key=originals.oldest();
            if (originals.size()<=waiting_limit && originals.get(key)->updated>=now-recovery_seconds) break;
            drop_original(key);
        }
    }
    void prune_corrections() {
        I current=minute(latest);
        if (current==correction_minute) return;
        correction_minute=current;
        const auto oldest=current-(Minutes::retention-1)*60;
        originals.each([&](const OriginalKey&,Original& o) {
            for (auto& item : o.rows) {
                auto& times=item.second.minutes;
                while (!times.empty() && times.begin()->first.first<oldest) {
                    times.erase(times.begin()); --corrections;
                }
                while (!times.empty() && times.rbegin()->first.first>current) {
                    times.erase(std::prev(times.end())); --corrections;
                }
            }
        });
    }

    void forget_hour(I bucket) {
        int erased=sql.change("DELETE FROM temp.seen_flows WHERE bucket=?",bucket);
        if (dedup>=0) dedup-=erased;
        seen.erase(bucket);
        vacuum=true;
    }
    void after_prune(const std::set<I>& hours) {
        if (hours.empty()) return;
        std::vector<Key> old;
        labels.each([&](const Key& k,Label& v){ if (hours.count(v.row.bucket)) old.push_back(k); });
        for (auto& k : old) labels.erase(k);
        for (auto h : hours) if (seen.count(h)) forget_hour(h);
        ++generation;
        originals.each([&](const OriginalKey&,Original& o){
            for (auto it=o.rows.begin();it!=o.rows.end();) {
                if (!hours.count(it->first.bucket)) { ++it; continue; }
                o.pruned=add(o.pruned,it->second.up);
                corrections-=it->second.minutes.size();
                it=o.rows.erase(it);
            }
        });
    }
    bool count_once(I bucket,const std::string& iface,const Seen& key) {
        auto n=sql.change("INSERT OR IGNORE INTO temp.seen_flows VALUES(?,?,?,?)",
                          bucket,iface,key.kind,key.identity);
        seen.insert(bucket);
        if (dedup>=0) dedup+=n;
        return n!=0;
    }

    // A REDIRECT alias can arrive after the original leg was charged. The
    // exact contribution and the device id are retained only for that flow.
    void reconcile(const std::string& iface,const Tuple& orig,double now) {
        expire_originals(now);
        OriginalKey key{iface,orig};
        auto* candidate=originals.get(key);
        if (!candidate) return;
        if (!batch) batch=total;
        I removed=candidate->pruned;
        std::vector<std::tuple<I,I,I>> corrections_due;
        if (!candidate->rows.empty()) {
            Seen identity{-1,orig.identity()};
            Savepoint change(sql);
            for (const auto& [row,tally] : candidate->rows) {
                I duplicate=sql.exists("SELECT 1 FROM temp.seen_flows WHERE bucket=? AND interface=? AND kind=? AND identity=?",
                                       row.bucket,iface,identity.kind,identity.identity) ? tally.flows : 0;
                if (store.subtract(row,{tally.up,0,duplicate})) {
                    count_once(row.bucket,iface,identity);
                    for (const auto& [period,sent] : tally.minutes) {
                        if (sql.exists("SELECT 1 FROM traffic_devices WHERE id=? AND mac=? AND ip=?",
                                       period.second,row.mac,row.ip))
                            corrections_due.emplace_back(period.first,period.second,sent);
                    }
                }
                removed=add(removed,tally.up);
            }
            if (removed>total.up) throw std::runtime_error("Excess original contribution");
            change.release();
        }
        if (removed>total.up) throw std::runtime_error("Excess pruned contribution");
        total.up-=removed;
        auto* meta=flows.get(candidate->digest);
        if (meta && meta->probe && *meta->probe==orig && meta->birth==candidate->birth) {
            meta->redirect=Redirect{orig,false,true};
            meta->probe.reset();
        }
        drop_original(key);
        for (const auto& [bucket,id,sent] : corrections_due) minutes.record(bucket,id,-sent,0);
    }

    void improve(const Key& key, const Flow& old,const Flow& current,double now) {
        auto* known=labels.get(key);
        if (!known) return;
        if (known->birth!=current.birth || now>=known->expires || old.redirect || current.redirect ||
            known->row.mac!=current.mac || known->row.ip!=current.ip || old.probe!=current.probe ||
            (current.tunnel && current.tunnel->local) || (old.host_rank==2 && current.host!=old.host)) {
            labels.erase(key);
            return;
        }
        bool specific=current.app_rank==2, explicit_host=current.host_rank==2 && old.host_rank<2;
        if (!specific && !explicit_host && current.proto_rank!=3) return;
        Row target=known->row;
        if (specific) target.app=current.app;
        target.protocol=stored_protocol(current.protocol);
        if (explicit_host) target.host=current.host;
        if (target==known->row) return;
        Original* origin=nullptr;
        auto amounts=known->counts;
        if (old.probe) {
            origin=originals.get({key.first,*old.probe});
            if (!origin || origin->digest!=key || !origin->rows.count(known->row) ||
                origin->rows.at(known->row).up!=amounts.up || origin->rows.at(known->row).flows!=amounts.flows) {
                labels.erase(key);
                return;
            }
        }
        bool moved=false;
        try {
            Savepoint change(sql);
            moved=store.subtract(known->row,amounts,true);
            if (moved) store.write(target,amounts);
            change.release();
        } catch (...) {
            labels.erase(key);
            store.invalidate();
            if (!sql.active()) throw;
            ++lan["label_write_errors"];
            return;
        }
        if (origin && moved) {
            auto previous=std::move(origin->rows.at(known->row));
            origin->rows.erase(known->row);
            auto& dest=origin->rows[target];
            dest.up=add(dest.up,previous.up);
            dest.flows=add(dest.flows,previous.flows);
            for (auto& [t,v] : previous.minutes) {
                if (dest.minutes.count(t)) --corrections;
                dest.minutes[t]=add(dest.minutes[t],v);
            }
        }
        labels.erase(key);
        if (moved) skip(lan,"label_corrected",amounts.up,amounts.down);
    }

    void remember(const Key& key,const Flow& f,const Row& row,Counts amounts,double now) {
        if (!f.birth || f.proto_rank==3 || f.app_rank) { labels.erase(key); return; }
        auto* previous=labels.get(key);
        if (previous && previous->birth==f.birth && previous->row==row) {
            previous->counts.increase(amounts.up,amounts.down,amounts.flows);
            return;
        }
        labels.put(key,{now+recovery_seconds,f.birth,row,amounts});
        if (labels.size()>label_limit) {
            labels.erase(labels.oldest());
            ++lan["label_evictions"];
        }
    }

    void retire(const Key& key,double now) {
        auto* old=flows.get(key);
        if (old && old->probe) drop_original({key.first,*old->probe});
        end_tunnels(key,now,"tunnel_reused");
        forget(key);
        excluded.erase(key);
        waiting.erase(key);
    }
    void metadata(const Key& key,const Json& raw,double now) {
        I birth=counter(raw,"first_seen_at",true);
        auto* old=flows.get(key);
        // A delayed export can describe the previous incarnation of a reused
        // digest. Never let it consume a newer pending report or its deadline.
        auto queue=by_key.find(key);
        if (birth && queue!=by_key.end() && pending.at(queue->second.front()).d.birth>birth) return;
        if (auto* excluded_birth=excluded.get(key); birth && excluded_birth && birth<*excluded_birth) return;
        if (old && old->birth && birth && birth!=old->birth) {
            if (birth<old->birth) return;
            retire(key,now);
            old=nullptr;
        }
        auto result=normalize(key.first,raw,now);
        if (!result) {
            end_tunnels(key,now,"tunnel_unresolved");
            forget(key);
            if (proxy.candidate(raw,local_macs)) {
                excluded.erase(key);
                // Preserve bounded fields only. A pending REDIRECT can settle
                // against a refreshed CT map before the next Netify export.
                Json kept=Json::object();
                for (auto name : {"digest","first_seen_at","ip_protocol","local_ip","local_port","local_mac",
                                  "other_ip","other_port","other_mac","other_type","detected_application_name",
                                  "detected_protocol_name","host_server_name","dns_host_name"}) {
                    auto it=raw.find(name);
                    if (it!=raw.end()) kept[name]=*it;
                }
                auto* prior=waiting.get(key);
                waiting.put(key,{prior?prior->first:now,std::move(kept)});
                waiting.limit(waiting_limit);
                return;
            }
            waiting.erase(key);
            excluded.put(key,birth);
            if (excluded.size()>metadata_limit) {
                excluded.erase(excluded.oldest());
                ++excluded_evicted;
            }
            replay(key,now);
            return;
        }
        waiting.erase(key);
        excluded.erase(key);
        auto& f=*result;
        f.birth=birth;
        if (tunnels.get(key)) {
            bool same=old && old->tunnel && f.redirect && f.redirect->translated &&
                old->tunnel->original()==Tuple::from(raw);
            if (!old || old->mac!=f.mac || old->ip!=f.ip || (old->tunnel!=f.tunnel && !same))
                end_tunnels(key,now,"tunnel_reused");
        }
        old=flows.get(key);
        if (old) {
            if (f.host_rank<old->host_rank) { f.host=old->host; f.host_rank=old->host_rank; }
            if (f.proto_rank<old->proto_rank) { f.protocol=old->protocol; f.proto_rank=old->proto_rank; }
            if (f.app_rank<old->app_rank || f.app=="Unknown") { f.app=old->app; f.app_rank=old->app_rank; }
            if (f.ip.empty()) f.ip=old->ip;
            improve(key,*old,f,now);
            if (!birth) f.birth=old->birth;
            if (!f.redirect && old->redirect && !f.tunnel) {
                f.redirect=old->redirect;
                f.probe.reset();
            }
            f.counted=std::move(old->counted);
            f.generation=old->generation;
            f.bucket=old->bucket;
            f.cursor=old->cursor;
            f.cursor_epoch=old->cursor_epoch;
        }
        bool same_object=old!=nullptr;
        auto& current=flows.put(key,std::move(f));
        if (flows.size()>metadata_limit) {
            forget(flows.oldest());
            ++evicted;
        }
        if (!current.tunnel || !current.tunnel->local) proxy.client(current.ip,current.mac,now);
        auto probe=current.probe;
        if (current.redirect && !current.redirect->translated) probe=current.redirect->connection;
        if (probe) {
            OriginalKey k{key.first,*probe};
            auto* orig=originals.get(k,true);
            if (orig && (orig->digest!=key || (!same_object && !(birth && orig->birth==birth)))) {
                drop_original(k);
                orig=nullptr;
            }
            if (!current.redirect) {
                if (!orig) orig=&originals.put(k,{});
                orig->digest=key; orig->birth=current.birth; orig->updated=now;
                expire_originals(now);
            }
        }
        if (current.redirect) {
            reconcile(key.first,current.redirect->connection,now);
            if (tunnels.get(key)) retry_tunnel(key,now);
        }
        replay(key,now);
    }

    Pending pop(std::map<uint64_t,Pending>::iterator it) {
        auto item=std::move(it->second);
        pending.erase(it);
        auto queue=by_key.find(item.key);
        queue->second.pop_front();
        if (queue->second.empty()) by_key.erase(queue);
        if (!item.d.empty()) minutes.track(item.d.arrival,-1);
        return item;
    }
    void unassigned(const Delta& d) {
        if (d.empty()) return;
        minutes.unknown(d.arrival);
        unresolved_up+=std::min(max_i-unresolved_up,d.up);
        unresolved_down+=std::min(max_i-unresolved_down,d.down);
    }
    void discard(Pending item,const std::string& reason) {
        if (item.d.empty()) return;
        unassigned(item.d);
        skip(minutes.counts,reason,item.d.up,item.d.down);
    }
    void queue(const Key& key,const Delta& d,double now) {
        if (pending.size()>=waiting_limit) discard(pop(pending.begin()),"metadata_capacity");
        pending.emplace(++sequence,Pending{key,d,now+recovery_seconds});
        by_key[key].push_back(sequence);
        if (!d.empty()) minutes.track(d.arrival,1);
    }
    void replay(const Key& key,double now) {
        while (by_key.count(key) && (flows.get(key) || excluded.get(key))) {
            auto position=pending.find(by_key.at(key).front());
            auto* current=flows.get(key);
            auto birth=current?current->birth:*excluded.get(key);
            if (birth && position->second.d.birth>birth) {
                retire(key,now);
                break;
            }
            auto item=pop(position);
            if (now>=item.expires) { discard(std::move(item),"metadata_timeout"); continue; }
            try { delta(item.key,item.d,now,true,false); }
            catch (...) { minutes.gap(item.d.arrival,"metadata_replay_errors"); throw; }
        }
    }
    void expire_pending(double now) {
        while (!pending.empty() && now>=pending.begin()->second.expires)
            discard(pop(pending.begin()),"metadata_timeout");
        std::vector<Key> expired,retry;
        waiting.each([&](const Key& k,const auto& item) {
            if (now>=item.first+recovery_seconds) expired.push_back(k);
            else if (by_key.count(k)) retry.push_back(k);
        });
        for (auto& k : expired) waiting.erase(k);
        for (auto& k : retry) {
            auto raw=waiting.get(k)->second;
            metadata(k,raw,now);
        }
    }
    void end_tunnels(const Key& key,double now,const std::string& reason={},bool just_expired=false) {
        auto* queue=tunnels.get(key);
        if (!queue) return;
        while (!queue->empty() && (!just_expired || now>=queue->front().expires)) {
            TunnelPending item=std::move(queue->front());
            queue->pop_front();
            --tunnel_count;
            auto& d=item.d;
            if (!d.empty()) minutes.track(d.arrival,item.mac,item.ip,-1,!reason.empty());
            if (!reason.empty()) {
                if (!d.empty()) skip(lan,reason,item.reverse?d.down:d.up,item.reverse?d.up:d.down);
                if (d.purge) forget(key);
            } else {
                try { delta(key,d,now,true,true); }
                catch (...) {
                    if (!d.empty()) minutes.track(d.arrival,item.mac,item.ip,0,true);
                    if (queue->empty()) tunnels.erase(key);
                    throw;
                }
            }
        }
        if (queue->empty()) tunnels.erase(key);
    }
    void defer(const Key& key,const Delta& d,const Flow& f,bool reverse,double now) {
        // Copy the identity before a capacity eviction, which can finish a
        // purge on the very same digest.
        TunnelPending item{d,now+40,f.mac,f.ip,reverse};
        if (tunnel_count>=tunnel_limit) end_tunnels(tunnels.oldest(),now,"tunnel_capacity");
        auto* queue=tunnels.get(key);
        if (!queue) queue=&tunnels.put(key,{});
        if (!d.empty()) minutes.track(d.arrival,item.mac,item.ip,1,false);
        queue->push_back(std::move(item));
        ++tunnel_count;
    }
    std::string local_service(const std::string& iface,const Tuple& key,bool alias,double now) {
        return !alias && interfaces.local(iface,key,now) ? proxy.local_service(key,now) : "";
    }
    void retry_tunnel(const Key& key,double now) {
        end_tunnels(key,now,"tunnel_unresolved",true);
        if (!tunnels.get(key)) return;
        auto* meta=flows.get(key);
        if (meta && meta->redirect) return end_tunnels(key,now);
        if (!meta || !meta->tunnel) return end_tunnels(key,now,"tunnel_unresolved");
        auto& t=meta->tunnel->client;
        auto alias=proxy.tunnel_alias(t,now);
        const auto& orig=alias ? alias->original : t;
        if (!interfaces.tunnel(key.first,orig,now).empty()) return end_tunnels(key,now);
        if (!alias && t.proto==6 && proxy.listening(t.dport)) {
            auto mapped=proxy.lookup(meta->tunnel->original(),now);
            if (mapped && mapped->translated) {
                meta->redirect=mapped;
                meta->tunnel.reset();
                if (!meta->host_rank) meta->host=mapped->connection.dst;
                return end_tunnels(key,now);
            }
        }
        if (!local_service(key.first,t,bool(alias),now).empty()) end_tunnels(key,now);
    }

    std::optional<Cursor> cursor(const Key& key) {
        auto q=sql.rows("SELECT birth,total,seen FROM temp.lan_cursors WHERE interface=? AND digest=?",
                        key.first,key.second);
        if (!q.next()) return {};
        return Cursor{q.n(0),q.n(1),q.n(2)};
    }
    std::pair<I,int> write(const Key& key,const Delta& d,I stamp,const Row& row,const Seen& identity,
                           bool seen_already,const std::optional<Cursor>& prior) {
        Savepoint change(sql);
        int inc=seen_already ? 0 : int(count_once(row.bucket,key.first,identity));
        I device=store.write(row,{d.up,d.down,inc});
        auto seen=latest_in_batch.find(row.mac);
        bool refresh=seen==latest_in_batch.end() || seen->second.first<stamp ||
                     (seen->second.first==stamp && seen->second.second!=row.ip);
        if (refresh)
            sql.change("INSERT INTO device_latest VALUES(?,?,?) ON CONFLICT(mac) DO UPDATE SET "
                       "ip=excluded.ip,seen=excluded.seen WHERE excluded.seen>device_latest.seen OR "
                       "(excluded.seen=device_latest.seen AND excluded.ip IS NOT device_latest.ip)",
                       row.mac,row.ip,stamp);
        int trimmed=0;
        if (d.total>=0) {
            if (!prior && cursor_count>=16384)
                trimmed=sql.change("DELETE FROM temp.lan_cursors WHERE (interface,digest) IN "
                                   "(SELECT interface,digest FROM temp.lan_cursors ORDER BY updated LIMIT 256)");
            sql.change("INSERT OR REPLACE INTO temp.lan_cursors VALUES(?,?,?,?,?,?)", key.first,key.second,
                       d.birth?d.birth:prior?prior->birth:0,d.total,d.seen,d.arrival-(d.purge?180:0));
        }
        change.release();
        if (refresh && (seen!=latest_in_batch.end() || latest_in_batch.size()<1024))
            latest_in_batch[row.mac]={stamp,row.ip};
        if (d.total>=0) {
            cursor_count+=I(!prior)-trimmed;
            if (trimmed) {
                ++cursor_epoch;
                minutes.counts["cursor_evictions"]+=trimmed;
            }
        }
        return {device,inc};
    }

    void delta(const Key& key,Delta d,double now,bool retry=false,bool routed=false) {
        if (!batch) batch=total;
        auto* meta=flows.get(key);
        const I arrival=d.arrival;
        if (!retry) latest=arrival;
        if (!retry && !d.empty() && d.birth && d.seen>=d.birth &&
            d.seen>=(arrival-max_age)*1000 && d.seen<=(arrival+5)*1000 &&
            (d.total<0 || d.total>=d.size())) {
            auto* ignored=excluded.get(key);
            I previous=meta?meta->birth:ignored?*ignored:0;
            if (previous && d.birth>previous) {
                retire(key,now);
                meta=nullptr;
            }
        }
        if (meta && meta->birth && ((d.birth && meta->birth!=d.birth) || (d.seen && d.seen<meta->birth))) {
            skip(lan,"identity_mismatch",d.up,d.down);
            unassigned(d);
            return;
        }
        if (!routed && meta) {
            auto* earlier=tunnels.get(key);
            if (earlier && !earlier->empty()) {
                defer(key,d,*meta,earlier->front().reverse,now);
                retry_tunnel(key,now);
                return;
            }
        }
        if (excluded.get(key,true)) {
            if (retry && !d.empty()) ++minutes.counts["metadata_excluded"];
            if (d.purge) excluded.erase(key);
            return;
        }
        if (d.empty()) {
            if (d.purge) {
                if (!retry && by_key.count(key)) queue(key,d,now);
                forget(key);
                if (retry || !by_key.count(key)) waiting.erase(key);
            }
            return;
        }
        if (!meta) {
            if (!retry) {
                ++missing; ++minutes.counts["missing_metadata"];
                queue(key,d,now);
            }
            return;
        }
        flows.get(key,true);
        if (meta->birth) d.birth=meta->birth;
        if (d.seen && (d.seen<(arrival-max_age)*1000 || d.seen>(arrival+5)*1000)) {
            skip(lan,"invalid_time",d.up,d.down);
            minutes.track(arrival,meta->mac,meta->ip,0,true);
            return;
        }
        // Keep only the most recent validated cursor on each already-bounded
        // live flow. Purged metadata falls back to the exact SQLite cursor.
        auto prior=d.total<0 ? std::nullopt :
            meta->cursor_epoch==cursor_epoch ? meta->cursor : cursor(key);
        auto scanned=check(d,prior);
        if (!scanned.reason.empty()) {
            skip(lan,scanned.reason,d.up,d.down);
            if (scanned.reason!="duplicates") minutes.track(arrival,meta->mac,meta->ip,0,true);
            else if (d.purge) forget(key);
            return;
        }
        Delta reported=d;
        if (meta->probe) {
            auto r=proxy.lookup(*meta->probe,now);
            if (r) { meta->redirect=r; meta->probe.reset(); }
        }
        Seen identity{d.birth,key.second};
        std::string host=meta->host,mac=meta->mac,tunnel;
        if (meta->redirect) {
            auto& r=*meta->redirect;
            reconcile(key.first,r.connection,now);
            if (!r.client_first) std::swap(d.up,d.down);
            if (r.translated) d.down=0;
            else d.up=0;
            identity={-1,r.connection.identity()};
        } else if (meta->tunnel) {
            auto& probe=*meta->tunnel;
            auto& t=probe.client;
            auto alias=probe.local ? proxy.tunnel_alias(t,now) : std::nullopt;
            const auto& orig=alias?alias->original:t;
            tunnel=interfaces.tunnel(key.first,orig,now);
            if (probe.local && tunnel.empty()) {
                auto reason=local_service(key.first,t,bool(alias),now);
                if (!reason.empty()) {
                    skip(lan,reason,probe.reverse?d.down:d.up,probe.reverse?d.up:d.down);
                    ++minutes.counts["local_service_events"];
                    if (d.purge) forget(key);
                } else if (!routed) {
                    if (!alias && interfaces.local(key.first,t,now)) proxy.request_owner();
                    defer(key,d,*meta,probe.reverse,now);
                } else {
                    skip(lan,"tunnel_unresolved",d.up,d.down);
                    minutes.track(arrival,meta->mac,meta->ip,0,true);
                }
                return;
            }
            if (!tunnel.empty()) {
                if (probe.reverse) std::swap(d.up,d.down);
                if (probe.local) {
                    identity={-2,orig.identity()};
                    if (alias) mac=interfaces.routed_mac(key.first,orig,alias->snat,mac,now);
                }
                if (alias && !alias->snat) d.down=0;
                if (alias && alias->snat) {
                    d.up=0;
                    if (host==t.dst) host=orig.dst;
                }
            }
        }
        if (tunnel.empty()) proxy.client(meta->ip,meta->mac,now);
        if (scanned.missing) {
            auto& lost=lan["missing_delta_bytes"];
            lost+=std::min(max_i-lost,scanned.missing);
            minutes.track(arrival,mac,meta->ip,0,true);
        }
        if (d.total<0) ++minutes.counts["without_cumulative"];
        I stamp=when(reported,prior,lan), bucket=hour(stamp);
        // Keep the previous hour while a bounded late delta can still arrive.
        while (!seen.empty() && *seen.begin()<hour(latest-recovery_seconds)) forget_hour(*seen.begin());
        if (d.birth && identity.kind>=0 && meta->bucket==bucket && meta->counted.kind==0 &&
            meta->counted.identity==key.second) identity.kind=0;
        bool counted=meta->bucket==bucket && meta->counted==identity && meta->generation==generation;
        Row row{bucket,mac,meta->ip,meta->app,stored_protocol(meta->protocol,tunnel),host};
        I next_up=add(total.up,d.up),next_down=add(total.down,d.down);
        auto result=write(key,d,stamp,row,identity,counted,prior);
        if (d.total>=0) {
            meta->cursor=Cursor{d.birth?d.birth:prior?prior->birth:0,d.total,d.seen};
            meta->cursor_epoch=cursor_epoch;
        }
        I device=result.first;
        int inc=result.second;
        if (d.birth) meta->birth=d.birth;
        if (meta->redirect) { total.proxy_up+=d.up; total.proxy_down+=d.down; }
        OriginalRow* original=nullptr;
        if (!meta->redirect && meta->probe) {
            auto* orig=originals.get({key.first,*meta->probe},true);
            if (orig && orig->digest==key) {
                orig->birth=meta->birth;
                orig->updated=now;
                protected_hours[bucket]=now+recovery_seconds;
                original=&orig->rows[row];
                original->up+=d.up; original->flows+=inc;
            }
        }
        if (!meta->redirect && tunnel.empty() && !d.purge)
            remember(key,*meta,row,{d.up,d.down,inc},now);
        else labels.erase(key);
        prune_corrections();
        I amount=d.up;
        auto period=std::make_pair(minute(stamp),device);
        if (original && amount && !original->minutes.count(period) && corrections>=correction_limit) {
            amount=0;
            minutes.gap(stamp,"correction_capacity");
        }
        if (minutes.record(stamp,device,amount,d.down) && original && amount) {
            if (!original->minutes.count(period)) ++corrections;
            original->minutes[period]+=amount;
        }
        if (!counted) {
            meta->counted=std::move(identity); meta->bucket=bucket; meta->generation=generation;
        }
        if (routed) skip(lan,meta->redirect?"proxy_recovered":"tunnel_recovered",d.up,d.down);
        else if (retry) ++recovered;
        ++total.events;
        total.up=next_up; total.down=next_down;
        total.last_event=std::max(arrival,total.last_event);
        if (d.purge) forget(key);
    }

    void rollback() {
        sql.rollback();
        if (batch) total=*batch;
        batch.reset();
        latest_in_batch.clear();
        ++cursor_epoch;
        cursor_count=sql.value("SELECT COUNT(*) FROM temp.lan_cursors");
        wan.rollback();
        labels.clear();
        originals.clear();
        corrections=0;
        minutes.rollback();
        store.invalidate();
        ++generation;
        dedup=-1;
    }

    void consume(const Json& message,double now,I wall) {
        auto kind=str(message,"type");
        if (kind!="flow" && kind!="flow_stats" && kind!="flow_purge") return;
        auto f=message.find("flow");
        if (f==message.end()) throw std::invalid_argument("Missing flow metadata");
        auto key=validate(str(message,"interface"),*f);
        if (!message.contains("internal") || !message.at("internal").is_boolean())
            throw std::invalid_argument("Unknown flow direction");
        bool internal=flag(message,"internal");
        if (kind=="flow") {
            if (internal) metadata(key,*f,now);
            else wan.metadata(key,*f);
            return;
        }
        Delta d{wall,counter(*f,"local_bytes",internal),counter(*f,"other_bytes",internal),
            counter(*f,"first_seen_at",internal),counter(*f,"last_seen_at",internal,internal?0:-1),
            counter(*f,"total_bytes",internal,-1),kind=="flow_purge"};
        (void)d.size();
        // The sensor can flush old deltas after a reset or a reconnect.
        if (cutoff_ms && d.seen>0 && d.seen<=cutoff_ms) return;
        if (internal) delta(key,d,now);
        else wan.consume(key,d,now);
    }

    void recover(const Json& snapshot,double now,I wall) {
        expire_pending(now);
        last_export=now;
        bool check_wan=wan.missing() && now>=next_wan;
        if (check_wan) next_wan=now+30;
        if (pending.empty() && !check_wan) { export_error.clear(); return; }
        auto flows_it=snapshot.find("flows"),ifaces_it=snapshot.find("interfaces");
        if (flows_it==snapshot.end() || !flows_it->is_object() || ifaces_it==snapshot.end() || !ifaces_it->is_object()) {
            export_error="Invalid flow metadata export";
            return;
        }
        bool invalid_entry=false;
        for (auto iface=flows_it->begin(); iface!=flows_it->end(); ++iface) {
            auto data=ifaces_it->find(iface.key());
            if (data==ifaces_it->end() || !iface->is_array()) continue;
            auto role=str(*data,"role");
            if (role!="LAN" && !(role=="WAN" && check_wan)) continue;
            for (auto& flow : *iface) {
                auto digest=str(flow,"digest");
                if (digest.empty() || (role=="LAN" && !by_key.count({iface.key(),digest}))) continue;
                try {
                    auto key=validate(iface.key(),flow);
                    if (role=="LAN") metadata(key,flow,now);
                    else wan.recover(iface.key(),flow,wall);
                } catch (const std::invalid_argument&) { invalid_entry=true; }
            }
        }
        if (check_wan) wan.recovered();
        export_error=invalid_entry?"Invalid flow metadata in Netify export":"";
    }

    Json report() {
        if (dedup<0) dedup=sql.value("SELECT COUNT(*) FROM temp.seen_flows");
        Json status={
            {"connected",online},{"timestamp",time},{"last_error",error},{"last_event",total.last_event},
            {"events",total.events},{"upload",total.up},{"download",total.down},
            {"invalid_messages",invalid},{"missing_metadata",missing},{"recovered_stats",recovered},
            {"pending_stats",pending.size()},{"unattributed_upload",unresolved_up},
            {"unattributed_download",unresolved_down},{"export_error",export_error},
            {"wan",wan.status()},{"lan_meter",lan},{"minute",minutes.counts},{"storage",store.status()},
            {"proxy_upload",total.proxy_up},{"proxy_download",total.proxy_down},
            {"active_metadata",flows.size()},{"metadata_limit_per_index",metadata_limit},
            {"metadata_evictions",evicted},{"excluded_evictions",excluded_evicted},{"dedup_entries",dedup},
            {"dedup_bytes",sql.value("PRAGMA temp.page_count")*sql.value("PRAGMA temp.page_size")},{"database",dbpath}
        };
        status["minute"].update(Json{{"error",minutes.error},{"correction_entries",corrections},
                                      {"correction_limit",correction_limit},{"pending_entries",minutes.pending_count()}});
        status["lan_meter"].update(Json{{"tunnel_pending",tunnel_count},{"label_pending",labels.size()},
                                         {"label_limit",label_limit}});
        proxy.report(status);
        interfaces.report(status);
        return status;
    }
    void publish() { atomic_write(paths("/tmp/netify-stats/status.json"),json_text(report())); }

    void commit(I wall) {
        sql.begin();
        minutes.flush(wall);
        sql.commit();
        minutes.committed();
        wan.committed();
        batch.reset();
        latest_in_batch.clear();
    }
    void maintain(double now,I wall) {
        last_commit=now;
        time=wall;
        try {
            expire_originals(now);
            while (!labels.empty() && labels.get(labels.oldest())->expires<=now) labels.erase(labels.oldest());
            expire_pending(now);
            if (pending.empty() && !wan.missing()) export_error.clear();
            proxy.refresh(now);
            std::vector<Key> waiting_keys;
            tunnels.each([&](const Key& k,const auto&){waiting_keys.push_back(k);});
            for (const auto& k : waiting_keys) retry_tunnel(k,now);
            const auto& config_now=settings();
            sql.begin();
            interfaces.sample(wall,now,config_now);
            minutes.heartbeat(wall,online);
            commit(wall);

            std::set<I> guarded;
            for (auto it=protected_hours.begin();it!=protected_hours.end();) {
                if (it->second<=now) it=protected_hours.erase(it);
                else { guarded.insert(it->first); ++it; }
            }
            after_prune(store.maintain(now,wall,config_now,guarded));
            if (vacuum) {
                db.exec("PRAGMA temp.incremental_vacuum(64)");
                vacuum=sql.value("PRAGMA temp.freelist_count")>0;
            }
            if (online) error.clear();
        } catch (const std::exception& e) {
            rollback();
            minutes.gap(wall,"collection_commit_failed");
            error=e.what();
            publish();
            throw;
        }
        publish();
    }

    void failure(I wall) {
        store.invalidate();
        ++generation;
        dedup=-1;
        minutes.gap(wall,"hourly_write_errors");
        if (!sql.active()) rollback();
    }
    void finish() {
        while (!pending.empty()) discard(pop(pending.begin()),"metadata_shutdown");
        while (!tunnels.empty()) end_tunnels(tunnels.oldest(),0,"tunnel_shutdown");
        online=false;
        proxy.close_events();
        commit(time);
        publish();
    }
};

Collector::Collector(const Paths& paths) : Collector(paths,KernelInputs{}) {}
Collector::Collector(const Paths& paths,const KernelInputs& in) : impl_(std::make_unique<Impl>(paths,in)) {}
Collector::~Collector() {
    try { impl_->finish(); }
    catch (...) { impl_->sql.rollback(); }
}
void Collector::clear_history(double now,double wall) {
    auto& old=*impl_;
    auto lock=history_lock(old.paths,true);
    const bool online=old.online;
    old.commit(I(wall));
    clear_ledger(old.paths,old.db,I(wall*1000));
    // Discard pending attribution, cached IDs, minute buffers and cursors
    // together. The previous destructor must not flush any of them again.
    impl_=std::make_unique<Impl>(old.paths,KernelInputs{});
    if (online) connected(true,now,wall);
    tick(now,wall,true);
}
int Collector::event_fd() const { return impl_->proxy.event_fd(); }
void Collector::drain_events(double now) { impl_->proxy.drain(now); }
bool Collector::need_export(double now) const {
    return (now-impl_->last_export>=3 || now<impl_->last_export) &&
           (!impl_->pending.empty() || (impl_->wan.missing() && now>=impl_->next_wan));
}
std::vector<std::string> Collector::wanted_digests() const {
    std::vector<std::string> wanted;
    wanted.reserve(impl_->by_key.size()+512);
    for (const auto& item : impl_->by_key) wanted.push_back(item.first.second);
    impl_->wan.wanted(wanted);
    return wanted;
}
void Collector::recover(const Json& snapshot,double now,double wall) {
    impl_->time=I(wall);
    try { impl_->recover(snapshot,now,I(wall)); }
    catch (...) { impl_->failure(I(wall)); throw; }
}
void Collector::export_error(const std::string& reason) {
    impl_->export_error=reason.substr(0,256);
    impl_->last_export=monotonic();
}
void Collector::connected(bool on,double now,double wall) {
    auto& v=*impl_;
    v.time=I(wall);
    v.online=on;
    v.minutes.heartbeat(I(wall),on);
    if (on) {
        v.error.clear();
        v.flows.clear(); v.excluded.clear(); v.labels.clear();
        v.wan.reconnect();
        v.interfaces.reconnect(now);
        v.last_export=-1e12;
        v.proxy.open_events();
        v.last_commit=now;
        v.publish();
    } else {
        v.proxy.close_events();
        v.maintain(now,I(wall));
    }
}
void Collector::gap(const std::string& reason,double /*now*/,double wall) {
    impl_->time=I(wall);
    if (reason=="invalid_message" || reason=="invalid_messages") {
        ++impl_->invalid;
        impl_->minutes.gap(I(wall),"invalid_messages");
    } else {
        impl_->error=reason.substr(0,256);
        impl_->minutes.gap(I(wall),"source_gaps");
    }
}
void Collector::consume(const Json& msg,double now,double wall) {
    impl_->time=I(wall);
    try { impl_->consume(msg,now,I(wall)); }
    catch (const std::invalid_argument&) { throw; }
    catch (...) { impl_->failure(I(wall)); throw; }
}
void Collector::tick(double now,double wall,bool force) {
    if (force || now<impl_->last_commit || now-impl_->last_commit>=3) impl_->maintain(now,I(wall));
}
Json Collector::status() const { return impl_->report(); }
} // namespace bdpi
