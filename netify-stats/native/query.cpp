// One LAN scan per source range. All rankings, details and chart totals use
// the same admitted rows. The WAN and interface ledgers never enter these sums.
#include "query.hpp"
#include "io.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <optional>
#include <unordered_map>
#include <zlib.h>

namespace bdpi::reporting {
using std::string;
using View = std::string_view;

void Counts::add(const Counts& other) {
    if (other.upload < 0 || other.download < 0 || other.flows < 0 ||
        other.upload > INT64_MAX - upload || other.download > INT64_MAX - download ||
        other.flows > INT64_MAX - flows)
        throw std::runtime_error("Invalid traffic counter");
    upload += other.upload;
    download += other.download;
    flows += other.flows;
}

uint64_t Counts::metric(const string& sort) const {
    if (sort == "flows") return flows;
    if (sort == "upload") return upload;
    if (sort == "download") return download;
    return uint64_t(upload) + uint64_t(download);
}

Json Counts::json() const {
    return {{"upload",upload}, {"download",download}, {"flows",flows}};
}

bool Counts::operator==(const Counts& o) const {
    return upload == o.upload && download == o.download && flows == o.flows;
}

string lower_ascii(View text) {
    string s(text);
    for (char& c : s) if (c >= 'A' && c <= 'Z') c += 'a'-'A';
    return s;
}

namespace {
using Routes = std::map<string,Counts>;
constexpr int64_t Hour = 3600, Live = 2 * Hour, History = 167 * Hour;
constexpr size_t MaxCacheFile = 256 * 1024, MaxCacheJson = 1024 * 1024;
// Some older databases contain a small number of off-hour corrections.
constexpr size_t MaxCachedBuckets = 4096;
constexpr size_t PageSize = 10;
using Hours = std::map<int64_t,Counts>;

Json paths_json(const Routes& routes) {
    Json result = Json::object();
    for (const auto& [name, value] : routes) result[name] = value.json();
    return result;
}

struct Entry : Counts {
    string ip;
    bool archived = false;
    Routes paths;

    void add_row(const Counts& counters, const string& path) {
        add(counters);
        if (!path.empty() && counters.any()) paths[path].add(counters);
    }
    Json encode() const {
        auto row = json();
        if (!paths.empty()) row["tunnel_paths"] = paths_json(paths);
        if (archived) row["has_archived_data"] = true;
        return row;
    }
};

using Rows = std::unordered_map<string,Entry>;
using Pair = Rows::value_type;

std::vector<const Pair*> sorted_page(const Rows& rows, const string& sort, bool asc,
                                     size_t offset, size_t limit) {
    std::vector<const Pair*> order;
    order.reserve(rows.size());
    for (const auto& entry : rows) order.push_back(&entry);
    auto less = [&](const Pair* a, const Pair* b) {
        const auto x = a->second.metric(sort), y = b->second.metric(sort);
        if (x != y) return asc ? x < y : x > y;
        return a->first < b->first;
    };
    offset = std::min(offset, order.size());
    const auto first = order.begin() + offset;
    const auto last = first + std::min(order.size() - offset, limit);
    if (offset) std::nth_element(order.begin(), first, order.end(), less);
    std::partial_sort(first, last, order.end(), less);
    return {first,last};
}

// Keep small app/hostname rankings in memory. A one-off scan of many unknown
// hosts spills compact aggregates to a connection-local SQLite temp table.
// Only the requested page and its tunnel paths ever need to come back.
class Ranking {
    Database& db;
    const int slot;
    std::optional<Statement> writer;
    void flush() {
        if (!writer) {
            db.exec(R"(CREATE TEMP TABLE IF NOT EXISTS ranked (
                slot INTEGER, id TEXT, link TEXT, up INTEGER, down INTEGER, flows INTEGER, old INTEGER,
                PRIMARY KEY(slot,id,link)) WITHOUT ROWID)");
            writer.emplace(db.get(), R"(INSERT INTO temp.ranked VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(slot,id,link) DO UPDATE SET up=up+excluded.up,down=down+excluded.down,
                flows=flows+excluded.flows,old=MAX(old,excluded.old))");
        }
        for (const auto& pair : rows) {
            const auto& key = pair.first;
            const auto& entry = pair.second;
            auto put = [&](const string& link, const Counts& c) {
                writer->bind(1,slot).bind(2,key).bind(3,link).bind(4,c.upload).bind(5,c.download)
                      .bind(6,c.flows).bind(7,int(entry.archived)).run();
            };
            put({},entry);
            for (const auto& [link,c] : entry.paths) put(link,c);
        }
        rows.clear();
    }
public:
    Rows rows;
    Ranking(Database& database, int id) : db(database), slot(id) {}
    bool spilled() const { return writer.has_value(); }
    void add(const string& key, const Counts& count, const string& link = {}, bool archived = false) {
        auto& entry = rows[key];
        entry.add_row(count, link);
        entry.archived |= archived;
        if (rows.size() > (slot ? 256u : 4096u)) flush();
    }
    size_t size() {
        if (!writer) return rows.size();
        if (!rows.empty()) flush();
        auto q = db.prepare("SELECT count(*) FROM temp.ranked WHERE slot=? AND link=''");
        q.bind(1,slot);
        return q.step() ? size_t(q.i64(0)) : 0;
    }
    Json page(size_t offset, int limit, const string& sort = {}, bool asc = false) {
        Json result = Json::array();
        auto append = [&](const string& key,const Entry& entry) {
            auto row = entry.encode();
            row[slot ? "name" : "id"] = key;
            result.push_back(std::move(row));
        };
        if (!writer) {
            for (const auto* r : sorted_page(rows,sort,asc,offset,limit))
                append(r->first,r->second);
            return result;
        }
        if (!rows.empty()) flush();
        const string field = sort == "upload" ? "up" : sort == "download" ? "down" :
                             sort == "flows" ? "flows" : "up+down";
        auto q = db.prepare("SELECT id,up,down,flows,old FROM temp.ranked "
                            "WHERE slot=? AND link='' ORDER BY " + field + (asc ? " ASC" : " DESC") +
                            ",id LIMIT ? OFFSET ?");
        q.bind(1,slot).bind(2,limit).bind(3,int64_t(offset));
        auto links = db.prepare("SELECT link,up,down,flows FROM temp.ranked WHERE slot=? AND id=? AND link<>''");
        while (q.step()) {
            string key = q.text(0);
            Entry entry;
            entry.add({q.i64(1),q.i64(2),q.i64(3)});
            entry.archived = q.i64(4) != 0;
            if (!slot) {
                links.bind(1,slot).bind(2,key);
                while (links.step()) entry.paths.emplace(links.text(0),Counts{links.i64(1),links.i64(2),links.i64(3)});
                links.reset();
            }
            append(key,entry);
        }
        return result;
    }
};

struct Totals {
    Counts total, vpn, archived;
    Hours hours;
    Rows devices;
    Routes paths;
    std::array<Counts,4> levels{};
    void app(const string& id,const Counts& c) {
        if (id == "protocol:vpn") vpn.add(c);
        auto level = identification_level(id);
        for (size_t n = 0; n < levels.size(); ++n)
            if (level == Levels[n]) { levels[n].add(c); break; }
    }
};

void device_row(Rows& rows, const string& mac, const string& ip, const Counts& c, const string& link) {
    auto& row = rows[mac];
    if (ip > row.ip) row.ip = ip;
    row.add_row(c,link);
}

struct Detail {
    Ranking hosts;
    Rows devices;
    Detail(Database& db, int slot) : hosts(db,slot) {}
};

// Keep the cache disposable and independent from database schema changes.
// A revision marker is read in the same transaction as both source ranges.
// Include a digest over the aggregate payload and reject mismatched totals.
struct Weekly {
    string path;
    Json key;
    bool hit = false;
    static int64_t integer(const Json& n) {
        if (!n.is_number_integer() || (n.is_number_unsigned() && n.get<uint64_t>() > INT64_MAX)
            || n.get<int64_t>() < 0) throw std::runtime_error("Invalid cached counter");
        return n.get<int64_t>();
    }
    static Counts decode(const Json& row) {
        return {integer(row.at("upload")),integer(row.at("download")),integer(row.at("flows"))};
    }
    bool load(Classifier& classifier, Totals& totals, Rows& apps) {
        try {
            const auto blob = read_file(path,MaxCacheFile);
            uLongf size = MaxCacheJson;
            uLong input = blob.size();
            string raw(size,'\0');
            if (uncompress2(reinterpret_cast<Bytef*>(raw.data()),&size,
                            reinterpret_cast<const Bytef*>(blob.data()),&input) != Z_OK ||
                input != blob.size() || size < 64) return false;
            raw.resize(size);
            View payload(raw.data()+64,raw.size()-64);
            if (sha256(payload) != raw.substr(0,64)) return false;
            auto doc = parse_json(payload);
            if (!doc.is_array() || doc.size() != 5 || key != doc[0] ||
                !doc[1].is_object() || doc[1].size() > 4096 || !doc[2].is_object() ||
                doc[2].size() > 1024 || !doc[3].is_array() || doc[3].size() > MaxCachedBuckets) return false;
            Totals out;
            Rows saved;
            Counts app_total, timeline_total;
            Routes app_routes;
            for (size_t k : {size_t(1),size_t(2)}) {
                for (auto it = doc[k].begin(); it != doc[k].end(); ++it) {
                    const auto& row = it.value();
                    auto counts = decode(row);
                    Entry& entry = (k == 1 ? saved : out.devices)[it.key()];
                    entry.add(counts);
                    if (k == 1) {
                        app_total.add(counts);
                        out.app(it.key(),counts);
                    } else {
                        entry.ip = row.at("ip").get<string>();
                        out.total.add(counts);
                    }
                    if (row.contains("tunnel_paths")) {
                        const auto& paths = row.at("tunnel_paths");
                        if (!paths.is_object()) return false;
                        Counts partial;
                        for (auto p = paths.begin(); p != paths.end(); ++p) {
                            auto c = decode(p.value());
                            entry.paths[p.key()] = c;
                            (k == 1 ? app_routes : out.paths)[p.key()].add(c);
                            partial.add(c);
                        }
                        if (partial.upload > counts.upload || partial.download > counts.download ||
                            partial.flows > counts.flows) return false;
                    }
                }
            }
            const auto end = integer(key.at(2));
            for (const auto& values : doc[3]) {
                if (!values.is_array() || values.size() != 4) return false;
                auto bucket = integer(values[0]);
                if (bucket < end-History || bucket >= end-Live) return false;
                auto c = Counts{integer(values[1]),integer(values[2]),integer(values[3])};
                if (!out.hours.emplace(bucket,c).second) return false;
                timeline_total.add(c);
            }
            if (!(app_total == out.total) || !(timeline_total == out.total) || app_routes != out.paths) return false;
            for (auto i = doc[4].begin(); i != doc[4].end(); ++i) if (!saved.count(i.key())) return false;
            if (!classifier.restore_evidence(doc[4])) return false;
            totals = std::move(out);
            apps = std::move(saved);
            hit = true;
            return true;
        } catch (const std::exception&) { return false; }
    }
    void save(const Classifier& classifier,const Totals& totals,const Ranking& apps) const {
        if (apps.spilled() || apps.rows.size() > 4096 || totals.devices.size() > 1024 ||
            totals.hours.size() > MaxCachedBuckets) return;
        try {
            Json groups = Json::object(), devices = Json::object(), hours = Json::array();
            for (const auto& [id,e] : apps.rows) groups[id] = e.encode();
            for (const auto& [mac,e] : totals.devices) {
                auto row = e.encode();
                row["ip"] = e.ip;
                devices[mac] = std::move(row);
            }
            for (const auto& [t,c] : totals.hours)
                hours.push_back(Json::array({t,c.upload,c.download,c.flows}));
            Json data = Json::array();
            data.push_back(key);
            data.push_back(std::move(groups));
            data.push_back(std::move(devices));
            data.push_back(std::move(hours));
            data.push_back(classifier.evidence_snapshot());
            auto raw = data.dump();
            if (raw.size() > MaxCacheJson-64) return;
            raw.insert(0,sha256(raw));
            uLongf n = compressBound(raw.size());
            string blob(n,'\0');
            if (compress2(reinterpret_cast<Bytef*>(blob.data()),&n,
                          reinterpret_cast<const Bytef*>(raw.data()),raw.size(),1) != Z_OK || n > MaxCacheFile)
                return;
            blob.resize(n);
            atomic_write(path,blob);
        } catch (const std::exception&) {} // Caching never makes a valid report fail.
    }
};

struct Selection {
    string app, link;
    Detail* detail = nullptr;
};

View text(const Statement& stmt, int index) {
    const auto* p = sqlite3_column_text(stmt.get(),index);
    if (!p) return {};
    return {reinterpret_cast<const char*>(p),size_t(sqlite3_column_bytes(stmt.get(),index))};
}

class Report {
    const Filters& q;
    Database& db;
    Classifier& classifier;
    bool compact, host_ids;
    string app_filter, term;
    std::map<string,Detail> expand;
    Totals totals;
    Ranking apps;
    Names latest;
    std::unordered_map<string,bool> search;
    struct Cached {
        int64_t app = 0, protocol = 0, host = 0;
        Selection result;
        bool valid = false;
    };
    std::vector<Cached> recent;
    const Names& names;

    bool matches(const string& id, View host) {
        if (!q.identification.empty() && identification_level(id) != q.identification) return false;
        if (!app_filter.empty() && id != app_filter) return false;
        if (term.empty() || lower_ascii(host).find(term) != string::npos) return true;
        auto it = search.find(id);
        if (it != search.end()) return it->second;
        bool accepts = classifier.searchable_name_matches(id,term);
        if (search.size() < 1024) search.emplace(id,accepts);
        return accepts;
    }

    Selection select(View native, View host, View protocol, bool archive) {
        auto [proto,link] = compact ? protocol_path(protocol) : std::make_pair(string(protocol),string{});
        Match result;
        if (archive) {
            const auto category = protocol_category(proto);
            if (category == "vpn" || (native == "Unknown" && !category.empty()))
                result = classifier.resolve("Unknown",{},proto);
            else {
                result.id = report_id(native);
                if (result.id != native && native.substr(0,7) == "netify.") {
                    result.source = "Netify";
                    result.reason = "native_label";
                }
            }
        } else result = classifier.resolve(native,host,proto);
        if (!matches(result.id,host)) return {};
        classifier.record(result);
        auto detail = expand.find(result.id);
        return {std::move(result.id),std::move(link),detail == expand.end() ? nullptr : &detail->second};
    }

    // The 0.5.x schema already interns dimensions. Cache only numeric keys.
    // A replacement or collision causes a fresh lookup, never misattribution.
    const Selection& cached(const Statement& row) {
        int64_t app = row.i64(9), proto = row.i64(10), host = row.i64(11);
        const size_t hash = uint64_t(host) ^ (uint64_t(app)*31 + uint64_t(proto)*1879);
        auto& slot = recent[hash % recent.size()];
        if (!slot.valid || slot.app != app || slot.protocol != proto || slot.host != host) {
            slot = {app,proto,host,select(text(row,3),text(row,5),text(row,4),false),true};
        }
        return slot.result;
    }

    void scan(int64_t start, bool archive = false) {
        string sql;
        if (archive) {
            sql = R"(SELECT 0,d.mac,d.ip,h.application,p.value,'',h.upload,h.download,h.flows
                FROM traffic_archive h JOIN traffic_devices d ON h.device_id=d.id
                JOIN traffic_protocols p ON h.protocol_id=p.id WHERE 1)";
        } else if (compact) {
            sql = "SELECT h.bucket,d.mac,d.ip,a.value,p.value,";
            sql += host_ids ? "n.value" : "h.host";
            sql += ",h.upload,h.download,h.flows";
            if (host_ids) sql += ",h.app_id,h.protocol_id,h.host_id";
            sql += R"( FROM hourly_data h JOIN traffic_devices d ON h.device_id=d.id
                JOIN traffic_apps a ON h.app_id=a.id JOIN traffic_protocols p ON h.protocol_id=p.id )";
            if (host_ids) sql += "JOIN traffic_hosts n ON h.host_id=n.id ";
            sql += "WHERE h.bucket>=?";
        } else sql = "SELECT bucket,mac,ip,application,protocol,host,upload,download,flows FROM hourly WHERE bucket>=?";
        if (!archive && q.hours) sql += " AND bucket<=?";
        if (!q.device.empty())
            sql += compact ? " AND h.device_id IN (SELECT id FROM traffic_devices WHERE mac=? OR ip=?)"
                           : " AND (mac=? OR ip=?)";
        auto rows = db.prepare(sql);
        int position = 1;
        if (!archive) {
            rows.bind(position++,start);
            if (q.hours) rows.bind(position++, cold ? q.end()-Live-1 : q.end());
        }
        if (!q.device.empty()) {
            rows.bind(position++,q.device);
            rows.bind(position,q.device);
        }
        while (rows.step()) {
            Selection one;
            const auto& selected = (host_ids && !archive) ? cached(rows)
                : (one = select(text(rows,3),text(rows,5),text(rows,4),archive));
            const auto& id = selected.app;
            if (id.empty()) continue;
            const string mac = rows.text(1), ip = rows.text(2);
            const Counts c{rows.i64(6),rows.i64(7),rows.i64(8)};
            apps.add(id,c,selected.link,archive);
            totals.app(id,c);
            device_row(totals.devices,mac,ip,c,selected.link);
            if (!selected.link.empty() && c.any()) totals.paths[selected.link].add(c);
            totals.total.add(c);
            if (archive) totals.archived.add(c);
            else if (!q.minutes) totals.hours[rows.i64(0)].add(c);
            if (auto* detail = selected.detail) {
                device_row(detail->devices,mac,ip,c,selected.link);
                if (!archive) {
                    auto host = rows.text(5);
                    if (!host.empty() && lower_ascii(host) != "unknown") detail->hosts.add(host,c);
                }
            }
        }
    }
    bool cold = false;

    Json label(const string& mac,const Entry& item) const {
        auto out = item.encode();
        auto latest_it = latest.find(mac);
        auto current = latest_it == latest.end() || latest_it->second.empty() ? item.ip : latest_it->second;
        auto ip = q.device.empty() || q.device == mac ? current : item.ip;
        auto name = names.find(mac);
        if (name == names.end() && ip == current) name = names.find(ip);
        out["mac"] = mac;
        out["ip"] = ip;
        out["name"] = name != names.end() ? name->second : ip.empty() ? mac : ip;
        return out;
    }

    Json choices() const {
        Json result = Json::array();
        auto all = db.prepare(compact ? "SELECT mac,MAX(ip) FROM traffic_devices GROUP BY mac ORDER BY mac"
                                      : "SELECT mac,MAX(ip) FROM hourly GROUP BY mac ORDER BY mac");
        while (all.step()) {
            string mac = all.text(0);
            auto it = latest.find(mac);
            string ip = it == latest.end() ? all.text(1) : it->second;
            auto name = names.find(mac);
            if (name == names.end()) name = names.find(ip);
            result.push_back({{"mac",mac},{"ip",ip},{"name",name == names.end() ? mac : name->second}});
        }
        return result;
    }

    static int page(int requested, size_t count) {
        return int(std::min<size_t>(requested,std::max<size_t>(1,(count+PageSize-1)/PageSize)));
    }

    void timeline(Json& output) const {
        if (q.minutes) return;
        auto& points = output["timeline"];
        int64_t step = Hour;
        if (!totals.hours.empty()) {
            const auto first = totals.hours.begin()->first;
            const auto last = std::max(q.end(), totals.hours.rbegin()->first);
            if (first < 0 || last > 253402300799LL) throw std::runtime_error("Invalid history timestamp");
            step *= std::max<int64_t>(1, ((last-first)/Hour+23)/24);
            while (last/step-first/step+1 > 24) step += Hour;
            auto cursor = totals.hours.begin();
            for (auto t = first/step*step; t <= last; t += step) {
                Counts value;
                for (; cursor != totals.hours.end() && cursor->first < t+step; ++cursor) value.add(cursor->second);
                points.push_back({{"bucket",t},{"upload",value.upload},{"download",value.download}});
            }
            output["timeline_range_start"] = std::max(q.start,first/step*step);
            output["timeline_range_end"] = std::max(q.now,last/step*step);
        }
        output["timeline_resolution_seconds"] = step;
    }
public:
    Report(Database& database,const Tables& tables,const Filters& request,Classifier& c,const Names& dhcp)
        : q(request), db(database), classifier(c), compact(tables.count("hourly_data")),
          host_ids(compact && db.scalar("SELECT COUNT(*) FROM pragma_table_info('hourly_data') WHERE name='host_id'")),
          app_filter(report_id(q.application)),term(lower_ascii(q.search)),apps(db,0),names(dhcp) {
        if (host_ids) recent.resize(1024);
        int slot = 1;
        for (const auto& id : q.expanded) expand.try_emplace(report_id(id),db,slot++);
        if (tables.count("device_latest")) {
            auto rows = db.prepare("SELECT mac,ip FROM device_latest");
            while (rows.step()) latest.emplace(rows.text(0),rows.text(1));
        }
    }

    void run(const Tables& tables,const string& path,Json& out) {
        int64_t start = q.start;
        if (q.hours == 168 && q.expanded.empty() && q.device.empty() && !q.filtered() && !q.minutes &&
            classifier.error.empty() && q.end()-start == History && tables.count("report_revision")) {
            auto rev = db.prepare("SELECT hour,token FROM report_revision WHERE id=1");
            if (rev.step() && rev.i64(0) == q.end()) {
                Weekly cache{path,Json::array({VERSION,classifier.rules_digest,q.end(),rev.text(1)})};
                if (!cache.load(classifier,totals,apps.rows)) {
                    cold = true;
                    scan(start);
                    cold = false;
                    cache.save(classifier,totals,apps);
                }
                out["history_cache_hit"] = cache.hit;
                start = q.end()-Live;
            }
        }
        if (compact || tables.count("hourly")) scan(start);
        const bool archive = compact && tables.count("traffic_archive");
        if (archive && !q.hours) scan(0,true);

        const size_t app_count = apps.size(), device_count = totals.devices.size();
        const int app_page = page(q.app_page,app_count), device_page = page(q.device_page,device_count);
        out["total"] = totals.total.json();
        out["vpn_total"] = totals.vpn.json();
        out["archived_total"] = totals.archived.json();
        out["tunnel_paths"] = paths_json(totals.paths);
        out["history_compacted"] = archive && db.scalar("SELECT EXISTS(SELECT 1 FROM traffic_archive)");
        out["archive_included"] = totals.archived.any();
        for (size_t i = 0; i < totals.levels.size(); ++i)
            out["classification_coverage"][Levels[i]] = totals.levels[i].json();
        out["app_count"] = app_count;
        out["app_page"] = app_page;
        out["device_count"] = device_count;
        out["device_page"] = device_page;
        out["device_choices"] = choices();
        auto& devices = out["devices"];
        for (auto* pair : sorted_page(totals.devices,q.sort,q.ascending,(device_page-1)*PageSize,PageSize))
            devices.push_back(label(pair->first,pair->second));
        out["applications"] = apps.page((app_page-1)*PageSize,PageSize,q.sort,q.ascending);
        for (auto& app : out["applications"]) {
            auto id = str(app,"id");
            app.update(classifier.describe(id));
            app["hosts"] = Json::array();
            app["devices"] = Json::array();
            const auto it = expand.find(id);
            if (it == expand.end()) continue;
            auto& detail = it->second;
            app["hosts"] = detail.hosts.page(0,5);
            for (auto* member : sorted_page(detail.devices,{},false,0,detail.devices.size()))
                app["devices"].push_back(label(member->first,member->second));
        }
        timeline(out);
    }
};
} // namespace

void traffic(Database& db,const Tables& tables,const Filters& q,Classifier& classifier,
             const Names& names,const string& cache_path,Json& response) {
    Report report(db,tables,q,classifier,names);
    report.run(tables,cache_path,response);
}

} // namespace bdpi::reporting
