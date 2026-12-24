#include "report.hpp"

#include "io.hpp"
#include "query.hpp"

#include <algorithm>
#include <charconv>
#include <map>
#include <optional>
#include <queue>
#include <sstream>
#include <tuple>
#include <sys/stat.h>

namespace bdpi {
namespace {
using namespace reporting;
using std::string;
using View = std::string_view;
constexpr int64_t Hour = 3600, Minute = 60;
constexpr int64_t RetentionMinutes = 120;
constexpr int CaptureGap = 1, Waiting = 2, Unattributed = 4;

string trim(View value,size_t chars) {
    constexpr View space = " \n\t\r\v\f";
    size_t first = value.find_first_not_of(space);
    if (first == View::npos) return {};
    size_t end = value.find_last_not_of(space) + 1, i = first;
    for (; i != end; ++i) {
        if ((static_cast<unsigned char>(value[i]) & 0xc0) != 0x80) {
            if (!chars) break;
            --chars;
        }
    }
    return string(value.substr(first,i-first));
}

int64_t integer(const Json& params,const string& key,int64_t missing,int64_t bad) {
    auto it = params.find(key);
    if (it == params.end()) return missing;
    if (it->is_number_integer()) return num(params,key,bad);
    if (it->is_boolean()) return it->get<bool>() ? 1 : 0;
    if (it->is_number_float()) {
        double value = it->get<double>();
        return value > -1e16 && value < 1e16 ? int64_t(value) : bad;
    }
    if (!it->is_string()) return bad;
    auto value = trim(it->get_ref<const string&>(),32);
    int64_t n = 0;
    const auto start = value.data() + (!value.empty() && value.front() == '+');
    auto end = value.data() + value.size();
    auto result = std::from_chars(start,end,n);
    return result.ec == std::errc{} && result.ptr == end ? n : bad;
}

// Older LuCI clients send just an app array, including the WAN section.
// The current UI asks for WAN details explicitly, avoiding a large ledger scan.
bool expanded_sections(const Json& params,Filters& q) {
    Json sections;
    try {
        const string raw = str(params,"expanded");
        sections = raw.empty() ? Json::array() : parse_json(raw);
    } catch (const std::exception&) { return false; }
    const auto* apps = &sections;
    const bool include = !sections.is_object() || flag(sections,"wan");
    if (sections.is_object()) apps = &sections["apps"];
    if (apps->is_array()) {
        int accepted = 0;
        for (const auto& id : *apps) {
            if (!id.is_string()) continue;
            q.expanded.emplace(id.get<string>());
            if (++accepted == 10) break;
        }
    }
    return include;
}

Names device_names(const Paths& paths) {
    Names names;
    try {
        std::istringstream data(read_file(paths("/tmp/dhcp.leases"), 1024*1024));
        string line;
        while (std::getline(data,line)) {
            std::istringstream row(line);
            string time, mac, ip, name;
            if (row >> time >> mac >> ip >> name && name != "*") {
                names[lower_ascii(mac)] = name;
                names[ip] = name;
            }
        }
    } catch (const std::system_error&) {}
    return names;
}

bool footprint(const string& path,Json& storage) {
    try {
        secure_database(path,false);
        int64_t used = 0;
        for (const auto& pair : {std::pair{"","database_bytes"}, std::pair{"-wal","wal_bytes"},
                                std::pair{"-shm","shm_bytes"}}) {
            struct stat info{};
            if (lstat((path+pair.first).c_str(),&info)) {
                if (errno == ENOENT && *pair.first) continue;
                io_error(path);
            }
            storage[pair.second] = info.st_size;
            used += info.st_size;
        }
        storage["used_bytes"] = used;
        return true;
    } catch (const std::system_error& ex) {
        if (ex.code().value() != ENOENT) storage["error"] = ex.what();
        return false;
    }
}

void start_snapshot(Database& db,const string& path) {
    // A clean shutdown can remove both WAL sidecars. Some SQLite builds
    // cannot open that state from a read-only descriptor even when the
    // directory is writable. Let SQLite initialize its own sidecars under
    // locking, with SQL writes forbidden and no permission to create the DB.
    // Never use immutable=1: collection can resume during this report.
    constexpr auto sql = "PRAGMA temp_store=FILE; PRAGMA temp.cache_size=-256; PRAGMA cache_size=-1024";
    try { db.exec(sql); }
    catch (const std::runtime_error&) {
        if (sqlite3_errcode(db.get()) != SQLITE_CANTOPEN) throw;
        secure_database(path,false);
        for (auto suffix : {"-wal","-shm","-journal"}) {
            struct stat s{};
            if (!lstat((path + suffix).c_str(),&s) || errno != ENOENT) throw;
        }
        int flags = SQLITE_OPEN_READWRITE;
#ifdef SQLITE_OPEN_NOFOLLOW
        flags |= SQLITE_OPEN_NOFOLLOW;
#endif
        sqlite3* aux = nullptr;
        int rc = sqlite3_open_v2(path.c_str(),&aux,flags,nullptr);
        std::unique_ptr<sqlite3,decltype(&sqlite3_close_v2)> guard(aux,sqlite3_close_v2);
        sql_check(aux,rc);
        sql_check(aux,sqlite3_exec(aux,"PRAGMA query_only=ON; SELECT 1 FROM sqlite_master LIMIT 1",
                                  nullptr,nullptr,nullptr));
        db.exec(sql);
    }
    db.exec("BEGIN");
}

Tables history_bounds(Database& db,const Filters& q,Json& response) {
    Tables tables;
    auto rows = db.prepare("SELECT name FROM sqlite_master WHERE type='table'");
    while (rows.step()) tables.emplace(rows.text(0));
    int64_t first = q.now,last = q.now;
    for (string name : {tables.count("hourly_data") ? "hourly_data" : "hourly", "interface_hourly",
                        "wan_hourly","traffic_archive","interface_archive","wan_archive"}) {
        if (!tables.count(name)) continue;
        const bool archived = name.find("_archive") != string::npos;
        if (!q.hours) {
            auto row = db.prepare("SELECT MIN(" + string(archived ? "first_bucket" : "bucket") + ") FROM " + name);
            if (row.step() && !row.null(0)) first = std::min(first,row.i64(0));
        }
        last = std::max(last,db.scalar("SELECT MAX(" + string(archived ? "last_bucket" : "bucket") + ") FROM " + name));
    }
    if (!q.hours) {
        response["range_start"] = first;
        response["range_end"] = last;
    }
    if (last / Hour > q.now / Hour) {
        response["clock_anomaly"] = true;
        response["clock_warning"] = "Retained records extend beyond the current system time.";
    }
    return tables;
}

void minutes(Database& db,const Tables& tables,const Filters& q,int64_t begin,Json& response) {
    const int64_t last = q.now/Minute*Minute;
    begin = std::max<int64_t>({0,begin/Minute*Minute,last-(RetentionMinutes-1)*Minute});
    response["timeline_range_start"] = begin;
    if (!tables.count("device_minutes") || !tables.count("minute_coverage")) return;
    response["minute_history_available"] = true;
    struct Point {
        bool have = false, issue = false, pending = false;
        int64_t up = 0, down = 0, mask = 0, fault = 0, affected = 0;
    };
    std::map<int64_t,Point> points;
    auto indexed = [&](string sql) {
        auto s = db.prepare(sql);
        s.bind(1,begin).bind(2,last);
        if (!q.device.empty()) s.bind(3,q.device).bind(4,q.device);
        return s;
    };
    auto amounts = indexed("SELECT bucket,SUM(upload),SUM(download) FROM device_minutes WHERE bucket BETWEEN ? AND ?" +
        string(q.device.empty() ? "" : " AND device_id IN (SELECT id FROM traffic_devices WHERE mac=? OR ip=?)") +
        " GROUP BY bucket");
    while (amounts.step()) {
        auto& p = points[amounts.i64(0)];
        p.have = true;
        p.up = amounts.i64(1);
        p.down = amounts.i64(2);
    }
    auto coverage = db.prepare("SELECT bucket,mask,fault FROM minute_coverage WHERE bucket BETWEEN ? AND ?");
    coverage.bind(1,begin).bind(2,last);
    while (coverage.step()) {
        auto& p = points[coverage.i64(0)];
        p.mask = coverage.i64(1);
        p.fault = coverage.i64(2);
    }
    if (tables.count("minute_issues")) {
        auto issues = indexed("SELECT bucket,COUNT(DISTINCT CASE WHEN state=1 THEN mac END),MAX(state=2) "
                              "FROM minute_issues WHERE bucket BETWEEN ? AND ?" +
                              string(q.device.empty() ? "" : " AND (mac=? OR ip=?)") + " GROUP BY bucket");
        while (issues.step()) {
            auto& p = points[issues.i64(0)];
            p.issue = true;
            p.affected = issues.i64(1);
            p.pending = issues.i64(2);
        }
    }
    for (int64_t t = begin; t <= last; t += Minute) {
        const auto& p = points[t];
        const auto expected_seconds = std::min(Minute,q.now-t);
        const auto expected = (int64_t(1)<<expected_seconds) - 1;
        const auto observed = p.mask & expected;
        const int seconds = __builtin_popcountll(uint64_t(observed));
        const bool live = t == last && expected_seconds - seconds <= 4 &&
                          observed == (int64_t(1)<<seconds)-1 && !(p.fault & CaptureGap);
        const bool capture = !live && ((p.fault & CaptureGap) || !p.mask || observed != expected);
        const bool missing = !p.have && (!p.mask || p.fault || p.issue);
        const bool waiting = p.pending || (p.fault & Waiting);
        const char* state = missing ? "missing" : capture ? "partial" : p.affected ? "attribution" :
                            waiting ? "waiting" : p.fault & Unattributed ? "unattributed" :
                            live && observed != expected ? "live" : "complete";
        Json point = {{"bucket",t},{"upload",missing ? Json(nullptr) : Json(p.up)},
                      {"download",missing ? Json(nullptr) : Json(p.down)},{"coverage",state},
                      {"covered",!missing},{"observed_seconds",seconds}};
        Json issues = Json::array();
        if (capture) issues.push_back("capture");
        if (p.affected) {
            issues.push_back("device");
            point["affected_devices"] = p.affected;
        }
        if (waiting) issues.push_back("waiting");
        if (p.fault & Unattributed) issues.push_back("unattributed");
        if (!issues.empty()) {
            point["issue"] = issues.front();
            point["issues"] = std::move(issues);
        }
        if (live) point["recording"] = true;
        response["timeline"].push_back(std::move(point));
    }
}

struct Interface {
    int64_t upload, download, since, until, resets;
    Json counters() const { return {{"upload",upload},{"download",download}}; }
};
using Interfaces = std::map<string,Interface>;

Interfaces interfaces(Database& db,const Tables& tables,const Filters& q,Json& response) {
    Interfaces meters;
    auto collect = [&](Statement& rows) {
        while (rows.step()) {
            Interface incoming{rows.i64(1),rows.i64(2),rows.i64(3),rows.i64(4),rows.i64(5)};
            auto [it,created] = meters.emplace(rows.text(0),incoming);
            if (!created) {
                auto& dest = it->second;
                dest.upload += incoming.upload;
                dest.download += incoming.download;
                dest.resets += incoming.resets;
                dest.since = std::min(dest.since,incoming.since);
                dest.until = std::max(dest.until,incoming.until);
            }
        }
    };
    if (tables.count("interface_hourly")) {
        auto rows = db.prepare("SELECT name,SUM(upload),SUM(download),MIN(since),MAX(until),SUM(resets) "
                               "FROM interface_hourly WHERE bucket>=?" +
                               string(q.hours ? " AND bucket<=?" : "") + " GROUP BY name ORDER BY name");
        rows.bind(1,q.start);
        if (q.hours) rows.bind(2,q.end());
        collect(rows);
    }
    if (tables.count("interface_archive")) {
        if (db.scalar("SELECT EXISTS(SELECT 1 FROM interface_archive)")) response["history_compacted"] = true;
        if (!q.hours) {
            auto rows = db.prepare("SELECT name,upload,download,since,until,resets FROM interface_archive");
            collect(rows);
        }
    }
    for (const auto& [name,value] : meters) {
        auto row = value.counters();
        row.update(Json{{"name",name}, {"since",value.since}, {"until",value.until}, {"resets",value.resets}});
        const auto separator = name.find('/',7);
        if (name.compare(0,7,"tunnel/") == 0 && separator != string::npos) {
            row["kind"] = name.substr(7,separator-7);
            row["name"] = name.substr(separator+1);
            response["tunnels"].push_back(std::move(row));
        } else response["interfaces"].push_back(std::move(row));
    }
    return meters;
}

struct WanDetail {
    string category, evidence, device, peer, protocol;
    bool archived = false;
    Counts count;

    // A single range has unique endpoint tuples. Add the normalized
    // attributes only as tie breakers when merging several ranges.
    auto key() const { return std::tie(device,peer,protocol,category,evidence,archived); }
    auto tie() const { return std::tie(peer,category,evidence,device,protocol,archived); }
};

struct WanEntry {
    Counts totals;
    std::map<string,Counts> categories;
    std::vector<WanDetail> best;
    Counts local;
    bool archived = false, has_local = false;
    uint64_t uncertain = 0;
    struct HourSample {
        Counts counts;
        bool unknown = false;
    };
    std::map<int64_t,HourSample> hours;

    void add(WanDetail row) {
        const auto& c = row.count;
        totals.add(c);
        categories[row.category].add(c);
        if (row.evidence == "conntrack_local_tuple") { local.add(c); has_local = true; }
        if (row.evidence == "missing_metadata" || row.evidence == "direction_unconfirmed")
            uncertain += c.metric();
        archived |= row.archived;
        auto better = [](const WanDetail& a, const WanDetail& b) {
            const auto x = a.count.metric(), y = b.count.metric();
            return x != y ? x > y : a.tie() < b.tie();
        };
        if (best.size() == 10 && !better(row,best.back())) return;
        auto pos = std::lower_bound(best.begin(),best.end(),row,better);
        best.insert(pos,std::move(row));
        if (best.size() > 10) best.pop_back();
    }

    Json finish(const string& link,const Interfaces& meters,Statement* lookup) const {
        Json item = {{"name",link},{"upload",totals.upload},{"download",totals.download},
                     {"events",totals.flows},{"categories",Json::object()},{"details",Json::array()},
                     {"archived",archived},{"direction_unconfirmed_bytes",uncertain}};
        for (const char* k : {"forwarded","proxy","tunnel","router","unattributed"}) {
            auto it = categories.find(k);
            auto c = it == categories.end() ? Counts{} : it->second;
            item["categories"][k] = {{"upload",c.upload},{"download",c.download}};
        }
        if (has_local) item["router_unidentified"] = {{"upload",local.upload},{"download",local.download}};
        for (const auto& d : best)
            item["details"].push_back({{"category",d.category},{"evidence",d.evidence},{"device",d.device},
                {"peer",d.peer},{"protocol",d.protocol},{"upload",d.count.upload},
                {"download",d.count.download},{"archived",d.archived}});
        auto meter = meters.find(link);
        if (meter != meters.end() && link.compare(0,7,"tunnel/") != 0) {
            const auto& x = meter->second;
            if (!uncertain) item["residual"] = {{"upload",x.upload-totals.upload},
                                                {"download",x.download-totals.download}};
            item["interface_total"] = x.counters();
            item["interface_since"] = x.since;
            item["interface_until"] = x.until;
        }
        auto& series = item["hours"] = Json::array();
        for (const auto& [bucket, sample] : hours) {
            const auto& c = sample.counts;
            Json hour = {{"bucket",bucket},{"upload",c.upload},{"download",c.download}};
            if (lookup && !sample.unknown) {
                lookup->bind(1,bucket).bind(2,link);
                if (lookup->step() && !lookup->null(0)) {
                    hour["interface_upload"] = lookup->i64(0);
                    hour["interface_download"] = lookup->i64(1);
                    hour["residual_upload"] = lookup->i64(0)-c.upload;
                    hour["residual_download"] = lookup->i64(1)-c.download;
                }
                lookup->reset();
            }
            series.push_back(std::move(hour));
        }
        return item;
    }
};

// A multi-day GROUP BY over all WAN endpoints can consume more than 60 MiB
// of SQLite scratch on tmpfs. Use the WITHOUT ROWID primary key instead.
// Each (hour,interface,category,evidence) range is already sorted by
// (device,peer,protocol). Reuse two prepared statements for all ranges.
struct WanRange {
    int64_t bucket;
    string category,evidence;
    bool done = false;
    std::vector<WanDetail> page;
    size_t index = 0;

    const WanDetail& head() const { return page[index]; }

    void refill(const string& link,Statement& first,Statement& next,int page_size,WanEntry& report) {
        const bool archived = bucket < 0;
        auto& stmt = page.empty() ? first : next;
        int k = 1;
        if (!archived) stmt.bind(k++,bucket);
        stmt.bind(k++,link);
        stmt.bind(k++,category);
        stmt.bind(k++,evidence);
        if (!page.empty()) {
            const auto& last = page.back();
            stmt.bind(k++,last.device);
            if (!archived) stmt.bind(k++,last.peer);
            stmt.bind(k++,last.protocol);
        }
        stmt.bind(k,page_size);
        page.clear();
        index = 0;
        Counts sum;
        while (stmt.step()) {
            auto protocol = stmt.text(2);
            const bool vpn = evidence == "observed_vpn_protocol" ||
                (evidence != "missing_metadata" && evidence != "direction_unconfirmed" &&
                 protocol_category(protocol) == "vpn");
            page.push_back({vpn ? "tunnel" : category, vpn ? "observed_vpn_protocol" : evidence,
                            stmt.text(0),stmt.text(1),std::move(protocol),archived,
                            {stmt.i64(3),stmt.i64(4),stmt.i64(5)}});
            sum.add(page.back().count);
        }
        stmt.reset();
        done = int(page.size()) < page_size;
        if (!archived) {
            auto& hour = report.hours[bucket];
            hour.counts.add(sum);
            hour.unknown |= evidence == "missing_metadata" || evidence == "direction_unconfirmed";
            if (report.hours.size() > 168) report.hours.erase(report.hours.begin());
        }
    }
};

void wan_source(Database& db,const Filters& q,bool archive,std::map<string,WanEntry>& reports) {
    const string table = archive ? "wan_archive" : "wan_hourly";
    const string prefix = archive ? "interface,category,evidence" : "bucket,interface,category,evidence";
    const string upper = !archive && q.hours ? " AND bucket<=?" : "";
    // First seek over distinct prefix ranges without visiting their bodies.
    const auto columns = "SELECT " + string(archive ? "-1," : "") + prefix + " FROM " + table;
    const auto limit = " ORDER BY " + prefix + " LIMIT 1";
    auto head = db.prepare(columns + (archive ? "" : " WHERE bucket>=?") + upper + limit);
    auto tail = db.prepare(columns + " WHERE (" + prefix + ")>" + (archive ? "(?,?,?)" : "(?,?,?,?)")
                           + upper + limit);
    if (!archive) {
        head.bind(1,q.start);
        if (q.hours) head.bind(2,q.end());
    }
    std::map<string,std::vector<WanRange>> streams;
    auto* cursor = &head;
    while (cursor->step()) {
        auto bucket = cursor->i64(0);
        auto link = cursor->text(1);
        auto& ranges = streams[link];
        ranges.push_back({bucket,cursor->text(2),cursor->text(3),false,{}});
        cursor->reset();
        cursor = &tail;
        int n = 1;
        if (!archive) tail.bind(n++,bucket);
        tail.bind(n++,link);
        tail.bind(n++,ranges.back().category);
        tail.bind(n++,ranges.back().evidence);
        if (!archive && q.hours) tail.bind(n,q.end());
    }
    const string base = "SELECT device," + string(archive ? "''" : "peer") +
        ",protocol,upload,download,events FROM " + table + " WHERE " +
        (archive ? "" : "bucket=? AND ") + "interface=? AND category=? AND evidence=?";
    const string order = archive ? "device,protocol" : "device,peer,protocol";
    auto first = db.prepare(base+" ORDER BY "+order+" LIMIT ?");
    auto next = db.prepare(base+" AND ("+order+") > "+(archive ? "(?,?)" : "(?,?,?)")+
                           " ORDER BY "+order+" LIMIT ?");
    for (auto& pair : streams) {
        const auto& link = pair.first;
        auto& report = reports[link];
        // Sparse ranges (e.g. one router event per hour) should not force
        // busy streams to seek the index every one or two rows. Grow pages
        // lazily, in powers of two, with a shared limit per interface.
        int width = 32;
        while (width > 1 && pair.second.size() > 32768u / width) width /= 2;
        auto after = [](const WanRange* a,const WanRange* b) { return a->head().key() > b->head().key(); };
        std::priority_queue<WanRange*,std::vector<WanRange*>,decltype(after)> queue(after);
        for (auto& range : pair.second) {
            range.refill(link,first,next,width,report);
            if (range.page.empty()) continue;
            queue.push(&range);
        }
        while (!queue.empty()) {
            WanDetail item = queue.top()->head();
            item.count = {};
            do {
                auto& part = *queue.top();
                queue.pop();
                item.count.add(part.head().count);
                if (++part.index == part.page.size()) {
                    if (part.done) continue;
                    part.refill(link,first,next,width,report);
                    if (part.page.empty()) continue;
                }
                queue.push(&part);
            } while (!queue.empty() && queue.top()->head().key() == item.key());
            report.add(std::move(item));
        }
        pair.second.clear();
    }
}

void wan(Database& db,const Tables& tables,const Filters& q,const Interfaces& meters,Json& response) {
    if (!tables.count("wan_hourly")) return;
    db.exec("PRAGMA cache_size=-2048");
    std::map<string,WanEntry> reports;
    wan_source(db,q,false,reports);
    if (!q.hours && tables.count("wan_archive")) wan_source(db,q,true,reports);
    std::optional<Statement> kernel;
    if (tables.count("interface_hourly"))
        kernel.emplace(db.get(),"SELECT upload,download FROM interface_hourly WHERE bucket=? AND name=?");
    for (const auto& [name,report] : reports)
        response["wan_interfaces"].push_back(report.finish(name,meters,kernel ? &*kernel : nullptr));
}

} // namespace

Json summary(const Paths& paths,const Json& params) {
    auto guard=history_lock(paths,false);
    Filters q;
    q.hours = std::max<int64_t>(0,integer(params,"hours",0,24));
    q.device = lower_ascii(str(params,"device"));
    q.search = trim(str(params,"search"),128);
    q.application = trim(str(params,"application"),512);
    for (const auto* level : Levels)
        if (str(params,"identification") == level) q.identification = level;
    q.app_page = int(std::clamp<int64_t>(integer(params,"app_page",1,1),1,100000));
    q.device_page = int(std::clamp<int64_t>(integer(params,"device_page",1,1),1,100000));
    q.sort = str(params,"sort");
    q.ascending = str(params,"direction") == "asc";
    bool include_wan = expanded_sections(params,q);
    auto trend = str(params,"trend");
    if (trend != "recent" && !(trend == "hour" && q.hours == 1)) trend = "range";
    q.minutes = trend != "range" && !q.filtered();
    q.now = int64_t(wall_time());
    if (q.hours && q.hours <= q.now/Hour+1) q.start = q.end()-(q.hours-1)*Hour;
    auto begin = q.minutes && trend == "recent" ? std::max<int64_t>(0,(q.now/Minute-59)*Minute) : q.start;
    auto cfg = read_settings(paths);
    auto control = control_status(paths,cfg["enabled"]);
    control["config_error"] = cfg["config_error"];
    auto selected = cfg["interface"];
    const auto path = paths("/tmp/netify-stats/stats.db");
    Json storage = {{"database_bytes",0},{"wal_bytes",0},{"shm_bytes",0},{"used_bytes",0},
                    {"max_storage_mib",cfg["max_storage_mib"]},{"error",cfg["storage_error"]}};
    bool available = footprint(path,storage);
    Classifier classifier(paths("/usr/share/netify-stats/community-rules.json"));
    Json coverage = Json::object();
    for (const auto* name : Levels) coverage[name] = Counts{}.json();
    auto collector = optional_json(paths("/tmp/netify-stats/status.json"),256*1024);
    if (!collector.is_object()) collector = Json::object();
    Json response = {
        {"version",VERSION}, {"enabled",cfg["enabled"]}, {"config_error",cfg["config_error"]},
        {"control",std::move(control)}, {"update",update_status(paths)},
        {"rules_revision",classifier.revision}, {"rules_error",classifier.error},
        {"rules_sources",classifier.sources}, {"hours",q.hours}, {"device",q.device},
        {"identification",q.identification}, {"search",q.search}, {"application",q.application},
        {"generated_at",q.now}, {"range_start",q.start}, {"range_end",q.now},
        {"clock_anomaly",false}, {"clock_warning",""}, {"resolution_seconds",Hour},
        {"collector",std::move(collector)}, {"total",Counts{}.json()},
        {"classification_coverage",std::move(coverage)}, {"timeline",Json::array()}, {"trend_mode",trend},
        {"trend_fallback",trend != "range" && q.filtered() ? "filtered" : ""},
        {"timeline_source",q.minutes ? "device_minutes" : "hourly"},
        {"timeline_resolution_seconds",q.minutes ? Minute : Hour},
        {"timeline_range_start",begin}, {"timeline_range_end",q.now}, {"minute_history_available",false},
        {"devices",Json::array()}, {"applications",Json::array()}, {"hosts",Json::array()},
        {"interfaces",Json::array()}, {"tunnels",Json::array()},
        {"wan_interfaces",include_wan ? Json::array() : Json(nullptr)}, {"window_mode","hour_buckets"},
        {"vpn_total",Counts{}.json()}, {"interface_choices",interface_choices(paths)},
        {"selected_interface",selected},
        {"active_interfaces",str(cfg,"interface").empty() ? Json::array() : Json::array({selected})},
        {"storage",std::move(storage)}
    };
    if (!available) return response;
    auto names = device_names(paths);
    Database db(path,true);
    start_snapshot(db,path);
    auto tables = history_bounds(db,q,response);
    traffic(db,tables,q,classifier,names,paths("/tmp/netify-stats/week.cache"),response);
    if (q.minutes) minutes(db,tables,q,begin,response);
    auto meters = interfaces(db,tables,q,response);
    if (include_wan && q.device.empty() && !q.filtered()) wan(db,tables,q,meters,response);
    db.exec("COMMIT");
    return response;
}

} // namespace bdpi
