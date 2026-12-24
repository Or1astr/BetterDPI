#include "storage.hpp"
#include "classify.hpp"
#include "minute.hpp"
#include "io.hpp"

#include <array>
#include <cerrno>
#include <cstring>
#include <sys/stat.h>

namespace bdpi::meter {
namespace {

constexpr I mib = 1024 * 1024, retention = 7 * 86400;
constexpr int batch = 256, scan = 512;
constexpr double work_slice = .05;

void host_key(sqlite3_context* ctx, int, sqlite3_value** args) {
    try {
        auto* value = sqlite3_value_text(args[0]);
        if (!value) return sqlite3_result_error(ctx, "Invalid host",-1);
        auto raw = blake2b8({reinterpret_cast<const char*>(value),size_t(sqlite3_value_bytes(args[0]))});
        if (raw.size() != 8) return sqlite3_result_error(ctx, "Invalid host key",-1);
        sqlite3_result_blob(ctx,raw.data(),8,SQLITE_TRANSIENT);
    } catch (...) { sqlite3_result_error_nomem(ctx); }
}

std::string view(const std::string& data) {
    return R"(SELECT h.bucket,d.mac,d.ip,a.value AS application,p.value AS protocol,
        n.value AS host,h.upload,h.download,h.flows FROM )" + data + R"( h
        JOIN traffic_devices d ON d.id=h.device_id JOIN traffic_apps a ON a.id=h.app_id
        JOIN traffic_protocols p ON p.id=h.protocol_id JOIN traffic_hosts n ON n.id=h.host_id)";
}

// Compare the original and reconstructed rows directly, including types and
// full host strings. No user data leaves the database during an upgrade.
void verify_legacy(Database& db) {
    const char order[] = " ORDER BY bucket,mac,ip,application,protocol,host";
    auto a = db.prepare(std::string("SELECT * FROM hourly")+order);
    auto b = db.prepare(view("hourly_v3")+order);
    for (;;) {
        bool have_a = a.step();
        if (have_a != b.step()) throw std::runtime_error("Statistics migration changed row count");
        if (!have_a) return;
        for (int i=0; i<9; ++i) {
            if (sqlite3_column_type(a.get(),i)!=sqlite3_column_type(b.get(),i) ||
                a.text(i)!=b.text(i))
                throw std::runtime_error("Statistics migration changed a value");
        }
    }
}

void build_hourly(Database& db, bool fresh, bool old_view) {
    if (old_view && (db.prepare("PRAGMA foreign_key_check").step() ||
                     db.scalar("SELECT COUNT(*) FROM hourly") != db.scalar("SELECT COUNT(*) FROM hourly_data")))
        throw std::runtime_error("Statistics foreign-key integrity check failed");
    if (!old_view) {
        db.exec(R"(
            CREATE TABLE traffic_devices(id INTEGER PRIMARY KEY,mac TEXT NOT NULL,ip TEXT NOT NULL,UNIQUE(mac,ip));
            CREATE TABLE traffic_apps(id INTEGER PRIMARY KEY,value TEXT NOT NULL UNIQUE);
            CREATE TABLE traffic_protocols(id INTEGER PRIMARY KEY,value TEXT NOT NULL UNIQUE);
        )");
        if (!fresh) db.exec(R"(
            INSERT INTO traffic_devices(mac,ip) SELECT DISTINCT mac,ip FROM hourly;
            INSERT INTO traffic_apps(value) SELECT DISTINCT application FROM hourly;
            INSERT INTO traffic_protocols(value) SELECT DISTINCT protocol FROM hourly;
        )");
    }
    db.exec(R"(
        CREATE TABLE traffic_hosts(id INTEGER PRIMARY KEY,value TEXT NOT NULL,lookup_hash BLOB NOT NULL);
        CREATE INDEX traffic_host_lookup ON traffic_hosts(lookup_hash);
        CREATE TABLE hourly_v3(
          bucket INTEGER NOT NULL,device_id INTEGER NOT NULL REFERENCES traffic_devices(id),
          app_id INTEGER NOT NULL REFERENCES traffic_apps(id),
          protocol_id INTEGER NOT NULL REFERENCES traffic_protocols(id),
          host_id INTEGER NOT NULL REFERENCES traffic_hosts(id),
          upload INTEGER NOT NULL,download INTEGER NOT NULL,flows INTEGER NOT NULL,
          PRIMARY KEY(bucket,device_id,app_id,protocol_id,host_id)) WITHOUT ROWID;
    )");
    if (!fresh) {
        db.exec(R"(
            INSERT INTO traffic_hosts(value,lookup_hash) SELECT DISTINCT host,netify_host_key(host) FROM hourly;
            INSERT INTO hourly_v3 SELECT h.bucket,d.id,a.id,p.id,n.id,h.upload,h.download,h.flows
            FROM hourly h JOIN traffic_devices d ON h.mac=d.mac AND h.ip=d.ip
            JOIN traffic_apps a ON h.application=a.value JOIN traffic_protocols p ON p.value=h.protocol
            JOIN traffic_hosts n ON n.lookup_hash=netify_host_key(h.host) AND n.value=h.host;
        )");
        verify_legacy(db);
        db.exec(old_view ? "DROP VIEW hourly; DROP TABLE hourly_data" : "DROP TABLE hourly");
    }
    db.exec("ALTER TABLE hourly_v3 RENAME TO hourly_data; CREATE VIEW hourly AS " + view("hourly_data"));
    db.exec(R"(
        CREATE TRIGGER hourly_insert INSTEAD OF INSERT ON hourly BEGIN
            INSERT OR IGNORE INTO traffic_devices(mac,ip) VALUES (NEW.mac,NEW.ip);
            INSERT OR IGNORE INTO traffic_apps(value) VALUES (NEW.application);
            INSERT OR IGNORE INTO traffic_protocols(value) VALUES (NEW.protocol);
            INSERT INTO traffic_hosts(value,lookup_hash) SELECT NEW.host,netify_host_key(NEW.host)
                WHERE NOT EXISTS (SELECT 1 FROM traffic_hosts
                    WHERE lookup_hash=netify_host_key(NEW.host) AND value=NEW.host);
            INSERT INTO hourly_data VALUES (NEW.bucket,
                (SELECT id FROM traffic_devices WHERE mac=NEW.mac AND ip=NEW.ip),
                (SELECT id FROM traffic_apps WHERE value=NEW.application),
                (SELECT id FROM traffic_protocols WHERE value=NEW.protocol),
                (SELECT id FROM traffic_hosts WHERE lookup_hash=netify_host_key(NEW.host) AND value=NEW.host),
                NEW.upload,NEW.download,NEW.flows)
            ON CONFLICT(bucket,device_id,app_id,protocol_id,host_id) DO UPDATE SET
                upload=upload+excluded.upload, download=download+excluded.download, flows=flows+excluded.flows;
        END;
    )");
}

struct Dimension { const char* table; const char* column; };
constexpr std::array<Dimension,4> dimensions = {{
    {"traffic_devices","device_id"}, {"traffic_apps","app_id"},
    {"traffic_protocols","protocol_id"}, {"traffic_hosts","host_id"}
}};

void ensure_refs(Database& db) {
    if (db.scalar(R"(SELECT COUNT(*) FROM sqlite_master WHERE (type='table' AND name='hourly_label_refs')
                       OR (type='trigger' AND tbl_name='hourly_data'
                       AND name IN ('label_insert','label_delete','label_change')))") != 4) {
        db.exec(R"(
            DROP TRIGGER IF EXISTS label_insert;
            DROP TRIGGER IF EXISTS label_delete;
            DROP TRIGGER IF EXISTS label_change;
            CREATE TABLE IF NOT EXISTS hourly_label_refs(
                app_id INTEGER NOT NULL,protocol_id INTEGER NOT NULL,refs INTEGER NOT NULL CHECK(refs>=0),
                PRIMARY KEY(app_id,protocol_id)) WITHOUT ROWID;
            DELETE FROM hourly_label_refs;
            INSERT INTO hourly_label_refs SELECT app_id,protocol_id,1 FROM hourly_data
                WHERE TRUE ON CONFLICT(app_id,protocol_id) DO UPDATE SET refs=refs+1;
        )");
        std::string inc = R"(INSERT INTO hourly_label_refs VALUES(NEW.app_id,NEW.protocol_id,1)
            ON CONFLICT(app_id,protocol_id) DO UPDATE SET refs=refs+1;)";
        std::string dec = R"(UPDATE hourly_label_refs SET refs=refs-1 WHERE app_id=OLD.app_id AND protocol_id=OLD.protocol_id;
            DELETE FROM hourly_label_refs WHERE app_id=OLD.app_id AND protocol_id=OLD.protocol_id AND refs=0;)";
        db.exec("CREATE TRIGGER label_insert AFTER INSERT ON hourly_data BEGIN "+inc+" END;");
        db.exec("CREATE TRIGGER label_delete AFTER DELETE ON hourly_data BEGIN "+dec+" END;");
        db.exec("CREATE TRIGGER label_change AFTER UPDATE OF app_id,protocol_id ON hourly_data "
                "WHEN OLD.app_id!=NEW.app_id OR OLD.protocol_id!=NEW.protocol_id BEGIN "+dec+inc+" END;");
    }
    db.exec("CREATE INDEX IF NOT EXISTS label_refs_protocol ON hourly_label_refs(protocol_id)");
}

void report_tokens(Database& db) {
    db.exec(R"(CREATE TABLE IF NOT EXISTS report_revision(
        id INTEGER PRIMARY KEY CHECK(id=1),hour INTEGER NOT NULL,token TEXT NOT NULL);
        INSERT OR IGNORE INTO report_revision SELECT 1,COALESCE(MAX(bucket),0),hex(randomblob(16)) FROM hourly_data;)");
    std::string old = "OLD.bucket BETWEEN hour-601200 AND hour-7200-1";
    std::string next = "NEW.bucket > hour OR NEW.bucket BETWEEN hour-601200 AND hour-7200-1";
    for (const std::string& op : {std::string("INSERT"),std::string("DELETE"),std::string("UPDATE")}) {
        auto expr = op=="DELETE" ? old : op=="INSERT" ? next : old+" OR "+next;
        auto head = op=="DELETE" ? "hour" : "MAX(hour, NEW.bucket)";
        db.exec("CREATE TRIGGER IF NOT EXISTS report_"+op+" AFTER "+op+" ON hourly_data WHEN (SELECT "
                +expr+" FROM report_revision WHERE id=1) BEGIN UPDATE report_revision SET hour="+head+
                ", token=hex(randomblob(16)) WHERE id=1; END;");
    }
    for (const auto& dim : dimensions)
        db.exec(std::string("CREATE TRIGGER IF NOT EXISTS report_")+dim.table+" AFTER UPDATE ON "+dim.table+
                " BEGIN UPDATE report_revision SET token=hex(randomblob(16)) WHERE id=1; END;");
}

void schema(Sql& sql) {
    auto& db = sql.db;
    if (db.scalar("PRAGMA user_version") > 5) throw std::runtime_error("Unsupported statistics schema version");
    sql_check(db.get(), sqlite3_create_function_v2(db.get(),"netify_host_key",1,
        SQLITE_UTF8|SQLITE_DETERMINISTIC|SQLITE_INNOCUOUS,nullptr,host_key,nullptr,nullptr,nullptr));
    std::string kind;
    {
        auto q = db.prepare("SELECT type FROM sqlite_master WHERE name='hourly'");
        if (q.step()) kind=q.text(0);
    }
    bool fresh = kind.empty();
    if (fresh) db.exec("PRAGMA auto_vacuum=INCREMENTAL");
    db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON");
    sql.begin();
    try {
        bool compact = kind=="view" && db.scalar("SELECT COUNT(*) FROM pragma_table_info('hourly_data') WHERE name='host_id'");
        if (!compact) build_hourly(db,fresh,kind=="view");
        db.exec(R"(
            CREATE TABLE IF NOT EXISTS device_latest(mac TEXT PRIMARY KEY,ip TEXT,seen INTEGER);
            CREATE INDEX IF NOT EXISTS hourly_device_bucket ON hourly_data(device_id,bucket);
            CREATE INDEX IF NOT EXISTS hourly_host ON hourly_data(host_id);
            CREATE TABLE IF NOT EXISTS traffic_archive(
                device_id INTEGER NOT NULL REFERENCES traffic_devices(id),application TEXT NOT NULL,
                protocol_id INTEGER NOT NULL REFERENCES traffic_protocols(id),
                upload INTEGER NOT NULL,download INTEGER NOT NULL,flows INTEGER NOT NULL,
                first_bucket INTEGER NOT NULL,last_bucket INTEGER NOT NULL,
                PRIMARY KEY(device_id,application,protocol_id)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS archive_oldest ON traffic_archive(last_bucket);
            CREATE INDEX IF NOT EXISTS archive_protocol ON traffic_archive(protocol_id);
            CREATE TABLE IF NOT EXISTS interface_baseline(
                name TEXT PRIMARY KEY,identity TEXT,download INTEGER,upload INTEGER,sampled INTEGER);
            CREATE TABLE IF NOT EXISTS interface_hourly(
                bucket INTEGER,name TEXT,download INTEGER,upload INTEGER,
                since INTEGER,until INTEGER,resets INTEGER DEFAULT 0,PRIMARY KEY(bucket,name));
            CREATE TABLE IF NOT EXISTS interface_archive(
                name TEXT PRIMARY KEY,download INTEGER,upload INTEGER,since INTEGER,until INTEGER,resets INTEGER,
                first_bucket INTEGER NOT NULL,last_bucket INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS wan_hourly(
                bucket INTEGER NOT NULL,interface TEXT NOT NULL,category TEXT NOT NULL,evidence TEXT NOT NULL,
                device TEXT NOT NULL,peer TEXT NOT NULL,protocol TEXT NOT NULL,upload INTEGER NOT NULL,
                download INTEGER NOT NULL,events INTEGER NOT NULL,reported_seen INTEGER NOT NULL,
                PRIMARY KEY(bucket,interface,category,evidence,device,peer,protocol)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS wan_archive(
                interface TEXT NOT NULL,category TEXT NOT NULL,evidence TEXT NOT NULL,device TEXT NOT NULL,
                protocol TEXT NOT NULL,upload INTEGER NOT NULL,download INTEGER NOT NULL,events INTEGER NOT NULL,
                first_bucket INTEGER NOT NULL,last_bucket INTEGER NOT NULL,
                PRIMARY KEY(interface,category,evidence,device,protocol)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS wan_archive_oldest ON wan_archive(last_bucket);
        )");
        ensure_refs(db);
        report_tokens(db);
        if (db.scalar("PRAGMA user_version")!=5) db.exec("PRAGMA user_version=5");
        sql.commit();
    } catch (...) { sql.rollback(); throw; }
    if (db.scalar("PRAGMA auto_vacuum")!=2) db.exec("PRAGMA auto_vacuum=INCREMENTAL; VACUUM");
    db.exec(R"(
        PRAGMA wal_autocheckpoint=64;
        PRAGMA journal_size_limit=262144;
        PRAGMA cache_size=-1024;
        PRAGMA temp_store=FILE;
        PRAGMA temp.auto_vacuum=INCREMENTAL;
        PRAGMA temp.cache_size=-256;
        CREATE TEMP TABLE seen_flows(bucket INTEGER NOT NULL,interface TEXT NOT NULL,
            kind INTEGER NOT NULL,identity TEXT NOT NULL,
            PRIMARY KEY(bucket,interface,kind,identity)) WITHOUT ROWID;
        CREATE TEMP TABLE lan_cursors(interface TEXT,digest TEXT,birth INTEGER,total INTEGER,seen INTEGER,updated INTEGER,
            PRIMARY KEY(interface,digest)) WITHOUT ROWID;
        CREATE INDEX temp.lan_age ON lan_cursors(updated);
        CREATE TEMP TABLE wan_cursors(interface TEXT NOT NULL,digest TEXT NOT NULL,birth INTEGER NOT NULL,
            total INTEGER NOT NULL,updated INTEGER NOT NULL,seen INTEGER NOT NULL,
            PRIMARY KEY(interface,digest)) WITHOUT ROWID;
        CREATE INDEX temp.wan_cursor_age ON wan_cursors(updated);
    )");
}

Json footprint(const std::string& path) {
    Json sizes = Json::object();
    I bytes = 0;
    for (auto segment : {std::make_pair("database_bytes",""),std::make_pair("wal_bytes","-wal"),
                         std::make_pair("shm_bytes","-shm")}) {
        struct stat info{};
        if (::lstat((path+segment.second).c_str(),&info) && errno!=ENOENT)
            throw std::runtime_error("Cannot inspect statistics storage");
        sizes[segment.first] = info.st_size;
        bytes += info.st_size;
    }
    sizes["used_bytes"]=bytes;
    return sizes;
}

std::string unused(size_t index) {
    const auto& dim = dimensions[index];
    std::string table = index==1 || index==2 ? "hourly_label_refs" : "hourly_data";
    std::string test = "NOT EXISTS (SELECT 1 FROM "+table+" WHERE "+dim.column+"="+dim.table+".id)";
    if (index==0 || index==2)
        test += std::string(" AND NOT EXISTS (SELECT 1 FROM traffic_archive WHERE ") +dim.column+"="+dim.table+".id)";
    return test;
}

struct Sweep { size_t table = 0; I after = 0; };

} // namespace

// Replace only the SQLite main database, atomically. The small empty schema
// bounds scratch space even when years of archive entries have accumulated.
void clear_ledger(const Paths& paths,Database& target,I cutoff_ms) {
    if (target.scalar("PRAGMA user_version")>5)
        throw std::runtime_error("Unsupported statistics schema version");
    Database fresh(":memory:");
    fresh.exec("PRAGMA page_size="+std::to_string(target.scalar("PRAGMA page_size")));
    Sql sql(fresh);
    schema(sql);
    Minutes minutes(sql);
    fresh.exec("CREATE TABLE history_reset(cutoff_ms INTEGER NOT NULL)");
    sql.change("INSERT INTO history_reset VALUES(?)",cutoff_ms);
    for (const char* name : {"/tmp/netify-stats/week.cache","/tmp/netify-stats/status.json"}) {
        if (unlink(paths(name).c_str()) && errno!=ENOENT) io_error(name);
    }
    auto* copy=sqlite3_backup_init(target.get(),"main",fresh.get(),"main");
    if (!copy) throw std::runtime_error(sqlite3_errmsg(target.get()));
    int result=sqlite3_backup_step(copy,-1);
    sql_check(target.get(),sqlite3_backup_finish(copy));
    if (result!=SQLITE_DONE) sql_check(target.get(),result);
    // A reader outside BetterDPI can temporarily defer physical reclamation.
    // Never stall the writer waiting for that reader to close.
    sqlite3_busy_timeout(target.get(),0);
    sqlite3_wal_checkpoint_v2(target.get(),"main",SQLITE_CHECKPOINT_TRUNCATE,nullptr,nullptr);
    sqlite3_busy_timeout(target.get(),30000);
}

struct Storage::Impl {
    Sql& sql;
    std::string path, rules, error, archive_error;
    Recent<std::tuple<int,std::string,std::string>, I> cache;
    std::unique_ptr<Classifier> classifier;
    std::set<I> pruned;
    I limit = 0, pruned_count = 0, pruned_at = 0;
    bool cleanup = true, backlog = true;
    double checked = -1e12, archived = -1e12, checkpointed = -1e12;
    int changes = -1;
    Sweep sweep;
    Json sizes;

    Impl(const Paths& p, Sql& s) : sql(s), path(p("/tmp/netify-stats/stats.db")),
        rules(p("/usr/share/netify-stats/community-rules.json")) {
        schema(sql);
        sizes = footprint(path);
    }

    I dimension(int kind, const std::string& v, const std::string& ip, bool create) {
        static constexpr const char* find[] = {
            "SELECT id FROM traffic_devices WHERE mac=?1 AND ip=?2",
            "SELECT id FROM traffic_apps WHERE value=?1",
            "SELECT id FROM traffic_protocols WHERE value=?1",
            "SELECT id FROM traffic_hosts WHERE lookup_hash=netify_host_key(?1) AND value=?1"};
        static constexpr const char* insert[] = {
            "INSERT INTO traffic_devices(mac,ip) VALUES(?,?)",
            "INSERT INTO traffic_apps(value) VALUES(?)",
            "INSERT INTO traffic_protocols(value) VALUES(?)",
            "INSERT INTO traffic_hosts(value,lookup_hash) VALUES(?1,netify_host_key(?1))"};
        auto key = std::make_tuple(kind,v,ip);
        if (auto* id = cache.get(key,true)) return *id;
        I id = kind ? sql.value(find[kind],v) : sql.value(find[kind],v,ip);
        if (!id && create) {
            if (kind) sql.change(insert[kind],v);
            else sql.change(insert[kind],v,ip);
            id = sqlite3_last_insert_rowid(sql.db.get());
        }
        if (id && v.size()+ip.size()<=1024) {
            cache.put(key,id);
            cache.limit(1024);
        }
        return id;
    }

    void reclaim(size_t index, I id) {
        auto query = std::string("DELETE FROM ")+dimensions[index].table+" WHERE id=? AND "+unused(index);
        if (sql.change(query.c_str(),id)) cache.clear();
    }

    bool checkpoint(double now) {
        int log = 0, done = 0;
        sqlite3_busy_timeout(sql.db.get(),50);
        int rc = sqlite3_wal_checkpoint_v2(sql.db.get(),"main",SQLITE_CHECKPOINT_TRUNCATE,&log,&done);
        sqlite3_busy_timeout(sql.db.get(),30000);
        if (rc==SQLITE_BUSY || rc==SQLITE_LOCKED) return false;
        sql_check(sql.db.get(),rc);
        checkpointed = now;
        changes = sqlite3_total_changes(sql.db.get());
        return true;
    }

    bool archive_lan(const std::string& predicate, std::set<I>& touched, double deadline) {
        auto q = sql.db.prepare(R"(
            SELECT h.bucket,h.device_id,h.app_id,h.protocol_id,h.host_id,h.upload,h.download,h.flows,
            a.value,p.value,n.value FROM (SELECT * FROM hourly_data WHERE )" + predicate +
            R"( ORDER BY bucket,device_id,app_id,protocol_id,host_id LIMIT 256) h
            JOIN traffic_apps a ON a.id=h.app_id JOIN traffic_protocols p ON p.id=h.protocol_id
            JOIN traffic_hosts n ON n.id=h.host_id)");
        std::set<I> apps, hosts;
        while (q.step()) {
            if (!classifier) {
                classifier = std::make_unique<Classifier>(rules,false);
                if (!classifier->error.empty()) {
                    archive_error = "History compaction requires readable classification rules: "+classifier->error;
                    classifier.reset();
                    return false;
                }
            }
            auto app = classifier->classify(q.text(8),q.text(10),protocol_path(q.text(9)).first);
            if (app.compare(0,7,"domain:")==0) app = "archive:domain";
            sql.change("INSERT INTO traffic_archive VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(device_id,application,protocol_id)"
                       " DO UPDATE SET upload=upload+excluded.upload,download=download+excluded.download,"
                       "flows=flows+excluded.flows,first_bucket=MIN(first_bucket,excluded.first_bucket),"
                       "last_bucket=MAX(last_bucket,excluded.last_bucket)",
                       q.i64(1),app,q.i64(3),q.i64(5),q.i64(6),q.i64(7),q.i64(0),q.i64(0));
            if (sql.change("DELETE FROM hourly_data WHERE bucket=? AND device_id=? AND app_id=? AND protocol_id=? AND host_id=?",
                           q.i64(0),q.i64(1),q.i64(2),q.i64(3),q.i64(4))!=1)
                throw std::runtime_error("Archived row disappeared");
            apps.insert(q.i64(2));
            hosts.insert(q.i64(4));
            touched.insert(q.i64(0));
            if (monotonic()>=deadline) break;
        }
        q.reset();
        for (I id : apps) reclaim(1,id);
        for (I id : hosts) reclaim(3,id);
        return true;
    }

    void archive(I wall, const std::set<I>& guarded) {
        I cutoff = hour(wall)-retention;
        double deadline = monotonic()+work_slice;
        std::set<I> touched;
        // Only integer hour keys from the monotonic correction ledger. A jump
        // of the wall clock cannot prematurely archive a mutable TCP delta.
        std::string predicate = "bucket<"+std::to_string(cutoff);
        for (I b : guarded) if (b<cutoff) predicate+=" AND bucket<>"+std::to_string(b);
        sql.begin();
        if (!archive_lan(predicate,touched,deadline)) {
            sql.rollback();
            backlog = true;
            return;
        }
        if (monotonic()<deadline) {
            auto q = sql.db.prepare("SELECT * FROM interface_hourly WHERE bucket<? ORDER BY bucket,name LIMIT 256");
            q.bind(1,cutoff);
            while (q.step()) {
                sql.change("INSERT INTO interface_archive VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                           "download=download+excluded.download, upload=upload+excluded.upload,"
                           "since=MIN(since,excluded.since),until=MAX(until,excluded.until),resets=resets+excluded.resets,"
                           "first_bucket=MIN(first_bucket,excluded.first_bucket),last_bucket=MAX(last_bucket,excluded.last_bucket)",
                           q.text(1),q.i64(2),q.i64(3),q.i64(4),q.i64(5),q.i64(6),q.i64(0),q.i64(0));
                sql.change("DELETE FROM interface_hourly WHERE bucket=? AND name=?",q.i64(0),q.text(1));
                touched.insert(q.i64(0));
                if (monotonic()>=deadline) break;
            }
        }
        if (monotonic()<deadline) {
            auto q = sql.db.prepare("SELECT * FROM wan_hourly WHERE bucket<? ORDER BY bucket LIMIT 256");
            q.bind(1,cutoff);
            while (q.step()) {
                sql.change("INSERT INTO wan_archive VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(interface,category,evidence,device,protocol)"
                           " DO UPDATE SET upload=upload+excluded.upload,download=download+excluded.download,"
                           "events=events+excluded.events,first_bucket=MIN(first_bucket,excluded.first_bucket),"
                           "last_bucket=MAX(last_bucket,excluded.last_bucket)",
                           q.text(1),q.text(2),q.text(3),q.text(4),q.text(6),q.i64(7),q.i64(8),q.i64(9),q.i64(0),q.i64(0));
                sql.change("DELETE FROM wan_hourly WHERE bucket=? AND interface=? AND category=? AND evidence=? "
                           "AND device=? AND peer=? AND protocol=?",q.i64(0),q.text(1),q.text(2),q.text(3),q.text(4),q.text(5),q.text(6));
                touched.insert(q.i64(0));
                if (monotonic()>=deadline) break;
            }
        }
        std::set<I> finished;
        for (I h : touched) {
            if (!sql.exists("SELECT 1 FROM hourly_data WHERE bucket=? LIMIT 1",h)) {
                Minutes::prune(sql,h);
                finished.insert(h);
            }
        }
        bool pending = sql.db.prepare("SELECT 1 FROM hourly_data WHERE "+predicate+" LIMIT 1").step() ||
            sql.exists("SELECT 1 FROM interface_hourly WHERE bucket<? LIMIT 1",cutoff) ||
            sql.exists("SELECT 1 FROM wan_hourly WHERE bucket<? LIMIT 1",cutoff);
        sql.commit();
        backlog = pending;
        archive_error.clear();
        if (!pending) classifier.reset();
        pruned.insert(finished.begin(),finished.end());
        if (!touched.empty()) {
            cleanup = true;
            sweep = {};
        }
    }

    int sweep_dimensions(Sweep& progress, int remaining, double deadline) {
        int removed = 0;
        while (progress.table < dimensions.size() && removed < remaining) {
            auto index = progress.table;
            std::string table = dimensions[index].table;
            std::vector<std::pair<I,bool>> rows;
            {
                auto q = sql.db.prepare("SELECT id,"+unused(index)+" FROM "+table+" WHERE id>? ORDER BY id LIMIT 512");
                q.bind(1,progress.after);
                while (q.step()) rows.emplace_back(q.i64(0),q.i64(1)!=0);
            }
            std::string erase = "DELETE FROM "+table+" WHERE id=?";
            for (auto [id, unused_id] : rows) {
                if (unused_id) {
                    if (removed >= remaining || (removed && monotonic()>=deadline)) return removed;
                    removed += sql.change(erase.c_str(),id);
                }
                progress.after = id;
            }
            if (rows.size()<scan) { ++progress.table; progress.after=0; }
            if (monotonic()>=deadline) break;
        }
        return removed;
    }

    bool evict_summary(int& removed) {
        auto q = sql.rows("SELECT last_bucket,0,device_id,application,protocol_id FROM traffic_archive UNION ALL "
                          "SELECT last_bucket,1,0,name,0 FROM interface_archive ORDER BY 1 LIMIT 1");
        auto ext = sql.rows("SELECT last_bucket,interface,category,evidence,device,protocol FROM wan_archive "
                            "ORDER BY last_bucket LIMIT 1");
        bool found = q.next();
        if (ext.next() && (!found || ext.n() <= q.n())) {
            sql.change("DELETE FROM wan_archive WHERE interface=? AND category=? AND evidence=? AND device=? AND protocol=?",
                       ext.text(1),ext.text(2),ext.text(3),ext.text(4),ext.text(5));
            return true;
        }
        if (!found) return false;
        if (q.n(1)) sql.change("DELETE FROM interface_archive WHERE name=?",q.text(3));
        else {
            if (removed+2>batch) return true;
            sql.change("DELETE FROM traffic_archive WHERE device_id=? AND application=? AND protocol_id=?",
                       q.n(2),q.text(3),q.n(4));
            int initial = sqlite3_total_changes(sql.db.get());
            reclaim(0,q.n(2));
            reclaim(2,q.n(4));
            removed += sqlite3_total_changes(sql.db.get())-initial;
        }
        return true;
    }

    void reduce(I wall, bool over) {
        const double deadline = monotonic()+work_slice;
        Sweep progress = sweep;
        std::set<I> erased;
        sql.begin();
        int removed = sweep_dimensions(progress,batch,deadline);
        const I target = limit*mib*85/100-32768;
        const I page = sql.value("PRAGMA page_size");
        bool summaries = false;
        for (int pass=0; pass<16 && over && (!backlog || !archive_error.empty()) &&
             progress.table==dimensions.size() && monotonic()<deadline; ++pass) {
            if ((sql.value("PRAGMA page_count")-sql.value("PRAGMA freelist_count"))*page<=target) break;
            if (evict_summary(removed)) {
                summaries=true;
                if (removed+2>batch) break;
                continue;
            }
            if (summaries) break;
            auto q = sql.rows("SELECT MIN(bucket) FROM (SELECT MIN(bucket) bucket FROM hourly_data UNION ALL "
                              "SELECT MIN(bucket) FROM interface_hourly UNION ALL SELECT MIN(bucket) FROM wan_hourly)");
            if (!q.next() || q.empty()) break;
            I oldest = q.n();
            Minutes::prune(sql,oldest);
            sql.change("DELETE FROM hourly_data WHERE bucket=?",oldest);
            sql.change("DELETE FROM interface_hourly WHERE bucket=?",oldest);
            sql.change("DELETE FROM wan_hourly WHERE bucket=?",oldest);
            erased.insert(oldest);
            progress={};
            removed+=sweep_dimensions(progress,batch-removed,deadline);
        }
        if (!erased.empty() || removed)
            sql.db.exec("DELETE FROM device_latest WHERE mac NOT IN (SELECT mac FROM traffic_devices)");
        I free = sql.value("PRAGMA freelist_count");
        if (free) {
            sql.db.exec("PRAGMA incremental_vacuum(128)");
            free=sql.value("PRAGMA freelist_count");
        }
        sql.commit();
        sweep=progress;
        cleanup = sweep.table<dimensions.size() || free>0;
        if (removed) cache.clear();
        if (!erased.empty()) {
            pruned_at=wall;
            pruned_count+=I(erased.size());
            pruned.insert(erased.begin(),erased.end());
        }
    }

    void maintain(double now, I wall, const Json& settings, const std::set<I>& guarded) {
        I configured = num(settings,"max_storage_mib",-1);
        if (configured<0 || (configured && (configured<4 || configured>4096))) {
            error=str(settings,"storage_error","Invalid storage limit");
            return;
        }
        bool compact = (backlog && archive_error.empty()) || now-archived>=60;
        bool truncate = changes!=sqlite3_total_changes(sql.db.get()) && now-checkpointed>=60;
        bool pressure = configured && num(sizes,"used_bytes") >= configured*mib*9/10;
        if (!compact && !truncate && !pressure && !cleanup && error.empty() &&
            configured==limit && now-checked<30) return;
        limit=configured;
        try {
            if (compact) {
                archived=now;
                archive(wall,guarded);
            }
            checked=now;
            sizes=footprint(path);
            bool over = limit && num(sizes,"used_bytes")>limit*mib;
            if (over || truncate) {
                if (!checkpoint(now)) {
                    error="Storage cleanup is waiting for active queries to finish.";
                    return;
                }
                sizes=footprint(path);
                over=limit && num(sizes,"used_bytes")>limit*mib;
            }
            if (over || cleanup) {
                reduce(wall,over);
                if (over) checkpoint(now);
                sizes=footprint(path);
            }
            error = limit && num(sizes,"used_bytes")>limit*mib
                ? "Storage cleanup is not finished. Oldest hours will continue to be removed." : "";
        } catch (const std::exception& e) {
            sql.rollback();
            cache.clear();
            error=e.what();
        }
    }
};

Storage::Storage(const Paths& p, Sql& s) : impl_(std::make_unique<Impl>(p,s)) {}
Storage::~Storage() = default;
void Storage::invalidate() { impl_->cache.clear(); }

I Storage::write(const Row& row, Counts amount) {
    auto& v=*impl_;
    I device = v.dimension(0,row.mac,row.ip,true), app=v.dimension(1,row.app,"",true),
        proto=v.dimension(2,row.protocol,"",true), host=v.dimension(3,row.host,"",true);
    if (!v.sql.change("INSERT INTO hourly_data VALUES(?,?,?,?,?,?,?,?) "
                      "ON CONFLICT(bucket,device_id,app_id,protocol_id,host_id) DO UPDATE SET "
                      "upload=upload+excluded.upload,download=download+excluded.download,flows=flows+excluded.flows "
                      "WHERE typeof(upload+excluded.upload)='integer' AND typeof(download+excluded.download)='integer'"
                      " AND typeof(flows+excluded.flows)='integer'",
                      row.bucket, device, app, proto, host, amount.up, amount.down, amount.flows))
        throw std::overflow_error("Hourly counter overflow");
    return device;
}

bool Storage::subtract(const Row& row, Counts amount, bool remove_empty) {
    auto& v=*impl_;
    I device = v.dimension(0,row.mac,row.ip,false), app=v.dimension(1,row.app,"",false),
        proto=v.dimension(2,row.protocol,"",false), host=v.dimension(3,row.host,"",false);
    if (!device || !app || !proto || !host) return false;
    if (!v.sql.change("UPDATE hourly_data SET upload=upload-?,download=download-?,flows=flows-? "
                      "WHERE bucket=? AND device_id=? AND app_id=? AND protocol_id=? AND host_id=? "
                      "AND upload>=? AND download>=? AND flows>=?",amount.up,amount.down,amount.flows,
                      row.bucket,device,app,proto,host,amount.up,amount.down,amount.flows)) {
        if (v.sql.exists("SELECT 1 FROM hourly_data WHERE bucket=? AND device_id=? AND app_id=? AND protocol_id=? AND host_id=?",
                         row.bucket,device,app,proto,host))
            throw std::runtime_error("Hourly correction exceeds retained counters");
        return false;
    }
    if (remove_empty) v.sql.change("DELETE FROM hourly_data WHERE bucket=? AND device_id=? AND app_id=? "
                                    "AND protocol_id=? AND host_id=? AND upload=0 AND download=0 AND flows=0",
                                    row.bucket,device,app,proto,host);
    return true;
}

std::set<I> Storage::maintain(double now, I wall, const Json& settings, const std::set<I>& guarded) {
    impl_->maintain(now,wall,settings,guarded);
    return std::exchange(impl_->pruned,{});
}
Json Storage::status() const {
    const auto& p=*impl_;
    auto result=p.sizes;
    result.update(Json{{"max_storage_mib",p.limit},{"last_pruned",p.pruned_at},{"pruned_hours",p.pruned_count},
                       {"cleanup_pending",p.cleanup},{"archive_pending",p.backlog},{"detail_retention_seconds",retention},
                       {"error",p.archive_error+(p.archive_error.empty() || p.error.empty() ? "" : " ")+p.error}});
    return result;
}
} // namespace bdpi::meter
