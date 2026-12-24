#include "minute.hpp"

namespace bdpi::meter {
namespace {
constexpr int final_fault = 1, waiting = 2, unattributed = 4;
constexpr int max_issues = 2048, max_pending = 2048;
constexpr I max_minutes = 32768;
}

Minutes::Minutes(Sql& db) : sql(db) {
    sql.db.exec(R"(
        CREATE TABLE IF NOT EXISTS device_minutes(
            bucket INTEGER NOT NULL, device_id INTEGER NOT NULL REFERENCES traffic_devices(id) ON DELETE CASCADE,
            upload INTEGER NOT NULL CHECK(upload>=0), download INTEGER NOT NULL CHECK(download>=0),
            PRIMARY KEY(bucket,device_id)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS device_minutes_device ON device_minutes(device_id,bucket);
        CREATE TABLE IF NOT EXISTS minute_coverage(bucket INTEGER PRIMARY KEY,mask INTEGER NOT NULL,fault INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS minute_issues(bucket INTEGER,mac TEXT,ip TEXT,state INTEGER NOT NULL,
            PRIMARY KEY(bucket,mac,ip)) WITHOUT ROWID;
        UPDATE minute_issues SET state=1 WHERE state=2;
        UPDATE minute_coverage SET fault=(fault | 1) & ~2 WHERE fault & 2;
    )");
}

void Minutes::fault(I bucket) {
    if (bucket >= cutoff) marks[bucket].fault |= final_fault;
}
void Minutes::gap(I timestamp, const std::string& reason) {
    fault(minute(timestamp));
    ++counts[reason];
}
void Minutes::unknown(I timestamp) {
    marks[minute(timestamp)].fault |= unattributed;
    ++counts["unattributed_events"];
}
void Minutes::track(I timestamp, int delta) {
    I t = minute(timestamp);
    if ((awaiting[t] += delta) <= 0) {
        awaiting.erase(t);
        resolved.insert(t);
    }
}
void Minutes::track(I timestamp, const std::string& mac, const std::string& ip, int delta, bool failed) {
    Device key(minute(timestamp), mac, ip);
    if ((issues[key] += delta) <= 0) issues.erase(key);
    if (failed) {
        if (failures.size() < max_issues || issues.count(key)) failures.insert(key);
        else gap(timestamp, "issue_limit");
    }
}

void Minutes::heartbeat(I now, bool connected) {
    I start = last;
    bool observed = was_connected && connected;
    last = now;
    was_connected = connected;
    if (start < 0) return;
    if (now < start) return gap(now, "clock_gaps");
    if (!observed) return;
    if (now - start > 15) return gap(now, "heartbeat_gaps");
    while (start < now) {
        I b = minute(start), stop = std::min(now, b+60);
        marks[b].mask |= ((I(1) << (stop-start))-1) << (start-b);
        start = stop;
    }
}

bool Minutes::record(I timestamp, I id, I up, I down) {
    I bucket = minute(timestamp);
    if (bucket < cutoff) return false;
    if (id <= 0 || down < 0 || up == std::numeric_limits<I>::min()) {
        gap(timestamp, "invalid_deltas");
        return false;
    }
    if (!up && !down) return true;
    auto key = std::make_pair(bucket, id);
    if (pending.size() >= max_pending && !pending.count(key)) {
        if (up >= 0) {
            gap(timestamp,"buffer_drops");
            return false;
        }
        // Corrections cannot be dropped merely because the batch was full.
        flush(std::max(timestamp, pending.rbegin()->first.first));
    }
    try {
        pending[key].increase(up, down);
    } catch (const std::overflow_error&) {
        gap(timestamp,"invalid_deltas");
        return false;
    }
    return true;
}

void Minutes::flush_issues(I current) {
    std::set<Device> stored;
    {
        auto q = sql.rows("SELECT bucket,mac,ip FROM minute_issues WHERE state=2");
        while (q.next()) stored.emplace(q.n(),q.text(1),q.text(2));
    }
    for (const auto& key : stored) {
        const auto& [b, mac, ip] = key;
        if (failures.count(key)) {
            sql.change("UPDATE minute_issues SET state=1 WHERE bucket=? AND mac=? AND ip=?", b,mac,ip);
        } else if (!issues.count(key)) {
            scoped -= sql.change("DELETE FROM minute_issues WHERE bucket=? AND mac=? AND ip=? AND state=2",b,mac,ip);
        }
    }
    auto insert = [&](const Device& key, I state) {
        const auto& [b, mac, ip] = key;
        if (b < cutoff || b > current || stored.count(key)) return;
        if (scoped >= max_issues) {
            if (!sql.exists("SELECT 1 FROM minute_issues WHERE bucket=? AND mac=? AND ip=?",b,mac,ip))
                gap(b,"issue_limit");
            return;
        }
        scoped += sql.change("INSERT OR IGNORE INTO minute_issues VALUES(?,?,?,?)", b,mac,ip,state);
    };
    for (const auto& it : failures) insert(it,1);
    for (const auto& it : issues) if (!failures.count(it.first)) insert(it.first,2);
}

void Minutes::flush(I now) {
    auto current = minute(now);
    cutoff = current - 60 * (retention - 1);
    bool recount = current != pruned;
    if (recount) {
        sql.change("DELETE FROM device_minutes WHERE bucket<? OR bucket>?", cutoff, current);
        sql.change("DELETE FROM minute_coverage WHERE bucket<? OR bucket>?", cutoff, current);
        sql.change("DELETE FROM minute_issues WHERE bucket<? OR bucket>?", cutoff, current);
        scoped = sql.value("SELECT COUNT(*) FROM minute_issues");
        pruned = current;
    }
    for (const auto& [key,c] : pending) {
        const auto [b, id] = key;
        if (b < cutoff || b > current) continue;
        written.insert(b);
        if (c.up < 0) {
            if (!sql.change("UPDATE device_minutes SET upload=upload+?,download=download+?"
                            " WHERE bucket=? AND device_id=? AND upload>=? AND typeof(download+?)='integer'",
                            c.up,c.down,b,id,-c.up,c.down))
                gap(b, "correction_gaps");
        } else if (!sql.change("INSERT INTO device_minutes SELECT ?,id,?,? FROM traffic_devices WHERE id=? "
                               "ON CONFLICT(bucket,device_id) DO UPDATE SET upload=upload+excluded.upload,"
                               "download=download+excluded.download WHERE typeof(upload+excluded.upload)='integer'"
                               " AND typeof(download+excluded.download)='integer'", b,c.up,c.down,id)) {
            gap(b, "missing_device_rows");
        }
    }
    flush_issues(current);
    // Only bit two is reversible. A rolled-back replay cannot clear an
    // earlier flag without its corresponding accepted bytes.
    {
        auto q = sql.rows("SELECT bucket FROM minute_coverage WHERE fault & 2");
        while (q.next()) {
            I b = q.n();
            if (!awaiting.count(b)) {
                if (resolved.count(b)) marks.try_emplace(b);
                else fault(b);
            }
        }
    }
    for (const auto& it : awaiting) marks.try_emplace(it.first);
    for (const auto& [b, m] : marks) {
        if (b >= cutoff && b <= current)
            sql.change("INSERT INTO minute_coverage VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET "
                       "mask=mask|excluded.mask, fault=(minute_coverage.fault & 5)|excluded.fault",
                       b,m.mask,I(m.fault | (awaiting.count(b) ? waiting : 0)));
    }
    estimate += I(pending.size());
    if (recount || estimate > max_minutes) estimate = sql.value("SELECT COUNT(*) FROM device_minutes");
    while (estimate > max_minutes) {
        I b = sql.value("SELECT MIN(bucket) FROM device_minutes");
        int removed = sql.change("DELETE FROM device_minutes WHERE bucket=?",b);
        if (!removed) throw std::runtime_error("Minute row count changed");
        sql.change("INSERT INTO minute_coverage VALUES(?,0,1) ON CONFLICT(bucket) DO UPDATE SET fault=fault|1",b);
        estimate -= removed;
        counts["pruned_rows"] += removed;
    }
    pending.clear();
}

void Minutes::committed() {
    resolved.clear();
    failures.clear();
    written.clear();
    marks.clear();
    error.clear();
}
void Minutes::rollback() {
    for (const auto& entry : pending) fault(entry.first.first);
    for (I b : written) fault(b);
    if (!pending.empty() || !written.empty()) ++counts["discarded_batches"];
    pending.clear();
    written.clear();
    resolved.clear();
    pruned = -1;
    error = "collection_commit_failed";
}
void Minutes::prune(Sql& sql, I b) {
    sql.change("INSERT INTO minute_coverage SELECT DISTINCT bucket,0,1 FROM device_minutes "
               "WHERE bucket>=? AND bucket<? AND (upload>0 OR download>0) "
               "ON CONFLICT(bucket) DO UPDATE SET fault=minute_coverage.fault | 1", b,b+3600);
    sql.change("DELETE FROM device_minutes WHERE bucket>=? AND bucket<?", b,b+3600);
}

} // namespace bdpi::meter
