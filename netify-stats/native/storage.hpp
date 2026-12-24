#pragma once

#include "common.hpp"
#include "db.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace bdpi::meter {

using I = int64_t;
using Key = std::pair<std::string, std::string>;  // interface and Netify digest
using Counters = std::map<std::string, I>;
constexpr I max_i = std::numeric_limits<I>::max();
constexpr I max_age = 7200;
constexpr I minute(I t) { return t / 60 * 60; }
constexpr I hour(I t) { return t / 3600 * 3600; }
inline I add(I x, I y) {
    if ((y > 0 && x > max_i - y) || (y < 0 && x < -max_i - y))
        throw std::overflow_error("Accounting counter overflow");
    return x + y;
}
inline void skip(Counters& c, const std::string& reason, I up, I down) {
    auto increment = [&](const std::string& k, I value) {
        auto& n = c[k];
        n += std::min(max_i - n, value);
    };
    increment(reason, 1);
    increment(reason + "_upload", up);
    increment(reason + "_download", down);
}

// Key storage is owned once by the map, the recency list holds stable pointers.
// No queue copies on refresh, and no growth from a stream of expired keys.
template<typename K, typename V>
class Recent {
    std::list<const K*> keys;
    struct Item { V value; typename std::list<const K*>::iterator pos; };
    std::map<K, Item> items;
public:
    Recent() = default;
    Recent(const Recent&) = delete;
    Recent& operator=(const Recent&) = delete;
    size_t size() const { return items.size(); }
    bool empty() const { return keys.empty(); }
    void clear() { keys.clear(); items.clear(); }
    const K& oldest() const { return *keys.front(); }
    V* get(const K& k, bool touch = false) {
        auto it = items.find(k);
        if (it == items.end()) return nullptr;
        if (touch) keys.splice(keys.end(), keys, it->second.pos);
        return &it->second.value;
    }
    V& put(const K& k, V v) {
        auto it = items.find(k);
        if (it == items.end()) {
            it = items.emplace(k, Item{std::move(v), keys.end()}).first;
            keys.push_back(&it->first);
            it->second.pos = std::prev(keys.end());
        } else {
            it->second.value = std::move(v);
            keys.splice(keys.end(), keys, it->second.pos);
        }
        return it->second.value;
    }
    bool erase(const K& k) {
        auto it = items.find(k);
        if (it == items.end()) return false;
        keys.erase(it->second.pos);
        items.erase(it);
        return true;
    }
    void limit(size_t maximum) {
        while (size() > maximum) erase(oldest());
    }
    template<typename Fn> void each(Fn&& fn) {
        for (auto& item : items) fn(item.first, item.second.value);
    }
};

struct Tuple {
    int proto = 0;
    std::string src, dst;
    int sport = 0, dport = 0;
    auto key() const { return std::tie(proto, src, dst, sport, dport); }
    bool operator<(const Tuple& other) const { return key() < other.key(); }
    bool operator==(const Tuple& other) const { return key() == other.key(); }
    bool operator!=(const Tuple& other) const { return !(*this == other); }
    bool valid() const { return (proto == 6 || proto == 17) && !src.empty() && !dst.empty() &&
        sport > 0 && sport <= 65535 && dport > 0 && dport <= 65535; }
    Tuple reverse() const { return {proto, dst, src, dport, sport}; }
    static Tuple from(const Json& f) {
        return {int(num(f, "ip_protocol")), str(f, "local_ip"), str(f, "other_ip"),
                int(num(f, "local_port")), int(num(f, "other_port"))};
    }
    std::string identity() const { return Json::array({proto, src, sport, dst, dport}).dump(); }
};

struct Row {
    I bucket;
    std::string mac, ip, app, protocol, host;
    auto key() const { return std::tie(bucket, mac, ip, app, protocol, host); }
    bool operator<(const Row& other) const { return key() < other.key(); }
    bool operator==(const Row& other) const { return key() == other.key(); }
};

struct Counts {
    I up = 0, down = 0, flows = 0;
    void increase(I u, I d, I n = 0) {
        *this = {add(up, u), add(down, d), add(flows, n)};
    }
};

struct Delta {
    I arrival = 0, up = 0, down = 0, birth = 0, seen = 0, total = -1;
    bool purge = false;
    bool empty() const { return up == 0 && down == 0; }
    I size() const { return add(up, down); }
};

struct Cursor { I birth, total, seen; };
struct Check { std::string reason; I missing = 0; };
Check check(const Delta&, const std::optional<Cursor>&);
I when(const Delta&, const std::optional<Cursor>&, Counters&);
I counter(const Json&, const char* field, bool loose, I missing = 0);

// Prepared SQL for hot paths. All keys are fixed statements, never user input.
class Sql {
public:
    explicit Sql(Database& db) : db(db) {}
    struct Query {
        Statement& s;
        explicit Query(Statement& stmt) : s(stmt) {}
        Query(const Query&) = delete;
        ~Query() { sqlite3_reset(s.get()); sqlite3_clear_bindings(s.get()); }
        bool next() { return s.step(); }
        I n(int col = 0) const { return s.i64(col); }
        std::string text(int col) const { return s.text(col); }
        bool empty(int col = 0) const { return s.null(col); }
    };
    template<typename... Args> Query rows(const char* statement, const Args&... args) {
        auto it = cache.find(statement);
        if (it == cache.end()) it = cache.try_emplace(statement, db.get(), statement).first;
        auto& s = it->second;
        if constexpr (sizeof...(Args)) {
            int i = 1;
            (s.bind(i++, args), ...);
        }
        return Query(s);
    }
    template<typename... Args> int change(const char* statement, const Args&... args) {
        auto q = rows(statement, args...);
        while (q.next()) {}
        return sqlite3_changes(db.get());
    }
    template<typename... Args> bool exists(const char* statement, const Args&... args) {
        return rows(statement, args...).next();
    }
    template<typename... Args> I value(const char* statement, const Args&... args) {
        auto q = rows(statement, args...);
        return q.next() ? q.n() : 0;
    }
    bool active() const { return !sqlite3_get_autocommit(db.get()); }
    void begin() { if (!active()) db.exec("BEGIN IMMEDIATE"); }
    void commit() { if (active()) db.exec("COMMIT"); }
    void rollback() noexcept { if (active()) sqlite3_exec(db.get(),"ROLLBACK",nullptr,nullptr,nullptr); }
    Database& db;
private:
    std::map<std::string, Statement, std::less<>> cache;
};

// Batch transaction ownership belongs to the collector. A failed event can
// never advance its deduplication cursor without also recording its bytes.
struct Savepoint {
    Sql& sql;
    bool open = true;
    explicit Savepoint(Sql& s) : sql(s) { sql.begin(); sql.change("SAVEPOINT event"); }
    ~Savepoint() {
        if (open && sql.active() &&
            sqlite3_exec(sql.db.get(),"ROLLBACK TO event; RELEASE event",nullptr,nullptr,nullptr) != SQLITE_OK)
            sql.rollback();
    }
    void release() { sql.change("RELEASE event"); open = false; }
};

void clear_ledger(const Paths&, Database&, I cutoff_ms);

class Storage {
public:
    Storage(const Paths&, Sql&);
    ~Storage();
    I write(const Row&, Counts);
    bool subtract(const Row&, Counts, bool remove_empty = false);
    void invalidate();
    std::set<I> maintain(double now, I wall, const Json& settings, const std::set<I>& guarded);
    Json status() const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace bdpi::meter
