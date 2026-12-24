#pragma once

#include "common.hpp"
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace bdpi {

// Throws std::invalid_argument on invalid settings.
Json validate_anti(const Json& settings);

// One active DPI incarnation. A flow id includes its birth time. A cohort
// spans ports but not addresses, transports, services or local devices.
struct AntiFlow {
    std::string id, interface, mac, ip, peer, scope, cohort, group, protocol, application, host;
    int proto = 0, sport = 0, dport = 0;
    int64_t birth = 0;
    bool closed = false;
    std::vector<std::string> guards;
    Json json() const;
};

// Kernel original direction, regardless of which endpoint initiated the flow.
// Only complete, monotone, non-excluded counters can authorize any action.
struct AntiCT {
    uint32_t id = 0;
    std::string ip, peer;
    int proto = 0, sport = 0, dport = 0;
    uint64_t upload = 0, download = 0;
    bool excluded = false;
};

struct AntiHooks {
    std::function<bool(std::vector<AntiCT>&)> dump;
    std::function<bool(const AntiFlow&, AntiCT&, double timeout)> lookup;
    // First observation and every identity or protection change. A closed
    // event retires this exact id. Non-empty guards veto admission immediately.
    std::function<void(const AntiFlow&, double now)> inline_metadata;
    // New valid, nonzero counters on an otherwise unchanged open flow.
    // The packet owner retries only if neither bound nor already pending.
    std::function<void(const std::string& token, double now)> inline_activity;
    // Replacement of a live digest or tuple, distinct from an ordinary purge.
    std::function<void(const std::string& old_id)> inline_forget;
    // Array of [cohort, observed_ms, expires_ms], using monotonic milliseconds.
    // An empty array explicitly withdraws all support.
    std::function<void(const Json&)> inline_support;
    std::function<void(const std::string& reason)> inline_clear;
    // A verified lease returns {ok:true, chain, expires, ct_id, checked_upload,
    // checked_download, lan_direction, ...}. A rejection returns {ok:false,
    // reason, ...}. Times are monotonic seconds unless explicitly marked.
    std::function<Json(const Json& candidate, double now)> install;
    std::function<bool(const std::string& token, const std::string& reason)> release;
    std::function<bool(const std::string& reason)> clear;
    // {supported,scope,reason,...}, where scope is direct_wan or forward.
    std::function<Json()> platform;
    std::function<bool()> current;
    // Optional atomic wave install. Preserve row order and result count.
    std::function<std::vector<Json>(const std::vector<Json>&, double now)> install_batch;
};

class Anti {
public:
    Anti(const Paths&, Json settings, std::vector<std::string> router_macs, AntiHooks hooks);
    ~Anti();
    Anti(const Anti&) = delete;
    Anti& operator=(const Anti&) = delete;
    void consume(const Json& msg, double now, double wall);
    void connected(bool on, double now, double wall);
    void gap(const std::string& reason, double now, double wall);
    void tick(double now, double wall);
    // Netify export, only for previously missing identities. No byte replay.
    bool need_export(double now) const;
    std::vector<std::string> wanted_digests() const;
    void rebind(double now);
    void recover(const Json& snapshot, double now, double wall);
    // {kind, id, lease, timestamp, ...} for first_drop, lease_retired, lease_closed.
    void event(const Json&);
    Json status() const;
    void release_request(const Json&, double now, double wall);
    double due() const;
    const AntiFlow* find(const std::string& id) const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace bdpi
