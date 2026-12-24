#pragma once

#include "storage.hpp"

namespace bdpi::meter {

// A projection of accepted LAN deltas. A waiting flow affects only its own
// device where known. Heartbeats measure reception, independently of attribution.
class Minutes {
    using Device = std::tuple<I,std::string,std::string>;
    struct Mark { I mask = 0; int fault = 0; };
    Sql& sql;
    std::map<std::pair<I,I>, Counts> pending;
    std::map<I, Mark> marks;
    std::map<I,int> awaiting;
    std::set<I> resolved;
    std::map<Device,int> issues;
    std::set<Device> failures;
    std::set<I> written;
    I last = -1, cutoff = 0, pruned = -1, estimate = 0, scoped = 0;
    bool was_connected = false;
    void flush_issues(I current);
    void fault(I bucket);
public:
    static constexpr int retention = 120;
    Counters counts;
    std::string error;
    explicit Minutes(Sql& db);
    void heartbeat(I now, bool connected);
    void gap(I timestamp, const std::string& reason);
    void unknown(I timestamp);
    void track(I timestamp, int delta);
    void track(I timestamp, const std::string& mac, const std::string& ip, int delta, bool failed);
    bool record(I timestamp, I device, I up, I down);
    void flush(I now);
    void committed();
    void rollback();
    size_t pending_count() const { return pending.size(); }
    static void prune(Sql&, I bucket);
};

} // namespace bdpi::meter
