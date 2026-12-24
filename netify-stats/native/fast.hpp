#pragma once

#include "anti.hpp"
#include <utility>
#include <unordered_map>

namespace bdpi {

// Result of the final identity/growth check. An empty reason authorizes
// installation of this exact tuple only, subject to the indicated limits.
struct GrowthLimits {
    std::string reason;
    int seconds = 0;
    double submit_by = 0, expiry_cap = 0; // absolute monotonic, 0 = no cap
    uint64_t min_upload = 0, max_download = 0; // 0,0 = unconditional
    std::vector<std::pair<uint64_t,uint64_t>> bursts;
    bool handoff = false, live = false, identity = false, fixed = false;
    Json fields() const; // packet_growth and gate flags for the lease
};

// Owned by the executor. Pass the CT tuple and bytes in original direction.
// Only a successful exact readback should call forget(). Reset on source gaps.
class GrowthVerifier {
    struct Probe {
        std::string key;
        double now, observed;
        uint64_t up, down;
    };
    std::unordered_map<std::string,Probe> probes;
public:
    GrowthLimits check(const Json& row, const AntiCT& exact, double now,
                       int ban_seconds, int wan_index, bool room = true,
                       bool growth_ok = true, bool handoff_ok = true);
    void forget(const std::string& token) { probes.erase(token); }
    void reset() { probes.clear(); }
};

} // namespace bdpi

#include "history.hpp"
#include <deque>

namespace bdpi::pcdn {

using Incomplete = std::function<void(const Json&,const Str&)>;
struct Proof {
    Str scope,cohort,ip,anchor;
    int sport=0,proto=0,generation=0,renewals=0;
    Set receivers,initial,serving;
    std::vector<Witness> others;
    double observed=Never,expires=Never,last_review=Never;
    bool early=false;
};

struct Lease {
    Json kernel;
    Str id,cohort,scope,socket,dest,chain,receiver;
    uint32_t ct=0;
    int generation=0;
    double expires=Never;
    bool live=false,strict=false,conditional=false,wave=false,derived=false,early=false;
    bool hit=false,invalid=false;
    Set dependencies;
    std::set<int> sports,dports;
    std::unique_ptr<Proof> proof; // only present for independently earned evidence
    explicit Lease(const Json& row,const Json& verified);
};

class SocketProtection {
    struct Names {
        Str mac;
        Set cohorts,networks;
        std::set<int> ports;
    };
    Set blocked;
    Map<Names> names;
public:
    explicit SocketProtection(const View& current);
    bool excludes(const Str& ip,const Str& mac,const Str& cohort,const Set& receivers,
                  const std::set<int>& sports,const std::set<int>& dports) const;
    bool excludes(const AntiFlow&) const;
    bool excludes(const Lease&) const;
};

class Fast {
    struct Opening {
        Str cohort;
        uint32_t id=0;
        double at=Never;
        Traffic total;
        bool young=false,original=false;
    };
    struct Cursor {
        const Flow* flow=nullptr; // Engine owns this; evicted synchronously by erase().
        Str cohort;
        uint32_t id=0;
        Traffic total;
        std::vector<Sample> samples;
        double first=Never,last=Never,observed=Never,balanced_since=Never;
        int prior=0;
        Bytes initial=0;
        bool present=false,original=false,established=false,returning=false,primed=false,young=false;
    };
    struct OpeningGate {
        Str anchor,basis;
        Opening opened;
    };
    struct Hint {
        Str lease,scope,ip;
        Set receivers,networks;
        int sport=0;
        double after=Never,expires=Never;
    };
    const Json& cfg;
    const AntiHooks& hooks;
    Map<Cursor> entries;
    History history;
    Map<Learned> learned;
    Map<Proof> confirmed;
    Map<Hint> hints;
    Map<Opening> openings;
    Map<OpeningGate> handoffs;
    Set primable,prepared;
    Map<Set> withdrawn; // this snapshot's negative direction/identity evidence
    std::deque<std::pair<double,double>> probes;
    bool urgent=false,burst_pending=false,read_failed=false;
    Counts failures;
    Str error;
    size_t matches=0,untracked=0,sample_count=0,candidate_count=0;
    int generation=0;
    double last_poll=Never,last_good=Never,last_early=Never,balanced_since=Never;
    double read_ms=0,max_read_ms=0;
    const Learned& stats(const Str&) const;
    void queue_handoff(const Flow&,const Opening&);
    void revoke(const Flow&,bool scope=true);
    void uncouple(const Str& scope,const Str& receiver);
    void refresh(double now);
    void invalidate();
    void sample(const std::vector<AntiCT>&,const View&,double,double);
    void collect(const Str&,const std::vector<Cursor*>&,double,const SocketProtection&,Rows&,const Incomplete&);
    void live(const Engine&,const View&,double,double,Rows&);
    int support(const Flow&,const Proof&,double) const;
    Json handoff(const Flow&,const Proof&,double,uint32_t,Traffic,Traffic,int,const Str&,Json) const;
public:
    Counts counters;
    Fast(const Json& settings,const AntiHooks& operations):cfg(settings),hooks(operations){}
    void initialize(const Paths&,const std::vector<Str>&,double now,double wall);
    void prime(const Flow&,double now,double wall);
    bool wants_poll(double now) const;
    bool urgent_review() const {return urgent;}
    bool valid(double now) const {return error.empty() && last_good<=now && now-last_good<=Fresh;}
    bool revoked(Lease&) const;
    bool has_proofs() const {return !confirmed.empty();}
    void reset(const Str& reason);
    void changed(const Flow&,Change);
    void poll(const View&,double now,double wall,bool active_rules=false);
    Rows candidates(const Engine&,const View&,double now,double wall,const Incomplete& audit);
    void installed(const Json& row,Lease& lease,bool direct,double now);
    void confirm(const Lease&,double now);
    void checkpoint(double now,double wall,bool force=false) {history.checkpoint(now,wall,force);}
    Json inline_support(double now) const;
    Json status(double now);
};
} // namespace bdpi::pcdn
