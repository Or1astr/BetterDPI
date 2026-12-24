#pragma once

#include "anti.hpp"
#include <algorithm>
#include <cmath>
#include <limits>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace bdpi::pcdn {
using Str = std::string;
template<class V> using Map = std::unordered_map<Str, V>;
using Set = std::unordered_set<Str>;
using Rows = std::vector<Json>;
using Counts = Map<uint64_t>;
using Bytes = uint64_t;
inline constexpr Bytes KiB = 1024, MiB = 1024 * KiB;
inline constexpr double Never = -std::numeric_limits<double>::infinity();
inline constexpr double Idle = std::numeric_limits<double>::infinity();
inline constexpr double Fresh = 1.5;
inline constexpr size_t MaxFlows = 2048;
inline constexpr auto Window = 300, Recent = 60, Bucket = 10, Retention = 360;
inline constexpr auto FastRevision = 12, FastPatch = 4;

struct Traffic {
    Bytes up = 0, down = 0;
    void add(Bytes u, Bytes d) {
        if (u > INT64_MAX-up || d > INT64_MAX-down)
            throw std::overflow_error("traffic counter overflow");
        up += u;
        down += d;
    }
    void add(Traffic v) { add(v.up,v.down); }
    bool serves(Bytes minimum = 128*KiB, unsigned ratio = 4) const {
        return up >= minimum && up/ratio >= std::max<Bytes>(1,down);
    }
};
struct Sample {
    double t;
    Traffic bytes;
};
inline double tenths(double t) { return std::round(t*10)/10; }
inline double millis(double t) { return std::round(t*1000)/1000; }
inline int64_t floor_bucket(double t, int width) { return static_cast<int64_t>(std::floor(t/width))*width; }
inline bool has(const std::vector<Str>& v, const Str& k) { return std::find(v.begin(),v.end(),k) != v.end(); }
inline const Json& field(const Json& obj, const Str& name) {
    static const Json empty;
    auto it = obj.find(name);
    return it == obj.end() ? empty : *it;
}
inline bool natural(const Json& value, bool positive = false) {
    if (!value.is_number_integer()) return false;
    if (value.is_number_unsigned() && value.get<Bytes>() > INT64_MAX) return false;
    return value.get<int64_t>() >= (positive ? 1 : 0);
}
inline double real(const Json& obj, const Str& name, double fallback = Never) {
    const auto& t = field(obj,name);
    return t.is_number() ? t.get<double>() : fallback;
}
inline bool hex_id(const Str& v) {
    return v.size()==24 && v.find_first_not_of("0123456789abcdef")==Str::npos;
}
Str lower(Str value);
Str normalize_domain(const Str& raw);
bool domain_matches(const Str& host, const Json& names);
Str endpoint(const Str& peer, int port, int proto);
Str socket_key(const Str& ip, int port, int proto);
Str tuple(const Str& ip, const Str& peer, int sport, int dport, int proto);
template<typename F> Str tuple(const F& f) { return tuple(f.ip,f.peer,f.sport,f.dport,f.proto); }
template<typename F> Str reverse(const F& f) { return tuple(f.peer,f.ip,f.dport,f.sport,f.proto); }
bool orient(const AntiFlow&, const AntiCT&, Traffic& out);
Str ip_text(const Str&, bool remote);
Str peer_key(const Str&); // IPv6 receiver identities use /64
Str network(const Str&);  // independent witnesses use /24 or /48
Str compact_id(const Str& repr);
bool protected_reason(const Str& guard);
bool protected_flow(const AntiFlow&);
bool generic_service(const AntiFlow&);
bool plain_udp(const AntiFlow&);
void fast_score(Json& row, const Json& cfg, bool historical = false);
Json proposal(const AntiFlow& f, const Json& cfg, uint32_t ct, double t, Traffic total,
              const Str& path, bool historical = false);
void rank(Rows& rows);

struct Flow : AntiFlow {
    Str digest, tuple_key, receiver, socket, destination;
    double created = 0, touched = 0, observed = Never, valid_after = Never;
    double suppressed = Never, next_promotion = 0;
    int64_t total = -1, seen = -1;
    bool seeded = false, recheck = false, detached = false;
    std::vector<Sample> samples;
    bool excluded(double now) const { return recheck || !guards.empty() || now < suppressed; }
};
enum class Change { open, update, close, replace, erase, activity };
using Changed = std::function<void(const Flow&,Change)>;
using Veto = std::function<void(const Str& destination,const Str& reason)>;
using View = std::vector<const Flow*>;

// The regular scorer and fast observers all refer to this identity ledger.
// Secondary indexes hold keys only and are invalidated with the owner.
class Engine {
    struct Group { double since=0,valid=0,last=0; };
    struct Cursor { int64_t birth,total,seen; double expires; Str tuple_key,group; };
    struct Ignored { double expires; Str group; };
    struct Missing { double when; int64_t birth,total,seen; };
    struct PeerGuard { double expires; Str reason; };
    struct WanEndpoint { Str peer; int port=0, proto=0; int64_t birth=-1; double when=0; };
    const Json& cfg;
    Changed changed;
    Veto veto;
    Set routers;
    Map<Flow> flows;
    Map<Str> digests, by_tuple, closed_by_tuple;
    Map<Group> groups;
    Map<Set> members;
    Map<Cursor> closed;
    Map<Ignored> ignored;
    Map<Missing> missing;
    Map<double> holds;
    Map<PeerGuard> protections;
    Map<WanEndpoint> wan;
    size_t samples=0, last_count=0;
    double started=Never, last=Never, sweep_at=Never, offset=Never, incomplete=Never, last_gap=Never;
    Str gap_reason, gap_scope;
    void tick(double now);
    void mark_group(const Str&, double, const Str&);
    void invalidate(Flow&, double, const Str&);
    void prune(Flow&, double);
    void drop_flow(const Str& id, bool remember);
    void forget_closed(const Str& key);
    void activate(Flow&, double);
    void close(Flow&,bool replacement=false);
    void omit(const Str&,double,const Str& group={});
    void missing_metadata(const Str&,const Json&,double);
    void resolve(const Str&,const Str& group={});
    bool enrich(Flow&, const Json&, bool identity=true);
    void metadata(const Str& digest, const Json&, double, bool seed=false);
    void update(Flow&,const Json&,double,double,bool);
    bool sample(Flow&,double,double,Traffic,double);
    void remote(const Json&,const Json&,double);
    double wait_until() const;
public:
    Counts counters;
    Rows devices;
    Engine(const Json&, const std::vector<Str>& routers, Changed, Veto);
    void consume(const Json&, double, double);
    void recover(const Json&, double, double);
    void gap(const Str&, double);
    void suppress(const Str& token, double until);
    Rows candidates(double now,bool display_only=false);
    Json coverage(double) const;
    void maintain(double now) {tick(now);}
    void require_fresh_identities() {
        for (auto& f:flows) if (!f.second.closed) f.second.recheck=true;
    }
    View current() const;
    const Flow* find(const Str&) const;
    std::vector<Str> wanted_digests() const {
        std::vector<Str> ids;
        ids.reserve(missing.size());
        for (const auto& item:missing) ids.push_back(item.first);
        return ids;
    }
    bool has_missing() const { return !missing.empty(); }
};

} // namespace bdpi::pcdn
