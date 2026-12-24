#pragma once
#include "detection.hpp"

namespace bdpi::pcdn {
struct Delta {
    Str cohort, scope, peer;
    Traffic bytes;
    int sport=0,dport=0;
};
struct Receiver {
    Traffic bytes;
    std::set<double> ticks;
    std::set<std::pair<int,int>> ports;
    double latest() const {return ticks.empty()?Never:*ticks.rbegin();}
    void add(Traffic value,double stamp,int sport,int dport) {
        bytes.add(value);
        if (value.serves(4*KiB,8)) {ticks.insert(stamp);ports.emplace(sport,dport);}
    }
};
struct Witness {
    Str net, address;
    double stamp=Never;
    int sport=0;
};
struct Distribution {
    std::vector<Witness> witnesses;
    Bytes distributed=0;
    int observations=0;
    double first=Idle,last=Never;
    bool staggered=false;
    explicit operator bool() const {return witnesses.size()>=4;}
};
struct Learned {
    Traffic bytes,served;
    Bytes distributed=0;
    int peers=0, networks=0, observations=0;
    Set qualified, serving, recent, fresh, sole;
    std::vector<Witness> witnesses;
    Distribution rotation;
    bool ready=false, live=false;
    Json metrics() const;
    int support(const Str& receiver) const;
};
Distribution distribution(const Map<Receiver>& peers);
class History {
    struct Slot {
        int64_t start=0;
        Traffic bytes;
        std::vector<double> ticks;
        int sport=0,dport=0;
    };
    struct Record {
        std::vector<Sample> samples;
        std::vector<Slot> recent;
        Str receiver;
    };
    struct Group {
        Str scope;
        std::vector<double> ticks;
        Map<Record> entries;
        size_t buckets=0;
    };
    Map<Group> groups;
    Str path,boot,policy;
    Counts counters;
    bool dirty=false,restored=false;
    size_t peers=0,buckets=0;
    double last_checkpoint=Never, recent_since=Never, last_recent=Never;
    int64_t last_prune=-1;
    void prune(double);
    void restore(double,double);
    Str snapshot(double,double) const;
    Learned summarize(const Group&,double,bool include_rotation) const;
public:
    Str error,checkpoint_error;
    void configure(const Paths&,const Json& cfg,const std::vector<Str>& routers,double now,double wall);
    void checkpoint(double now,double wall,bool force=false);
    void clear(bool full);
    void record(const std::vector<Delta>& updates,double now);
    void revoke(const Str& scope,const Str& peer,const Str& cohort={});
    Map<Learned> summaries(double now,bool include_rotation=true);
    std::vector<Witness> continuation(const Str& cohort,double after,double now,const Set& excluded) const;
    Json status(double now);
    bool loaded() const {return restored;}
};
} // namespace bdpi::pcdn
