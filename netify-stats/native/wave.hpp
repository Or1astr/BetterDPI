#pragma once
#include "fast.hpp"

namespace bdpi::pcdn {

// A short, bounded probe window for concurrent openings. Its samples do
// not enter the ordinary ledger except for an exact pre-install suffix.
class Waves {
    struct Bin {
        double start;
        Traffic bytes;
        std::vector<double> ticks;
    };
    struct Cursor {
        double created=Never,last=Never,changed=Never;
        uint32_t ct=0;
        Traffic total;
        Bytes latest=0;
        bool retired=false;
        std::vector<Bin> samples;
        bool observe(const Flow&,const AntiCT&,double now);
        Receiver window(const Flow&,double now);
    };
    struct Group {
        Str scope,ip,anchor;
        int port=0;
        Map<Cursor> members;
        double due=Idle,last_open=Never,active=Never,last_visit=Never,confirmed_until=Never;
        Distribution proof,confirmed;
        Traffic bytes,confirmed_bytes;
        void cancel();
        bool expired(double) const;
    };
    const Json& cfg;
    const AntiHooks& hooks;
    Map<Group> groups;
    std::deque<std::pair<double,double>> cost;
    double next=Idle,last=Never;
    Counts counters;
    void evaluate(const Engine&,Group&,double now,Rows&);
public:
    Waves(const Json& settings,const AntiHooks& ops):cfg(settings),hooks(ops){}
    void reset();
    void opened(const Flow&,const Engine&,double now);
    void changed(const Flow&,const Engine&,Change);
    Rows sample(const View&,const Engine&,double now);
    void suppress(const Str&,const Str&);
    void confirm(const Lease&,double now);
    double due() const {return next;}
    Json status() const;
};
} // namespace bdpi::pcdn
