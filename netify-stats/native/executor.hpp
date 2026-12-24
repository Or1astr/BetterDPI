#pragma once

#include "fast.hpp"
#include "kernel.hpp"
#include <deque>
#include <map>

namespace bdpi {
inline constexpr char table_id[]="betterdpi_anti_pcdn";
inline constexpr char table_owner[]="BetterDPI Anti-PCDN leases v1";
std::string lease_rules(const AntiFlow&,const AntiCT&,const GrowthLimits&,int wan,
                        const std::string& chain);
bool mapped(const Json&,const std::string& chain,uint32_t ct_id,bool require_live);
struct Counter {uint64_t packets=0,bytes=0;};
class Executor {
    struct Lease {
        Json record;
        double expires=0, observed=0, lower=0, reap_after=0;
        uint32_t id=0;
        int seconds=0;
        bool hit=false, detached=false, conditional=false;
        std::string name, reason;
        Counter last;
    };
    GrowthVerifier verifier_;
    std::map<std::string,Lease> leases_;
    std::deque<Lease> retired_;
    std::function<bool()> current_;
    std::function<bool()> postcheck_;
    std::string session_ = random_hex(6), error_, counter_error_;
    uint64_t serial_=0;
    double inspected_=-60, sampled_=-60, cleaned_=-60, attempted_=-60;
    bool owned_=false, clean_=false;
    ForwardPath path_;
    Counter total_,baseline_;
    int seconds_;
    bool enabled_;
    void inspect(double now,bool force=false);
    void prepare(double now);
    void sample(double now);
    void finish(double now);
    void emit(const Lease&,const std::string& kind,Json extra={});
    void retire(Lease&&,const std::string&,bool detached=false);
    std::deque<Json> events_;
public:
    Executor(const Json& cfg,std::function<bool()> current,std::function<bool()> postcheck={});
    Executor(const Executor&)=delete;
    ~Executor();
    const ForwardPath& path() const {return path_;}
    bool ready() const {return clean_ && path_.supported;}
    bool pending(const std::string& id) const;
    void tick(double now);
    Json platform() const;
    std::vector<Json> install(const std::vector<Json>& rows,double now);
    bool release(const std::string& token,const std::string& reason);
    bool clear(const std::string& reason);
    std::deque<Json> events() {return std::exchange(events_,{});}
};
} // namespace bdpi
