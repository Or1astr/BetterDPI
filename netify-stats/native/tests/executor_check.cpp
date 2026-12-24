// Run the actual executor against a clock and nft state held entirely in
// memory. Build this file instead of executor.o, path.o and accounting.o.
#include "accounting.hpp"
#include "io.hpp"
#include <algorithm>
#include <cmath>
#include <iostream>
#include <set>
#include <sstream>

namespace bdpi::fixture {
std::string session(size_t n) {return std::string(2*n,'f');}
}
#define random_hex fixture::session
#include "executor.hpp"
#undef random_hex

#define CHECK(x) do {if(!(x)) throw std::runtime_error("line "+std::to_string(__LINE__)+": " #x);}while(0)

namespace bdpi {
namespace fixture {
struct Binding {
    std::string name;
    double end;
};
struct Kernel {
    double time=100;
    bool present=false,cleanup_error=false,timeout=false,interrupt=false;
    int read_failures=0,writes=0,reviews=0;
    std::map<uint32_t,Binding> live;
    std::set<std::string> chains;
    std::map<std::string,Counter> counters;
    void expire() {
        for(auto i=live.begin();i!=live.end();)
            i=i->second.end<=time?live.erase(i):std::next(i);
    }
    Json bindings() {
        if(read_failures) {
            --read_failures;
            throw std::runtime_error("Map unavailable");
        }
        expire();
        Json map={{"family","inet"},{"table",table_id},{"name","by_id"},{"comment",table_owner},
                  {"type",{{"typeof",{{"ct",{{"key","id"}}}}}}},{"map","verdict"},
                  {"flags",Json::array({"timeout"})},{"elem",Json::array()}};
        for(const auto& [id,row]:live) {
            // nft can report zero seconds while the binding is still live.
            Json key={{"elem",{{"val",id},{"expires",int(row.end-time)}}}};
            Json target={{"jump",{{"target",row.name}}}};
            map["elem"].push_back(Json::array({key,target}));
        }
        return {{"nftables",Json::array({Json{{"map",map}}})}};
    }
    Json samples() const {
        Json rows=Json::array();
        for(const auto& [name,c]:counters) {
            Json data={{"family","inet"},{"table",table_id},{"name",name},{"comment",table_owner},
                       {"packets",c.packets},{"bytes",c.bytes}};
            rows.push_back({{"counter",data}});
        }
        return {{"nftables",rows}};
    }
    void hit(const std::string& name,uint64_t bytes) {
        for(const auto& counter:{name+"_up",std::string("dropped_upload")}) {
            auto& c=counters.at(counter);
            ++c.packets;c.bytes+=bytes;
        }
    }
    void apply(const std::string& text) {
        std::istringstream lines(text);
        std::string line;
        bool submitted=false;
        while(std::getline(lines,line)) {
            std::istringstream in(line);
            std::string verb,object,family,table,name;
            in>>verb>>object>>family>>table>>name;
            CHECK(family=="inet" && table==table_id);
            if(verb=="delete" && object=="table") {
                if(cleanup_error) throw std::runtime_error("Cleanup unavailable");
                present=false;live.clear();chains.clear();counters.clear();
                continue;
            }
            if(object=="table") {CHECK(verb=="create" && !present);present=true;continue;}
            CHECK(present);
            bool add=verb=="add";
            if(object=="counter") {
                if(add) counters[name]={};
                else counters.erase(name);
            }
            if(object=="chain") {
                if(add) chains.insert(name);
                else {
                    for(const auto& item:live) CHECK(item.second.name!=name);
                    chains.erase(name);
                }
            }
            if(object!="element" || name!="by_id") continue;
            std::string token;
            uint32_t id=0;
            in>>token>>id;
            CHECK(token=="{" && id);
            if(!add) {
                if(!live.erase(id)) throw std::runtime_error("No such file or directory");
                continue;
            }
            int ttl=0;
            std::string unit,colon,jump,chain;
            in>>token>>ttl>>unit>>colon>>jump>>chain;
            CHECK(token=="timeout" && ttl>0 && unit=="s" && colon==":" && jump=="jump");
            CHECK(chains.count(chain) && !live.count(id));
            live[id]={chain,time+ttl};submitted=true;
        }
        if(submitted) {
            ++writes;
            if(timeout) throw std::runtime_error("Timeout after commit");
        }
    }
} kernel;

double now() {return kernel.time;}
double wall() {return 1800000000.+now();}
std::string modules(const std::string& path,size_t) {
    CHECK(path=="/proc/modules");
    return {};
}
bool lookup(const AntiFlow& f,AntiCT& result,double) {
    result={uint32_t(f.sport-41000+17),f.ip,f.peer,f.proto,f.sport,f.dport,4000000,100,false};
    return true;
}
} // namespace fixture

std::string neighbour_mac(const std::string&,const std::string&) {return "02:11:22:33:44:55";}
ForwardPath inspect_path(const Json&,const std::string&,const Resolve&) {return {{7},true,{}};}
int direct_route(const AntiFlow&,const ForwardPath&) {return 7;}
bool owns_table(const Json&,const std::string& table,const std::string& owner) {
    CHECK(table==table_id && owner==table_owner);
    return fixture::kernel.present;
}
Json nft_read(std::initializer_list<const char*> args) {
    std::vector<std::string> command(args.begin(),args.end());
    if(command.at(1)=="map") return fixture::kernel.bindings();
    if(command.at(1)=="counters") return fixture::kernel.samples();
    return Json::object();
}
void nft_write(const std::string& script,bool check) {if(!check) fixture::kernel.apply(script);}
} // namespace bdpi

#define read_file fixture::modules
#define ct_lookup fixture::lookup
#define monotonic fixture::now
#define wall_time fixture::wall
#include "../executor.cpp"
#undef wall_time
#undef monotonic
#undef ct_lookup
#undef read_file

namespace bdpi::fixture {
Json candidate(int n=0) {
    return {{"id",std::string(24,char('a'+n))},{"interface","br-lan"},{"mac","02:11:22:33:44:55"},
            {"ip","192.168.1.2"},{"peer","11.0.0.1"},{"proto",17},{"sport",41000+n},{"dport",50000},
            {"birth",1800000000000LL},{"decision","block"},{"threshold_met",true},{"guards",Json::array()},
            {"detection_path","burst"},{"evidence_source","conntrack_fast"},{"ct_id",17+n},
            {"last_observed",now()},{"prior_upload_observed",now()-1},{"upload",3000000},{"download",100},
            {"connection_upload_bytes",4000000},{"connection_download_bytes",100}};
}

struct Test {
    Executor executor;
    Test():executor(validate_anti({{"enabled",true},{"mode","auto"},{"ban_seconds",30}}),
                    []{return true;},[]{++kernel.reviews;return !kernel.interrupt;}) {
        kernel=Kernel{};
    }
    void tick(double t) {
        kernel.time=t;kernel.expire();executor.tick(t);
    }
    Json install() {
        auto result=executor.install({candidate()},now());
        CHECK(result.size()==1);
        return result.front();
    }
};

void startup_cleanup() {
    Test t;
    kernel.present=kernel.cleanup_error=true;
    t.tick(100);
    CHECK(!t.executor.ready() && !flag(t.executor.platform(),"supported"));
    CHECK(!flag(t.install(),"ok") && kernel.writes==0);
    kernel.cleanup_error=false;
    t.tick(111);
    CHECK(t.executor.ready() && !kernel.present);
}

void interrupted_batch() {
    Test t;
    t.tick(100);
    kernel.interrupt=true;
    auto results=t.executor.install({candidate(),candidate(1)},now());
    CHECK(results.size()==2 && kernel.writes==1 && kernel.reviews==1);
    CHECK(kernel.live.empty());
    for(const auto& r:results) {
        CHECK(!flag(r,"ok") && str(r,"reason")=="pending_observations");
        CHECK(!str(r,"chain").empty() && !kernel.chains.count(str(r,"chain")));
    }
    CHECK(t.executor.ready() && str(t.executor.platform(),"error").empty());
}

void recoverable_rollback() {
    for(bool timeout:{false,true}) {
        Test t;
        t.tick(100);
        kernel.timeout=timeout;
        kernel.read_failures=timeout?0:1;
        auto r=t.install();
        CHECK(!flag(r,"ok") && kernel.live.empty() && kernel.writes==1);
        CHECK(str(r,"reason")== (timeout?"kernel_write_failed":"kernel_verification_failed"));
        CHECK(t.executor.ready());
        kernel.timeout=false;
        CHECK(flag(t.install(),"ok") && kernel.live.size()==1);
    }
}

void failed_rollback() {
    for(int recovery=0;recovery<3;++recovery) {
        Test t;
        t.tick(100);
        kernel.cleanup_error=true;
        kernel.read_failures=3; // initial read, rollback read, manual release read
        auto rejected=t.install();
        auto token=str(candidate(),"id");
        CHECK(str(rejected,"reason")=="rollback_pending" && !flag(rejected,"ok"));
        CHECK(t.executor.pending(token) && !t.executor.ready() && kernel.live.size()==1);
        auto debt=t.executor.platform().at("cleanup_pending");
        CHECK(debt.size()==1 && debt[0].at("state")=="unverified_cleanup_pending");
        CHECK(debt[0].at("id")==token && debt[0].at("ct_id")==17 && debt[0].at("expires")==130);
        CHECK(debt[0].at("chain")==kernel.live.at(17).name && !flag(debt[0],"ok"));
        CHECK(!t.executor.release(token,"manual_release"));
        CHECK(t.executor.pending(token) && kernel.live.size()==1);
        CHECK(!flag(t.install(),"ok") && kernel.writes==1);
        if(recovery==0) {
            CHECK(t.executor.release(token,"manual_release")); // Readback works again.
        } else if(recovery==1) {
            kernel.cleanup_error=false;
            t.tick(111);
            CHECK(t.executor.ready() && !kernel.present);
        } else {
            t.tick(111);
            t.tick(129.9);
            CHECK(t.executor.pending(token) && kernel.live.size()==1);
            t.tick(130);
        }
        CHECK(!t.executor.pending(token) && kernel.live.empty());
        CHECK(t.executor.platform().at("cleanup_pending").empty());
    }
}

void last_second() {
    Test t;
    t.tick(100);
    auto r=t.install();
    CHECK(flag(r,"ok") && r.at("expires")==130);
    t.tick(129.75);
    CHECK(mapped(kernel.bindings(),str(r,"chain"),17,false));
    CHECK(!mapped(kernel.bindings(),str(r,"chain"),17,true));
    CHECK(t.executor.release(str(r,"id"),"manual_release"));
    CHECK(kernel.live.empty());
}

void final_sample_on_shutdown() {
    Test t;
    t.tick(100);
    auto lease=t.install();
    CHECK(flag(lease,"ok"));
    t.tick(101);
    kernel.hit(str(lease,"chain"),1500);
    CHECK(t.executor.release(str(lease,"id"),"manual_release"));
    // There is no active lease and no further tick before shutdown.
    CHECK(t.executor.clear("worker_stopping"));
    auto events=t.executor.events();
    CHECK(events.size()==3 && events[0].at("kind")=="lease_retired");
    CHECK(events[1].at("kind")=="first_drop" && events[1].at("bytes")==1500);
    CHECK(events[2].at("kind")=="lease_closed" && flag(events[2],"complete"));
    CHECK(events[2].at("counts").at("upload").at("bytes")==1500);
    CHECK(t.executor.platform().at("drop_counters").at("upload").at("bytes")==1500);
    CHECK(!kernel.present);
}

void retired_hit_and_reused_key() {
    Test t;
    t.tick(100);
    auto first=t.install();
    auto token=str(first,"id"),old=str(first,"chain");
    CHECK(flag(first,"ok") && !old.empty());
    CHECK(!flag(t.install(),"ok") && kernel.writes==1);
    t.tick(101);
    kernel.hit(old,1200);
    CHECK(t.executor.release(token,"manual_release"));
    auto second=t.install();
    auto fresh=str(second,"chain");
    CHECK(flag(second,"ok") && fresh!=old);
    t.tick(101.25);
    auto events=t.executor.events();
    CHECK(events.size()==3 && events[0].at("kind")=="lease_retired");
    CHECK(events[1].at("kind")=="first_drop" && events[1].at("bytes")==1200);
    CHECK(events[1].at("not_before")==1800000101.);
    CHECK(events[2].at("kind")=="lease_closed" && flag(events[2],"complete"));
    for(const auto& e:events) CHECK(e.at("lease")==old && e.at("id")==token);
    CHECK(kernel.live.at(17).name==fresh && !kernel.counters.count(old+"_up"));
    kernel.hit(fresh,900);
    t.tick(103);
    events=t.executor.events();
    CHECK(events.size()==1 && events.front().at("kind")=="first_drop");
    CHECK(events.front().at("lease")==fresh && events.front().at("bytes")==900);
    t.tick(131);
    events=t.executor.events();
    CHECK(kernel.live.empty() && events.size()==1 && events.front().at("reason")=="ttl_expired");
    t.tick(133);
    events=t.executor.events();
    CHECK(events.size()==1 && events.front().at("kind")=="lease_closed");
    CHECK(events.front().at("counts").at("upload").at("bytes")==900);
    CHECK(t.executor.platform().at("drop_counters").at("upload").at("bytes")==2100);
}
} // namespace bdpi::fixture

int main() {
    using namespace bdpi::fixture;
    try {
        startup_cleanup();
        interrupted_batch();
        recoverable_rollback();
        failed_rollback();
        last_second();
        final_sample_on_shutdown();
        retired_hit_and_reused_key();
        std::cout<<"Executor lifecycle checks passed\n";
        return 0;
    } catch(const std::exception& e) {
        std::cerr<<e.what()<<'\n';
        return 1;
    }
}
