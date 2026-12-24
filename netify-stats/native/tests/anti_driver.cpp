// A synthetic clock, CT source and in-memory lease sink. The driver opens no
// network sockets and requires a private root for its local action journals.
#include "anti.hpp"
#include "fast.hpp"
#include "io.hpp"

#include <iostream>
#include <memory>
#include <sys/resource.h>
#include <ctime>
#include <chrono>
#include <thread>

using namespace bdpi;
using namespace bdpi::pcdn;

namespace {
AntiCT exact(const Json& r) {
    AntiCT ct;
    ct.id=num(r,"id");ct.ip=str(r,"ip");ct.peer=str(r,"peer");
    ct.proto=num(r,"proto");ct.sport=num(r,"sport");ct.dport=num(r,"dport");
    ct.upload=num(r,"upload");ct.download=num(r,"download");ct.excluded=flag(r,"excluded");
    return ct;
}
struct Fixture {
    Paths paths;
    Json cfg,records=Json::array(),changes=Json::array(),inline_rows=Json::array();
    std::vector<Str> controls;
    Map<Json> leases;
    std::vector<AntiCT> ct;
    AntiHooks hooks;
    GrowthVerifier verifier;
    std::unique_ptr<Anti> runtime;
    std::unique_ptr<Engine> engine;
    std::unique_ptr<Fast> fast;
    bool current=true,fail=false,direct=true,available=true,slow_first=false;
    double now=0,wall=0;
    int serial=0;
    explicit Fixture(Paths root):paths(std::move(root)) {}
    bool lookup(const AntiFlow& f,AntiCT& result) {
        for (const auto& record:ct) if (tuple(f)==tuple(record) || reverse(f)==tuple(record)) {
            result=record;return true;
        }
        return false;
    }
    Json check(const Json& row,const AntiCT& verified,bool commit) {
        auto gate=verifier.check(row,verified,now,num(cfg,"ban_seconds"),direct?7:0);
        if (!gate.reason.empty()) return {{"ok",false},{"reason",gate.reason}};
        bool original=verified.ip==str(row,"ip") && verified.sport==num(row,"sport");
        Json value=gate.fields();
        value.update(Json{{"ok",true},{"ct_id",verified.id},{"id",row["id"]},{"expires",now+gate.seconds},
                       {"chain","chain_"+std::to_string(serial++)},{"checked_upload",original?verified.upload:verified.download},
                       {"checked_download",original?verified.download:verified.upload},{"upload_only",true},
                       {"lan_direction",original?"original":"reply"}});
        if (commit) {
            verifier.forget(str(row,"id"));
            leases[str(row,"id")]=value;
        }
        return value;
    }
    Json install(const Json& row,double) {
        if (slow_first) {
            slow_first=false;
            std::this_thread::sleep_for(std::chrono::milliseconds(330));
        }
        auto* f=runtime->find(str(row,"id"));
        AntiCT entry;
        Json lease=f && lookup(*f,entry)?check(row,entry,true):Json{{"ok",false},{"reason","connection_ended"}};
        records.push_back({{"decision",row},{"lease",lease}});
        return lease;
    }
    void reset(const Json& cmd) {
        runtime.reset();fast.reset();engine.reset();
        cfg=validate_anti(field(cmd,"settings").is_null()?Json::object():cmd.at("settings"));
        now=real(cmd,"now",0);wall=real(cmd,"wall",1800000000.+now);
        controls.clear();leases.clear();records.clear();changes.clear();inline_rows.clear();ct.clear();verifier.reset();
        hooks.dump=[&](auto& out){out=ct;return !fail;};
        hooks.lookup={};
        if (flag(cmd,"lookup")) hooks.lookup=[&](const auto& f,auto& out,double){return lookup(f,out);};
        hooks.platform=[&]{return Json{{"supported",available},{"scope",direct?"direct_wan":"forward"}};};
        hooks.inline_metadata=[&](auto& f,double){
            changes.push_back(f.json());
            controls.push_back((!f.guards.empty()?"PROTECT ":f.closed?"CLOSE ":"BIND ")+f.id);
        };
        hooks.inline_activity=[&](auto& token,double){controls.push_back("ACTIVITY "+token);};
        hooks.inline_forget=[&](auto& token){controls.push_back("VETO "+token);};
        hooks.inline_clear=[&](auto&){inline_rows.clear();};
        hooks.inline_support=[&](auto& r){inline_rows=r;};
        hooks.current=[&]{return current;};
        hooks.release=[&](const auto& token,const auto&){leases.erase(token);return true;};
        hooks.clear=[&](auto&){leases.clear();return true;};
        hooks.install=[&](const auto& row,double at){return install(row,at);};
        hooks.install_batch=[&](const auto& rows,double at){
            Rows results;
            for (const auto& row:rows) results.push_back(install(row,at));
            return results;
        };
        available=direct=current=true;fail=false;
        auto routers=router_macs(paths);
        if (cmd.contains("routers")) routers=cmd["routers"].get<std::vector<Str>>();
        runtime=std::make_unique<Anti>(paths,cfg,routers,hooks);
        runtime->connected(true,now,wall);
        fast=std::make_unique<Fast>(cfg,hooks);
        engine=std::make_unique<Engine>(cfg,routers,[&](auto& f,auto change){fast->changed(f,change);},
                                        [](auto&,auto&){});
    }
    Json benchmark(unsigned count,unsigned rounds) {
        if (!count || count>2048 || !rounds || rounds>120)
            throw std::invalid_argument("unbounded fixture");
        for (unsigned n=0;n<count;++n) {
            Str m="02:11:22:33:44:55",ip="192.168.1.2";
            Str peer="11.0."+std::to_string(n/250)+"."+std::to_string(n%250+1);
            Json raw={{"digest",std::to_string(n)},{"local_mac",m},{"local_ip",ip},{"other_ip",peer},
              {"local_port",40000+n/16},{"other_port",25000+n},{"ip_protocol",17},{"other_type","remote"},
              {"detected_protocol_name","Unknown"},{"first_seen_at",1800000000000LL}};
            engine->consume({{"type","flow"},{"internal",true},{"interface","br-lan"},{"flow",raw}},0,1800000000.);
            ct.push_back({n+1,ip,peer,17,40000+int(n/16),25000+int(n),0,0,false});
        }
        std::vector<double> times;
        size_t candidates=0;
        for (unsigned tick=0;tick<=rounds;++tick) {
            auto start=std::clock();
            if (tick) {
                for (unsigned n=0;n<count;++n) {
                    auto& r=ct[n];
                    r.upload+=1024;r.download+=8192;
                    Json raw={{"digest",std::to_string(n)},{"last_seen_at",1800000000000LL+tick*1000LL},
                              {"total_bytes",r.upload+r.download},{"local_bytes",1024},{"other_bytes",8192}};
                    engine->consume({{"type","flow_stats"},{"internal",true},{"interface","br-lan"},{"flow",raw}},
                                    tick,1800000000.+tick);
                }
            }
            auto view=engine->current();
            fast->poll(view,tick,1800000000.+tick);
            candidates=engine->candidates(tick).size()+fast->candidates(*engine,view,tick,1800000000.+tick,{}).size();
            if (tick) times.push_back(1000.*(std::clock()-start)/CLOCKS_PER_SEC);
        }
        std::sort(times.begin(),times.end());
        struct rusage ru{};
        getrusage(RUSAGE_SELF,&ru);
        return {{"count",count},{"rounds",rounds},{"candidates",candidates},{"peak_rss",ru.ru_maxrss},
                {"p50_ms",times[rounds/2]},{"p95_ms",times[rounds*95/100]}};
    }
    Json command(const Json& cmd) {
        auto op=str(cmd,"op");
        if (op=="reset") {reset(cmd);return cfg;}
        if (!runtime) throw std::invalid_argument("reset fixture first");
        now=real(cmd,"now",now);wall=real(cmd,"wall",1800000000.+now);
        if (cmd.contains("ct")) {
            ct.clear();
            for (auto& row:cmd.at("ct")) ct.push_back(exact(row));
        }
        current=flag(cmd,"current",true);direct=flag(cmd,"direct",true);
        available=flag(cmd,"available",true);fail=flag(cmd,"failure",false);
        if (op=="benchmark") return benchmark(num(cmd,"count"),num(cmd,"rounds"));
        if (op=="consume") {
            for (auto& r:cmd.at("messages")) {
                runtime->consume(r,now,wall);
                engine->consume(r,now,wall);
            }
        } else if (op=="snapshot") {
            engine->maintain(now);
            auto view=engine->current();fast->poll(view,now,wall);
            return fast->candidates(*engine,view,now,wall,{});
        } else if (op=="regular") return engine->candidates(now);
        else if (op=="event") runtime->event(cmd.at("event"));
        else if (op=="release") runtime->release_request(cmd.at("data"),now,wall);
        else if (op=="gap") runtime->gap("test_gap",now,wall);
        else if (op=="rebind") runtime->rebind(now);
        else if (op=="connected") runtime->connected(flag(cmd,"on"),now,wall);
        else if (op=="recover") runtime->recover(cmd.at("data"),now,wall);
        else if (op=="verify") return check(cmd.at("row"),ct.at(0),false);
        else if (op=="tick") {
            slow_first=flag(cmd,"slow_first");
            for (auto i=leases.begin();i!=leases.end();) {
                if (real(i->second,"expires")<=now) i=leases.erase(i);else ++i;
            }
            runtime->tick(now,wall);
        } else if (op=="status") {
            Json state=runtime->status();
            state["changes"]=std::move(changes);changes=Json::array();
            state["controls"]=controls;controls.clear();
            state["proposals"]=std::move(records);records=Json::array();
            state["bindings"]=leases;
            state["proofs"]=inline_rows;
            return state;
        } else throw std::invalid_argument("unknown operation");
        return true;
    }
};
}

int main(int argc,char** argv) {
    if (argc!=2 || std::string(argv[1]).size()<6 || argv[1][0]!='/') return 2;
    Fixture f(Paths{argv[1]});
    std::string line;
    while (std::getline(std::cin,line)) {
        try {
            auto request=parse_json(line);
            std::cout<<json_text(f.command(request))<<std::endl;
        } catch (const std::exception& ex) {
            std::cout<<json_text(Json{{"exception",ex.what()}})<<std::endl;
        }
    }
    return 0;
}
