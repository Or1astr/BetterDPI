#include "app.hpp"
#include "io.hpp"
#include "db.hpp"
#include "update.hpp"
#include <chrono>
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <thread>

namespace bdpi {
namespace {
constexpr char state[]="/var/run/netify-stats-control.json";
constexpr char settings[]="/etc/netify-stats.json";
std::pair<bool,bool> running(const Paths& paths) {
    bool daemon=false,dpi=false;
    auto root=paths("/proc/");
    if(DIR* proc=opendir(root.c_str())) {
        while(auto ent=readdir(proc)) {
            std::string pid(ent->d_name);
            if(pid.find_first_not_of("0123456789")!=std::string::npos) continue;
            try {
                std::string cmd=read_file(root+pid+"/cmdline",8192);
                auto tail=cmd.find('\0');
                if(tail==std::string::npos) continue;
                auto name=cmd.substr(0,tail);
                name.erase(0,name.rfind('/')+1);
                auto arg=cmd.substr(tail+1,cmd.find('\0',tail+1)-tail-1);
                if(name.rfind("python3",0)==0 && arg=="-B" && tail+4<cmd.size())
                    arg=cmd.substr(tail+4,cmd.find('\0',tail+4)-tail-4);
                daemon|=(name=="betterdpid" && arg=="daemon") || name=="netify-stats-collector" ||
                       (name.rfind("python3",0)==0 && arg=="/usr/sbin/netify-stats-collector");
                dpi|=name=="netifyd";
                if(daemon && dpi) break;
            } catch(...) {}
        }
        closedir(proc);
    }
    return {daemon,dpi};
}
void wait_state(const Paths& paths,bool enable,bool collector_only,double until) {
    const auto end=std::min(until,monotonic()+8);
    do {
        auto [daemon,dpi]=running(paths);
        if(daemon==enable && (collector_only || dpi==enable)) return;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    } while(monotonic()<end);
    throw std::runtime_error(enable?"Services did not fully start. Please try again.":
                                    "Services did not fully stop. Please try again.");
}
} // namespace

Json control_status(const Paths& paths,const Json& enabled) {
    auto [d,n]=running(paths);
    auto last=optional_json(paths(state),16384);
    return {{"enabled",enabled},{"collector_running",d},{"netify_running",n},
            {"actual_state",!enabled.is_boolean()?"unknown":d&&n?"running":!d&&!n?"stopped":"partial"},
            {"applied",enabled.is_boolean() && enabled==d && enabled==n},
            {"apply_error",str(last,"apply_error")},{"config_error",""}};
}
void save_settings(const Paths& paths,const Json& changes,bool require_valid) {
    const auto file=paths(settings);
    auto lock=open_private(file+".lock",O_WRONLY|O_CREAT);
    auto until=monotonic()+5;
    while(flock(lock.get(),LOCK_EX|LOCK_NB)) {
        if(errno!=EWOULDBLOCK || monotonic()>=until)
            throw std::runtime_error("Settings are being saved. Please try again.");
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    Json values=Json::object();
    try {values=read_json(file,65536);}
    catch(const std::system_error& e) {if(e.code().value()!=ENOENT) throw;}
    if(!values.is_object()) throw std::runtime_error("Settings must be an object");
    values.update(changes);
    auto error=str(settings_snapshot(values),"config_error");
    if(require_valid && !error.empty()) throw std::runtime_error(error);
    auto data=json_text(values)+"\n";
    if(data.size()>65536) throw std::runtime_error("Settings size limit");
    atomic_write(file,data);
}
Json service_toggle(const Paths& paths,bool enabled) {
    auto lock=open_private(paths("/var/run/netify-stats-control.lock"),O_RDWR|O_CREAT);
    if(flock(lock.get(),LOCK_EX|LOCK_NB))
        throw std::runtime_error("Another analysis toggle is in progress. Please try again.");
    if(installation_active(paths))
        throw std::runtime_error("An application update is being installed. Wait for it to finish before changing analysis.");
    double until=monotonic()+15;
    auto command=[&](std::vector<std::string> argv) {
        int budget=int((until-monotonic())*1000);
        if(budget<=0) throw std::runtime_error("Analysis toggle timed out. Please try again.");
        argv[0]=paths(argv[0]);
        run(argv,std::min(10000,budget));
    };
    try {
        save_settings(paths,Json{{"enabled",enabled}},enabled);
        if(!enabled) {
            command({"/etc/init.d/netify-stats","stop"});
            wait_state(paths,false,true,until);
            command({"/etc/init.d/netify-stats","disable"});
            command({"/etc/init.d/netifyd","stop"});
            command({"/etc/init.d/netifyd","disable"});
            wait_state(paths,false,false,until);
        }
        if(!enabled || !running(paths).first) {
            auto dbpath=paths("/tmp/netify-stats/stats.db");
            if(access(dbpath.c_str(),F_OK)==0) {
                secure_database(dbpath,false);
                Database db(dbpath);
                db.exec("PRAGMA busy_timeout=4000");
                if(db.scalar("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='interface_baseline'"))
                    db.exec("DELETE FROM interface_baseline");
            }
        }
        command({"/sbin/uci","set",std::string("netifyd.@netifyd[0].enabled=")+(enabled?"1":"0")});
        command({"/sbin/uci","commit","netifyd"});
        if(enabled) {
            for(auto action:{"enable","start"}) for(auto name:{"/etc/init.d/netifyd","/etc/init.d/netify-stats"})
                command({name,action});
            wait_state(paths,true,false,until);
        }
        atomic_write(paths(state),"{\"apply_error\":\"\"}");
    } catch(const std::exception& e) {
        std::string message="Analysis setting could not be fully applied: "+std::string(e.what());
        try {atomic_write(paths(state),json_text(Json{{"apply_error",message}}));} catch(...) {}
        throw std::runtime_error(message);
    }
    return control_status(paths,enabled);
}
} // namespace bdpi
