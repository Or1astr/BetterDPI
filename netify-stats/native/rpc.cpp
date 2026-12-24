#include "app.hpp"
#include "anti.hpp"
#include "io.hpp"
#include "report.hpp"
#include "reset.hpp"
#include "update.hpp"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <fcntl.h>
#include <iostream>
#include <sys/stat.h>

namespace bdpi {
void save_settings(const Paths& paths,const Json& changes,bool require_valid);
namespace {
constexpr size_t limit=65536;
constexpr char cfg_file[]="/etc/betterdpi-anti-pcdn.json";
constexpr char dir[]="/tmp/betterdpi-anti-pcdn";
constexpr char request[]="/tmp/betterdpi-anti-pcdn/release.json";
constexpr char status_name[]="/tmp/betterdpi-anti-pcdn/status.json";
bool fresh(const Json& obj,double now,double maximum=15) {
    auto ts=obj.find("timestamp");
    if(ts==obj.end() || !ts->is_number()) return false;
    double t=ts->get<double>();
    return std::isfinite(t) && t>0 && t<=now && now-t<=maximum;
}
Json snapshot(const std::string& name,size_t size=256*1024) {
    private_directory(name.substr(0,name.rfind('/')),false);
    auto fd=open_private(name,O_RDONLY);
    std::string data;
    char buf[4096];
    for(;;) {
        auto n=read(fd.get(),buf,sizeof buf);
        if(n<0 && errno==EINTR) continue;
        if(n<0) io_error(name);
        if(!n) break;
        if(data.size()+n>size) throw std::runtime_error("Status file size limit");
        data.append(buf,n);
    }
    auto obj=parse_json(data);
    if(!obj.is_object()) throw std::invalid_argument("Invalid runtime status");
    return obj;
}
Json release_one(const Paths& paths,const std::string& id) {
    if((id.size()!=24 && id.size()!=32) || id.find_first_not_of("0123456789abcdef")!=std::string::npos)
        throw std::invalid_argument("Invalid lease ID.");
    auto now=wall_time();auto status=snapshot(paths(status_name));
    if(!fresh(status,now)) throw std::runtime_error("Runtime status is stale. Wait for the collector before requesting release.");
    auto& leases=status.at("leases");
    if(!leases.is_array() || std::none_of(leases.begin(),leases.end(),[&](auto& x){return str(x,"id")==id;}))
        throw std::invalid_argument("This lease is no longer listed. Refresh the status.");
    auto token=random_hex(16);
    Json event={{"id",id},{"request_id",token},{"timestamp",now}};
    std::string path=paths(request),temp=path+"."+token;
    atomic_write(temp,json_text(event));
    int failed=link(temp.c_str(),path.c_str()),code=errno;
    unlink(temp.c_str());
    if(failed) {
        if(code==EEXIST) throw std::runtime_error("A release request is already pending; wait for its result.");
        io_error("Release request",code);
    }
    event["ok"]=true;event["pending"]=true;
    return event;
}
} // namespace

Json anti_settings(const Paths& paths) {
    try {return validate_anti(read_json(paths(cfg_file),limit));}
    catch(const std::system_error& e) {if(e.code().value()!=ENOENT) throw;}
    return validate_anti(Json::object());
}
Json anti_status(const Paths& paths) {
    Json r={{"runtime",Json::object()},{"config_error",""},{"runtime_error",""},{"stale",true},
            {"collector_connected",false},{"collector_recent",false},{"release_pending",nullptr}};
    try {r["settings"]=anti_settings(paths);}
    catch(const std::exception& e) {
        r["settings"]=validate_anti(Json::object());r["config_error"]=e.what();
    }
    try {
        auto a=snapshot(paths(status_name));
        a.erase("inline_support");
        r["stale"]=!fresh(a,wall_time());
        r["runtime"]=std::move(a);
        try {
            auto i=snapshot(paths(std::string(dir)+"/inline.json"),16384);
            if(num(i,"revision")==13 || num(i,"revision")==14) {
                i["active"]=flag(i,"active") && !flag(r,"stale") && fresh(i,wall_time(),4.9999)
                              && flag(r["settings"],"enabled") && str(r["settings"],"mode")=="auto";
                r["runtime"]["inline"]=std::move(i);
            }
        } catch(const std::system_error& e) {
            if(e.code().value()!=ENOENT) r["runtime_error"]=e.what();
        }
    } catch(const std::system_error& e) {if(e.code().value()!=ENOENT) r["runtime_error"]=e.what();}
      catch(const std::exception& e){r["runtime_error"]=e.what();}
    try {
        auto s=snapshot(paths("/tmp/netify-stats/status.json"));
        r["collector_recent"]=fresh(s,wall_time());
        r["collector_connected"]=flag(r,"collector_recent") && flag(s,"connected");
    } catch(...) {}
    try {
        auto req=snapshot(paths(request),1024);
        r["release_pending"]={{"id",str(req,"id")},{"request_id",str(req,"request_id")}};
    } catch(const std::system_error& e) {if(e.code().value()!=ENOENT) r["release_pending"]={{"error","Invalid pending release request."}};}
      catch(...) {r["release_pending"]={{"error","Invalid pending release request."}};}
    return r;
}
Json rpc_methods(bool anti) {
    if(anti) return {{"status",Json::object()},{"configure",{{"settings",Json::object()}}},{"release",{{"id",""}}}};
    return {{"summary",{{"hours",0},{"device",""},{"app_page",0},{"device_page",0},{"sort",""},
                        {"direction",""},{"expanded",""},{"identification",""},{"search",""},
                        {"application",""},{"trend",""}}},
            {"set_interface",{{"interface",""}}},{"set_storage",{{"max_storage_mib",0}}},
            {"clear_history",{{"confirm",false}}},
            {"set_enabled",{{"enabled",false}}},{"check_update",Json::object()},
            {"install_update",{{"version",""}}}};
}
Json rpc_call(const Paths& p,bool anti,const std::string& method,Json params) {
    auto methods=rpc_methods(anti);
    if(!methods.contains(method) || !params.is_object()) throw std::invalid_argument("Unknown method or invalid request");
    if(anti) {
        if(params.contains("ubus_rpc_session")) {
            auto s=str(params,"ubus_rpc_session");
            if(s.size()!=32 || !std::all_of(s.begin(),s.end(),[](unsigned char c){return std::isxdigit(c);}))
                throw std::invalid_argument("Invalid RPC session metadata.");
            params.erase("ubus_rpc_session");
        }
        for(auto it=params.begin();it!=params.end();++it)
            if(!methods[method].contains(it.key())) throw std::invalid_argument("Invalid method parameters.");
        if(method=="status") return anti_status(p);
        if(method=="configure") {
            Json cfg=validate_anti(params.at("settings"));
            auto body=json_text(cfg)+"\n";
            if(body.size()>limit) throw std::invalid_argument("Settings too large");
            atomic_write(p(cfg_file),body);
            return {{"ok",true},{"settings",std::move(cfg)},{"pending",true}};
        }
        return release_one(p,str(params,"id"));
    }
    if(method=="summary") return summary(p,params);
    if(method=="clear_history") {
        for(auto it=params.begin();it!=params.end();++it)
            if(it.key()!="confirm" && it.key()!="ubus_rpc_session")
                throw std::invalid_argument("This action clears all traffic history.");
        if(!flag(params,"confirm")) throw std::invalid_argument("Confirm clearing all traffic history.");
        clear_history(p);
        return {{"cleared",true}};
    }
    if(method=="set_enabled") {
        if(!params.contains("enabled") || !params.at("enabled").is_boolean())
            throw std::invalid_argument("enabled must be boolean");
        return service_toggle(p,flag(params,"enabled"));
    }
    if(method=="set_interface") {
        auto name=str(params,"interface");auto choices=interface_choices(p);
        if(!params.at("interface").is_string() || (!name.empty() &&
           std::find(choices.begin(),choices.end(),name)==choices.end()))
            throw std::invalid_argument("Select an interface that exists on this device.");
        Json change={{"interface",name}};
        save_settings(p,change,false);return change;
    }
    if(method=="set_storage") {
        auto snapshot=settings_snapshot(params);
        if(!str(snapshot,"storage_error").empty() || !params.contains("max_storage_mib"))
            throw std::invalid_argument("Capacity must be 0 (unlimited) or an integer from 4 to 4096 MiB");
        Json change={{"max_storage_mib",snapshot.at("max_storage_mib")}};
        save_settings(p,change,false);return change;
    }
    return start_update(p,method=="install_update",str(params,"version"));
}

int rpc_main(bool anti,int argc,char** argv) {
    if(argc==2 && std::string_view(argv[1])=="list") {
        std::cout<<json_text(rpc_methods(anti))<<'\n';return 0;
    }
    Json response;
    try {
        if(argc!=3 || std::string_view(argv[1])!="call") throw std::invalid_argument("Invalid RPC method");
        std::string body;
        char buffer[4096];
        for(;;) {
            ssize_t n=read(STDIN_FILENO,buffer,sizeof buffer);
            if(n<0 && errno==EINTR) continue;
            if(n<0) io_error("RPC input");
            if(!n) break;
            if(n+body.size()>limit) throw std::invalid_argument("Request exceeds the size limit.");
            body.append(buffer,n);
        }
        response=rpc_call({},anti,argv[2],body.empty()?Json::object():parse_json(body));
    } catch(const std::exception& e) {
        response={{"error",std::string(e.what()).substr(0,320)}};
        if(anti) response["ok"]=false;
        if(!anti && argc==3 && std::string_view(argv[2])=="set_enabled")
            response["control"]=control_status({},read_settings({})["enabled"]);
    }
    std::cout<<json_text(response)<<'\n';
    return 0;
}
} // namespace bdpi
