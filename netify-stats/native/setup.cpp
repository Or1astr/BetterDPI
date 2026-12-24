#include "app.hpp"
#include "io.hpp"
#include <algorithm>
#include <cctype>
#include <iostream>
#include <map>
#include <sstream>
#include <sys/stat.h>

namespace bdpi {
namespace {
std::string strip(std::string s) {
    auto first=s.find_first_not_of(" \t\r\n");
    if(first==std::string::npos) return {};
    return s.substr(first,s.find_last_not_of(" \t\r\n")-first+1);
}
std::string lower_ascii(std::string s) {
    for(char& c:s) c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
bool yes(const std::string& s) {return s=="yes" || s=="1" || s=="true" || s=="on";}
bool no(const std::string& s) {return s=="no" || s=="0" || s=="false" || s=="off";}
}
// The installer checks prerequisites without changing the user's Netify or
// proxy settings. A missing live socket is retried by the daemon.
int prerequisites(const Paths& paths) {
    const auto cfg=read_settings(paths);
    if(!cfg.at("enabled").is_boolean()) return 1;
    if(!flag(cfg,"enabled")) return 3;
    std::string raw;
    try {raw=read_file(paths("/etc/netifyd.conf"),1024*1024);}
    catch(const std::exception&) {return 4;}
    std::istringstream input(raw);std::string line,section;
    std::map<std::string,std::string> values;
    while(std::getline(input,line)) {
        for(size_t p=0;p<line.size();++p)
            if((line[p]=='#' || line[p]==';') && (!p || std::isspace(static_cast<unsigned char>(line[p-1])))) {
                line.resize(p);break;
            }
        line=strip(std::move(line));
        if(line.empty()) continue;
        if(line.front()=='[' && line.back()==']') {
            section=lower_ascii(strip(line.substr(1,line.size()-2)));continue;
        }
        auto split=line.find('=');
        if(split==std::string::npos) continue;
        auto name=lower_ascii(strip(line.substr(0,split)));
        auto val=strip(line.substr(split+1));
        if(val.size()>1 && (val.front()=='\'' || val.front()=='"') && val.back()==val.front())
            val=val.substr(1,val.size()-2);
        if(section=="socket" && name.size()>13 && name.compare(0,12,"listen_path[")==0 &&
           name.back()==']' && name.find_first_not_of("0123456789",12)==name.size()-1)
            values["socket."+name]=val;
        else values[section+"."+name]=lower_ascii(val);
    }
    bool found=std::any_of(values.begin(),values.end(),[](const auto& it) {
        return it.first.find("socket.listen_path[")==0 && it.second=="/var/run/netifyd/netifyd.sock";
    });
    if(!found || !yes(values["netifyd.upload_nat_flows"]) || !yes(values["netifyd.export_json"]) ||
       !yes(values["socket.dump_unknown_flows"]) || !no(values["netifyd.enable_sink"])) return 4;
    return 0;
}
int inline_control(const std::string& mode) {
    const std::string folder="/tmp/betterdpi-anti-pcdn";
    if(mode=="inline-status") {
        auto v=optional_json(folder+"/inline.json",16384);
        return flag(v,"active") && v.contains("timestamp") && v.at("timestamp").is_number() &&
            std::abs(wall_time()-v.at("timestamp").get<double>())<5?0:1;
    }
    private_directory(folder);
    atomic_write(folder+"/inline-mode",mode=="inline-on"?"on\n":"off\n");
    return 0;
}
} // namespace bdpi
