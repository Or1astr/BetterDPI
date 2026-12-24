#include "kernel.hpp"
#include "io.hpp"
#include <algorithm>
#include <set>
#include <sstream>
#include <net/if.h>
#include <sys/stat.h>

namespace bdpi {
namespace {
bool exists(const std::string& path) {
    struct stat st{};
    return lstat(path.c_str(),&st)==0;
}
const Json& records(const Json& doc) {
    const auto& rows=doc.at("nftables");
    if(!rows.is_array() || !std::all_of(rows.begin(),rows.end(),[](const Json& row){
        return row.is_object() && row.size()==1 && row.begin()->is_object();
    })) throw std::runtime_error("Invalid nftables response");
    return rows;
}
void check_features(const Json& j,bool& proxy) {
    if(j.is_array()) {
        for(const auto& v:j) check_features(v,proxy);
    } else if(j.is_object()) {
        for(auto it=j.begin();it!=j.end();++it) {
            const auto& k=it.key();
            if(k=="tproxy") proxy=true;
            if(k=="flowtable" || k=="flow" || k=="notrack")
                throw std::runtime_error("Offloaded or untracked forwarding");
            check_features(*it,proxy);
        }
    }
}
int ppp(const std::string& name) {
    if(!valid_interface(name,IFNAMSIZ-1)) return 0;
    std::string dev="/sys/class/net/"+name;
    try {
        if(exists(dev+"/master") || read_file(dev+"/type",32)!="512\n") return 0;
        return static_cast<int>(if_nametoindex(name.c_str()));
    } catch(...) {return 0;}
}
void add_pppoe(const std::set<std::string>& names,const std::set<std::string>& physical,std::set<int>& indices) {
    if(physical.empty() || names.size()==physical.size()) return;
    try {
        std::istringstream stream(read_file("/proc/net/pppoe",16384));
        std::string line,field;
        std::getline(stream,line);
        std::set<std::string> parents;
        while(std::getline(stream,line)) {
            std::istringstream parts(line);
            std::string last;
            while(parts>>field) last=field;
            if(physical.count(last)) parents.insert(last);
        }
        if(parents.empty()) return;
        auto doc=parse_json(run({"ubus","call","network.interface","dump"},500,262144));
        for(auto& link:doc.at("interface")) {
            auto device=str(link,"l3_device");
            if(str(link,"proto")!="pppoe" || !flag(link,"up") || !names.count(device)
                || !parents.count(str(link,"device")) || !link.contains("route")) continue;
            for(const auto& route:link.at("route")) {
                auto target=str(route,"target");
                if(num(route,"mask",-1)==0 && (target=="0.0.0.0" || target=="::"))
                    if(int index=ppp(device)) indices.insert(index);
            }
        }
    } catch(...) {}  // An unverified logical interface is not an uplink.
}
void wan_names(const Json& rule,std::set<std::string>& names) {
    if(str(rule,"family")!="inet" || str(rule,"table")!="fw4" || str(rule,"chain")!="accept_to_wan") return;
    auto it=rule.find("expr");
    if(it==rule.end() || !it->is_array() || it->empty() || !it->back().contains("accept")) return;
    const Json* test=nullptr;
    for(auto& e:*it) {
        if(!e.is_object() || e.size()!=1) return;
        if(e.contains("match") && !test) test=&e.at("match");
        else if(!e.contains("counter") && !e.contains("accept")) return;
    }
    if(!test || !test->contains("left") || test->at("left")!=Json{{"meta",{{"key","oifname"}}}}
        || (str(*test,"op")!="in" && str(*test,"op")!="==") || !test->contains("right")) return;
    const auto& rhs=test->at("right");
    auto take=[&](const Json& v) {
        if(v.is_string() && valid_interface(v.get_ref<const std::string&>(),IFNAMSIZ-1))
            names.insert(v.get<std::string>());
    };
    if(rhs.is_object() && rhs.size()==1 && rhs.contains("set") && rhs.at("set").is_array() && rhs.at("set").size()<=32)
        for(auto& value:rhs.at("set")) take(value);
    else take(rhs);
}
} // namespace
int physical_ifindex(const std::string& name) {
    if(!valid_interface(name,IFNAMSIZ-1) || !std::isalnum(static_cast<unsigned char>(name[0]))) return 0;
    std::string path="/sys/class/net/"+name;
    if(!exists(path+"/device") || exists(path+"/master")) return 0;
    return static_cast<int>(if_nametoindex(name.c_str()));
}
Json nft_read(std::initializer_list<const char*> argv) {
    std::vector<std::string> args{"nft","-j"};
    args.insert(args.end(),argv.begin(),argv.end());
    auto d=parse_json(run(args,1250,1024*1024));
    records(d);
    return d;
}
void nft_write(const std::string& text,bool check) {
    if(text.empty() || text.size()>128*1024) throw std::invalid_argument("Rule batch size limit");
    std::vector<std::string> args{"nft"};
    if(check) args.emplace_back("-c");
    args.emplace_back("-f");args.emplace_back("-");
    run(args,1250,262144,text);
}
bool owns_table(const Json& doc,const std::string& table,const std::string& label) {
    bool result=false;
    for(const auto& row:records(doc)) if(row.contains("table")) {
        auto& t=row.at("table");
        if(str(t,"family")!="inet" || str(t,"name")!=table) continue;
        if(result || str(t,"comment")!=label) throw std::runtime_error("Refusing to touch a foreign table");
        result=true;
    }
    return result;
}
ForwardPath inspect_path(const Json& doc,const std::string& modules,const Resolve& resolve) {
    ForwardPath result;
    try {
        bool fw=false,filter=false,proxy=false,late=false;
        std::set<std::string> names,physical;
        std::set<int> indices;
        auto& rows=records(doc);
        check_features(rows,proxy);
        for(auto& row:rows) {
            if(row.contains("table")) {
                auto& t=row.at("table");
                fw|=str(t,"family")=="inet" && str(t,"name")=="fw4";
            } else if(row.contains("chain")) {
                auto& c=row.at("chain");
                auto family=str(c,"family"),table=str(c,"table");
                if(str(c,"hook")!="forward") continue;
                filter|=family=="inet" && table=="fw4" && str(c,"type")=="filter" && num(c,"prio",1)==0;
                if((family=="inet" || family=="ip" || family=="ip6") &&
                   !(family=="inet" && table=="betterdpi_anti_pcdn") && num(c,"prio",10)>=10) late=true;
            } else if(row.contains("rule")) wan_names(row.at("rule"),names);
        }
        if(!fw || !filter) throw std::runtime_error("No supported fw4 forward hook");
        if(modules.size()>262144) throw std::runtime_error("Module inventory too large");
        std::istringstream rows_in(modules);
        std::string line;
        while(std::getline(rows_in,line)) {
            auto name=line.substr(0,line.find_first_of(" \t"));
            std::transform(name.begin(),name.end(),name.begin(),[](unsigned char c){return std::tolower(c);});
            for(auto word:{"shortcut","fast_classifier","ecm","nss","sfe","hwnat","hnat"})
                if(name.find(word)!=std::string::npos) throw std::runtime_error("Accelerated forwarding active");
            if(name.find("tproxy")!=std::string::npos) {
                if(name!="nft_tproxy" && name!="nf_tproxy_ipv4" && name!="nf_tproxy_ipv6")
                    throw std::runtime_error("Unknown transparent proxy path");
                proxy=true;
            }
        }
        for(const auto& name:names) {
            int index=resolve?resolve(name):physical_ifindex(name);
            if(index>0) {indices.insert(index);physical.insert(name);}
        }
        if(!resolve) add_pppoe(names,physical,indices);
        if(proxy && indices.empty()) throw std::runtime_error("TPROXY requires verified direct WAN");
        if(!indices.empty() && late) throw std::runtime_error("A later forward hook can change protected marks");
        if(indices.size()>16) throw std::runtime_error("Too many WAN interfaces");
        result.uplinks.assign(indices.begin(),indices.end());
        result.supported=true;
    } catch(const std::exception& e) {result.error=e.what();}
    return result;
}
int direct_route(const AntiFlow& f,const ForwardPath& path) {
    if(!path.direct()) return 0;
    if(!valid_interface(f.interface,IFNAMSIZ-1) || !canonical_ip(f.ip) || !canonical_ip(f.peer))
        throw std::runtime_error("Invalid direction");
    const char* ip=access("/usr/libexec/ip-full",X_OK)==0?"/usr/libexec/ip-full":"ip";
    auto route=parse_json(run({ip,"-j",f.ip.find(':')==std::string::npos?"-4":"-6","route","get",
        f.peer,"from",f.ip,"iif",f.interface,"mark","0","ipproto",f.proto==6?"tcp":"udp",
        "sport",std::to_string(f.sport),"dport",std::to_string(f.dport)},450,16384));
    if(!route.is_array() || route.size()!=1 || !route.front().is_object())
        throw std::runtime_error("Ambiguous WAN route");
    auto& row=route.front();
    auto matches=[&](const char *k,const std::string& expected) {return !row.contains(k) || row.at(k)==expected;};
    if(!matches("type","unicast") || !matches("dst",f.peer) || !matches("from",f.ip) ||
        !matches("iif",f.interface) || (row.contains("mark") && row.at("mark")!=0 &&
        row.at("mark")!="0x0" && row.at("mark")!="0") || row.contains("multipath") ||
        row.contains("nexthops") || row.contains("encap")) throw std::runtime_error("Unverified WAN route");
    auto device=str(row,"dev");
    int index=device==f.interface?0:physical_ifindex(device);
    if(!index && device!=f.interface) index=ppp(device);
    if(!index || !std::binary_search(path.uplinks.begin(),path.uplinks.end(),index))
        throw std::runtime_error("Route outside direct WAN");
    return index;
}
} // namespace bdpi
