// Native integration checks. All persistent inputs use a private temporary
// root. Tests build rule strings and read synthetic responses only.
#include "app.hpp"
#include "collector.hpp"
#include "reset.hpp"
#include "executor.hpp"
#include "export.hpp"
#include "io.hpp"
#include "packet.hpp"
#include "db.hpp"
#include "../../egress_queue.h"
#include <algorithm>
#include <arpa/inet.h>
#include <cassert>
#include <csignal>
#include <filesystem>
#include <iostream>
#include <future>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/file.h>
using namespace bdpi;
namespace fs=std::filesystem;
#define CHECK(x) do {if(!(x)) throw std::runtime_error("check failed at line "+std::to_string(__LINE__)+": " #x);}while(0)
template<typename F> void rejected(F&& f) {
    bool refused=false;
    try {f();} catch(const std::exception&) {refused=true;}
    CHECK(refused);
}
std::string be(uint64_t n,int size) {
    std::string s;while(size) s.push_back(char(n>>(8*--size)));return s;
}
std::string field(uint16_t type,std::string data) {
    uint16_t length=uint16_t(data.size()+4);
    std::string s(reinterpret_cast<const char*>(&length),2);
    s.append(reinterpret_cast<const char*>(&type),2);s+=data;
    s.resize((s.size()+3u)&~size_t(3u));return s;
}

void kernel_checks() {
    // Linux NLMSG_ERROR with the original 32-byte queue verdict echoed.
    uint8_t msg[52]={};
    msg[0]=52;msg[4]=2;msg[16]=254;msg[17]=msg[18]=msg[19]=255;
    msg[20]=32;msg[24]=1;msg[25]=3;msg[26]=1;
    msg[38]=0x32;msg[39]=0xd5;msg[40]=12;msg[42]=2;msg[51]=17;
    CHECK(betterdpi_retired_verdict(msg,sizeof msg,13013)==0);
    msg[47]=1;
    CHECK(betterdpi_retired_verdict(msg,sizeof msg,13013)==1);
    CHECK(betterdpi_retired_verdict(msg,sizeof msg,13012)==-1);
    for(size_t n=0;n<sizeof msg;++n) CHECK(betterdpi_retired_verdict(msg,n,13013)==-1);
    for(int byte:{0,4,8,16,17,20,24,25,26,28,37,38,39,40,42,44,47}) {
        msg[byte]^=3;
        CHECK(betterdpi_retired_verdict(msg,sizeof msg,13013)==-1);
        msg[byte]^=3;
    }
    CHECK(unicast_mac("02:01:02:03:04:05"));
    CHECK(!unicast_mac("01:02:03:04:05:06"));
    CHECK(!unicast_mac("00:00:00:00:00:00"));
    CHECK(!canonical_ip("100.200.300.1"));
    const std::string server=be(0xc0000204,4), peer=be(0xcb007109,4);
    auto tuple=[&](bool reply,bool translated) {
        auto a=field(1,reply?(translated?server:peer):server)+field(2,reply?server:peer);
        auto b=field(1,be(17,1))+field(2,be(reply?34001:25001,2))+field(3,be(reply?25001:34001,2));
        return field(0x8001,a)+field(0x8002,b);
    };
    auto fixture=[&](unsigned mark,bool translated,uint32_t state) {
        return std::string(1,char(AF_INET))+std::string(3,0)+field(0x8001,tuple(false,false))+
            field(0x8002,tuple(true,translated))+field(12,be(109,4))+field(3,be(state,4))+
            field(8,be(mark,4))+field(9,field(2,be(23456789,8)))+field(10,field(2,be(4567,8)));
    };
    AntiCT ct;
    for(auto status:{8u|1u<<5,8u|1u<<9,8u|1u<<12,8u|1u<<14,8u|1u<<15,0u})
        CHECK(decode_ct(fixture(0,false,status),ct) && ct.excluded);
    CHECK(decode_ct(fixture(1,false,8),ct) && ct.excluded);
    CHECK(decode_ct(fixture(0,true,8),ct) && ct.excluded);
    auto data=fixture(0,false,8);
    rejected([&]{decode_ct(data+field(12,be(111,4)),ct);});
    rejected([&]{decode_ct(data.substr(0,data.size()-1),ct);});
    CHECK(decode_ct(data,ct) && !ct.excluded && ct.id==109 && ct.upload==23456789 && ct.download==4567);
    AntiFlow f;
    f.ip="192.0.2.4"; f.peer="203.0.113.9"; f.sport=25001; f.dport=34001;
    f.proto=17;f.interface="br-lan";f.mac="02:11:22:33:44:55";
    CHECK(direction(f,ct)==Direction::Original);
    GrowthLimits g;g.seconds=5;g.fixed=true;g.min_upload=26000000;g.max_download=8192;
    auto script=lease_rules(f,ct,g,7,"lease_demo");
    CHECK(script.find("ct direction original")!=std::string::npos);
    CHECK(script.find("meta mark 0 ct mark 0")!=std::string::npos);
    CHECK(script.find("meta oif 7 meta ipsec missing rt ipsec missing")!=std::string::npos);
    CHECK(script.find("ct original bytes >= 26000000 ct reply bytes <= 8192")!=std::string::npos);
    CHECK(script.find("dropped_download")==std::string::npos);
    rejected([&]{lease_rules(f,ct,g,0,"lease_demo");});
    std::swap(f.sport,f.dport);std::swap(f.ip,f.peer);
    CHECK(direction(f,ct)==Direction::Reply);
    CHECK(lease_rules(f,ct,g,8,"lease_demo").find("ct direction reply")!=std::string::npos);
    g.seconds=1;rejected([&]{lease_rules(f,ct,g,8,"lease_demo");});
    auto hook=packet_rules(3,{5,8},Json::array({f.mac}),false);
    CHECK(hook.find(f.mac)<hook.find("queue flags bypass"));
    CHECK(hook.find("ct status dnat return")<hook.find("queue flags bypass"));
    CHECK(hook.find("ct direction original")!=std::string::npos);
    auto fixture_doc=parse_json(R"({"nftables":[{"table":{"family":"inet","name":"fw4"}},
        {"chain":{"family":"inet","table":"fw4","hook":"forward","type":"filter","prio":0}},
        {"rule":{"family":"inet","table":"fw4","chain":"accept_to_wan","expr":[
          {"match":{"op":"in","left":{"meta":{"key":"oifname"}},"right":{"set":["wan","wg"]}}},{"accept":null}]}}]})");
    auto resolve=[](const std::string& s){return s=="wan"?6:0;};
    auto path=inspect_path(fixture_doc,"nft_tproxy 40 0",resolve);
    CHECK(path.direct() && path.uplinks==std::vector<int>{6});
    CHECK(!inspect_path(fixture_doc,"shortcut_fe 1",resolve).supported);
    CHECK(!inspect_path(fixture_doc,"nft_tproxy 40 0",[](auto&){return 0;}).supported);
    fixture_doc["nftables"].push_back(Json{{"flowtable",Json::object()}});
    CHECK(!inspect_path(fixture_doc,"",resolve).supported);
    auto map=parse_json(R"({"nftables":[{"map":{"table":"betterdpi_anti_pcdn","name":"by_id","family":"inet","comment":"BetterDPI Anti-PCDN leases v1","type":{"typeof":{"ct":{"key":"id"}}},"map":"verdict","flags":["timeout"],"elem":[[{"elem":{"val":7,"expires":0}},{"jump":{"target":"lease_1"}}]]}}]})");
    CHECK(mapped(map,"lease_1",7,false));
    CHECK(!mapped(map,"lease_1",7,true));
    CHECK(!mapped(map,"lease_2",7,false));
}
void io_checks(const Paths& root) {
    CHECK(sha256("abc")=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(blake2b8("hello").size()==8);
    CHECK(random_hex(16).size()==32);
    CHECK(run({"/bin/cat"},1500,300000,std::string(150000,'a')).size()==150000);
    rejected([]{run({"/bin/cat"},1500,4,"larger");});
    rejected([]{run({"/bin/sleep","1"},30,1024);});
    auto db=root("/tmp/netify-stats/stats.db");
    secure_database(db,true);
    struct stat st{};CHECK(!stat(db.c_str(),&st) && (st.st_mode&0777)==0600);
    fs::create_hard_link(db,db+"-wal");
    rejected([&]{secure_database(db,false);});fs::remove(db+"-wal");
    fs::create_symlink(db,db+"-journal");
    rejected([&]{secure_database(db,false);});fs::remove(db+"-journal");
    auto exp=root("/tmp/sink.json");
    Json data=parse_json(R"({"interfaces":{"lan":{"role":"LAN"},"wan":{"role":"WAN"}},"flows":{"lan":[{"digest":"foo","other_type":"remote","first_seen_at":8,"detected_protocol_name":"STUN","tls":{"blob":1}}, {"digest":"skip"}],"wan":[{"digest":"z","first_seen_at":9}]}})");
    atomic_write(exp,data.dump());
    auto view=recover_export(exp,{"foo","z"});
    CHECK(view.at("flows").at("lan").size()==1);
    CHECK(view.at("flows").at("lan")[0].at("detected_protocol_name")=="STUN");
    CHECK(!view.at("flows").at("lan")[0].contains("tls"));
    CHECK(view.at("flows").at("wan")[0].at("first_seen_at")==9);
    CHECK(view.at("interfaces").at("lan").at("role")=="LAN");
    atomic_write(exp,"{");
    rejected([&]{recover_export(exp,{});});
}
void reset_checks(const Paths& root) {
    auto path=root("/tmp/netify-stats/stats.db");
    auto settings=read_file(root("/etc/netify-stats.json"));
    auto anti=read_file(root("/etc/betterdpi-anti-pcdn.json"));
    auto journal=root("/tmp/betterdpi-anti-pcdn/auto-actions.jsonl");
    atomic_write(journal,"keep");
    auto clear=[&]{return rpc_call(root,false,"clear_history",{{"confirm",true}});};
    {
        Collector seed(root);
    }
    {
        Database db(path);
        db.exec("INSERT INTO interface_archive VALUES('wan',1,2,3,4,0,1,2)");
        for (auto bad:{Json::object(),Json{{"confirm",false}},Json{{"confirm",1}},Json{{"confirm","true"}}})
            rejected([&]{rpc_call(root,false,"clear_history",bad);});
        rejected([&]{rpc_call(root,false,"clear_history",{{"confirm",true},{"hours",1}});});
        {auto held=history_lock(root,false);rejected(clear);}
        {auto held=open_private(root("/var/run/netify-stats-control.lock"),O_RDWR|O_CREAT);
         CHECK(flock(held.get(),LOCK_EX|LOCK_NB)==0);rejected(clear);}
        CHECK(db.scalar("SELECT COUNT(*) FROM interface_archive")==1);
    }
    atomic_write(root("/tmp/netify-stats/week.cache"),"old");
    CHECK(flag(clear(),"cleared"));
    CHECK(!fs::exists(root("/tmp/netify-stats/week.cache")));
    CHECK(!fs::exists(root("/tmp/netify-stats/status.json")));
    CHECK(Database(path,true).scalar("SELECT COUNT(*) FROM interface_archive")==0);
    auto owner=open_private(root("/tmp/netify-stats/betterdpid.lock"),O_RDWR|O_CREAT);
    CHECK(!flock(owner.get(),LOCK_EX|LOCK_NB));
    rejected(clear); // A locked daemon that has not yet started cannot be bypassed.
    Collector live(root);
    live.connected(true,monotonic(),wall_time());
    ResetListener listener(root);
    auto request=std::async(std::launch::async,clear);
    for(int i=0;i<100 && request.wait_for(std::chrono::milliseconds(10))!=std::future_status::ready;++i)
        listener.serve(live);
    CHECK(flag(request.get(),"cleared"));
    CHECK(flag(live.status(),"connected"));
    CHECK(read_file(root("/etc/netify-stats.json"))==settings);
    CHECK(read_file(root("/etc/betterdpi-anti-pcdn.json"))==anti);
    CHECK(read_file(journal)=="keep");
}
void rpc_checks(const Paths& root) {
    CHECK(prerequisites(root)==4);
    auto cfg=root("/etc/netify-stats.json");
    atomic_write(cfg,R"({"enabled":false,"interface":"wan","max_storage_mib":32,"keep":42})");
    CHECK(prerequisites(root)==3);
    atomic_write(cfg,R"({"enabled":true,"interface":"wan","max_storage_mib":32,"keep":42})");
    atomic_write(root("/etc/netifyd.conf"),R"([netifyd]
enable_sink = no
upload_nat_flows = true
export_json = yes
[socket]
listen_path[0] = "/var/run/netifyd/netifyd.sock"
dump_unknown_flows = yes
)");
    CHECK(!prerequisites(root));
    fs::create_directories(root("/proc/123"));
    auto command=root("/proc/123/cmdline");
    const char old[]="/usr/bin/python3\0-B\0/usr/sbin/netify-stats-collector\0";
    const char cli[]="/usr/sbin/betterdpid\0rpc\0call\0summary\0";
    const char daemon[]="/usr/sbin/betterdpid\0daemon\0";
    atomic_write(command,std::string(old,sizeof old));
    CHECK(control_status(root,true).at("collector_running")==true);
    atomic_write(command,std::string(cli,sizeof cli));
    CHECK(control_status(root,true).at("collector_running")==false);
    atomic_write(command,std::string(daemon,sizeof daemon));
    CHECK(control_status(root,true).at("collector_running")==true);
    CHECK(rpc_methods(true).size()==3 && rpc_methods(false).size()==7);
    CHECK(rpc_call(root,false,"set_storage",{{"max_storage_mib",64}}).at("max_storage_mib")==64);
    CHECK(read_json(cfg).at("keep")==42);
    rejected([&]{rpc_call(root,false,"set_storage",{{"max_storage_mib",true}});});
    rejected([&]{rpc_call(root,false,"set_interface",{{"interface","nonexistent"}});});
    auto id=std::string(24,'a');
    rejected([&]{rpc_call(root,true,"status",{{"unexpected",true}});});
    rejected([&]{rpc_call(root,true,"status",{{"ubus_rpc_session","bad"}});});
    auto a=rpc_call(root,true,"configure",{{"settings",{{"allow_devices",{"02:AA:BB:CC:DD:01"}},{"enabled",true},{"mode","auto"}}}});
    CHECK(a.at("settings").at("allow_devices")[0]=="02:aa:bb:cc:dd:01");
    rejected([&]{rpc_call(root,true,"configure",{{"settings",{{"allow_devices",{"192.0.2.1"}}}}});});
    CHECK(anti_status(root).at("stale")==true);
    auto file=root("/tmp/betterdpi-anti-pcdn/status.json");
    Json status={{"leases",Json::array({Json{{"id",id}}})},{"timestamp",wall_time()-60}};
    atomic_write(file,status.dump());
    rejected([&]{rpc_call(root,true,"release",{{"id",id}});});
    status["timestamp"]=wall_time();atomic_write(file,status.dump());
    CHECK(rpc_call(root,true,"release",{{"id",id}}).at("pending")==true);
    rejected([&]{rpc_call(root,true,"release",{{"id",id}});});
    CHECK(!anti_status(root).at("release_pending").is_null());
}
int main() {
    std::signal(SIGPIPE,SIG_IGN);umask(0077);
    auto path=fs::canonical(fs::temp_directory_path())/("bd-"+random_hex(6));
    try {
        Paths root{path.string()};
        for(auto name:{"/etc","/tmp/netify-stats","/tmp/betterdpi-anti-pcdn","/var/run","/sys/class/net/wan","/proc"})
            fs::create_directories(root(name));
        kernel_checks();io_checks(root);rpc_checks(root);
        reset_checks(root);
        std::cout<<"Native ABI, accounting, expiry, setup and RPC checks passed\n";
        fs::remove_all(path);
    } catch(const std::exception& e) {std::cerr<<e.what()<<"\n";fs::remove_all(path);return 1;}
}
