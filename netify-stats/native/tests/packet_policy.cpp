// Exercise the production Anti -> PacketPath boundary. Replace only the
// channel, interface, clock and kernel operations. No socket, nft or Netifyd.
// Build this TU instead of packet.o and path.o. Link the regular policy,
// conntrack (tuple helpers), common and Blake2 objects.
#include "packet.hpp"
#include "detection.hpp"
#include "io.hpp"
#include <iostream>
#include <net/if.h>

namespace bdpi {
namespace {
double clock_at=100;
double packet_clock() {return clock_at;}
double packet_wall() {return 1800000000.+clock_at-100.;}
unsigned packet_interface(const char* name) {return std::string_view(name)=="br-lan"?3:0;}
std::string queue_info(const std::string& path,size_t) {
    if(path!="/proc/net/netfilter/nfnetlink_queue") throw std::logic_error("Unexpected queue input");
    return "13013 123 0 2 1 0 0 0\n";
}

bool installed=false;
int lookup_count=0;
std::string outcome;
uint32_t identifier=29;
bool packet_lookup(const AntiFlow& f,AntiCT& result,double) {
    ++lookup_count;
    if(outcome=="missing" || outcome=="error") {
        errno=outcome=="missing"?ENOENT:EIO;
        return false;
    }
    result={identifier,f.ip,f.peer,f.proto,f.sport,f.dport,10000,100,outcome=="excluded"};
    if(outcome=="reverse") {
        std::swap(result.ip,result.peer);
        std::swap(result.sport,result.dport);
    }
    return true;
}

// Capture the complete serialized control message. The Python assertions
// decode the actual ABI independently, including key, cohort and birth.
std::vector<std::string> wire;
class Channel {
    bool live=false;
public:
    void start(int lan,const std::vector<int>& wan) {
        if(lan!=3 || wan!=std::vector<int>{7}) throw std::logic_error("Unexpected path");
        live=true;
    }
    bool alive() const {return live;}
    void stop() {live=false;}
    void send(const std::string& bytes) {
        if(!live) throw std::logic_error("Inactive channel");
        constexpr char digits[]="0123456789abcdef";
        std::string text;
        for(unsigned char b:bytes) {
            text.push_back(digits[b>>4]);text.push_back(digits[b&15]);
        }
        wire.push_back(std::move(text));
    }
    template<class T> void request(char,T& values) {values={};}
};
} // namespace
Json nft_read(std::initializer_list<const char*>) {return Json::object();}
bool owns_table(const Json&,const std::string&,const std::string&) {return installed;}
void nft_write(const std::string& script,bool check) {
    if(check) return;
    if(script.find("create table inet betterdpi_r13")!=std::string::npos) installed=true;
    else if(script.find("delete table inet betterdpi_r13")!=std::string::npos) installed=false;
}
} // namespace bdpi
extern "C" unsigned betterdpi_inline_patch() {return 4;}

#define BETTERDPI_PACKET_POLICY_TEST
#define if_nametoindex packet_interface
#define read_file queue_info
#define monotonic packet_clock
#define wall_time packet_wall
#define ct_lookup packet_lookup
#include "../packet.cpp"
#undef ct_lookup
#undef wall_time
#undef monotonic
#undef read_file
#undef if_nametoindex
#undef BETTERDPI_PACKET_POLICY_TEST

namespace bdpi {
namespace {
Json simulate(const Paths& paths,const Json& test) {
    auto cfg=validate_anti(test.at("settings"));
    std::unique_ptr<Anti> anti;
    PacketPath packets(paths,cfg,true,[&](const auto& id){return anti->find(id);});
    AntiHooks hooks;
    hooks.inline_metadata=[&](const auto& f,double now){packets.metadata(f,now);};
    hooks.inline_activity=[&](const auto& id,double now){packets.activity(id,now);};
    hooks.inline_forget=[&](const auto& id){packets.forget(id);};
    hooks.inline_clear=[&](const auto& why){packets.reset(why);};
    hooks.inline_support=[&](const auto& rows){packets.support(rows);};
    anti=std::make_unique<Anti>(paths,cfg,std::vector<std::string>{},std::move(hooks));
    clock_at=100;
    anti->connected(true,clock_at,packet_wall());
    const ForwardPath path{{7},true,{}};
    packets.tick(clock_at,true,path);
    if(packets.active()) anti->rebind(clock_at);
    Json log=Json::array();
    for(const auto& step:test.at("steps")) {
        wire.clear();lookup_count=0;
        clock_at=100.+num(step,"ms")*.001;
        outcome=str(step,"lookup");identifier=num(step,"ct_id",29);
        if(step.contains("events")) for(const auto& event:step.at("events"))
            anti->consume(event,clock_at,packet_wall());
        if(step.contains("export")) anti->recover(step.at("export"),clock_at,packet_wall());
        if(flag(step,"gap")) anti->gap("fixture_gap",clock_at,packet_wall());
        if(step.contains("support")) packets.support(step.at("support"));
        bool active=packets.active();
        packets.tick(clock_at,flag(step,"healthy",true),path);
        if(!active && packets.active()) anti->rebind(clock_at);
        log.push_back({{"wire",wire},{"lookups",lookup_count},{"active",packets.active()},
                       {"hook",installed}});
    }
    return log;
}
} // namespace
} // namespace bdpi

int main(int argc,char** argv) {
    if(argc!=2 || argv[1][0]!='/' || std::string_view(argv[1]).size()<6) return 2;
    try {
        bdpi::Json request;
        std::cin>>request;
        auto results=bdpi::simulate(bdpi::Paths{argv[1]},request);
        if(bdpi::installed) throw std::logic_error("Hook left active at teardown");
        std::cout<<results.dump()<<'\n';
    } catch(const std::exception& e) {
        std::cerr<<e.what()<<'\n';
        return 1;
    }
}
