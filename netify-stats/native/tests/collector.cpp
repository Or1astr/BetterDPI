// Standalone fixture driver. An explicit private root is required, and
// synthetic inputs never subscribe to a real router socket.
#include "collector.hpp"
#include "proxy.hpp"
#include "accounting.hpp"
#include "io.hpp"
#include "stream.hpp"

#include <cassert>
#include <ctime>
#include <iostream>
#include <sys/resource.h>

using namespace bdpi;

namespace {
void check_proxy(const Paths& p) {
    using namespace bdpi::meter;
    Proxy map(p);
    map.sockets(
        "tcp        0 0 0.0.0.0:7999  0.0.0.0:* LISTEN 44/mihomo\n"
        "tcp        0 0 192.0.2.1:4001 192.0.2.2:443 ESTABLISHED 44/mihomo\n"
        "udp        0 0 0.0.0.0:9000 0.0.0.0:* 77/dnsmasq\n",1);
    assert(map.listening(7999));
    Tuple tcp{6,"192.0.2.1","192.0.2.2",4001,443};
    assert(map.egress(tcp,2).process=="mihomo");
    auto redir=map.lookup(tcp,2);
    assert(redir && !redir->translated && redir->client_first);
    auto reply=map.lookup({6,"192.0.2.254","192.0.2.1",7999,4001},2);
    assert(reply && reply->translated && !reply->client_first && reply->connection==tcp);
    Tuple client{17,"192.0.2.2","192.0.2.254",1234,9000};
    assert(map.local_service(client,4)=="local_listener");
    map.observe(client.reverse(),client,false,true,5);
    assert(map.local_service(client,6)=="local_reverse");
    Tuple t{17,"192.168.4.2","198.51.100.2",42000,30011};
    Tuple outside{17,"203.0.113.1","198.51.100.2",29000,30011};
    map.observe(t,outside.reverse(),false,true,20);
    assert(map.egress(outside,21).mac.empty());
    map.client(t.src,"02:00:00:00:00:01",22);
    assert(map.egress(outside,23).mac=="02:00:00:00:00:01");
    auto other=t;
    other.src="192.168.3.3";
    map.observe(other,outside.reverse(),false,true,24);
    assert(map.egress(outside,25).mac.empty());
    Tuple remote{6,"192.168.6.2","192.168.8.2",11000,4000};
    Tuple translated{6,"192.168.8.2","192.168.8.1",4000,47000};
    map.track_tunnel(remote.dst);
    map.observe(remote,translated,false,true,26);
    auto alias=map.tunnel_alias(translated,27);
    assert(alias && alias->snat && alias->original==remote.reverse());
    alias=map.tunnel_alias(remote.reverse(),27);
    assert(alias && !alias->snat);
    assert(!map.tunnel_alias(translated,150));
}
}

int main(int argc,char** argv) try {
    if ((argc!=2 && argc!=3) || std::string(argv[1]).size()<5 || *argv[1]!='/') return 2;
    Paths paths{argv[1]};
    if (argc==3) {
        if (std::string(argv[2])!="--measure") return 2;
        Collector meter(paths);
        constexpr int64_t epoch=1800000000;
        meter.connected(true,0,epoch);
        size_t n=0;
        std::string pending;
        char buffer[65536];
        auto started=std::clock();
        for (;;) {
            auto bytes=read(STDIN_FILENO,buffer,sizeof(buffer));
            if (bytes<0 && errno==EINTR) continue;
            if (bytes<0) return 3;
            if (!bytes) break;
            pending.append(buffer,size_t(bytes));
            size_t start=0;
            for (;;) {
                auto end=pending.find('\n',start);
                if (end==std::string::npos) break;
                double elapsed=double(n++)/512;
                auto message=decode_netify_line(std::string_view(pending).substr(start,end-start));
                if (!message.is_null()) meter.consume(message,elapsed,epoch+elapsed);
                meter.tick(elapsed,epoch+elapsed);
                start=end+1;
            }
            pending.erase(0,start);
            if (pending.size()>8u*1024*1024) return 4;
        }
        meter.tick(double(n)/512,epoch+double(n)/512,true);
        double duration=double(std::clock()-started)/CLOCKS_PER_SEC;
        struct rusage perf{};
        getrusage(RUSAGE_SELF,&perf);
        auto status=meter.status();
        Json result={{"events",status["events"]},{"upload",status["upload"]},{"download",status["download"]},
                     {"cpu",duration},{"maxrss",perf.ru_maxrss}};
        std::cout<<json_text(result)<<'\n';
        return 0;
    }
    meter::Links links;
    std::map<std::string,int> routes;
    std::string sockets;
    meter::KernelInputs inputs{
        [&]{return links;},
        [&](const std::string&,const meter::Tuple& tuple){
            auto it=routes.find(tuple.dst);
            return it==routes.end() ? -1 : it->second;
        },
        [&](bool){return sockets;}
    };
    Collector collector(paths,inputs);
    std::string line;
    while (std::getline(std::cin,line)) {
        Json cmd=parse_json(line);
        auto op=str(cmd,"op");
        double now=cmd.value("now",0.0),wall=cmd.value("wall",1800000000.0);
        try {
            if (op=="proxy") check_proxy(paths);
            else if (op=="kernel") {
                if (cmd.contains("sockets")) sockets=str(cmd,"sockets");
                if (cmd.contains("routes")) routes=cmd.at("routes").get<decltype(routes)>();
                if (cmd.contains("links")) links=cmd.at("links").get<decltype(links)>();
            }
            else if (op=="config") atomic_write(paths("/etc/netify-stats.json"),json_text(cmd.at("data")));
            else if (op=="missing_config") { if(unlink(paths("/etc/netify-stats.json").c_str())!=0) return 4; }
            else if (op=="ct") atomic_write(paths("/proc/net/nf_conntrack"),str(cmd,"text"));
            else if (op=="gap") collector.gap("invalid_message",now,wall);
            else if (op=="clear") collector.clear_history(now,wall);
            else if (op=="online") collector.connected(flag(cmd,"active"),now,wall);
            else if (op=="export") collector.recover(cmd.at("data"),now,wall);
            else if (op=="tick") collector.tick(now,wall,flag(cmd,"force"));
            else if (op=="status") {
                Json r=collector.status();
                r["need_export"]=collector.need_export(now);
                r["wanted"]=collector.wanted_digests().size();
                std::cout<<json_text(r)<<std::endl;
            } else if (op=="events") {
                for (const auto& msg:cmd.at("messages")) collector.consume(msg,now,wall);
            } else if (op=="event") collector.consume(cmd.at("message"),now,wall);
            else return 3;
        } catch (const std::exception&) {
            if (!flag(cmd,"invalid")) throw;
            collector.gap("invalid_message",now,wall);
            continue;
        }
        if (flag(cmd,"invalid")) throw std::runtime_error("invalid event succeeded");
    }
    return 0;
} catch(const std::exception& e) {
    std::cerr<<e.what()<<"\n";
    return 1;
}
