#include "app.hpp"
#include "update.hpp"
#include <csignal>
#include <iostream>
#include <sys/stat.h>

int main(int argc,char** argv) {
    using namespace bdpi;
    umask(0077);
    std::signal(SIGPIPE,SIG_IGN);
    try {
        std::string name=argc?argv[0]:"";
        name.erase(0,name.rfind('/')+1);
        if(name=="netify-stats" || name=="betterdpi-anti-pcdn")
            return rpc_main(name=="betterdpi-anti-pcdn",argc,argv);
        auto mode=argc>1?std::string_view(argv[1]):"";
        if(mode=="--version") {std::cout<<VERSION<<'\n';return 0;}
        if(mode=="rpc" || mode=="anti-rpc") return rpc_main(mode=="anti-rpc",argc-1,argv+1);
        if(mode=="update-worker") return update_worker(argc,argv);
        if(mode=="prerequisites") return prerequisites({});
        if(mode=="inline-on" || mode=="inline-off" || mode=="inline-status")
            return inline_control(std::string(mode));
        if(mode=="enabled") {
            auto enabled=read_settings({}).at("enabled");
            return enabled.is_boolean() ? enabled.get<bool>()?0:3 : 1;
        }
        if(mode=="daemon" && argc==2) return daemon_main();
        std::cerr<<"betterdpid daemon | enabled | --version | rpc | anti-rpc\n";
        return 2;
    } catch(const std::exception& e) {std::cerr<<"BetterDPI: "<<e.what()<<'\n';return 1;}
}
