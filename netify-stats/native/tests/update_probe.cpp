// Standalone test-only executable. Fixtures supply a fake package manager,
// downloader and status tree beside the binary. Never linked into betterdpid.
#include "update.hpp"

#include <csignal>
#include <iostream>
#include <sys/stat.h>

int main(int argc,char** argv) {
    using namespace bdpi;
    std::signal(SIGPIPE,SIG_IGN);
    umask(0077);
    const std::string name=argc?argv[0]:"", suffix="/usr/sbin/betterdpid";
    if (argc<2 || name.size()<=suffix.size() || name.substr(name.size()-suffix.size())!=suffix) return 2;
    Paths paths{name.substr(0,name.size()-suffix.size())};
    struct stat marker{};
    if (lstat(paths("/test-only").c_str(),&marker) || !S_ISREG(marker.st_mode)) return 2;
    std::string action=argv[1];
    if (action=="update-worker") return update_worker(argc,argv,paths);
    if (action=="status") {
        auto state=update_status(paths);
        state["installation_active"]=installation_active(paths);
        std::cout<<state.dump()<<'\n';
    } else if (action=="check" || (action=="install" && argc==3))
        std::cout<<start_update(paths,action=="install",argc==3 ? argv[2] : "").dump()<<'\n';
    else return 2;
}
