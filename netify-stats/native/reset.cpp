#include "reset.hpp"
#include "collector.hpp"
#include "storage.hpp"
#include "update.hpp"
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

namespace bdpi {
namespace {
constexpr char endpoint[]="/tmp/netify-stats/clear.sock";
sockaddr_un address(const std::string& file) {
    sockaddr_un a{};
    if(file.size()>=sizeof(a.sun_path)) throw std::runtime_error("History socket path too long");
    a.sun_family=AF_UNIX;
    std::memcpy(a.sun_path,file.c_str(),file.size()+1);
    return a;
}
Fd local_socket() {
    Fd fd(socket(AF_UNIX,SOCK_STREAM,0));
    if(!fd || fcntl(fd.get(),F_SETFD,FD_CLOEXEC)) io_error("History socket");
    nonblocking(fd.get());
    return fd;
}
bool receive(int fd,char expected,int timeout) {
    pollfd p{fd,POLLIN,0};
    char byte=0;
    return poll(&p,1,timeout)>0 && (p.revents&POLLIN) &&
           (expected!='C' || !(p.revents&POLLHUP)) &&
           recv(fd,&byte,1,MSG_DONTWAIT)==1 && byte==expected;
}
}

ResetListener::ResetListener(const Paths& paths) : socket_(local_socket()),file_(paths(endpoint)) {
    auto a=address(file_);
    struct stat st{};
    if(!lstat(file_.c_str(),&st)) {
        if(!S_ISSOCK(st.st_mode) || st.st_uid!=geteuid() || unlink(file_.c_str()))
            throw std::runtime_error("Unexpected history socket");
    }
    if(bind(socket_.get(),reinterpret_cast<sockaddr*>(&a),sizeof a) ||
       listen(socket_.get(),1)) io_error("History listener");
}
ResetListener::~ResetListener() {unlink(file_.c_str());}
bool ResetListener::serve(Collector& collector) {
    Fd peer(accept(socket_.get(),nullptr,nullptr));
    if(!peer || fcntl(peer.get(),F_SETFD,FD_CLOEXEC) || !receive(peer.get(),'C',50)) return false;
    char byte='0';
    try {
        collector.clear_history(monotonic(),wall_time());
        byte='1';
    } catch(const std::exception&) {}
    send(peer.get(),&byte,1,MSG_DONTWAIT);
    return byte=='1';
}

void clear_history(const Paths& paths) {
    auto control=open_private(paths("/var/run/netify-stats-control.lock"),O_RDWR|O_CREAT);
    if(flock(control.get(),LOCK_EX|LOCK_NB) || installation_active(paths))
        throw std::runtime_error("Another update or settings operation is running.");
    private_directory(paths("/tmp/netify-stats"));
    auto owner=open_private(paths("/tmp/netify-stats/betterdpid.lock"),O_RDWR|O_CREAT);
    if(!flock(owner.get(),LOCK_EX|LOCK_NB)) {
        // Paused analysis stays paused. Exclude a concurrent daemon startup.
        auto lock=history_lock(paths,true);
        auto file=paths("/tmp/netify-stats/stats.db");
        secure_database(file,true);
        Database db(file);
        meter::clear_ledger(paths,db,int64_t(wall_time()*1000));
        return;
    }
    if(errno!=EWOULDBLOCK) io_error("Collector lock");
    auto fd=local_socket();
    auto a=address(paths(endpoint));
    if(connect(fd.get(),reinterpret_cast<sockaddr*>(&a),sizeof a) ||
       send(fd.get(),"C",1,MSG_DONTWAIT)!=1 || !receive(fd.get(),'1',5000))
        throw std::runtime_error("History reset was not confirmed. Refresh and try again.");
}
}
