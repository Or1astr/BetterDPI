#include "io.hpp"
#include <algorithm>
#include <array>
#include <climits>
#include <cmath>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <blake/blake2.h>

extern char **environ;
extern "C" unsigned char *SHA256(const unsigned char*, size_t, unsigned char*);

namespace bdpi {
namespace {
double seconds(clockid_t clock) {
    timespec ts{};
    if(clock_gettime(clock,&ts)) io_error("clock_gettime");
    return static_cast<double>(ts.tv_sec)+ts.tv_nsec*1e-9;
}
std::string hex(const unsigned char *bytes, size_t length) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result(length*2, '0');
    for (size_t i=0;i<length;++i) {
        result[2*i]=digits[bytes[i]>>4]; result[2*i+1]=digits[bytes[i]&15];
    }
    return result;
}
void check_stat(const struct stat& s, bool single, bool dir=false) {
    if (s.st_uid!=geteuid() || (s.st_mode&0022) ||
        (dir ? !S_ISDIR(s.st_mode) : !S_ISREG(s.st_mode)) ||
        (single && s.st_nlink!=1)) io_error("Unexpected owner, type or permissions", EACCES);
}
std::string parent(const std::string& name) {
    auto pos=name.rfind('/');
    return pos==std::string::npos ? "." : name.substr(0,std::max<size_t>(1,pos));
}
} // namespace

double monotonic() {return seconds(CLOCK_MONOTONIC);}
double wall_time() {return seconds(CLOCK_REALTIME);}
std::string sha256(std::string_view bytes) {
    unsigned char digest[32];
    if (!SHA256(reinterpret_cast<const unsigned char*>(bytes.data()),bytes.size(),digest))
        throw std::runtime_error("SHA-256 unavailable");
    return hex(digest,32);
}
std::string blake2b(std::string_view bytes, size_t length) {
    if(!length || length>64) throw std::invalid_argument("Invalid index width");
    std::string digest(length,'\0');
    if(::blake2b(digest.data(),length,bytes.data(),bytes.size(),nullptr,0))
        throw std::runtime_error("Index calculation failed");
    return digest;
}
std::string random_hex(size_t bytes) {
    if(bytes>128) throw std::invalid_argument("Oversized identifier");
    std::array<unsigned char,128> buf{};
    Fd f(open("/dev/urandom",O_RDONLY|O_CLOEXEC));
    if(!f) io_error("Opening random source");
    size_t pos=0;
    while(pos<bytes) {
        auto n=read(f.get(),buf.data()+pos,bytes-pos);
        if(n<0 && errno==EINTR) continue;
        if(n<=0) io_error("Reading random source");
        pos+=n;
    }
    return hex(buf.data(),bytes);
}
void nonblocking(int fd) {
    int mode=fcntl(fd,F_GETFL,0);
    if(mode<0 || fcntl(fd,F_SETFL,mode|O_NONBLOCK)) io_error("Nonblocking descriptor");
}
void write_all(int fd,std::string_view bytes) {
    while(!bytes.empty()) {
        auto n=write(fd,bytes.data(),bytes.size());
        if(n<0 && errno==EINTR) continue;
        if(n<=0) io_error("Writing file");
        bytes.remove_prefix(n);
    }
}
void private_directory(const std::string& path,bool prepare) {
    if(prepare && mkdir(path.c_str(),0700) && errno!=EEXIST) io_error(path);
    Fd fd(open(path.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
    if(!fd) io_error(path);
    struct stat s{};
    if(fstat(fd.get(),&s)) io_error(path);
    check_stat(s,false,true);
    if(prepare && (s.st_mode&07777)!=0700 && fchmod(fd.get(),0700)) io_error(path);
}
void check_runtime_file(int fd,bool single) {
    struct stat s{};
    if(fstat(fd,&s)) io_error("File status");
    check_stat(s,single);
}
Fd open_private(const std::string& name,int flags) {
    Fd f(open(name.c_str(),flags|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600));
    if(!f) io_error(name);
    check_runtime_file(f.get());
    return f;
}
// Keep a summary from publishing its old week.cache after a successful reset.
Fd history_lock(const Paths& paths,bool exclusive) {
    auto dir=paths("/tmp/netify-stats");
    Fd lock(open(dir.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
    if(!lock) {
        if(!exclusive && errno==ENOENT) return {};
        io_error(dir);
    }
    if(flock(lock.get(),(exclusive?LOCK_EX:LOCK_SH)|LOCK_NB))
        throw std::runtime_error("Traffic history is busy. Refresh and try again.");
    return lock;
}
void secure_database(const std::string& path,bool create) {
    private_directory(parent(path),create);
    for(auto suffix:{"-wal","-shm","-journal",""}) {
        const auto name=path+suffix;
        if(create && !*suffix) {
            Fd f(open(name.c_str(),O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_WRONLY,0600));
            if(!f && errno!=EEXIST) io_error(name);
        }
        // Opening and closing a second descriptor could release POSIX locks
        // already held by another SQLite connection in this process.
        struct stat s{};
        if(lstat(name.c_str(),&s)) {
            if(*suffix && errno==ENOENT) continue;
            io_error(name);
        }
        check_stat(s,true);
        if(create && (s.st_mode&07777)!=0600 && chmod(name.c_str(),0600)) io_error(name);
    }
}
std::string read_file(const std::string& path,size_t limit) {
    Fd fd(open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NONBLOCK|O_NOFOLLOW));
    if(!fd) io_error(path);
    struct stat st{};
    if(fstat(fd.get(),&st)) io_error(path);
    if(!S_ISREG(st.st_mode)) io_error(path,EINVAL);
    std::string out;
    out.reserve(std::min<size_t>(st.st_size>0?st.st_size:512,limit));
    char data[8192];
    for(;;) {
        auto n=read(fd.get(),data,sizeof data);
        if(n<0 && errno==EINTR) continue;
        if(n<0) io_error(path);
        if(!n) return out;
        if(static_cast<size_t>(n)>limit-out.size()) io_error(path,EFBIG);
        out.append(data,n);
    }
}
Json parse_json(std::string_view raw) {
    return Json::parse(raw.begin(),raw.end(),[](int depth,Json::parse_event_t,Json&){
        if(depth>80) throw std::invalid_argument("Excessively nested JSON");
        return true;
    });
}
Json read_json(const std::string& file,size_t limit) {return parse_json(read_file(file,limit));}
Json optional_json(const std::string& file,size_t limit) {
    try {return read_json(file,limit);} catch(const std::exception&) {return Json::object();}
}
std::string json_text(const Json& obj) {
    return obj.dump(-1,' ',false,Json::error_handler_t::replace);
}
void atomic_write(const std::string& path,const std::string& data,int mode) {
    auto temp=path+".XXXXXX";
    Fd fd(mkstemp(temp.data()));
    if(!fd) io_error(path);
    try {
        if(fcntl(fd.get(),F_SETFD,FD_CLOEXEC)<0 || fchmod(fd.get(),mode)) io_error(path);
        write_all(fd.get(),data);
        const bool settings=parent(path)=="/etc";
        if(settings && fsync(fd.get())) io_error(path);
        if(close(fd.release())) io_error(path);
        if(rename(temp.c_str(),path.c_str())) io_error(path);
        if(settings) {
            Fd folder(open("/etc",O_RDONLY|O_DIRECTORY|O_CLOEXEC));
            if(!folder || fsync(folder.get())) io_error(path);
        }
    } catch(...) { unlink(temp.c_str());throw; }
}
bool valid_interface(std::string_view name,size_t limit) {
    if(name.empty() || name.size()>limit || name=="." || name=="..") return false;
    for(unsigned char c:name)
        if(!(c>='a'&&c<='z') && !(c>='A'&&c<='Z') && !(c>='0'&&c<='9')
           && c!='.' && c!='_' && c!=':' && c!='-') return false;
    return true;
}
Json settings_snapshot(const Json& input) {
    Json out={{"enabled",nullptr},{"interface",nullptr},{"max_storage_mib",nullptr},
              {"config_error",""},{"storage_error",""}};
    if(!input.is_object()) {
        out["config_error"]=out["storage_error"]="Settings must be a JSON object.";
        return out;
    }
    auto bad=[&](std::string text) {
        auto& s=out["config_error"].get_ref<std::string&>();
        if(!s.empty()) s+="; ";
        s+=text;
    };
    if(!input.contains("enabled") || input.at("enabled").is_boolean()) out["enabled"]=flag(input,"enabled",true);
    else bad("Invalid enabled setting");
    auto name=str(input,"interface");
    if(!input.contains("interface") || (input.at("interface").is_string() && (name.empty() || valid_interface(name))))
        out["interface"]=name;
    else bad("Invalid interface setting");
    auto n=num(input,"max_storage_mib",input.contains("max_storage_mib")?-1:0);
    if(n==0 || (n>=4 && n<=4096)) out["max_storage_mib"]=n;
    else {
        const std::string problem="Capacity must be 0 (unlimited) or an integer from 4 to 4096 MiB";
        out["storage_error"]=problem;
        bad(problem);
    }
    return out;
}
Json read_settings(const Paths& paths) {
    try {return settings_snapshot(read_json(paths("/etc/netify-stats.json"),65536));}
    catch(const std::system_error& e) {
        if(e.code().value()==ENOENT) return settings_snapshot(Json::object());
        auto result=settings_snapshot(nullptr);
        result["config_error"]=result["storage_error"]=e.what();
        return result;
    } catch(const Json::exception&) {return settings_snapshot(nullptr);}
      catch(const std::invalid_argument&) {return settings_snapshot(nullptr);}
}
Json interface_choices(const Paths& paths) {
    std::vector<std::string> out;
    auto path=paths("/sys/class/net");
    if(auto dir=opendir(path.c_str())) {
        while(auto* ent=readdir(dir)) if(valid_interface(ent->d_name)) out.emplace_back(ent->d_name);
        closedir(dir);
    }
    std::sort(out.begin(),out.end());
    return out;
}

// Both accounting and the 0.5.x history policy use the *set* of local
// addresses. A bridge and its ports can share one. Loopback and tunnel
// addresses belong in that set even though they cannot identify a client.
std::vector<std::string> router_macs(const Paths& paths) {
    std::vector<std::string> result;
    for (const auto& dev : interface_choices(paths)) {
        try {
            auto mac=read_file(paths("/sys/class/net/"+dev.get<std::string>()+"/address"),128);
            const auto start=mac.find_first_not_of(" \t\n\r");
            // A TUN interface can expose a readable, empty address. Its
            // presence was included in the policy fingerprint in 0.5.x.
            if (start==std::string::npos) mac.clear();
            else mac=mac.substr(start,mac.find_last_not_of(" \t\n\r")-start+1);
            for (auto& ch : mac) if (ch>='A' && ch<='F') ch+='a'-'A';
            result.push_back(std::move(mac));
        } catch (const std::system_error&) {} // A transient interface went away.
    }
    std::sort(result.begin(),result.end());
    result.erase(std::unique(result.begin(),result.end()),result.end());
    return result;
}

// No shell expansion. Feed stdin while consuming both output streams. Reap
// every child, including a command that exceeded its wall or output budget.
std::string run(const std::vector<std::string>& args,int timeout_ms,size_t limit,const std::string& input) {
    if(args.empty() || args.front().empty() || timeout_ms<=0)
        throw std::invalid_argument("Missing command or timeout");
    std::vector<char*> argv;
    for(const auto& a:args) {
        if(a.find('\0')!=std::string::npos) throw std::invalid_argument("Invalid command argument");
        argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);
    struct Pipe {
        Fd r,w;
        Pipe() {
            int p[2];
#ifdef __linux__
            if(pipe2(p,O_CLOEXEC)) io_error("pipe");
#else
            if(pipe(p)) io_error("pipe");
            fcntl(p[0],F_SETFD,FD_CLOEXEC);fcntl(p[1],F_SETFD,FD_CLOEXEC);
#endif
            r.reset(p[0]);w.reset(p[1]);
        }
    } in,out,err;
    nonblocking(in.w.get()); nonblocking(out.r.get()); nonblocking(err.r.get());
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    if(int rc=posix_spawn_file_actions_init(&actions)) io_error("spawn",rc);
    if(int rc=posix_spawnattr_init(&attr)) {
        posix_spawn_file_actions_destroy(&actions);
        io_error("spawn",rc);
    }
    pid_t pid=-1;
    int rc=posix_spawn_file_actions_adddup2(&actions,in.r.get(),STDIN_FILENO);
    if(!rc) rc=posix_spawn_file_actions_adddup2(&actions,out.w.get(),STDOUT_FILENO);
    if(!rc) rc=posix_spawn_file_actions_adddup2(&actions,err.w.get(),STDERR_FILENO);
    if(!rc) rc=posix_spawnattr_setpgroup(&attr,0);
    if(!rc) rc=posix_spawnattr_setflags(&attr,POSIX_SPAWN_SETPGROUP);
    if(!rc) rc=posix_spawnp(&pid,argv[0],&actions,&attr,argv.data(),environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    if(rc) io_error(args[0],rc);
    in.r.reset();out.w.reset();err.w.reset();
    std::string result,detail;
    int status=0;
    size_t pos=0;
    bool done=false;
    try {
        const double until=monotonic()+timeout_ms*.001;
        do {
            if(pos>=input.size()) in.w.reset();
            double left=until-monotonic();
            if(left<=0) io_error(args[0]+" timed out",ETIMEDOUT);
            pollfd fds[]={{in.w.get(),POLLOUT,0},{out.r.get(),POLLIN,0},{err.r.get(),POLLIN,0}};
            int n=poll(fds,3,std::min<int>(std::ceil(left*1000),out.r||err.r?100:1));
            if(n<0 && errno!=EINTR) io_error("poll");
            if(fds[0].revents&POLLOUT) {
                auto sent=write(in.w.get(),input.data()+pos,input.size()-pos);
                if(sent>0) pos+=sent;
                else if(sent<0 && errno!=EAGAIN && errno!=EINTR && errno!=EPIPE) io_error("stdin");
            }
            if(fds[0].revents&(POLLHUP|POLLERR)) in.w.reset();
            auto receive=[&](Fd& fd,std::string& dest,short state,size_t max) {
                if(!state) return;
                char buf[8192];
                auto len=read(fd.get(),buf,sizeof(buf));
                if(len==0) {fd.reset();return;}
                if(len<0) {
                    if(errno!=EAGAIN && errno!=EINTR) io_error("subprocess");
                    return;
                }
                if(static_cast<size_t>(len)>max-dest.size()) io_error("Command output limit",EFBIG);
                dest.append(buf,static_cast<size_t>(len));
            };
            receive(out.r,result,fds[1].revents,limit);
            receive(err.r,detail,fds[2].revents,65536);
            if(!done) {
                int w=waitpid(pid,&status,WNOHANG);
                if(w==pid) done=true;
                if(w<0 && errno!=EINTR) io_error("waitpid");
            }
        } while(!done || out.r || err.r);
    } catch(...) {
        if(!done) {
            kill(-pid,SIGKILL);
            while(waitpid(pid,&status,0)<0 && errno==EINTR) {}
        }
        throw;
    }
    if(!WIFEXITED(status)||WEXITSTATUS(status)) {
        if(detail.empty()) detail="command failed";
        throw std::runtime_error(args[0]+": "+detail.substr(0,512));
    }
    return result;
}
} // namespace bdpi
