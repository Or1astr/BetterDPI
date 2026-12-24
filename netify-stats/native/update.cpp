// Manual stable releases only. All network and installer work runs out of
// process. No shell parsing of a release string, URL or package name.
#include "update.hpp"
#include "io.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <csignal>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <spawn.h>
#include <sstream>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#ifdef __APPLE__
#include <libproc.h>
#include <sys/proc.h>
#endif

extern char** environ;

namespace bdpi {
namespace {
using std::string;
using View = std::string_view;
using Version = std::array<int,3>;
constexpr size_t MaxState = 16*1024, MaxManifest = 64*1024;
constexpr int64_t MaxPackage = 16*1024*1024, MaxCheckAge = 24*3600;
constexpr const char* StateDir = "/var/run/netify-stats-update";
constexpr const char* Package = "luci-app-netify-stats";
constexpr const char* Releases = "https://github.com/Or1astr/BetterDPI/releases/";

struct Error : std::runtime_error {
    string code;
    explicit Error(string c, const char* detail = "") : std::runtime_error(detail), code(std::move(c)) {}
};

bool digits(View text) { return !text.empty() && text.find_first_not_of("0123456789") == View::npos; }
bool hex(View text,size_t n) {
    return text.size() == n && text.find_first_not_of("0123456789abcdef") == View::npos;
}
int decimal(View text) {
    int n = -1;
    if (!digits(text)) return -1;
    auto rc = std::from_chars(text.data(),text.data()+text.size(),n);
    return rc.ec == std::errc{} ? n : -1;
}
Version version(View text) {
    Version result{};
    for (size_t i=0; i<result.size(); ++i) {
        const auto dot = text.find('.');
        const auto part = text.substr(0,dot);
        if ((dot == View::npos) != (i == 2) || part.size() > 6 ||
            (part.size() > 1 && part.front() == '0') || (result[i]=decimal(part)) < 0)
            throw Error("invalid_manifest","A stable three-part version is required.");
        if (dot != View::npos) text.remove_prefix(dot+1);
    }
    return result;
}
Version installed_base(View text) {
    const auto dash = text.find('-');
    if (dash != View::npos) {
        auto revision = text.substr(dash+1);
        if (!revision.empty() && revision.front() == 'r') revision.remove_prefix(1);
        if (!digits(revision)) throw Error("installed_version_unknown");
        text = text.substr(0,dash);
    }
    try { return version(text); }
    catch (const Error&) { throw Error("installed_version_unknown"); }
}

struct Target {
    string series, arch, manager, format;
};

bool supported_arch(View name) {
#if defined(__aarch64__) || defined(__arm64__)
    return name == "aarch64_cortex-a53" || name == "aarch64_generic";
#elif defined(__x86_64__)
    return name == "x86_64";
#else
    (void)name;
    return false;
#endif
}

string executable(const Paths& paths, const string& program) {
    for (const char* prefix : {"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/"}) {
        auto full = paths(prefix + program);
        struct stat info{};
        if (!stat(full.c_str(), &info) && S_ISREG(info.st_mode) && !access(full.c_str(),X_OK)) return full;
    }
    return {};
}

Target platform(const Paths& paths) {
    for (auto file : {"/etc/openwrt_release","/etc/os-release"}) {
        string content;
        try { content=read_file(paths(file),16384); }
        catch (const std::system_error&) { continue; }
        std::istringstream lines(content);
        string line,id,release,arch;
        while (std::getline(lines,line)) {
            const auto pos=line.find('=');
            if (pos == string::npos) continue;
            auto key=line.substr(0,pos), value=line.substr(pos+1);
            if (value.size()>=2 && value.front()==value.back() &&
                (value.front()=='"' || value.front()=='\'')) value=value.substr(1,value.size()-2);
            if (key=="DISTRIB_ID" || key=="ID") id=value;
            if (key=="DISTRIB_RELEASE" || key=="VERSION_ID") release=value;
            if (key=="DISTRIB_ARCH") arch=value;
        }
        if (id!="OpenWrt" && id!="openwrt") continue;
        auto dot=release.rfind('.');
        if (dot==string::npos || !digits(View(release).substr(dot+1))) continue;
        const auto series=release.substr(0,dot);
        const bool apk=series=="25.12";
        if (!apk && series!="24.10") throw Error("unsupported_platform");
        if (arch.empty() && apk) {
            try {
                std::istringstream choices(read_file(paths("/etc/apk/arch"),1024));
                string item;
                while (choices>>item) {
                    if (!supported_arch(item)) continue;
                    if (!arch.empty() && arch!=item)
                        throw Error("unsupported_platform","Ambiguous package architecture.");
                    arch=item;
                }
            } catch (const std::system_error&) {}
        }
        if (!supported_arch(arch))
            throw Error("unsupported_platform","The installed OpenWrt architecture has no matching package.");
        auto manager=executable(paths,apk ? "apk" : "opkg");
        if (manager.empty()) throw Error("package_manager_missing");
        return {series,arch,manager,apk ? "apk" : "ipk"};
    }
    throw Error("unsupported_platform","A stable OpenWrt release is required.");
}

const Json& field(const Json& object,const string& name) {
    static const Json empty;
    auto it=object.find(name);
    return it==object.end() ? empty : *it;
}

Json package_for(const Json& manifest,const Target& target) {
    const auto schema=num(manifest,"schema");
    const auto ver=str(manifest,"version"), tag=str(manifest,"tag");
    version(ver);
    if ((schema!=1 && schema!=2) || tag!="V"+ver) throw Error("invalid_manifest");
    const auto& row=field(field(manifest,"packages"),target.series);
    const auto& pkg=schema==2 ? field(row,target.arch) : row;
    if (!pkg.is_object()) throw Error("invalid_manifest","This release has no matching package.");
    const string arch=schema==1 ? "all" : target.arch;
    const auto prefix="BetterDPI-"+ver+"-openwrt-"+target.series+".";
    const auto suffix="-"+arch+"."+target.format;
    const auto name=str(pkg,"filename"), digest=str(pkg,"sha256");
    const auto size=num(pkg,"size");
    if (name.size()<=prefix.size()+suffix.size() || name.size()>prefix.size()+suffix.size()+3 ||
        name.compare(0,prefix.size(),prefix)!=0 ||
        name.compare(name.size()-suffix.size(),suffix.size(),suffix)!=0 ||
        !digits(View(name).substr(prefix.size(),name.size()-prefix.size()-suffix.size())) ||
        str(pkg,"format")!=target.format || !hex(digest,64) || size<=0 || size>MaxPackage)
        throw Error("invalid_manifest","The package name, size or SHA256 failed validation.");
    return {{"version",ver},{"tag",tag},{"series",target.series},{"arch",arch},
            {"filename",name},{"format",target.format},{"size",size},{"sha256",digest}};
}

Json revalidate(const Json& previous,const Target& target) {
    if (str(previous,"series")!=target.series || str(previous,"arch")!=target.arch)
        throw Error("candidate_changed");
    Json manifest={{"schema",2},{"version",str(previous,"version")},{"tag",str(previous,"tag")}};
    manifest["packages"][target.series][target.arch]=previous;
    return package_for(manifest,target);
}

bool active(View name) { return name=="checking" || name=="downloading" || name=="installing"; }

Json read_state(const string& dir) {
    try {
        private_directory(dir,false);
        auto fd=open_private(dir+"/status.json",O_RDONLY);
        string data(MaxState+1,'\0');
        size_t used=0;
        while (used<data.size()) {
            auto n=read(fd.get(),data.data()+used,data.size()-used);
            if (n<0 && errno==EINTR) continue;
            if (n<0) io_error("update status");
            if (!n) break;
            used+=size_t(n);
        }
        if (used<=MaxState) {
            auto value=parse_json(View(data.data(),used));
            const auto s=str(value,"state");
            if (active(s) || s=="idle" || s=="failed" || s=="available" || s=="up_to_date" ||
                s=="unsupported" || s=="succeeded" || s=="interrupted")
                return value;
        }
    } catch (const std::system_error& e) {
        if (e.code().value()==ENOENT) return {{"state","idle"}};
    } catch (const std::exception&) {}
    return {{"state","failed"},{"error","status_invalid"},{"detail","Update state could not be read."}};
}

void write_state(const string& dir,const Json& state) {
    auto raw=json_text(state);
    if (raw.size()>MaxState) throw Error("status_invalid");
    atomic_write(dir+"/status.json",raw);
}

bool try_lock(int fd) {
    int result;
    do { result=flock(fd,LOCK_EX|LOCK_NB); } while (result && errno==EINTR);
    if (!result) return true;
    if (errno==EWOULDBLOCK || errno==EAGAIN) return false;
    io_error("update lock");
}

// A PID alone can accidentally refer to a later invocation. Compare process
// creation time as well and ignore zombies awaiting their parent's waitpid.
string process_identity(int64_t pid) {
    if (pid<=0 || pid>INT32_MAX) return {};
#ifdef __linux__
    try {
        auto stat=read_file("/proc/"+std::to_string(pid)+"/stat",4096);
        const auto close=stat.rfind(')');
        if (close==string::npos) return {};
        std::istringstream fields(stat.substr(close+1));
        string token;
        for (int index=0;index<20;index++)
            if (!(fields>>token) || (index==0 && token=="Z")) return {};
        return digits(token) ? token : string();
    } catch (const std::exception&) { return {}; }
#elif defined(__APPLE__)
    struct proc_bsdinfo item{};
    if (proc_pidinfo(int(pid),PROC_PIDTBSDINFO,0,&item,sizeof(item))!=sizeof(item) || item.pbi_status==SZOMB)
        return {};
    return std::to_string(item.pbi_start_tvsec)+"."+std::to_string(item.pbi_start_tvusec);
#else
    return {};
#endif
}

bool live(const Json& state,const string& key) {
    auto stamp=str(state,key+"_start");
    return !stamp.empty() && stamp==process_identity(num(state,key+"_pid"));
}

bool in_progress(const string& dir,const Json& state) {
    try {
        auto fd=open_private(dir+"/job.lock",O_RDWR);
        if (!try_lock(fd.get())) return true;
    } catch (const std::system_error&) {}
    return live(state,"worker") || live(state,"installer");
}

Json visible(const Json& state) {
    Json result={{"current_version",VERSION},{"busy",active(str(state,"state"))},
                 {"error",str(state,"error")},{"detail",str(state,"detail")}};
    for (const char* key : {"state","series","candidate","checked_at","started_at",
                            "finished_at","installed_version"})
        if (state.contains(key)) result[key]=state.at(key);
    return result;
}

void failed(Json& state,const Error& ex) {
    state["state"]=ex.code=="unsupported_platform" || ex.code=="package_manager_missing" ? "unsupported" : "failed";
    state["error"]=ex.code;
    state["detail"]=ex.what();
    state["finished_at"]=int64_t(wall_time());
}

struct CloseDir { void operator()(DIR* p) const { closedir(p); } };
using Directory=std::unique_ptr<DIR,CloseDir>;

void discard_directory(int parent,const char* name) {
    int fd=openat(parent,name,O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW);
    if (fd<0) return;
    Directory sub(fdopendir(fd));
    if (!sub) { close(fd); return; }
    // Download jobs contain files only. Refuse to follow any nested directory.
    while (auto* ent=readdir(sub.get()))
        if (std::strcmp(ent->d_name,".") && std::strcmp(ent->d_name,".."))
            unlinkat(fd,ent->d_name,0);
    unlinkat(parent,name,AT_REMOVEDIR);
}

void discard_abandoned(const string& dir) {
    Directory parent(opendir(dir.c_str()));
    if (!parent) io_error("update workspace");
    while (auto* ent=readdir(parent.get()))
        if (!std::strncmp(ent->d_name,"download-",9)) discard_directory(dirfd(parent.get()),ent->d_name);
}

struct Workspace {
    Fd parent;
    string path, name;
    explicit Workspace(const string& dir)
        : parent(open(dir.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW)),
          name("download-"+random_hex(12)) {
        path=dir+"/"+name;
        if (!parent || mkdirat(parent.get(),name.c_str(),0700)) io_error("update workspace");
    }
    ~Workspace() { discard_directory(parent.get(),name.c_str()); }
};

bool allowed_url(const string& url) {
    if (url.size()>8192 || url.compare(0,8,"https://")) return false;
    for (unsigned char c : url) if (c<=32 || c>=127 || c=='"' || c=='\\') return false;
    auto slash=url.find('/',8);
    if (slash==string::npos) return false;
    auto host=url.substr(8,slash-8);
    if (host.size()>4 && host.compare(host.size()-4,4,":443")==0) host.resize(host.size()-4);
    return host=="github.com" || host=="release-assets.githubusercontent.com" ||
           host=="objects.githubusercontent.com";
}

struct FileLimit {
    struct rlimit previous{};
    explicit FileLimit(rlim_t bytes) {
        if (getrlimit(RLIMIT_FSIZE,&previous)) io_error("update limit");
        struct rlimit now{std::min(previous.rlim_cur,bytes),previous.rlim_max};
        if (setrlimit(RLIMIT_FSIZE,&now)) io_error("update limit");
    }
    ~FileLimit() { setrlimit(RLIMIT_FSIZE,&previous); }
};

string download(const Paths& paths,string url,const string& destination,int64_t bound,int seconds,bool manifest) {
    const auto curl=executable(paths,"curl");
    if (curl.empty()) throw Error("network_error","The HTTPS downloader is unavailable.");
    const auto end=monotonic()+seconds;
    for (int hop=0;hop<=5;hop++) {
        if (!allowed_url(url)) throw Error("network_error","The release redirect was refused.");
        auto left=end-monotonic();
        if (left<=0) throw Error("network_error","The release download timed out.");
        string out;
        try {
            // Keep signed redirect URLs out of argv and error logs. The config
            // contains one validated URL. Redirects are followed only here.
            FileLimit limit(rlim_t(bound)+1);
            out=run({curl,"-q","-sS","--globoff","--proto","=https","--max-redirs","0",
                     "--connect-timeout","10","--max-time",std::to_string(int(std::ceil(left))),
                     "--max-filesize",std::to_string(bound),"--user-agent","BetterDPI-Updater",
                     "--header","Accept-Encoding: identity","--dump-header","-","--output",destination,
                     "--write-out","\n%{http_code}\n%{redirect_url}","--config","-"},
                    int(std::ceil(left*1000)),MaxManifest,"url = \""+url+"\"\n");
        } catch (const std::exception& e) {
            const View msg=e.what();
            if (msg.find("curl: (63)")!=View::npos)
                throw Error("download_too_large");
            throw Error("network_error","The HTTPS download failed.");
        }
        auto split=out.rfind('\n');
        if (split==string::npos || split<4 || out[split-4]!='\n')
            throw Error("network_error","Missing release status.");
        const int status=decimal(View(out).substr(split-3,3));
        if (status==301 || status==302 || status==303 || status==307 || status==308) {
            url=out.substr(split+1);
            if (unlink(destination.c_str()) && errno!=ENOENT) io_error("discard redirect");
            continue;
        }
        if (status!=200) {
            if (status==404 && manifest) throw Error("manifest_unavailable");
            throw Error("network_error","Unexpected release server response.");
        }
        std::istringstream headers(out.substr(0,split-4));
        string line;
        int64_t length=-1;
        bool encoded=false;
        while (std::getline(headers,line)) {
            if (!line.compare(0,5,"HTTP/")) { length=-1; encoded=false; continue; }
            const auto colon=line.find(':');
            if (colon==string::npos) continue;
            for (auto& c : line) if (c>='A' && c<='Z') c+='a'-'A';
            auto start=line.find_first_not_of(" \t",colon+1);
            auto value=start==string::npos ? string() : line.substr(start);
            while (!value.empty() && (value.back()=='\r' || value.back()==' ' || value.back()=='\t')) value.pop_back();
            if (line.substr(0,colon)=="content-encoding" && !value.empty() && value!="identity") encoded=true;
            if (line.substr(0,colon)=="content-length") {
                auto n=decimal(value);
                if (n<0 || n>bound) throw Error("download_too_large");
                if (length!=-1 && length!=n) throw Error("size_mismatch");
                length=n;
            }
        }
        if (encoded) throw Error("network_error","Unexpected release content encoding.");
        auto fd=open_private(destination,O_RDONLY);
        struct stat info{};
        if (fstat(fd.get(),&info)) io_error("release file");
        if (info.st_size>bound) throw Error("download_too_large");
        if (info.st_size<=0 || (!manifest && info.st_size!=bound) || (length>=0 && length!=info.st_size))
            throw Error("size_mismatch");
        if (manifest) return {};
        void* data=mmap(nullptr,size_t(info.st_size),PROT_READ,MAP_PRIVATE,fd.get(),0);
        if (data==MAP_FAILED) io_error("release file");
        struct Mapping {
            void* ptr;
            size_t len;
            ~Mapping() { munmap(ptr,len); }
        } mapping{data,size_t(info.st_size)};
        return sha256(View(static_cast<const char*>(data),mapping.len));
    }
    throw Error("network_error","Too many release redirects.");
}

string installed(const Target& target) {
    try {
        const bool apk=target.format=="apk";
        auto args=apk ? std::vector<string>{target.manager,"list","--manifest",Package}
                      : std::vector<string>{target.manager,"status",Package};
        std::istringstream result(run(args,15000,65536));
        string version_text, name;
        if (apk) {
            string extra;
            if (!(result>>name>>version_text) || result>>extra) throw Error("installed_version_unknown");
        } else {
            string line,status;
            while (std::getline(result,line)) {
                if (!line.compare(0,9,"Package: ")) name=line.substr(9);
                if (!line.compare(0,9,"Version: ")) version_text=line.substr(9);
                if (!line.compare(0,8,"Status: ")) status=line.substr(8);
            }
            if (status.substr(status.find_last_of(' ')+1)!="installed") throw Error("installed_version_unknown");
        }
        if (name!=Package) throw Error("installed_version_unknown");
        installed_base(version_text);
        return version_text;
    } catch (const std::exception&) { throw Error("installed_version_unknown"); }
}

void identify(Json& state,const string& key) {
    const auto pid=getpid();
    auto start=process_identity(pid);
    if (start.empty()) throw Error("status_invalid","Process identity could not be verified.");
    state[key+"_pid"]=pid;
    state[key+"_start"]=start;
}

void execute_install(const string& dir,const Target& target,const string& file,Json& state) {
    const bool apk=target.format=="apk";
    const auto& manager=target.manager;
    pid_t pid=fork();
    if (pid<0) throw Error("install_failed","Package manager could not start.");
    if (!pid) {
        // Both locks survive the fork. Publish pid + start time first, then
        // exec atomically closes all CLOEXEC descriptors. Package hooks must
        // never inherit either lock, even if the worker has already exited.
        try {
            identify(state,"installer");
            write_state(dir,state);
        } catch (...) { _exit(126); }
        // The private workspace has already been created. New package
        // files and service hooks keep the normal OpenWrt installation mask.
        umask(0022);
        if (apk) execl(manager.c_str(),manager.c_str(),"add","--no-network","--allow-untrusted",
                       file.c_str(),static_cast<char*>(nullptr));
        else execl(manager.c_str(),manager.c_str(),"install",file.c_str(),static_cast<char*>(nullptr));
        _exit(126);
    }
    int status=0;
    // Never time out a package manager while its database is being changed.
    while (waitpid(pid,&status,0)<0) if (errno!=EINTR) throw Error("interrupted");
    if (!WIFEXITED(status) || WEXITSTATUS(status)!=0)
        throw Error("install_failed",apk ? "Package manager failed. Check dependencies before retrying."
                                         : "Package manager failed.");
}

void check(const Paths& paths,const Target& target,const string& workspace,Json& state) {
    auto file=workspace+"/manifest.json";
    download(paths,string(Releases)+"latest/download/update.json",file,MaxManifest,20,true);
    Json doc;
    try { doc=read_json(file,MaxManifest); }
    catch (const std::exception&) { throw Error("invalid_manifest"); }
    auto candidate=package_for(doc,target);
    auto current=installed(target);
    state["candidate"]=candidate;
    state["installed_version"]=current;
    state["checked_at"]=int64_t(wall_time());
    if (version(str(candidate,"version"))<=std::max(version(VERSION),installed_base(current)))
        state["state"]="up_to_date";
    else if (num(doc,"schema")==1)
        throw Error("unsupported_platform","This release has no native packages.");
    else state["state"]="available";
}

void check_age(const Json& state) {
    const auto stamp=num(state,"checked_at",-1);
    const auto now=int64_t(wall_time());
    if (stamp<now-MaxCheckAge || stamp>now+60) throw Error("check_expired");
}

void install(const Paths& paths,const Target& target,const string& workspace,Json& state) {
    const auto candidate=revalidate(field(state,"candidate"),target);
    const auto ver=str(candidate,"version");
    if (version(ver)<=version(VERSION)) throw Error("candidate_changed");
    check_age(state);
    const auto filename=str(candidate,"filename");
    auto url=string(Releases)+"download/"+str(candidate,"tag")+"/"+filename;
    auto file=workspace+"/"+filename;
    if (download(paths,url,file,num(candidate,"size"),120,false)!=str(candidate,"sha256"))
        throw Error("checksum_mismatch");
    auto control=open_private(paths("/var/run/netify-stats-control.lock"),O_CREAT|O_RDWR);
    if (!try_lock(control.get())) throw Error("operation_busy");
    auto before=installed(target);
    state["installed_version"]=before;
    if (version(ver)<=installed_base(before)) {
        state["state"]="up_to_date";
        return;
    }
    state["state"]="installing";
    auto dir=paths(StateDir);
    write_state(dir,state);
    execute_install(dir,target,file,state);
    auto after=installed(target);
    state["installed_version"]=after;
    if (installed_base(after)!=version(ver)) throw Error("install_verification_failed");
    state["state"]="succeeded";
}

void launch(const Paths& paths,int lock,const string& job) {
    const int passed=lock==3 ? 4 : 3;
    auto program=paths("/usr/sbin/betterdpid");
    auto number=std::to_string(passed);
    const char* args[]={program.c_str(),"update-worker",number.c_str(),job.c_str(),VERSION,nullptr};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    if (posix_spawn_file_actions_init(&actions)) throw Error("worker_start_failed");
    if (posix_spawnattr_init(&attr)) {
        posix_spawn_file_actions_destroy(&actions);
        throw Error("worker_start_failed");
    }
    // The RPC exits as soon as the worker is launched. Its input, output
    // and diagnostics are independent of the web session or rpcd restart.
    int rc=posix_spawn_file_actions_adddup2(&actions,lock,passed);
    for (int fd=0;!rc && fd<3;fd++)
        rc=posix_spawn_file_actions_addopen(&actions,fd,"/dev/null",O_RDWR,0);
#ifdef POSIX_SPAWN_SETSID
    if (!rc) rc=posix_spawnattr_setflags(&attr,POSIX_SPAWN_SETSID);
#else
    if (!rc) rc=posix_spawnattr_setpgroup(&attr,0);
    if (!rc) rc=posix_spawnattr_setflags(&attr,POSIX_SPAWN_SETPGROUP);
#endif
    pid_t pid=0;
    if (!rc) rc=posix_spawn(&pid,program.c_str(),&actions,&attr,const_cast<char* const*>(args),environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    if (rc) throw Error("worker_start_failed");
}
} // namespace

Json update_status(const Paths& paths) {
    auto dir=paths(StateDir);
    auto state=read_state(dir);
    const auto name=str(state,"state");
    if (active(name) && !in_progress(dir,state)) {
        state.update(Json{{"state","interrupted"},{"error","interrupted"},
                          {"detail","The update stopped before its result could be verified."}});
    } else if (name=="available") {
        try {
            auto& candidate=state.at("candidate");
            if (version(str(candidate,"version"))<=version(VERSION)) state["state"]="up_to_date";
            else {
                const auto target=platform(paths);
                if (str(candidate,"arch")!=target.arch || str(candidate,"series")!=target.series)
                    failed(state,Error("unsupported_platform","Check for a matching native package."));
                else (void)revalidate(candidate,target);
            }
        } catch (const Error& e) {
            if (e.code=="unsupported_platform" || e.code=="package_manager_missing") failed(state,e);
            else failed(state,Error("status_invalid"));
        } catch (const std::exception&) { failed(state,Error("status_invalid")); }
    }
    return visible(state);
}

bool installation_active(const Paths& paths) {
    auto dir=paths(StateDir);
    auto state=read_state(dir);
    return str(state,"state")=="installing" && in_progress(dir,state);
}

Json start_update(const Paths& paths,bool installing,const string& requested) {
    auto dir=paths(StateDir);
    Json state=Json::object();
    Fd fd;
    bool owner=false;
    auto busy=[&] {
        auto result=visible(state);
        result.update(Json{{"error","operation_busy"},{"busy",true}});
        return result;
    };
    try {
        private_directory(dir);
        fd=open_private(dir+"/job.lock",O_CREAT|O_RDWR);
        if (!try_lock(fd.get())) {
            state=read_state(dir);
            return busy();
        }
        state=read_state(dir);
        if (active(str(state,"state")) && (live(state,"installer") || live(state,"worker"))) return busy();
        owner=true;
        discard_abandoned(dir);
        auto target=platform(paths);
        Json next={{"state",installing ? "downloading" : "checking"},{"action",installing ? "install" : "check"},
                   {"series",target.series},{"arch",target.arch},{"job_id",random_hex(16)},
                   {"started_at",int64_t(wall_time())},{"error",""},{"detail",""}};
        if (installing) {
            if (str(state,"state")!="available") throw Error("update_not_checked");
            auto candidate=revalidate(field(state,"candidate"),target);
            if (str(candidate,"version")!=requested || version(requested)<=version(VERSION))
                throw Error("candidate_changed");
            check_age(state);
            next["candidate"]=std::move(candidate);
            next["checked_at"]=state.at("checked_at");
        }
        state=std::move(next);
        write_state(dir,state);
        launch(paths,fd.get(),str(state,"job_id"));
        // The child holds the same open file description. Never unlock
        // explicitly in this process, close only our own descriptor.
        return visible(state);
    } catch (const Error& ex) { failed(state,ex); }
    catch (const std::exception&) { failed(state,Error("status_invalid")); }
    if (owner) {
        try { write_state(dir,state); } catch (const std::exception&) {}
    }
    return visible(state);
}

int update_worker(int argc,char** argv,const Paths& paths) {
    if (argc!=5 || string(argv[1])!="update-worker" || !hex(argv[3],32) || string(argv[4])!=VERSION)
        return 1;
    int passed=decimal(argv[2]);
    if (passed<3) return 1;
    umask(0077);
    auto dir=paths(StateDir);
    Fd job(passed);
    struct stat fd{}, named{};
    if (fstat(passed,&fd) || lstat((dir+"/job.lock").c_str(),&named) ||
        fd.st_dev!=named.st_dev || fd.st_ino!=named.st_ino || fcntl(passed,F_SETFD,FD_CLOEXEC)) return 1;
    Json state;
    try {
        check_runtime_file(passed);
        if (!try_lock(passed)) return 1;
        state=read_state(dir);
    } catch (const std::exception&) { return 1; }
    auto action=str(state,"action");
    if (str(state,"job_id")!=argv[3] ||
        !((action=="check" && str(state,"state")=="checking") ||
          (action=="install" && str(state,"state")=="downloading"))) return 1;
    try {
        identify(state,"worker");
        write_state(dir,state);
        auto target=platform(paths);
        if (target.series!=str(state,"series") || target.arch!=str(state,"arch"))
            throw Error("candidate_changed");
        Workspace temporary(dir);
        if (action=="check") check(paths,target,temporary.path,state);
        else install(paths,target,temporary.path,state);
    } catch (const Error& e) { failed(state,e); }
    catch (const std::exception&) { failed(state,Error("interrupted","The update could not be completed.")); }
    state["finished_at"]=int64_t(wall_time());
    try { write_state(dir,state); }
    catch (const std::exception&) { return 1; }
    return 0;
}

} // namespace bdpi
