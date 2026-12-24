#include "app.hpp"
#include "anti.hpp"
#include "collector.hpp"
#include "executor.hpp"
#include "export.hpp"
#include "io.hpp"
#include "packet.hpp"
#include "reset.hpp"
#include "stream.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>

namespace bdpi {
namespace {
volatile std::sig_atomic_t stop_signal=0;
void stop(int) {stop_signal=1;}
constexpr size_t MaxLine=8*1024*1024;
constexpr char AntiDir[]="/tmp/betterdpi-anti-pcdn";
constexpr char AntiStatus[]="/tmp/betterdpi-anti-pcdn/status.json";
constexpr char ReleaseFile[]="/tmp/betterdpi-anti-pcdn/release.json";
constexpr char StatsDir[]="/tmp/netify-stats";
constexpr char Netify[]="/var/run/netifyd/netifyd.sock";

enum class Kind {Flow,Export,LinkUp,LinkDown,Gap,ExportError};
struct Message {
    Kind kind;
    double now=monotonic(),wall=wall_time();
    std::shared_ptr<const Json> data;
    size_t size=0;
    std::string reason;
    explicit Message(Kind k,std::string r={}):kind(k),reason(std::move(r)) {}
    Message(Kind k,Json value,size_t n):kind(k),data(std::make_shared<const Json>(std::move(value))),size(n){}
};

// One immutable event from one Netifyd subscription. The storage worker can
// block on SQLite without delaying protection updates or the packet reader.
class Inbox {
    mutable std::mutex mutex_;
    std::condition_variable wake_;
    std::deque<Message> items_;
    size_t bytes_=0;
    bool closed_=false;
    std::vector<std::string> wanted_;
public:
    std::atomic<bool> want_export{false};
    std::atomic<size_t> dropped{0};
    void request_export(std::vector<std::string> digests) {
        std::lock_guard<std::mutex> lock(mutex_);
        wanted_=std::move(digests);want_export=!wanted_.empty();
    }
    std::vector<std::string> take_wanted() {
        std::lock_guard<std::mutex> lock(mutex_);
        want_export=false;return std::exchange(wanted_,{});
    }
    void push(const Message& item) {
        std::lock_guard<std::mutex> lock(mutex_);
        if(closed_) return;
        if(items_.size()>=2048 || bytes_+item.size>MaxLine) {
            if(item.kind==Kind::Export) return; // Metadata repair is retryable.
            dropped+=items_.size();
            items_.clear();bytes_=0;
            items_.emplace_back(Kind::Gap,"queue_overflow");
        }
        if(item.kind==Kind::Gap && !items_.empty() && items_.back().kind==Kind::Gap) return;
        items_.push_back(item);bytes_+=item.size;
        wake_.notify_one();
    }
    bool take(Message& item,double wait) {
        std::unique_lock<std::mutex> lock(mutex_);
        if(wait>0 && items_.empty() && !closed_)
            wake_.wait_for(lock,std::chrono::duration<double>(wait),[&]{return closed_||!items_.empty();});
        if(items_.empty()) return false;
        item=std::move(items_.front());
        items_.pop_front();bytes_-=item.size;
        return true;
    }
    size_t pending() const {
        std::lock_guard<std::mutex> lock(mutex_);return items_.size();
    }
    bool pending_protection() const {
        std::lock_guard<std::mutex> lock(mutex_);
        // During commit the only consumer is blocked in nft. An overflow
        // always leaves a Gap at the head, including after a reconnect.
        if(items_.size()>128) return true;
        for(const auto& m:items_) {
            if(m.kind!=Kind::Flow || !m.data || str(*m.data,"type")!="flow_stats") return true;
            auto f=m.data->find("flow");
            if(f==m.data->end() || !f->is_object()) return true;
            for(auto k:{"detected_application_name","detected_protocol_name","proxy","shared_transport",
                        "host_server_name","dns_host_name","attribution","local_mac","local_ip","other_ip"})
                if(f->contains(k)) return true;
        }
        return false;
    }
    bool finished() const {
        std::lock_guard<std::mutex> lock(mutex_);return closed_ && items_.empty();
    }
    void close() {
        std::lock_guard<std::mutex> lock(mutex_);closed_=true;wake_.notify_all();
    }
};
struct Bus {
    Inbox stats,guard;
    std::atomic<bool> protect{true},online{false},failed{false};
    std::atomic<double> writer{0};
    void send(Message msg) {
        if(msg.kind==Kind::LinkUp || msg.kind==Kind::LinkDown) online=msg.kind==Kind::LinkUp;
        if(protect || (msg.kind!=Kind::Flow && msg.kind!=Kind::Export)) guard.push(msg);
        stats.push(msg);
    }
    void invalid() {if(protect) guard.push(Message(Kind::Gap,"invalid_message"));}
    bool healthy(double now) const {return !failed && online && now-writer.load()<12 && !stop_signal;}
};
void storage_loop(const Paths& paths,Bus& bus) {
    Collector collector(paths);
    std::unique_ptr<ResetListener> resets;
    try {resets=std::make_unique<ResetListener>(paths);}
    catch(const std::exception& e) {
        std::fprintf(stderr,"BetterDPI: history control unavailable: %.180s\n",e.what());
    }
    double check_reset=0,reset_at=0;
    auto& box=bus.stats;
    double last_drain=0,next_export=0;
    bool connected=false;
    while(!box.finished()) {
        Message m(Kind::Gap);
        bool has=box.take(m,.12);
        auto now=monotonic();
        if(resets && now>=check_reset && !stop_signal) {
            check_reset=now+.12;
            if(resets->serve(collector)) {
                reset_at=now;
                next_export=0;
            }
        }
        if(has && m.now<reset_at && (m.kind==Kind::Flow || m.kind==Kind::Export ||
                                     m.kind==Kind::ExportError)) has=false;
        if(collector.event_fd()>=0 && now-last_drain>=.02) {
            pollfd p{collector.event_fd(),POLLIN,0};
            if(poll(&p,1,0)>0) collector.drain_events(now);
            last_drain=now;
        }
        if(has) switch(m.kind) {
        case Kind::Gap:
            collector.gap(m.reason,now,m.wall);
            if(connected!=bus.online) collector.connected(connected=bus.online.load(),now,wall_time());
            break;
        case Kind::LinkUp:
        case Kind::LinkDown:
            connected=m.kind==Kind::LinkUp;
            if(!m.reason.empty()) collector.gap(m.reason,m.now,m.wall);
            collector.connected(connected,m.now,m.wall);break;
        case Kind::Flow:
            try {collector.consume(*m.data,m.now,m.wall);}
            catch(const std::invalid_argument&){collector.gap("invalid_message",m.now,m.wall);bus.invalid();}
            catch(const std::overflow_error&){collector.gap("invalid_message",m.now,m.wall);bus.invalid();}
            catch(const Json::exception&){collector.gap("invalid_message",m.now,m.wall);bus.invalid();}
            break;
        case Kind::Export:collector.recover(*m.data,m.now,m.wall);break;
        case Kind::ExportError:collector.export_error(m.reason);break;
        }
        collector.tick(now,wall_time());
        bus.writer=now;
        if(connected && now>=next_export && (collector.need_export(now) || bus.guard.want_export)) {
            next_export=now+3;
            const auto targets=bus.guard.take_wanted();
            std::unordered_set<std::string> wanted(targets.begin(),targets.end());
            for(const auto& key:collector.wanted_digests()) wanted.insert(key);
            auto file=paths("/var/run/netifyd/sink-request.json");
            struct stat st{};
            auto wall=wall_time();
            if(!wanted.empty() && !lstat(file.c_str(),&st) && st.st_mtime<=wall && wall-st.st_mtime<=25) {
                try {
                    Message msg(Kind::Export,recover_export(file,wanted),0);
                    if(!targets.empty() && bus.protect) bus.guard.push(msg);
                    collector.recover(*msg.data,msg.now,msg.wall);
                } catch(const std::exception&) {
                    collector.export_error("Unable to recover current metadata");
                    if(!targets.empty() && bus.protect) bus.guard.push(Message(Kind::ExportError,"Invalid metadata export"));
                }
            }
        }
    }
    auto now=monotonic();
    if(connected) collector.connected(false,now,wall_time());
    collector.tick(now,wall_time(),true);
}

struct Protection {
    Bus& bus;
    Executor executor;
    std::unique_ptr<Anti> anti;
    PacketPath packets;
    bool connected=false;
    double next_status=0,next_release=0;

    std::string recovery_error;

    Protection(const Paths& paths,const Json& settings,bool packet,Bus& b)
        : bus(b),executor(settings,[this]{return current();},[this]{
              return connected && bus.healthy(monotonic()) && !bus.guard.pending_protection();
          }),
          packets(paths,settings,packet,[this](const auto& id){return anti?anti->find(id):nullptr;}) {
        executor.tick(monotonic());
        AntiHooks hooks;
        hooks.dump=ct_snapshot;
        hooks.lookup=ct_lookup;
        hooks.inline_metadata=[this](const auto& flow,double now){packets.metadata(flow,now);};
        hooks.inline_activity=[this](const auto& id,double now){packets.activity(id,now);};
        hooks.inline_forget=[this](const auto& id){packets.forget(id);};
        hooks.inline_support=[this](const auto& proof) {
            if(current()) packets.support(proof);
            else packets.support(Json::array());
        };
        hooks.inline_clear=[this](const auto& reason){packets.reset(reason);};
        hooks.install=[this](const auto& row,double now) {
            auto results=executor.install({row},now);
            return results.empty()?Json{{"ok",false},{"reason","install_failed"}}:std::move(results[0]);
        };
        hooks.install_batch=[this](const auto& rows,double now){return executor.install(rows,now);};
        hooks.release=[this](const auto& token,const auto& reason){return executor.release(token,reason);};
        hooks.clear=[this](const auto& reason){return executor.clear(reason);};
        hooks.platform=[this]{auto p=executor.platform();p["queue_depth"]=bus.guard.pending();return p;};
        hooks.current=[this]{return current();};
        anti=std::make_unique<Anti>(paths,settings,router_macs(paths),std::move(hooks));
    }
    ~Protection() {
        if(!anti) return;
        try {
            packets.stop();
            anti->connected(false,monotonic(),wall_time());
            executor.clear("worker_stopping");
            events();
            publish(false);
        } catch(...) {}
        // Anti owns callbacks into both packet and kernel controllers.
        anti.reset();
    }
    bool current() const {
        return connected && bus.healthy(monotonic()) && !bus.guard.pending();
    }
    void events() {
        for(auto& event:executor.events()) anti->event(event);
    }
    void link(bool up) {
        if(connected==up) return;
        connected=up;
        anti->connected(up,monotonic(),wall_time());
        if(!up) {
            packets.reset("disconnected");
            executor.clear("collector_disconnected");
        }
        next_status=0;
    }
    void handle(const Message& m) {
        double now=monotonic();
        if(m.kind==Kind::LinkUp || m.kind==Kind::LinkDown) {link(m.kind==Kind::LinkUp);return;}
        if(m.kind==Kind::Gap || now-m.now>5) {
            auto reason=m.kind==Kind::Gap?m.reason:"stale_queue";
            anti->gap(reason,now,wall_time());
            packets.reset(reason);
            if(m.kind==Kind::Gap) link(bus.online);
            return;
        }
        if(!connected) return;
        if(m.kind==Kind::Export) {anti->recover(*m.data,now,wall_time());recovery_error.clear();}
        if(m.kind==Kind::ExportError) recovery_error=m.reason.substr(0,240);
        if(m.kind==Kind::Flow) anti->consume(*m.data,now,m.wall+now-m.now);
    }
    void publish(bool running=true) {
        auto state=anti->status();
        state["timestamp"]=wall_time();
        if(!executor.ready()) {
            auto platform=executor.platform();
            for(auto& l:platform.at("cleanup_pending")) {
                auto remaining=std::max(0.,l.at("expires").get<double>()-monotonic());
                l["remaining"]=remaining;l["expires_at"]=wall_time()+remaining;
                state["leases"].push_back(l);
            }
        }
        if(!running) {state["enabled"]=false;state["connected"]=false;}
        state["queue_depth"]=bus.guard.pending();
        state["counters"]["queue_dropped"]=bus.guard.dropped.load();
        state["metadata_error"]=recovery_error;
        state["backend"]="native";
        state["version"]=VERSION;
        std::string raw=json_text(state);
        if(raw.size()>256*1024) {
            state["candidates"]=Json::array();state["events"]=Json::array();
            if(state.contains("observations")) state["observations"]["recent"]=Json::array();
            state["error"]="status_size_limit";raw=json_text(state);
        }
        if(raw.size()>256*1024) throw std::runtime_error("Oversized protection status");
        atomic_write(AntiStatus,raw);next_status=monotonic()+3;
    }
    void tick(double now) {
        if(now>=next_release) {
            next_release=now+.5;
            if(access(ReleaseFile,F_OK)==0) {
                try {
                    anti->release_request(read_json(ReleaseFile,1024),now,wall_time());
                }
                catch(...) {anti->gap("invalid_release",now,wall_time());}
                unlink(ReleaseFile);next_status=0;
            }
        }
        bool healthy=connected && bus.healthy(now);
        if(!healthy && connected && (!bus.online || now-bus.writer.load()>=12)) link(false);
        executor.tick(now); events();
        bool before=packets.active();
        packets.tick(monotonic(),healthy && executor.ready(),executor.path());
        if(!before && packets.active()) anti->rebind(monotonic());
        if(!bus.guard.pending()) anti->tick(monotonic(),wall_time());
        events();
        if(now>=next_status) publish();
        if(!bus.guard.want_export && anti->need_export(now))
            bus.guard.request_export(anti->wanted_digests());
    }
    double wait(double now) const {
        double next=std::min({packets.due(),anti->due(),next_status,next_release});
        return std::clamp(next-now,.002,.1);
    }
};
bool inline_enabled(const Paths& paths) {
    const auto flag=paths("/tmp/betterdpi-anti-pcdn/inline-mode");
    if(access(flag.c_str(),F_OK)==0) return read_file(flag,16)=="on\n";
    return access(paths("/etc/rc.d/S98betterdpi-inline").c_str(),X_OK)==0;
}
void disable_guard(const std::string& reason) {
    try {
        Json state={{"enabled",false},{"connected",false},{"timestamp",wall_time()},
                    {"backend","native"},{"version",VERSION},{"error",reason},
                    {"leases",Json::array()},{"candidates",Json::array()}};
        atomic_write(AntiStatus,json_text(state));
    } catch(...) {}
}
void protection_loop(const Paths& paths,Bus& bus) {
    std::unique_ptr<Protection> active;
    std::string previous;
    double next_check=0;
    while(!bus.guard.finished() && !stop_signal && !bus.failed) {
        double now=monotonic();
        try {
            if(now>=next_check) {
                next_check=now+.75;
                bool packet=inline_enabled(paths);
                struct stat st{};
                std::string signature=packet?"on":"off";
                if(!lstat(paths("/etc/betterdpi-anti-pcdn.json").c_str(),&st)) {
#ifdef __APPLE__
                    const auto updated=st.st_mtimespec;
#else
                    const auto updated=st.st_mtim;
#endif
                    signature+=std::to_string(st.st_ino)+"-"+std::to_string(updated.tv_sec)+"-"+
                               std::to_string(updated.tv_nsec)+"-"+std::to_string(st.st_size);
                } else if(errno!=ENOENT) io_error("Anti-PCDN settings");
                if(signature!=previous) {
                    bus.protect=false;
                    bus.guard.want_export=false;
                    active.reset();
                    private_directory(AntiDir);
                    auto cfg=anti_settings(paths);
                    if(flag(cfg,"enabled")) {
                        active=std::make_unique<Protection>(paths,cfg,packet,bus);
                        bus.protect=true;
                        active->link(bus.online);
                    } else {
                        // A previous owner may have been terminated between
                        // writing a short rule and reporting it.
                        Executor idle(cfg,[]{return false;});
                        idle.clear("disabled");
                        PacketPath inactive(paths,cfg,false,[](const std::string&)->const AntiFlow*{return nullptr;});
                        inactive.stop();
                        disable_guard("");
                    }
                    previous=signature;
                }
            }
            double delay=active?active->wait(now):.5;
            Message msg(Kind::Gap);
            if(bus.guard.take(msg,delay) && active) {
                double until=monotonic()+.02;
                int n=0;
                do {active->handle(msg);}
                while(++n<128 && monotonic()<until && bus.guard.take(msg,0));
            }
            if(active) {
                if(!active->connected && bus.healthy(monotonic()) && !bus.guard.pending()) active->link(true);
                active->tick(monotonic());
            }
        } catch(const std::exception& e) {
            bus.protect=false; bus.guard.want_export=false;
            active.reset();previous.clear();
            disable_guard(e.what());next_check=monotonic()+2;
        }
    }
}

Fd connect_source() {
    Fd socket_fd(socket(AF_UNIX,SOCK_STREAM,0));
    if(!socket_fd || fcntl(socket_fd.get(),F_SETFD,FD_CLOEXEC)<0) io_error("Netify socket");
    nonblocking(socket_fd.get());
    sockaddr_un addr{};addr.sun_family=AF_UNIX;
    static_assert(sizeof(Netify)<=sizeof(addr.sun_path));
    std::memcpy(addr.sun_path,Netify,sizeof(Netify));
    if(connect(socket_fd.get(),reinterpret_cast<sockaddr*>(&addr),sizeof(addr))) {
        if(errno!=EINPROGRESS) io_error("Netify connect");
        pollfd p{socket_fd.get(),POLLOUT,0};
        int code=0;socklen_t n=sizeof code;
        if(poll(&p,1,1200)<=0 || getsockopt(socket_fd.get(),SOL_SOCKET,SO_ERROR,&code,&n) || code)
            io_error("Netify connect",code?code:ETIMEDOUT);
    }
    return socket_fd;
}

void receive(Bus& bus) {
    auto fd=connect_source();
    bus.send(Message(Kind::LinkUp));
    std::string pending;
    char chunk[65536];
    while(!stop_signal && !bus.failed) {
        pollfd p{fd.get(),POLLIN,0};
        int n=poll(&p,1,250);
        if(n<0 && errno==EINTR) continue;
        if(n<0) io_error("Netify poll");
        if(n>0) {
            auto received=read(fd.get(),chunk,sizeof chunk);
            if(received<0 && (errno==EINTR || errno==EAGAIN)) continue;
            if(received<=0) throw std::runtime_error("Netifyd socket closed");
            pending.append(chunk,received);
            size_t start=0;
            for(;;) {
                size_t newline=pending.find('\n',start);
                if(newline==std::string::npos) break;
                if(newline-start>MaxLine) throw std::runtime_error("Netify message size limit");
                if(newline!=start) {
                    auto line=std::string_view(pending).substr(start,newline-start);
                    try {
                        auto value=decode_netify_line(line);
                        if(!value.is_null()) bus.send(Message(Kind::Flow,std::move(value),line.size()));
                    } catch(const std::exception&) {
                        bus.send(Message(Kind::Gap,"invalid_message"));
                    }
                }
                start=newline+1;
            }
            pending.erase(0,start);
            if(pending.size()>MaxLine) throw std::runtime_error("Netify message size limit");
            if(pending.empty() && pending.capacity()>262144) std::string().swap(pending);
        }

    }
}
} // namespace

int daemon_main() {
    Paths paths;
    umask(0077);
    private_directory(StatsDir);
    auto lock=open_private(std::string(StatsDir)+"/betterdpid.lock",O_RDWR|O_CREAT);
    if(flock(lock.get(),LOCK_EX|LOCK_NB)) throw std::runtime_error("Collector already running");
    std::signal(SIGTERM,stop);std::signal(SIGINT,stop);
    Bus bus;
    std::thread writer([&]{
        try {storage_loop(paths,bus);}
        catch(const std::exception& e) {
            bus.failed=true;
            std::fprintf(stderr,"BetterDPI: storage stopped: %.180s\n",e.what());
        }
    });
    std::thread protection;
    try {
        protection=std::thread([&]{protection_loop(paths,bus);});
        while(!stop_signal && !bus.failed) {
            try {receive(bus);}
            catch(const std::exception& e) {
                bus.send(Message(Kind::LinkDown,std::string(e.what()).substr(0,160)));
                for(int i=0;i<20 && !stop_signal && !bus.failed;++i)
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
    } catch(...) {bus.failed=true;}
    bus.online=false;
    bus.guard.close();bus.stats.close();
    if(protection.joinable()) protection.join();
    writer.join();
    return bus.failed?1:0;
}
} // namespace bdpi
