// Read-only NETLINK_NETFILTER queries. Original and reply tuples are both
// checked before exposing an identity to the policy or the packet reader.
#include "kernel.hpp"
#include "io.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cmath>
#include <cstring>
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unordered_set>
#ifdef __linux__
#include <linux/netlink.h>
#endif

namespace bdpi {
bool canonical_ip(const std::string& ip) {
    std::array<uint8_t,16> bytes{};
    char buffer[INET6_ADDRSTRLEN];
    int family=ip.find(':')==std::string::npos?AF_INET:AF_INET6;
    return inet_pton(family,ip.c_str(),bytes.data())==1 &&
        inet_ntop(family,bytes.data(),buffer,sizeof buffer) && ip==buffer;
}
bool unicast_mac(const std::string& s) {
    if(s.size()!=17 || s=="00:00:00:00:00:00") return false;
    for(size_t i=0;i<s.size();++i) {
        if (i%3==2) {if(s[i]!=':') return false;}
        else if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f'))) return false;
    }
    return std::string_view("02468ace").find(s[1])!=std::string_view::npos;
}
Direction direction(const AntiFlow& f,const AntiCT& c) {
    if(f.proto!=c.proto) return Direction::Other;
    if(f.ip==c.ip && f.sport==c.sport && f.peer==c.peer && f.dport==c.dport)
        return Direction::Original;
    if(f.ip==c.peer && f.sport==c.dport && f.peer==c.ip && f.dport==c.sport)
        return Direction::Reply;
    return Direction::Other;
}
namespace {
using View=std::string_view;
template<typename T> T native(const char* p) {
    T n; std::memcpy(&n,p,sizeof n); return n;
}
uint64_t number(View v,size_t size) {
    if(v.size()!=size) throw std::runtime_error("Incomplete kernel attribute");
    uint64_t n=0;
    for(unsigned char c:v) n=(n<<8)|c;
    return n;
}
template<size_t N> struct Attributes {
    std::array<View,N> a{};
    explicit Attributes(View data) {
        while(!data.empty()) {
            if(data.size()<4) throw std::runtime_error("Short kernel attribute");
            unsigned n=native<uint16_t>(data.data());
            unsigned k=native<uint16_t>(data.data()+2)&0x3fff;
            size_t padded=(n+3u)&~3u;
            if(n<4 || padded>data.size()) throw std::runtime_error("Invalid kernel attribute size");
            if(k && k<N) {
                if(a[k].data()) throw std::runtime_error("Ambiguous kernel attribute");
                a[k]=data.substr(4,n-4);
            }
            data.remove_prefix(padded);
        }
    }
    View operator[](size_t index) const {return a[index];}
    bool zero(size_t index,size_t size) const {
        return !a[index].data() || number(a[index],size)==0;
    }
};
struct Tuple { View src,dst; int proto=0,sport=0,dport=0; };
Tuple tuple(View v,bool v6) {
    Attributes<4> t(v);
    if(!t.zero(3,2)) return {};
    Attributes<4> ports(t[2]);
    if(ports[1].size()!=1) return {};
    int proto=number(ports[1],1);
    if(proto!=6 && proto!=17) return {};
    Attributes<5> ip(t[1]);
    View src=ip[v6?3:1],dst=ip[v6?4:2];
    if(src.size()!=(v6?16:4) || dst.size()!=src.size()) throw std::runtime_error("Invalid address length");
    return {src,dst,proto,int(number(ports[2],2)),int(number(ports[3],2))};
}
constexpr uint32_t DENIED=(1u<<5)|(1u<<9)|(1u<<12)|(3u<<14);
#ifdef __linux__
void attr(std::string& result, uint16_t type,View bytes) {
    auto size=static_cast<uint16_t>(4+bytes.size());
    result.append(reinterpret_cast<const char*>(&size),2);
    result.append(reinterpret_cast<const char*>(&type),2);
    result.append(bytes.data(),bytes.size());
    result.resize((result.size()+3u)&~size_t(3u),0);
}
std::string encode(const AntiFlow& row,bool reverse) {
    int af=row.ip.find(':')==std::string::npos?AF_INET:AF_INET6;
    std::string pkt(4,0),ip,ports,tuple;
    pkt[0]=static_cast<char>(af);
    for(int i=0;i<2;++i) {
        const auto& addr=(bool(i)!=reverse)?row.peer:row.ip;
        char data[16];
        if(inet_pton(af,addr.c_str(),data)!=1) throw std::invalid_argument("Invalid connection address");
        attr(ip,(af==AF_INET?1:3)+i,View(data,af==AF_INET?4:16));
    }
    char proto=static_cast<char>(row.proto);
    attr(ports,1,View(&proto,1));
    uint16_t p=htons(reverse?row.dport:row.sport),q=htons(reverse?row.sport:row.dport);
    attr(ports,2,View(reinterpret_cast<const char*>(&p),2));
    attr(ports,3,View(reinterpret_cast<const char*>(&q),2));
    attr(tuple,0x8001,ip);attr(tuple,0x8002,ports);
    attr(pkt,0x8001,tuple);return pkt;
}
// Reject a partial or interrupted dump. No state derived from such a sample
// ever reaches the scorer. A dedicated socket keeps other consumers separate.
template<typename Accept>
bool get(const std::string& body,bool dump,double deadline,Accept&& accept) {
    static std::atomic<uint32_t> next{1};
    uint32_t seq=++next;
    Fd f(socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_NETFILTER));
    if(!f) return false;
    sockaddr_nl kernel{};kernel.nl_family=AF_NETLINK;
    if(bind(f.get(),reinterpret_cast<sockaddr*>(&kernel),sizeof kernel)<0) return false;
    nlmsghdr req{};
    req.nlmsg_type=0x101;req.nlmsg_flags=NLM_F_REQUEST|(dump?NLM_F_DUMP:0);
    req.nlmsg_seq=seq;req.nlmsg_len=sizeof req+body.size();
    iovec query[]={{&req,sizeof req},{const_cast<char*>(body.data()),body.size()}};
    msghdr msg{};msg.msg_name=&kernel;msg.msg_namelen=sizeof kernel;msg.msg_iov=query;msg.msg_iovlen=2;
    if(sendmsg(f.get(),&msg,0)!=req.nlmsg_len) return false;
    static thread_local char data[65536];
    size_t total=0,count=0;
    while(true) {
        double left=deadline-monotonic();
        if(left<=0) {errno=ETIMEDOUT;return false;}
        pollfd p{f.get(),POLLIN,0};
        int result=poll(&p,1,static_cast<int>(std::ceil(1000*left)));
        if(result<0 && errno==EINTR) continue;
        if(result<=0 || p.revents!=POLLIN) return false;
        sockaddr_nl sender{};
        iovec block{data,sizeof data};
        msg={};msg.msg_name=&sender;msg.msg_namelen=sizeof sender;msg.msg_iov=&block;msg.msg_iovlen=1;
        auto n=recvmsg(f.get(),&msg,0);
        if(n<0 && (errno==EINTR || errno==EAGAIN)) continue;
        if(n<=0 || msg.msg_namelen!=sizeof sender || sender.nl_pid ||
           sender.nl_family!=AF_NETLINK || (msg.msg_flags&MSG_TRUNC)) return false;
        total+=static_cast<size_t>(n);
        if(total>4*1024*1024) return false;
        View bytes(data,n);
        while(!bytes.empty()) {
            if(bytes.size()<sizeof(nlmsghdr)) return false;
            auto h=native<nlmsghdr>(bytes.data());
            size_t aligned=NLMSG_ALIGN(h.nlmsg_len);
            if(h.nlmsg_len<sizeof h || h.nlmsg_len>bytes.size() || aligned>bytes.size() ||
               h.nlmsg_seq!=seq || (h.nlmsg_flags&NLM_F_DUMP_INTR)) return false;
            View payload=bytes.substr(sizeof h,h.nlmsg_len-sizeof h);
            bytes.remove_prefix(aligned);
            if(h.nlmsg_type==NLMSG_DONE)
                return dump && bytes.empty() && (payload.empty() ||
                    (payload.size()==4 && native<int32_t>(payload.data())==0));
            if(h.nlmsg_type==NLMSG_ERROR) {
                errno=(payload.size()>=4 && native<int32_t>(payload.data())==-ENOENT)?ENOENT:EIO;
                return false;
            }
            if(h.nlmsg_type!=0x100 || ++count>8192 ||
               (dump ? !(h.nlmsg_flags&NLM_F_MULTI) : !bytes.empty())) return false;
            AntiCT row;
            if(decode_ct(payload,row)) {
                if(!accept(std::move(row))) return false;
            } else if(!dump) {
                errno=EACCES;
                return false;
            }
            if(!dump) return true;
        }
    }
}
#endif
} // namespace

bool decode_ct(std::string_view body,AntiCT& ct) {
    if(body.size()<4 || body[1]!=0) throw std::runtime_error("Bad netlink row");
    const int family=static_cast<unsigned char>(body[0]);
    if(family!=AF_INET && family!=AF_INET6) return false;
    Attributes<19> f(body.substr(4));
    if(!f.zero(18,2) || !f[12].data()) return false;
    const auto orig=tuple(f[1],family==AF_INET6);
    if(!orig.proto || !orig.sport || !orig.dport) return false;
    auto id=number(f[12],4);
    if(!id) return false;
    char src[INET6_ADDRSTRLEN],dst[INET6_ADDRSTRLEN];
    if(!inet_ntop(family,orig.src.data(),src,sizeof src) ||
       !inet_ntop(family,orig.dst.data(),dst,sizeof dst)) return false;
    ct={static_cast<uint32_t>(id),src,dst,orig.proto,orig.sport,orig.dport,0,0,true};
    const auto reply=tuple(f[2],family==AF_INET6);
    const auto status=number(f[3],4);
    if(!f.zero(8,4) || (status&DENIED) || !(status&8u) ||
       reply.proto!=orig.proto || reply.src!=orig.dst || reply.sport!=orig.dport ||
       !f[9].data() || !f[10].data()) return true;
    ct.upload=number(Attributes<4>(f[9])[2],8);
    ct.download=number(Attributes<4>(f[10])[2],8);
    ct.excluded=ct.upload>INT64_MAX || ct.download>INT64_MAX;
    return true;
}
bool ct_lookup(const AntiFlow& row,AntiCT& ct,double timeout) {
#ifdef __linux__
    if((row.proto!=6 && row.proto!=17) || row.sport<1 || row.sport>65535 ||
       row.dport<1 || row.dport>65535 || !(timeout>0) || timeout>1 ||
       !canonical_ip(row.ip) || !canonical_ip(row.peer)) return false;
    double end=monotonic()+timeout;
    try {
        for(int attempt=0;attempt<2;++attempt) {
            const Direction expected=attempt ? Direction::Reply : Direction::Original;
            bool matched=false,excluded=false;errno=0;
            bool ok=get(encode(row,attempt!=0),false,end,[&](AntiCT&& got) {
                excluded=got.excluded;
                if(!excluded && direction(row,got)==expected) {
                    ct=std::move(got); matched=true;
                }
                return true;
            });
            if(excluded) {errno=EACCES;return false;}
            if(ok && matched) return monotonic()<=end;
            if(!ok && errno!=ENOENT) break;
        }
    } catch(const std::exception&) {}
#else
    (void)row;(void)ct;(void)timeout;
#endif
    return false;
}
bool ct_snapshot(std::vector<AntiCT>& out) {
    out.clear();
#ifdef __linux__
    try {
        std::unordered_set<uint32_t> ids;
        bool ok=get(std::string(4,0),true,monotonic()+.15,[&](AntiCT&& c) {
            if(!ids.insert(c.id).second) return false;
            out.emplace_back(std::move(c));return true;
        });
        if(ok) return true;
    } catch(const std::exception&) {}
    out.clear();
#endif
    return false;
}
} // namespace bdpi
