/* Linux, single native verdict thread. C++ owns policy and lifecycle,
 * never a packet verdict. NFQUEUE exports CT metadata, total length, and
 * one byte of IP version header. No transport or application payload. */
#include "egress_budget.h"
#include "egress_queue.h"
#include <errno.h>
#include <string.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef uint32_t u32;
typedef uint64_t u64;
struct poll_pair { int fd; short events, revents; };
struct kernel_address { u16 family, pad; u32 pid, groups; };
struct stamp { long sec, ns; };
extern int clock_gettime(int,struct stamp *);
extern int poll(struct poll_pair *,unsigned long,int);
extern long recvfrom(int,void *,size_t,int,struct kernel_address *,u32 *);
extern long send(int,const void *,size_t,int);
extern int nfq_set_verdict(void *,u32,u32,u32,const u8 *);

enum { PASS = 1, DROP = 0, MSG_FLAGS = 0x40 | 0x20, UDP = 17, TCP = 6 };
enum { FLOWS = 2048, GROUPS = 32, COLLISIONS = 16 };
#define QUEUE_INDEX(index, name) index,
enum { BETTERDPI_QUEUE_COUNTERS(QUEUE_INDEX) TOTAL_STATS };
#undef QUEUE_INDEX
_Static_assert(RETIRED_VERDICTS==50, "legacy pulse ABI");

struct key {
    u8 family, proto, id[4], sport[2], dport[2], mac[6], source[16], peer[16];
};
_Static_assert(sizeof(struct key)==48, "packed key");
struct state {
    u64 native[512], cookie, used, first_pass;
    u8 label[12], proto;
};
struct connection {
    /* An idle grant needs a label but no member state until data arrives. */
    union { u64 native[16]; u8 staged[12]; };
    u64 seen, first, grant, last_rx, epoch, birth, cookie, last_hold;
    struct pending_upload pending;
    struct key key;
    unsigned int group, hit;
    unsigned char granted, checked, download_only;
};
struct attr { const u8 *data; unsigned size; };
static struct connection slots[FLOWS];
static struct state groups[GROUPS];
static u64 stats[TOTAL_STATS], serial, last_pulse;
/* One cumulative row per group generation. The audit ring survives loss of
 * a binding, but has no authority to extend or reconstruct a decision. */
enum { REPORTS = 32 };
struct receipt {
    u64 cookie, first, last, before, after, late, uncertain, denied, packets;
    u64 flows, rechecks, assisted, first_ct, last_ct, last_start, last_hold;
    u64 start, after60, late60, uncertain60, reasons[PASS_REASONS], first_proof, last_proof, pre_late;
    u8 label[12], pad[4];
};
_Static_assert(sizeof(struct receipt)==256, "receipt ABI");
static struct receipt report[REPORTS];
_Static_assert(sizeof report <= 8192, "report datagram");
static u32 report_head, hints;
struct hint { u64 until; u8 label[12]; };
static struct hint support[GROUPS];

unsigned int betterdpi_inline_patch(void) { return 5; }

static struct receipt *receipt(struct state *g) {
    if (!g->cookie) return NULL;
    for (unsigned i=0;i<REPORTS;i++)
        if (report[i].cookie==g->cookie) return &report[i];
    return NULL;
}

static u64 handoff(const u8 *label,u64 now) {
    for (unsigned i=0;i<hints;i++)
        if (support[i].until>now && !memcmp(support[i].label,label,12))
            return support[i].until;
    return 0;
}
static int lan;
static u32 uplinks[16], uplink_count;
static u16 queue_no;

static u32 be16(const u8 *v) { return ((u32)v[0]<<8)|v[1]; }
static u32 be32(const u8 *v) { return (be16(v)<<16)|be16(v+2); }
static u64 be64(const u8 *v) { return ((u64)be32(v)<<32)|be32(v+4); }
static u32 le16(const u8 *v) { return ((u32)v[1]<<8)|v[0]; }
static u32 le32(const u8 *v) { return (le16(v+2)<<16)|le16(v); }
/* A hook change can retire an already queued skb. Linux then returns an
 * asynchronous NLMSG_ERROR for our verdict. Accept only the full echoed
 * NFQNL_MSG_VERDICT for this queue and an ordinary ACCEPT or DROP. */
int betterdpi_retired_verdict(const u8 *data,size_t len,u16 number) {
    if (len!=52 || le32(data)!=len || le16(data+4)!=2 || le32(data+16)!=(u32)-ENOENT ||
        le32(data+20)!=32 || le16(data+24)!=0x301 || !(le16(data+26)&1) ||
        le32(data+8)!=le32(data+28) || data[37]!=0 || be16(data+38)!=number ||
        le16(data+40)!=12 || le16(data+42)!=2 || be32(data+44)>PASS) return -1;
    return (int)be32(data+44);
}

static u64 ms(int clock) {
    struct stamp ts;
    return clock_gettime(clock,&ts) ? 0 : (u64)ts.sec*1000+(u64)ts.ns/1000000;
}
static int parse(const u8 *p, unsigned len, struct attr *fields, unsigned count) {
    while (len) {
        if (len<4) return 0;
        unsigned n=le16(p), k=le16(p+2)&0x3fff;
        if (n<4 || n>len) return 0;
        if (k && k<count) {
            if (fields[k].data) return 0;
            fields[k].data=p+4;fields[k].size=n-4;
        }
        /* NFQA_PAYLOAD can be the final, unpadded attribute. */
        if (n==len) return 1;
        n=(n+3u)&~3u;
        if (n>len) return 0;
        len-=n;p+=n;
    }
    return 1;
}
static int zero(struct attr a,unsigned size) {
    if (!a.data) return 1;
    if (a.size!=size) return 0;
    for (unsigned i=0;i<size;i++) if (a.data[i]) return 0;
    return 1;
}
static int tuple(struct attr item,struct key *k,int reply) {
    struct attr t[4]={0}, ip[5]={0}, port[4]={0};
    if (!parse(item.data,item.size,t,4) || !zero(t[3],2) ||
        !parse(t[1].data,t[1].size,ip,5) || !parse(t[2].data,t[2].size,port,4) ||
        port[1].size!=1 || port[2].size!=2 || port[3].size!=2) return 0;
    unsigned a=k->family==4?1:3,n=a==1?4:16;
    if (ip[a].size!=n || ip[a+1].size!=n) return 0;
    if (reply)
        return k->proto==port[1].data[0] && !memcmp(k->peer,ip[a].data,n)
                   && !memcmp(k->dport,port[2].data,2);
    k->proto=port[1].data[0];
    memcpy(k->source,ip[a].data,n);memcpy(k->peer,ip[a+1].data,n);
    memcpy(k->sport,port[2].data,2);memcpy(k->dport,port[3].data,2);
    return k->proto==UDP || k->proto==TCP;
}
static int permitted_port(u32 id) {
    for (unsigned i=0;i<uplink_count;i++) if (id==uplinks[i]) return 1;
    return 0;
}
static int identity(const struct attr *a, struct key *k, u64 *rx) {
    struct attr ct[19]={0}, counters[3]={0};
    if (!zero(a[3],4) || a[5].size!=4 || a[6].size!=4 ||
        be32(a[5].data)!=(u32)lan || !permitted_port(be32(a[6].data)) ||
        a[9].size<10 || be16(a[9].data)!=6 || a[12].size!=4 ||
        (be32(a[12].data)!=0 && be32(a[12].data)!=2)) return 0;
    memcpy(k->mac,a[9].data+4,6);
    if (!parse(a[11].data,a[11].size,ct,19) || !zero(ct[8],4) ||
        !zero(ct[18],2) || ct[12].size!=4 || !be32(ct[12].data) ||
        ct[3].size!=4 || (be32(ct[3].data)&((1u<<5)|(1u<<9)|(1u<<12)|(3u<<14))) ||
        !tuple(ct[1],k,0) || !tuple(ct[2],k,1) ||
        !parse(ct[10].data,ct[10].size,counters,3) || counters[2].size!=8) return 0;
    memcpy(k->id,ct[12].data,4);
    *rx=be64(counters[2].data);
    return 1;
}
static struct connection *slot(const struct key *k,u64 now,int create) {
    struct connection *empty=NULL;
    u32 h=(be32(k->id)*2654435761u)>>21;
    for (unsigned n=0;n<COLLISIONS;n++) {
        struct connection *s=slots+((h+n)&(FLOWS-1));
        if (!memcmp(&s->key,k,sizeof(*k))) return s;
        if (!empty && (!s->seen || (now>s->seen+15000 && now>=s->grant))) empty=s;
    }
    if (!create) return NULL;
    if (!empty) { stats[TABLE_BUSY]++;stats[SLOT_BUSY]++;return NULL; }
    memset(empty,0,sizeof(*empty));empty->key=*k;empty->seen=now;return empty;
}
static void cancel(struct connection *s) {
    struct state *g=groups+s->group;
    if (s->granted && s->cookie==g->cookie) {
        betterdpi_revoke_group((struct cohort *)g->native);
        for (unsigned i=0;i<hints;i++)
            if (!memcmp(support[i].label,g->label,12)) support[i].until=0;
        g->cookie=0;stats[REVOKED]++;
    }
    memset(s,0,sizeof(*s));
}
static void flush(void) {
    hints=0;memset(groups,0,sizeof(groups));memset(slots,0,sizeof(slots));stats[RESET]++;
}
static void lag(unsigned first,u64 dt,u64 a,u64 b,u64 c,u64 d) {
    stats[first+(dt<=a?0:dt<=b?1:dt<=c?2:dt<=d?3:4)]++;
}
static void bind_flow(struct connection *s,const u8 *label,u64 birth,u64 until,u64 now) {
    const struct key k=s->key;
    if (s->download_only) return;
    if (!s->granted && s->grant && (s->birth!=birth || memcmp(s->staged,label,12))) {
        cancel(s);return;
    }
    if (s->granted && (s->birth!=birth || (s->cookie==groups[s->group].cookie &&
        memcmp(groups[s->group].label,label,12)))) {
        cancel(s);return;
    }
    if (!s->granted && !s->grant && s->first && now>=s->first)
        lag(LABEL_5,now-s->first,5,10,30,100);
    int index=-1,available=-1;
    for (unsigned i=0;i<GROUPS;i++) {
        if (groups[i].cookie && !memcmp(groups[i].label,label,12)) { index=(int)i;break; }
        if (available<0 && (!groups[i].cookie || now>groups[i].used+120000)) available=(int)i;
    }
    if (index<0) {
        /* The smallest member gate already requires 4 KiB. Keep all prior
         * counts in the connection and promote them exactly once. */
        if (!s->granted && (s->pending.recent<4096 || !s->pending.large)) {
            if (!s->grant) stats[STAGED]++;
            s->birth=birth;s->grant=until;
            memcpy(s->staged,label,12);
            return;
        }
        /* Reuse only cold groups with no hit or qualifying witness. */
        if (available<0) for (unsigned i=0;i<GROUPS;i++) {
            if (now>groups[i].used+30000 && group_forwarded((struct cohort*)groups[i].native)<131072
                && !receipt(&groups[i]) && !handoff(groups[i].label,now)) {
                available=(int)i;stats[RECYCLED]++;break;
            }
        }
        if (available<0) {
            stats[TABLE_BUSY]++;stats[GROUP_BUSY]++;
            if (!s->granted) s->grant=0; /* retry on the next policy update */
            return;
        }
        index=available;
        memset(&groups[index],0,sizeof(struct state));
        groups[index].cookie=++serial;
        groups[index].used=now;
        groups[index].proto=k.proto;
        memcpy(groups[index].label,label,12);
    }
    struct state *g=&groups[index];
    if (g->proto!=k.proto) { cancel(s);return; }
    if (!s->granted || s->cookie!=g->cookie || now>=s->grant) {
        u64 network=k.family==4?be32(k.peer)>>8:be64(k.peer)>>16;
        s->epoch=++serial;
        if (!s->granted && s->grant) stats[ACTIVATED]++;
        u32 ports=be16(k.sport)<<16|be16(k.dport);
        if (!bind_member((struct cohort *)g->native,(struct member *)s->native,
                         g->cookie,s->epoch,network,ports,now)) return;
        if (k.proto==UDP) refresh_handoff((struct cohort*)g->native,now,handoff(g->label,now));
        if (s->first && s->last_rx>65535) { cancel(s);return; }
        if (s->last_rx)
            decide((struct cohort *)g->native,(struct member *)s->native,
                   g->cookie,s->epoch,now,(u32)s->last_rx,2,REQUIRED);
        if (!s->granted && s->first && s->pending.total) {
            u64 passed=s->pending.total;
            struct receipt *r=receipt(g);
            if (!g->first_pass || s->first < g->first_pass) g->first_pass=s->first;
            if (r && g->first_pass<r->start) r->start=g->first_pass;
            if (r && s->pending.last<r->first) {
                /* Attribution arrived after the first drop, but every
                 * packet in this prefix was already through by then. */
                r->pre_late+=passed;
                r->last=now;
            } else if (r) {
                if (s->first>r->first) {
                    r->late+=passed;stats[AFTER_PENDING]+=passed;
                } else {
                    r->uncertain+=passed;stats[AFTER_UNCERTAIN]+=passed;
                }
                /* A prefix crossing either boundary cannot be split
                 * precisely. Retain it separately as a possible upper bound. */
                if (s->first>r->first && s->pending.last<r->first+60000)
                    r->late60+=passed;
                else if (s->first<r->first+60000)
                    r->uncertain60+=passed;
                r->last=now;
            }
            g->used=now;
            u64 recent=accepted_prefix((struct cohort *)g->native,(struct member *)s->native,
                                       now,&s->pending);
            stats[PREFIX_CREDIT]+=recent;
            stats[AGED_BYTES]+=passed-recent;
            if (now>s->first+1500) stats[DELAYED_CREDIT]+=recent;
        }
        s->checked=s->first && s->last_rx<=65535;
        s->group=(unsigned)index;s->cookie=g->cookie;
        s->birth=birth;s->granted=1;s->hit=0;s->last_hold=0;
        stats[FRESH_BOUND]++;
    }
    s->grant=until;
}
static int inspect(const u8 *p,unsigned n,const struct attr *a,u64 now,
                   struct connection **event,u32 *bytes) {
    struct key key={0};
    key.family=p[16]==2?4:p[16]==10?6:0;
    if (!key.family || a[13].size!=4 || a[10].size!=1 || a[10].data[0]>>4!=key.family ||
        n<20 || now>last_pulse+1400 || !last_pulse) { stats[WRONG_PATH]++;return PASS; }
    u32 size=be32(a[13].data);u64 rx=0;
    if (size<28 || size>65535 || !identity(a,&key,&rx)) { stats[BAD_CT]++;return PASS; }
    *bytes=size; stats[BYTES]+=size;
    struct connection *s=slot(&key,now,1);
    if (!s) return PASS;
    if (!s->first) {
        s->first=now;stats[SEEN]++;
        if (a[4].size==16) {
            u64 stamp=be64(a[4].data)*1000+be64(a[4].data+8)/1000,wall=ms(0);
            if (wall>=stamp && wall-stamp<=10000) lag(ID_1,wall-stamp,1,5,10,30);
            else stats[CLOCK_ERR]++;
        }
    }
    s->seen=now;
    if (rx<s->last_rx) { cancel(s);stats[SKIPPED]++;return PASS; }
    if (s->download_only) return PASS;
    /* A grant can precede the first packet for a flow that already received
     * a download. It has supplied neither positive nor negative evidence.
     * Withdrawing a non-witness must not revoke its siblings. Explicit veto,
     * changed identity and reversals after admission still invalidate proof. */
    if (!s->checked && rx>65535) {
        s->granted=0;s->grant=0;s->download_only=1;s->last_rx=rx;
        stats[NON_WITNESS]++;return PASS;
    }
    if (rx>262144) { cancel(s);stats[SKIPPED]++;return PASS; }
    if (!s->granted) {
        s->last_rx=rx;
        observe_prefix(&s->pending,now,size);
        if (now<s->grant) {
            stats[STAGED_BYTES]+=size;
            if (s->pending.recent>=4096 && s->pending.large) {
                u8 label[12];memcpy(label,s->staged,12);
                /* Activation does not refresh permissions. */
                bind_flow(s,label,s->birth,s->grant,now);
            }
        } else stats[PRE_PASS]+=size;
        return PASS;
    }
    struct state *g=groups+s->group;
    if (s->cookie!=g->cookie || now>=s->grant || !g->cookie) {
        stats[NOT_READY]++;stats[UNBOUND_BYTES]+=size;return PASS;
    }
    u64 increase=rx-s->last_rx;
    s->checked=1;
    if (increase>65535) { cancel(s);return PASS; }
    if (increase) {
        int released=direction_released((struct member*)s->native);
        decide((struct cohort *)g->native,(struct member *)s->native,
               g->cookie,s->epoch,now,(u32)increase,2,REQUIRED);
        if (!released && direction_released((struct member*)s->native)) stats[REVERSED]++;
        stats[REVERSE]+=increase;
    }
    s->last_rx=rx;
    /* Negative direction evidence is always considered before an upload. */
    g->used=now;stats[ADMITTED]++;
    if (decide((struct cohort *)g->native,(struct member *)s->native,
               g->cookie,s->epoch,now,size,1,REQUIRED)) {
        *event=s;return DROP;
    }
    struct receipt *r=receipt(g);
    if (!g->first_pass) g->first_pass=now;
    if (r) {
        unsigned why=last_pass_reason((struct member*)s->native);
        r->last=now;r->after+=size;stats[AFTER_PASS]+=size;
        if (now<r->first+60000) r->after60+=size;
        if (why<PASS_REASONS) r->reasons[why]+=size;
        r->last_proof=proof_generation((struct cohort*)g->native);
    }
    return PASS;
}

/* Counter array is copied by the owner through a private datagram pair.
 * No address, flow key, payload or policy is sent to the status endpoint. */
static int control(int fd,u64 now) {
    u8 msg[1+GROUPS*20];
    long n=recvfrom(fd,msg,sizeof msg,MSG_FLAGS,NULL,NULL);
    if (n==1 && (msg[0]==PULSE || msg[0]==LEGACY_PULSE)) {
        last_pulse=now;
        send(fd,stats,msg[0]==PULSE ? sizeof stats : RETIRED_VERDICTS*sizeof(u64),0x40|0x4000);
    } else if (n==1 && msg[0]==REPORT) {
        if (send(fd,report,sizeof report,0x40|0x4000)!=(long)sizeof report)
            stats[MISSED_REPORTS]++;
    } else if (n>=1 && n<=(long)sizeof msg && msg[0]==SUPPORT && !((n-1)%20)) {
        hints=0;
        for (long i=1;i<n;i+=20) {
            u64 until=be64(msg+i+12);
            if (until<=now || until>now+5000) continue;
            memcpy(support[hints].label,msg+i,12);
            support[hints++].until=until;
        }
        for (unsigned i=0;i<GROUPS;i++) if (groups[i].cookie && groups[i].proto==UDP)
            refresh_handoff((struct cohort*)groups[i].native,now,handoff(groups[i].label,now));
    } else if (n==1 && msg[0]==FLUSH) flush();
    else if (n==1 && msg[0]==STOP) return 0;
    else if (n==69 && msg[0]==BIND_FLOW) {
        struct key k;
        memcpy(&k,msg+1,sizeof k);
        struct connection *s=slot(&k,now,1);
        if (s) bind_flow(s,msg+49,be64(msg+61),now+4000,now);
    }
    else if (n==49 && (msg[0]==VETO || msg[0]==CLOSE_FLOW)) {
        struct key k;memcpy(&k,msg+1,sizeof k);
        struct connection *s=slot(&k,now,0);
        if (s) {
            if (msg[0]==VETO) cancel(s);
            else memset(s,0,sizeof(*s));
        }
    } else return 0;
    return 1;
}

int run_queue(int fd,void *qh,int policy,u16 number,int input,u32 *outputs,unsigned count) {
    if (!qh || !count || count>16 || input<=0 ||
        member_size()>128 || cohort_size()>4096) return -1;
    lan=input;queue_no=number;uplink_count=count;
    memcpy(uplinks,outputs,count*sizeof(u32));memset(stats,0,sizeof stats);
    flush();last_pulse=0;report_head=0;memset(report,0,sizeof report);
    while (1) {
        struct poll_pair pair[2]={{policy,1,0},{fd,1,0}};
        int ret=poll(pair,2,200);
        if (ret<0 && errno==EINTR) continue;
        if (ret<0 || (pair[0].revents&~1) || (pair[1].revents&~1)) return -2;
        u64 now=ms(1);
        if (!now || (last_pulse && now>last_pulse+2000)) return -3;
        if ((pair[0].revents&1) && !control(policy,now)) return 0;
        if (!(pair[1].revents&1)) continue;
        u8 data[8192];struct kernel_address sender={0};u32 len=sizeof sender;
        long n=recvfrom(fd,data,sizeof data,MSG_FLAGS,&sender,&len);
        if (n<0 && (errno==EINTR || errno==EAGAIN)) continue;
        if (n<20 || n>(long)sizeof data || len!=sizeof sender || sender.family!=16 || sender.pid ||
            le32(data)!=(u32)n) return -4;
        if (le16(data+4)==2) {
            int outcome=betterdpi_retired_verdict(data,(size_t)n,queue_no);
            if (outcome<0) return -4;
            stats[RETIRED_VERDICTS]++;
            if (outcome==DROP) stats[RETIRED_DROPS]++;
            continue;
        }
        if (le16(data+4)!=0x300 || be16(data+18)!=queue_no) return -4;
        struct attr a[14]={0};
        if (!parse(data+20,(unsigned)n-20,a,14) || a[1].size!=7) return -5;
        u32 pkt=be32(a[1].data), bytes=0;
        struct connection *event=NULL;
        stats[PKTS]++;
        int verdict=inspect(data,(unsigned)n,a,now,&event,&bytes);
        if (nfq_set_verdict(qh,pkt,verdict,0,NULL)<0) return -6;
        if (verdict==DROP && event) {
            struct state *g=groups+event->group;
            struct member *m=(struct member*)event->native;
            struct receipt *r=receipt(g);
            if (!r) {
                r=&report[report_head++%REPORTS];
                memset(r,0,sizeof *r);
                r->cookie=g->cookie;r->first=now;r->first_ct=be32(event->key.id);
                r->before=group_forwarded((struct cohort*)g->native);
                r->start=g->first_pass;
                r->first_proof=proof_generation((struct cohort*)g->native);
                memcpy(r->label,g->label,12);stats[HIT_GROUPS]++;
            }
            r->last_proof=proof_generation((struct cohort*)g->native);
            r->last=now;r->denied+=bytes;r->packets++;
            if (hold_end(m)!=event->last_hold) {
                event->last_hold=hold_end(m);
                r->last_ct=be32(event->key.id);r->last_start=event->first;r->last_hold=now;
                if (last_hit_type(m)&RECHECK_HIT) { stats[RECHECKS]++;r->rechecks++; }
                if (last_hit_type(m)&HANDOFF_HIT) { stats[ASSISTED]++;r->assisted++; }
            }
            stats[REJECTED]++;stats[REJECT_BYTES]+=bytes;
            if (!event->hit) {
                event->hit=1;stats[REJECT_FLOWS]++;r->flows++;
                u64 passed=group_forwarded((struct cohort*)g->native);
                if (!stats[FIRST_REJECT_MS]) {
                    stats[FIRST_REJECT_MS]=now;stats[FIRST_REJECT_UP]=passed;
                }
                if (passed>stats[MAX_GROUP_UP]) stats[MAX_GROUP_UP]=passed;
            }
        }
    }
}
