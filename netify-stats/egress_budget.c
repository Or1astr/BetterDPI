/*
 * Portable packet-decision core. No sockets, kernel calls, clock or I/O.
 * Caller serializes a cohort, owns its memory, and authenticates every
 * binding and packet. No binding means PASS. See replay_egress.py.
 */
#include "egress_budget.h"
#include <string.h>

#define KIB 1024ULL
#define MIB (1024ULL * KIB)
#define NETS 64
#define CONFIRM_MS 60000ULL
#define PROOF_MS 30000ULL
#define MARGIN (8 * KIB)
#define GROUP_FLOOR MIB
#define RESUME_FLOOR (64 * KIB)
#define VERIFIED_ROUNDS 3u
#define RECEIVERS 4u
#define HOLD_MS 12000ULL
#define RECHECK_MARGIN (16 * KIB)
#define RECHECK_GAP_MS 1500ULL

struct receiver {
    uint64_t net, representative, sent, received, since;
    uint32_t ports;
};
struct cohort {
    uint64_t cookie, last, next_expiry, expires, generation;
    uint64_t sent, received, reserved, first, middle, last_tick, evidence_floor;
    uint64_t seen[64], receipt_start, handoff_until, handoff_since, armed_since;
    uint64_t pending[RECEIVERS], recent[VERIFIED_ROUNDS][RECEIVERS];
    unsigned int nreceipts, ticks, armed, socket_port, rounds, expired, same_port;
    uint32_t handoff_epoch;
    struct receiver votes[NETS];
};
struct member {
    uint64_t cookie, key, net, generation, sent, received, stopped_until, offered, sample_start;
    uint32_t ports, last_data, handoff_epoch;
    unsigned char packets, local_source; /* Packet count saturates at four. */
    unsigned char lent:1, hit:3, reversed:1, prefix_vote:1, voted:1, probation:1;
    unsigned char pass_reason;
};

size_t cohort_size(void) { return sizeof(struct cohort); }
size_t member_size(void) { return sizeof(struct member); }

static void reset_proof(struct cohort *g, uint64_t now)
{
    g->next_expiry = now + PROOF_MS;
    g->expires = g->armed = g->nreceipts = g->ticks = 0;
    g->socket_port = g->rounds = g->expired = 0;
    g->sent = g->received = 0;
    /* The initial binding can authenticate an older prefix. A subsequent
     * invalidation bars it even when the reverse check ran before binding. */
    if (g->generation) g->evidence_floor = now;
    g->receipt_start = g->armed_since = 0;
    g->first = g->middle = g->last_tick = 0;
    g->generation++;
    memset(g->recent, 0, sizeof g->recent);
    memset(g->seen, 0, sizeof g->seen);
    memset(g->votes, 0, sizeof g->votes);
}

void betterdpi_revoke_group(struct cohort *g)
{
    if (g) {
        reset_proof(g, g->last);
        g->reserved = g->handoff_until = 0;
    }
}

uint64_t group_forwarded(const struct cohort *g) { return g->reserved; }
void refresh_handoff(struct cohort *g, uint64_t now, uint64_t until)
{
    /* A new grant after a withdrawal or a gap must not resurrect an old
     * hold, even if there were no packets during the gap. */
    if (until > now && g->handoff_until <= now) {
        if (!++g->handoff_epoch) g->handoff_epoch++;
        g->handoff_since = now;
    }
    g->handoff_until = until;
}
void handoff_deadline(struct cohort *g, uint64_t until) { refresh_handoff(g, g->last, until); }
unsigned int last_hit_type(const struct member *m) { return m->hit; }
uint64_t hold_end(const struct member *m) { return m->stopped_until; }
int direction_released(const struct member *m) { return m->reversed != 0; }
unsigned int last_pass_reason(const struct member *m) { return m->pass_reason; }
uint64_t proof_generation(const struct cohort *g) { return g->generation; }

int bind_member(struct cohort *g, struct member *m, uint64_t cookie, uint64_t key,
                uint64_t network, uint32_t ports, uint64_t now)
{
    if (!g || !m || !cookie || !key || !network || !(ports >> 16) ||
        !(ports & 65535u) || (g->cookie && g->cookie != cookie) || now < g->last)
        return 0;
    if (!g->cookie) {
        g->cookie = cookie;
        reset_proof(g, now);
    }
    memset(m, 0, sizeof *m);
    m->cookie = cookie;
    m->key = key;
    m->net = network;
    m->ports = ports;
    m->sample_start = now;
    m->generation = g->generation;
    return 1;
}

/* Age each receiver independently. A single tumbling window would throw
 * away all but the last witness of a burst straddling its boundary. */
static void prune(struct cohort *g, uint64_t now)
{
    unsigned int write_index = 0;
    g->next_expiry = now + PROOF_MS;
    for (unsigned int i=0; i<NETS && g->votes[i].net; i++) {
        struct receiver r = g->votes[i];
        if (now - r.since >= PROOF_MS) {
            g->sent -= r.sent;
            g->received -= r.received;
            continue;
        }
        if (r.since + PROOF_MS < g->next_expiry) g->next_expiry = r.since + PROOF_MS;
        g->votes[write_index++] = r;
    }
    if (write_index < NETS)
        memset(g->votes+write_index, 0, (NETS-write_index)*sizeof(g->votes[0]));
}

/* One representative per independent receiver network. Losing positive or
 * negative evidence to a full table invalidates the proof, not one direction. */
static struct receiver *vote(struct cohort *g, struct member *m, uint64_t now)
{
    unsigned int i;
    for (i = 0; i < NETS; i++) {
        struct receiver *r = &g->votes[i];
        if (r->net == m->net) return r;
        if (!r->net) {
            r->net = m->net;
            r->since = now;
            return r;
        }
    }
    reset_proof(g, now);
    return NULL;
}

static int enough(struct cohort *g, uint64_t now)
{
    uint32_t pairs[3] = {0};
    unsigned int i, n, distinct = 0, qualified = 0, socket_port = 0;
    uint64_t total = 0;
    if (g->sent < GROUP_FLOOR || g->sent / 8 < g->received ||
        g->ticks < 3 || now - g->first < 20 || now - g->first >= PROOF_MS)
        return 0;
    for (i = 0; i < NETS && g->votes[i].net; i++) {
        struct receiver *r = &g->votes[i];
        if (r->representative < 128*KIB || r->sent / 8 < r->received) continue;
        if (!qualified) socket_port = r->ports >> 16;
        else if (socket_port != (r->ports >> 16)) socket_port = 0;
        qualified++;
        total += r->representative > 384*KIB ? 384*KIB : r->representative;
        for (n = 0; n < distinct; n++) if (pairs[n] == r->ports) break;
        if (n == distinct && distinct < 3) pairs[distinct++] = r->ports;
    }
    g->socket_port = socket_port;
    return qualified >= 4 && distinct == 3 && total >= GROUP_FLOOR;
}

/* A collision only withholds credit. It never creates another witness. */
static int new_network(struct cohort *g, uint64_t net, int remember)
{
    unsigned int hash = (unsigned int)((net * UINT64_C(11400714819323198485)) >> 52);
    uint64_t *word = &g->seen[hash >> 6];
    uint64_t bit = UINT64_C(1) << (hash & 63u);
    if (*word & bit) return 0;
    if (remember) *word |= bit;
    return 1;
}

/* A new window needs four NEW networks with measured, previously permitted
 * data. No repeat packet, blocked byte, or repeated peer extends an expiry. */
static void fresh_member(struct cohort *g, struct member *m, uint64_t now,
                         uint64_t margin, unsigned int ratio)
{
    if (m->lent || m->hit || m->reversed || m->sample_start < g->armed_since ||
        now < m->sample_start || now - m->sample_start >= PROOF_MS ||
        m->sent < margin || m->packets < 4 ||
        m->sent / ratio < m->received) return;
    m->lent = 1;
    if (!new_network(g, m->net, 1)) {
        m->probation = 0;
        return;
    }
    if (!g->nreceipts || now - g->receipt_start >= PROOF_MS) {
        g->nreceipts = 0;
        g->receipt_start = now;
        g->same_port = 1;
    }
    m->voted = 1;
    if ((m->ports >> 16) != g->socket_port) g->same_port = 0;
    g->pending[g->nreceipts++] = m->key;
    if (g->nreceipts == RECEIVERS) {
        memmove(g->recent+1, g->recent, sizeof g->recent - sizeof g->recent[0]);
        memcpy(g->recent[0], g->pending, sizeof g->pending);
        if (!g->same_port) g->rounds = 0;
        else if (g->rounds < VERIFIED_ROUNDS) g->rounds++;
        if (g->expires < now + CONFIRM_MS) g->expires = now + CONFIRM_MS;
        g->expired = 0;
        g->nreceipts = 0;
    }
}

/* Never return a withdrawn network to the pool. A late reversal can
 * disqualify a pending vote, the last extension or an older socket round. */
static void withdraw_vote(struct cohort *g, struct member *m)
{
    if (!m->voted) return;
    m->voted = 0;
    for (unsigned i=0; i<g->nreceipts; i++) if (g->pending[i] == m->key) {
        g->pending[i] = g->pending[--g->nreceipts];
        return;
    }
    for (unsigned i=0; i<VERIFIED_ROUNDS; i++) {
        for (unsigned j=0; j<RECEIVERS; j++) if (g->recent[i][j] == m->key) {
            if (g->rounds > i) g->rounds = i;
            if (!i) {
                g->expires = g->armed_since + CONFIRM_MS;
                g->nreceipts = 0;
            }
            return;
        }
    }
}

static void growth(struct cohort *g, uint64_t when)
{
    if (g->ticks && (when <= g->last_tick || when - g->last_tick < 10)) return;
    g->first = g->middle;
    g->middle = g->last_tick;
    g->last_tick = when;
    if (g->ticks < 3) g->ticks++;
}

void observe_prefix(struct pending_upload *p, uint64_t now, uint32_t bytes)
{
    if (!now || !bytes || bytes > 65535 || now < p->last) return;
    if (!p->start || now-p->last > 1500 || now-p->start >= PROOF_MS) {
        p->start = now;
        p->recent = p->large = 0;
        memset(p->ticks, 0, sizeof p->ticks);
    }
    p->last = now;
    p->total += bytes;
    p->recent += bytes;
    if (bytes >= 256) {
        p->large++;
        if (!p->ticks[2] || now-p->ticks[2] >= 10) {
            p->ticks[0] = p->ticks[1];
            p->ticks[1] = p->ticks[2];
            p->ticks[2] = now;
        }
    }
}

uint64_t accepted_prefix(struct cohort *g, struct member *m, uint64_t now,
                         struct pending_upload *pending)
{
    struct pending_upload p = *pending;
    memset(pending, 0, sizeof *pending);
    if (!g || !m || !p.total || !m->key || m->sent ||
        g->cookie != m->cookie || g->generation != m->generation ||
        now < g->last || now < m->sample_start || now < p.last) return 0;
    /* All bytes spent at this hook count, even when they are too old to
     * prove distribution. A delayed assignment never extends the window. */
    g->reserved += p.total;
    if (!p.recent || p.recent > 8*MIB || p.recent > p.total || p.large > p.recent/256 ||
        !p.start || p.start > p.last || now-p.start >= PROOF_MS || now-p.last > 1500) return 0;
    /* A prefix straddling expiry is accounting only. The bound member can
     * still qualify on new growth, with its reverse evidence intact. */
    if (p.start <= g->evidence_floor || (g->armed && now >= g->expires) ||
        (!g->armed && g->handoff_epoch > 1 &&
            now < g->handoff_until && p.start < g->handoff_since)) return 0;
    if (!g->armed && now >= g->next_expiry) prune(g, now);
    g->last = now;
    m->sample_start = p.start;
    m->last_data = (uint32_t)p.last;
    m->sent = m->offered = p.recent;
    m->packets = p.large >= 4 ? 4 : p.large;
    if (g->armed) {
        /* The proof must predate the entire prefix. Do not use old
         * traffic revealed by a late label to extend a newer cohort. */
        m->prefix_vote = p.start >= g->armed_since;
        m->local_source = 1;
        if (!m->prefix_vote) m->lent = 1;
        return p.recent;
    }
    if (now < g->handoff_until) {
        m->handoff_epoch = g->handoff_epoch;
        return p.recent;
    }
    struct receiver *r = vote(g,m,now);
    if (!r) return 0;
    if (p.start < r->since) r->since = p.start;
    if (r->since + PROOF_MS < g->next_expiry) g->next_expiry = r->since + PROOF_MS;
    r->sent += p.recent;
    g->sent += p.recent;
    if (p.recent > r->representative && p.large >= 4 && p.recent/8 >= m->received) {
        r->representative = p.recent;
        r->ports = m->ports;
    }
    for (unsigned int i=0; i<3; i++)
        if (p.ticks[i] >= p.start && p.ticks[i] <= p.last) growth(g,p.ticks[i]);
    return p.recent;
}

/* A hold never renews itself. After it ends the same member must pass a
 * new burst in the current, independently confirmed group. Preserve reverse
 * evidence through pauses. Rechecks cannot extend the group's lifetime. */
static void restart_member(struct member *m, uint64_t now)
{
    m->sample_start = now;
    m->sent = m->offered = m->packets = m->last_data = 0;
    m->stopped_until = 0;
    m->prefix_vote = 0;
    m->lent = 1;
}

/* direction 1 is LAN to WAN. Direction 2 updates reverse evidence only.
 * The return value is the decision for this packet, never a permanent ACL. */
int decide(struct cohort *g, struct member *m, uint64_t cookie, uint64_t key,
           uint64_t now, uint32_t bytes, unsigned int direction, unsigned int permissions)
{
    if (!g || !m || !bytes || bytes > 65535 || !key || !cookie ||
        cookie != g->cookie || cookie != m->cookie || key != m->key ||
        permissions != REQUIRED || (direction != 1 && direction != 2)) {
        betterdpi_revoke_group(g);
        return 0;
    }
    if (now < g->last || now < m->sample_start) {
        betterdpi_revoke_group(g);
        return 0;
    }
    /* Only a repeatedly corroborated socket can resume. Other ports and
     * applications never inherit the longer probation. */
    int established = g->socket_port && g->rounds >= VERIFIED_ROUNDS;
    if (g->armed && now >= g->expires && (!established || now-g->expires >= CONFIRM_MS)) {
        reset_proof(g, now);
        g->expired = 1;
    } else if (g->armed && now >= g->expires && !g->expired) {
        /* Probation must start with an empty ballot. */
        g->nreceipts = 0;
        g->expired = 1;
    }
    if (!g->armed && now >= g->next_expiry) prune(g, now);
    g->last = now;
    if (m->generation != g->generation || (!g->armed && now >= g->handoff_until &&
            now-m->sample_start >= PROOF_MS)) {
        m->generation = g->generation;
        m->sample_start = now;
        m->sent = m->received = m->packets = m->lent = m->stopped_until = 0;
        /* Only a new CT binding can donate again after a hit or a release. */
        m->prefix_vote = m->probation = m->voted = m->offered = m->last_data = 0;
    }
    int same = g->armed && established && g->socket_port == (m->ports >> 16);
    int resume = g->armed && now >= g->expires;
    int external = (!g->armed || resume) && now < g->handoff_until;
    if (!resume || external || m->sample_start < g->expires) m->probation = 0;
    else if (same && !m->probation && !m->hit && !m->lent && new_network(g, m->net, 0))
        m->probation = 1;
    int local = g->armed && (!resume || (same && m->probation));
    int authorized = local || external;
    /* A new source must earn its own hold. Fresh, unassisted growth in
     * the gap can count, but bytes under the earlier permission cannot. */
    int changed = (m->local_source && !local) ||
                  (m->handoff_epoch && (!external || m->handoff_epoch != g->handoff_epoch));
    if ((m->stopped_until && (now >= m->stopped_until || !authorized)) ||
        (changed && (m->sent || m->stopped_until))) {
        if (m->stopped_until && now >= m->stopped_until) m->received = 0;
        restart_member(m, now);
    }
    m->local_source = local;
    m->handoff_epoch = external ? g->handoff_epoch : 0;
    if (direction == 2) {
        m->received += bytes;
        if (!g->armed) {
            g->received += bytes;
            struct receiver *r = vote(g, m, now);
            if (r) r->received += bytes;
        }
        /* Account for acknowledgements of the offered load during a hold.
         * Renewal decisions, however, may use only forwarded data. */
        if ((m->hit || m->voted) && (bytes >= 16*KIB ||
                (m->received > 2048 && m->offered / 8 < m->received))) {
            withdraw_vote(g, m);
            m->reversed = 1;
            m->stopped_until = 0;
        } else if (m->voted && m->received > 2048 && m->sent / 8 < m->received)
            withdraw_vote(g, m);
        return 0;
    }
    if ((m->hit || external || resume) && !m->stopped_until && m->packets &&
        (uint32_t)now-m->last_data > RECHECK_GAP_MS)
        restart_member(m, now);
    if (m->prefix_vote && (uint32_t)now-m->last_data > RECHECK_GAP_MS)
        m->lent = 1;
    m->offered += bytes;
    uint64_t margin = resume && local ? RESUME_FLOOR : (m->hit || external) ? RECHECK_MARGIN :
                      same ? 4*KIB : MARGIN;
    unsigned int ratio = (resume || same || m->hit || external) ? 16 : 8;
    if (authorized && m->stopped_until && now < m->stopped_until && bytes >= 256) return 1;
    if (authorized && !m->reversed && bytes >= 256 && m->packets >= 4 &&
        m->sent >= margin && m->sent / ratio >= m->received &&
        (!m->hit || now-m->sample_start >= 10)) {
        /* A newly bound receiver can already have passed its entire
         * qualifying burst before the first authenticated packet. Count
         * only the recent, already forwarded part, never the rejected
         * packet, a retry, an expired proof or an external handoff. */
        uint32_t age = (uint32_t)now - m->last_data;
        if (m->prefix_vote && local && !resume && !m->hit && !m->lent &&
            age <= RECHECK_GAP_MS && now - age >= g->receipt_start)
            fresh_member(g, m, now - age, margin, ratio);
        m->hit = (m->hit ? RECHECK_HIT : INITIAL_HIT) | (external ? HANDOFF_HIT : 0);
        m->stopped_until = now + HOLD_MS;
        return 1;
    }
    /* All eligible members spend the SAME counter, including all validation
     * traffic and port changes. Even the safety bypass counts in the result. */
    if (!authorized)
        m->pass_reason = (resume || g->expired) ? EXPIRED_PROOF : NO_PROOF;
    else if (bytes < 256) m->pass_reason = SMALL_PACKET;
    else if (m->reversed) m->pass_reason = REVERSED_MEMBER;
    else if (m->sent < margin || m->packets < 4) m->pass_reason = MEMBER_WARMUP;
    else if (m->sent / ratio < m->received) m->pass_reason = RETURN_RATIO;
    else m->pass_reason = RECHECK_WAIT;
    g->reserved += bytes;
    if (!m->sent) m->sample_start = now;
    m->sent += bytes;
    if (bytes >= 256) {
        if (m->hit && !m->packets) m->sample_start = now;
        if (m->packets < 4) m->packets++;
        m->last_data = (uint32_t)now;
    }
    if (g->armed) {
        if (local && !m->stopped_until) fresh_member(g, m, now, margin, ratio);
    } else if (!external && !m->hit && !m->reversed) {
        struct receiver *r = vote(g, m, now);
        if (!r) return 0;
        g->sent += bytes;
        r->sent += bytes;
        if (m->sent > r->representative && m->packets >= 4 && m->sent/8 >= m->received) {
            r->representative = m->sent;
            r->ports = m->ports;
        }
        if (bytes >= 256) growth(g,now);
        if (bytes >= 256 && enough(g, now)) {
            g->expired = 0;
            g->armed_since = now;
            g->armed = 1;
            g->expires = now + CONFIRM_MS;
            for (unsigned int i=0; i<NETS && g->votes[i].net; i++)
                new_network(g, g->votes[i].net, 1);
        }
    }
    return 0;
}
