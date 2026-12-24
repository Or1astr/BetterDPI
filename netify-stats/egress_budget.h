#ifndef BETTERDPI_EGRESS_BUDGET_H
#define BETTERDPI_EGRESS_BUDGET_H
#define REQUIRED (BOUND | DIRECT_WAN | UNMARKED | CLEAR_POLICY | SCORE_OK | AUTO | FRESH)

#include <stdint.h>
#include <stddef.h>

/* Shared ABI. Allocate zeroed, suitably aligned memory for both opaque
 * states. Serialize callbacks per group. A cookie is unique to the verified
 * interface, MAC, local IP, protocol and application scope. The binding key
 * must change on any CT identity, tuple, direction or generation change. */
struct cohort;
struct member;
enum permission {
    BOUND = 1, DIRECT_WAN = 2, UNMARKED = 4, CLEAR_POLICY = 8,
    SCORE_OK = 16, AUTO = 32, FRESH = 64
};
size_t cohort_size(void);
size_t member_size(void);
void betterdpi_revoke_group(struct cohort *group);
/* An unbound connection has no access to a cohort. Keep only a byte count
 * and a bounded summary of its own most recent uninterrupted burst. */
struct pending_upload {
    uint64_t total, recent, start, last, ticks[3];
    unsigned int large;
};
void observe_prefix(struct pending_upload *, uint64_t now_ms, uint32_t bytes);
uint64_t accepted_prefix(struct cohort *, struct member *, uint64_t now_ms,
                         struct pending_upload *);
uint64_t group_forwarded(const struct cohort *);
/* Proof comes from a separate verified upload hit, never a traffic total. */
void handoff_deadline(struct cohort *, uint64_t until);
/* The queue supplies its own monotonic clock even during packet silence. */
void refresh_handoff(struct cohort *, uint64_t now_ms, uint64_t until);
enum hit_type { INITIAL_HIT = 1, RECHECK_HIT = 2, HANDOFF_HIT = 4 };
unsigned int last_hit_type(const struct member *);
uint64_t hold_end(const struct member *);
int direction_released(const struct member *);
/* Pure diagnostics. Categories partition post-hit passes, never grant permission. */
enum pass_reason { NO_PROOF, EXPIRED_PROOF, SMALL_PACKET, REVERSED_MEMBER,
                   RETURN_RATIO, MEMBER_WARMUP, RECHECK_WAIT, PASS_REASONS };
unsigned int last_pass_reason(const struct member *);
uint64_t proof_generation(const struct cohort *);
int bind_member(struct cohort *group, struct member *member, uint64_t cookie,
                uint64_t key, uint64_t network, uint32_t ports, uint64_t now_ms);
/* 1 = reject the current uplink packet, 0 = allow. The caller supplies
 * current, trusted policy and routing facts. They are never packet fields. */
int decide(struct cohort *group, struct member *member, uint64_t cookie,
           uint64_t key, uint64_t now_ms, uint32_t length, unsigned int direction,
           unsigned int permissions);
#endif
