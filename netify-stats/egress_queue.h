#ifndef BETTERDPI_EGRESS_QUEUE_H
#define BETTERDPI_EGRESS_QUEUE_H
#include <stdint.h>
#include <stddef.h>

/* The C reader and C++ policy worker share a single datagram layout.
 * Command 6 preserves the original 0.5.x pulse for the reference harness. */
enum bdpi_operation {
    BIND_FLOW=1, VETO, FLUSH, CLOSE_FLOW, STOP, LEGACY_PULSE, SUPPORT, REPORT, PULSE
};

#define BETTERDPI_QUEUE_COUNTERS(X) \
    X(PKTS, "packets") X(BYTES, "bytes") \
    X(SEEN, "identities") X(FRESH_BOUND, "grants") \
    X(ADMITTED, "admitted") X(REJECTED, "reject_packets") \
    X(REJECT_BYTES, "reject_bytes") X(REJECT_FLOWS, "reject_flows") \
    X(PRE_PASS, "pending_bytes") X(PREFIX_CREDIT, "verified_prefix") \
    X(NOT_READY, "unbound") X(BAD_CT, "bad_ct") \
    X(WRONG_PATH, "wrong_path") X(REVOKED, "revoked") \
    X(TABLE_BUSY, "capacity") X(CLOCK_ERR, "clock_error") \
    X(REVERSE, "reverse_bytes") X(RESET, "resets") \
    X(MAX_GROUP_UP, "largest_group_at_hit") X(FIRST_REJECT_UP, "first_hit_bytes") \
    X(FIRST_REJECT_MS, "first_hit_monotonic_ms") X(ID_1, "id_le_1") \
    X(ID_5, "id_le_5") X(ID_10, "id_le_10") \
    X(ID_30, "id_le_30") X(ID_SLOW, "id_slow") \
    X(LABEL_5, "label_le_5") X(LABEL_10, "label_le_10") \
    X(LABEL_30, "label_le_30") X(LABEL_100, "label_le_100") \
    X(LABEL_SLOW, "label_slow") X(AGED_BYTES, "aged_bytes") \
    X(SKIPPED, "skipped") X(DELAYED_CREDIT, "delayed_credit") \
    X(RECHECKS, "rechecks") X(ASSISTED, "assisted") \
    X(REVERSED, "reversed") X(AFTER_PASS, "after_pass") \
    X(AFTER_PENDING, "after_pending") X(AFTER_UNCERTAIN, "after_uncertain") \
    X(HIT_GROUPS, "hit_groups") X(MISSED_REPORTS, "missed_reports") \
    X(STAGED, "staged") X(ACTIVATED, "activated") \
    X(STAGED_BYTES, "staged_bytes") X(GROUP_BUSY, "group_busy") \
    X(SLOT_BUSY, "slot_busy") X(RECYCLED, "recycled") \
    X(NON_WITNESS, "non_witness") X(UNBOUND_BYTES, "unbound_bytes") \
    X(RETIRED_VERDICTS, "retired_verdicts") X(RETIRED_DROPS, "retired_drop_verdicts")

#ifdef __cplusplus
extern "C" {
#endif
int run_queue(int,void *,int,uint16_t,int,uint32_t *,unsigned);
unsigned betterdpi_inline_patch(void);
int betterdpi_retired_verdict(const uint8_t *,size_t,uint16_t);
#ifdef __cplusplus
}
#endif
#endif
