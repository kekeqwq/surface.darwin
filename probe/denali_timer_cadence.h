/* Denali synthetic PAIR driver only. Run once after M, before any final
 * GetMemoryMap. No services, timer writes or interrupt masking in the loop.
 * An observed change between reads need not represent just one update. */
#ifndef DENALI_TIMER_CADENCE_H
#define DENALI_TIMER_CADENCE_H
#include "denali_timer_pair.h"

#define CADENCE_STEPS 6
#define CADENCE_TICKS 2304000u  /* 120 ms at the required 19.2 MHz */
#define CADENCE_POLLS 0x400000u /* independent stop if the counter stalls */

enum cadence_error {
    CADENCE_OK, CADENCE_CONTEXT, CADENCE_CONTROL, CADENCE_BACKWARD,
    CADENCE_TIMEOUT, CADENCE_BUDGET, CADENCE_COMPARE, CADENCE_RANGE
};
struct cadence_report {
    uint32_t meta[5];  /* duration, largest coherent read gap, skipped reads, initial DAIF, ISTATUS bits */
    uint32_t delta[CADENCE_STEPS];
    uint32_t lead[CADENCE_STEPS+1];  /* CVAL minus count, signed 32-bit two's complement */
};

#ifdef PAIR_HOST_TEST
static uint32_t cadence_daif(void);
#else
static inline uint32_t cadence_daif(void) {
    uint64_t mask;
    __asm__ volatile ("mrs %0, DAIF" : "=r"(mask) :: "memory");
    return (uint32_t)mask & 0x3c0;
}
#endif

static __attribute__((noinline)) uint32_t cadence_collect(struct cadence_report *r) {
    (void)pair_leave; /* The actual PAIR exit path stays in denali_marker_gate.c. */
    if (!pair_context()) return CADENCE_CONTEXT;
    uint64_t start = 0, last = 0, valid = 0, first = 0, compare = 0, changed = 0;
    unsigned samples = 0;
    r->meta[1] = 0;
    r->meta[2] = 0;
    r->meta[3] = cadence_daif();
    r->meta[4] = 0;
    for (unsigned i = 0; i < CADENCE_POLLS; ++i) {
        struct pair_sample s = pair_sample_now();
        uint64_t now = s.count, v = s.cval;
        if (!i) start = now;
        if (now < last) return CADENCE_BACKWARD;
        if (now - start > CADENCE_TICKS) return CADENCE_TIMEOUT;
        last = now;
        if ((s.ctl & 3) != 1 || (s.ctl_again & 3) != 1) return CADENCE_CONTROL;
        if (v != s.cval_again || ((s.ctl ^ s.ctl_again) & 4)) {
            ++r->meta[2];
            continue;
        }
        if (samples) {
            uint32_t gap = (uint32_t)(now - valid);
            valid = now;
            if (gap > r->meta[1]) r->meta[1] = gap;
            if (v == compare) continue;
            if (now <= changed || v < compare || v - compare > UINT32_MAX) return CADENCE_COMPARE;
            r->delta[samples-1] = (uint32_t)(v - compare);
        } else {
            valid = first = now;
        }
        if (!v || v == UINT64_MAX || (v >= now ? v - now : now - v) > INT32_MAX) return CADENCE_RANGE;
        r->lead[samples] = (uint32_t)(v - now);
        r->meta[4] |= (uint32_t)((s.ctl >> 2) & 1) << samples;
        compare = v;
        changed = now;
        if (++samples == CADENCE_STEPS+1) {
            r->meta[0] = (uint32_t)(now - first);
            return pair_context() ? CADENCE_OK : CADENCE_CONTEXT;
        }
    }
    return CADENCE_BUDGET;
}

/* Keep every field fixed-width. No varargs or dynamic allocation. */
static int cadence_line(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out, const CHAR16 *label,
                        const uint32_t *values, unsigned n) {
    CHAR16 line[81];
    unsigned pos = 0;
    if (n > CADENCE_STEPS+1) return 0;
    while (*label) {
        if (pos >= 78 - 9*n) return 0;
        line[pos++] = *label++;
    }
    for (unsigned i = 0; i < n; ++i) {
        line[pos++] = ' ';
        for (int shift = 28; shift >= 0; shift -= 4) {
            unsigned digit = (values[i] >> shift) & 15;
            line[pos++] = (CHAR16)(digit < 10 ? '0' + digit : 'A' + digit - 10);
        }
    }
    line[pos++] = '\r';
    line[pos++] = '\n';
    line[pos] = 0;
    return out->OutputString(out, line) == EFI_SUCCESS;
}

static int cadence_before_map(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out) {
    if (!out || !out->OutputString) return 0;
    struct cadence_report report;
    uint32_t rc = cadence_collect(&report);
    if (rc != CADENCE_OK) {
        cadence_line(out, L"CADENCE STOP", &rc, 1);
        return 0;
    }
    return cadence_line(out, L"CADENCE HEX DT GAP SKIP DAIF S", report.meta, 5) &&
           cadence_line(out, L"CADENCE D", report.delta, CADENCE_STEPS) &&
           cadence_line(out, L"CADENCE L", report.lead, CADENCE_STEPS+1);
}
#endif
