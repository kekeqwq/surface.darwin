/* Synthetic PAIR only. One longer reference window while UEFI still runs.
 * No assumed timer period and no output, services or mask writes in the loop. */
#ifndef DENALI_TIMER_TRACK_H
#define DENALI_TIMER_TRACK_H
#include "denali_timer_cadence.h"

#define TRACK_TICKS 31680000u  /* first coherent sample + 1.65 s at 19.2 MHz */
#define TRACK_LIMIT 38400000u  /* from the very first read, including torn reads */
#define TRACK_POLLS 0x4000000u /* independent upper bound even on a stalled counter */

struct track_report {
    uint32_t timing[5]; /* elapsed, max coherent gap, skipped, initial DAIF, changes */
    uint32_t data[7];   /* sum, min, max, adjacent equal pairs, gap at first max,
                           signed first and last CVAL - count */
    uint32_t hist[7];   /* first three distinct increments and their counts, checksum */
};

/* Each change can include multiple updates. Count every change in the raw
 * summary, even when it doesn't fit one of the three histogram slots. */
static inline void track_change(struct track_report *r, uint32_t step, uint32_t previous,
                                uint32_t gap) {
    ++r->timing[4];
    r->data[0] += step;
    if (!previous || step < r->data[1]) r->data[1] = step;
    if (step > r->data[2]) {
        r->data[2] = step;
        r->data[4] = gap;
    }
    if (previous == step) ++r->data[3];
    for (unsigned j = 0; j < 6; j += 2) {
        if (r->hist[j] && r->hist[j] != step) continue;
        r->hist[j] = step;
        ++r->hist[j+1];
        break;
    }
}

static __attribute__((noinline)) uint32_t track_collect(struct track_report *r) {
    (void)cadence_before_map; /* Reuse the pinned sampler, DAIF read and line formatter only. */
    if (!pair_context()) return CADENCE_CONTEXT;
    uint64_t start = 0, last = 0, first = 0, valid = 0, changed = 0, compare = 0;
    uint32_t previous = 0;
    __builtin_memset_inline(r, 0, sizeof *r); /* freestanding: no memset callback */
    r->timing[3] = cadence_daif();
    for (unsigned i = 0; i < TRACK_POLLS; ++i) {
        struct pair_sample s = pair_sample_now();
        uint64_t now = s.count, v = s.cval;
        if (!i) start = now;
        if (now < last) return CADENCE_BACKWARD;
        if (now - start > TRACK_LIMIT) return CADENCE_TIMEOUT;
        last = now;
        if ((s.ctl & 3) != 1 || (s.ctl_again & 3) != 1) return CADENCE_CONTROL;
        if (v != s.cval_again || ((s.ctl ^ s.ctl_again) & 4)) {
            ++r->timing[2];
            continue;
        }
        if (!v || v == UINT64_MAX || (v >= now ? v - now : now - v) > INT32_MAX) return CADENCE_RANGE;
        if (!compare) {
            changed = first = now;
            r->data[5] = (uint32_t)(v - now);
        } else {
            uint32_t gap = (uint32_t)(now - valid);
            if (gap > r->timing[1]) r->timing[1] = gap;
            if (v != compare) {
                if (now <= changed || v < compare || v - compare > UINT32_MAX - r->data[0])
                    return CADENCE_COMPARE;
                uint32_t step = (uint32_t)(v - compare);
                track_change(r, step, previous, gap);
                previous = step;
                changed = now;
            }
        }
        valid = now;
        compare = v;
        if (now - first >= TRACK_TICKS) {
            r->timing[0] = (uint32_t)(now - first);
            r->data[6] = (uint32_t)(v - now);
            return pair_context() ? CADENCE_OK : CADENCE_CONTEXT;
        }
    }
    return CADENCE_BUDGET;
}

static int track_before_map(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out) {
    if (!out || !out->OutputString) return 0;
    struct track_report r;
    uint32_t rc = track_collect(&r);
    if (rc) {
        cadence_line(out, L"TRACK STOP", &rc, 1);
        return 0;
    }
    /* Sum of all 19 words modulo 2^32 is zero. Detect transcription errors. */
    uint32_t sum = 0;
    for (unsigned i = 0; i < 5; ++i) sum += r.timing[i];
    for (unsigned i = 0; i < 7; ++i) sum += r.data[i];
    for (unsigned i = 0; i < 6; ++i) sum += r.hist[i];
    r.hist[6] = 0u - sum;
    return cadence_line(out, L"TRACK T DT GAP SKIP DAIF N", r.timing, 5) &&
           cadence_line(out, L"TRACK D", r.data, 7) &&
           cadence_line(out, L"TRACK H", r.hist, 7);
}
#endif
