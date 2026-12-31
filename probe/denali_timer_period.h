/* UEFI reference only, before the final map. No timer setters or callbacks. */
#ifndef DENALI_TIMER_PERIOD_H
#define DENALI_TIMER_PERIOD_H
#include "denali_timer_track.h"
#include <Protocol/Timer.h>

struct period_report {
    uint32_t timing[5]; /* DT, GAP, SKIP, DAIF, number of CVAL changes */
    uint32_t data[7];   /* sum, min, max, first and last leads, lower and upper offset */
    uint32_t period[7]; /* twice: status, low and high 32 bits in 100 ns; checksum */
};

/* Do not cache a protocol across the observation. A missing or failing getter
 * reports no value, distinct from a successful zero (disabled). */
static __attribute__((noinline)) void period_read(EFI_BOOT_SERVICES *bs, uint32_t *out) {
    EFI_GUID id = EFI_TIMER_ARCH_PROTOCOL_GUID;
    void *interface = NULL;
    UINT64 value = UINT64_MAX;
    out[1] = out[2] = 0;
    if (!bs || !bs->LocateProtocol) { out[0] = 1; return; }
    if (bs->LocateProtocol(&id, NULL, &interface) != EFI_SUCCESS) { out[0] = 2; return; }
    EFI_TIMER_ARCH_PROTOCOL *timer = interface;
    if (!timer || (uintptr_t)timer % _Alignof(EFI_TIMER_ARCH_PROTOCOL)) { out[0] = 3; return; }
    if (!timer->GetTimerPeriod) { out[0] = 4; return; }
    if (timer->GetTimerPeriod(timer, &value) != EFI_SUCCESS) { out[0] = 5; return; }
    if (value == UINT64_MAX) { out[0] = 6; return; }
    out[0] = 0;
    out[1] = (uint32_t)value;
    out[2] = (uint32_t)(value >> 32);
}

static __attribute__((noinline)) uint32_t period_collect(struct period_report *r) {
    (void)track_before_map;
    uint64_t start = 0, last = 0, first = 0, valid = 0, changed = 0, compare = 0;
    int64_t lower = -INT32_MAX, upper = INT32_MAX;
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
        int64_t lead = v >= now ? (int64_t)(v - now) : -(int64_t)(now - v);
        if (!compare) {
            changed = first = now;
            r->data[3] = (uint32_t)lead;
        } else {
            uint32_t gap = (uint32_t)(now - valid);
            if (gap > r->timing[1]) r->timing[1] = gap;
            if (v != compare) {
                if (now <= changed || v < compare || v - compare > UINT32_MAX - r->data[0])
                    return CADENCE_COMPARE;
                uint32_t step = (uint32_t)(v - compare);
                r->data[0] += step;
                if (!r->timing[4] || step < r->data[1]) r->data[1] = step;
                if (step > r->data[2]) r->data[2] = step;
                ++r->timing[4];
                /* If v = count_at_rearm + P with the reference count between
                 * the last coherent read and this one, lead <= P <= lead+gap.
                 * An empty intersection is a valid observation, not an error. */
                if (lead + gap > INT32_MAX) return CADENCE_RANGE;
                if (lead > lower) lower = lead;
                if (lead + gap < upper) upper = lead + gap;
                changed = now;
            }
        }
        valid = now;
        compare = v;
        if (now - first >= TRACK_TICKS) {
            r->timing[0] = (uint32_t)(now - first);
            r->data[4] = (uint32_t)lead;
            if (r->timing[4]) {
                r->data[5] = (uint32_t)lower;
                r->data[6] = (uint32_t)upper;
            }
            return CADENCE_OK;
        }
    }
    return CADENCE_BUDGET;
}

static int period_before_map(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out, EFI_BOOT_SERVICES *bs) {
    if (!out || !out->OutputString) return 0;
    struct period_report r;
    __builtin_memset_inline(&r, 0, sizeof r);
    uint32_t rc = CADENCE_CONTEXT;
    if (pair_context()) {
        period_read(bs, r.period);
        rc = period_collect(&r);
        if (!rc && !pair_context()) rc = CADENCE_CONTEXT;
    }
    if (rc) {
        cadence_line(out, L"PERIOD STOP", &rc, 1);
        return 0;
    }
    period_read(bs, r.period+3);
    uint32_t sum = 0;
    for (unsigned i = 0; i < 5; ++i) sum += r.timing[i];
    for (unsigned i = 0; i < 7; ++i) sum += r.data[i];
    for (unsigned i = 0; i < 6; ++i) sum += r.period[i];
    r.period[6] = 0u - sum;
    return cadence_line(out, L"PERIOD T DT GAP SKIP DAIF N", r.timing, 5) &&
           cadence_line(out, L"PERIOD D", r.data, 7) && cadence_line(out, L"PERIOD P", r.period, 7);
}
#endif
