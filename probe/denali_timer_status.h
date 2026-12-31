/* STATUS: retain exact firmware return codes before the final map. Neither
 * a failing getter nor an unchanged output is interpreted as disabled. */
#ifndef DENALI_TIMER_STATUS_H
#define DENALI_TIMER_STATUS_H
#include "denali_timer_cadence.h"
#include <Protocol/HardwareInterrupt2.h>

_Static_assert(sizeof(EFI_STATUS) == 8 && sizeof(BOOLEAN) == 1, "AArch64 EFI results");
_Static_assert(_Alignof(EFI_HARDWARE_INTERRUPT_PROTOCOL) == _Alignof(EFI_HARDWARE_INTERRUPT2_PROTOCOL),
               "interrupt interface alignment");
struct status_report {
    uint32_t lookup[6];  /* v1 hi/lo, v2 hi/lo, availability bytes, ordered check */
    uint32_t calls[4][7]; /* A1 B1 A2 B2: three hi/lo pairs and three output bytes */
};

static void status_words(uint32_t *p, EFI_STATUS value) {
    p[0] = (uint32_t)(value >> 32);
    p[1] = (uint32_t)value;
}

static __attribute__((noinline)) int status_query(EFI_BOOT_SERVICES *bs, struct status_report *r, unsigned v2) {
    EFI_GUID one = EFI_HARDWARE_INTERRUPT_PROTOCOL_GGUID, two = EFI_HARDWARE_INTERRUPT2_PROTOCOL_GUID;
    static const uint8_t ids[6] = {26, 27, 29, 30, 27, 27};
    void *interface = NULL;
    unsigned shift = 8*v2;
    if (!bs || !bs->LocateProtocol) { r->lookup[4] |= 1u << shift; return 0; }
    EFI_STATUS rc = bs->LocateProtocol(v2 ? &two : &one, NULL, &interface);
    status_words(r->lookup+2*v2, rc);
    if (rc != EFI_SUCCESS) { r->lookup[4] |= 2u << shift; return 0; }
    if (!interface || (uintptr_t)interface % _Alignof(EFI_HARDWARE_INTERRUPT_PROTOCOL)) {
        r->lookup[4] |= 3u << shift;
        return 0;
    }
    EFI_HARDWARE_INTERRUPT_PROTOCOL *a = interface;
    EFI_HARDWARE_INTERRUPT2_PROTOCOL *b = interface;
    if (v2 ? !b->GetInterruptSourceState : !a->GetInterruptSourceState) {
        r->lookup[4] |= 4u << shift;
        return 0;
    }
    for (unsigned i = 0; i < 6; ++i) {
        /* First four repeat SOURCE's output sentinel. Only 27 is also
         * queried with FALSE and TRUE. Keep the byte naturally aligned and
         * stop on a changed neighbor rather than interpreting a wider ABI. */
        const uint64_t fence = UINT64_C(0xa5a5a5a5a5a5a5a5);
        uint64_t guarded[3] = {fence, fence, fence};
        BOOLEAN *out = (BOOLEAN *)&guarded[1];
        *out = i < 4 ? 0xff : (BOOLEAN)(i-4);
        rc = v2 ? b->GetInterruptSourceState(b, ids[i], out) : a->GetInterruptSourceState(a, ids[i], out);
        if (guarded[0] != fence || guarded[2] != fence || ((guarded[1] ^ fence) >> 8)) return 2;
        uint32_t *row = r->calls[2*v2 + i/3];
        status_words(row + 2*(i%3), rc);
        row[6] = (row[6] << 8) | *out;
    }
    return 0;
}

static int status_before_map(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out, EFI_BOOT_SERVICES *bs) {
    (void)cadence_before_map;
    if (!out || !out->OutputString) return 0;
    struct status_report r;
    __builtin_memset_inline(&r, 0, sizeof r);
    uint32_t rc = pair_context() ? status_query(bs, &r, 0) : 1u;
    if (!rc) rc = pair_context() ? status_query(bs, &r, 1) : 1u;
    if (!rc && !pair_context()) rc = 1;
    if (rc) {
        cadence_line(out, L"STATUS STOP", &rc, 1);
        return 0;
    }
    uint32_t sum = 0;
    for (unsigned i = 0; i < 5; ++i) sum = 33u*sum+r.lookup[i];
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned j = 0; j < 7; ++j) sum = 33u*sum+r.calls[i][j];
    r.lookup[5] = 0u-sum;
    return cadence_line(out, L"STATUS L V1 V2 CODE SUM", r.lookup, 6) &&
           cadence_line(out, L"STATUS A1", r.calls[0], 7) && cadence_line(out, L"STATUS B1", r.calls[1], 7) &&
           cadence_line(out, L"STATUS A2", r.calls[2], 7) && cadence_line(out, L"STATUS B2", r.calls[3], 7);
}
#endif
