/* Pre-map only. Ask firmware for enable state, not pending or delivery.
 * Never derive an interrupt source or address from an untrusted table. */
#ifndef DENALI_TIMER_SOURCE_H
#define DENALI_TIMER_SOURCE_H
#include "denali_timer_period.h"
#include <Protocol/HardwareInterrupt2.h>

/* Byte order on screen from left to right: 26, 27, 29, 30. 0/1 = disabled/enabled;
 * 2..5 = no locator / lookup failed / invalid instance / no state method;
 * 6..7 = failed getter / invalid or missing BOOLEAN output. */
static __attribute__((noinline)) uint32_t source_read(EFI_BOOT_SERVICES *bs, int v2) {
    EFI_GUID one = EFI_HARDWARE_INTERRUPT_PROTOCOL_GGUID, two = EFI_HARDWARE_INTERRUPT2_PROTOCOL_GUID;
    static const uint8_t ids[4] = {26, 27, 29, 30};
    void *interface = NULL;
    if (!bs || !bs->LocateProtocol) return 0x02020202;
    if (bs->LocateProtocol(v2 ? &two : &one, NULL, &interface) != EFI_SUCCESS) return 0x03030303;
    _Static_assert(_Alignof(EFI_HARDWARE_INTERRUPT_PROTOCOL) == _Alignof(EFI_HARDWARE_INTERRUPT2_PROTOCOL),
                   "protocol alignment");
    if (!interface || (uintptr_t)interface % _Alignof(EFI_HARDWARE_INTERRUPT_PROTOCOL)) return 0x04040404;
    EFI_HARDWARE_INTERRUPT_PROTOCOL *a = interface;
    EFI_HARDWARE_INTERRUPT2_PROTOCOL *b = interface;
    if (v2 ? !b->GetInterruptSourceState : !a->GetInterruptSourceState) return 0x05050505;
    uint32_t result = 0;
    for (unsigned i = 0; i < 4; ++i) {
        BOOLEAN state = 0xff;
        EFI_STATUS rc = v2 ? b->GetInterruptSourceState(b, ids[i], &state) :
                             a->GetInterruptSourceState(a, ids[i], &state);
        result = (result << 8) | (rc != EFI_SUCCESS ? 6u : state > 1 ? 7u : (unsigned)state);
    }
    return result;
}

static int source_before_map(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out, EFI_BOOT_SERVICES *bs) {
    (void)period_before_map;
    if (!out || !out->OutputString) return 0;
    struct period_report r;
    __builtin_memset_inline(&r, 0, sizeof r);
    uint32_t irq[5];
    uint32_t rc = CADENCE_CONTEXT;
    if (pair_context()) {
        period_read(bs, r.period);
        irq[0] = source_read(bs, 0);
        irq[1] = source_read(bs, 1);
        if (pair_context()) rc = period_collect(&r);
        if (!rc && !pair_context()) rc = CADENCE_CONTEXT;
    }
    if (!rc) {
        irq[2] = source_read(bs, 0);
        irq[3] = source_read(bs, 1);
        period_read(bs, r.period+3);
        if (!pair_context()) rc = CADENCE_CONTEXT;
    }
    if (rc) {
        cadence_line(out, L"SOURCE STOP", &rc, 1);
        return 0;
    }
    uint32_t sum = 0;
    for (unsigned i = 0; i < 5; ++i) sum += r.timing[i];
    for (unsigned i = 0; i < 7; ++i) sum += r.data[i];
    for (unsigned i = 0; i < 6; ++i) sum += r.period[i];
    r.period[6] = 0u - sum;
    /* Bind ordered FW source words to the same window, separately from P. */
    for (unsigned i = 0; i < 4; ++i) sum = 33u*sum + irq[i];
    irq[4] = 0u - sum;
    return cadence_line(out, L"SOURCE T DT GAP SKIP DAIF N", r.timing, 5) &&
           cadence_line(out, L"SOURCE D", r.data, 7) && cadence_line(out, L"SOURCE P", r.period, 7) &&
           cadence_line(out, L"SOURCE I 26 27 29 30 A1 A2 B1 B2", irq, 5);
}
#endif
