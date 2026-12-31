/* Host-only EFI getters. All state-changing entry points remain NULL. */
#include <string.h>
static EFI_BOOT_SERVICES services;
static EFI_TIMER_ARCH_PROTOCOL timer[2];
static EFI_HARDWARE_INTERRUPT_PROTOCOL irq1[2];
static EFI_HARDWARE_INTERRUPT2_PROTOCOL irq2[2];
static uint32_t scenario, locates, getters, v1_reads, v2_reads;

static unsigned phase(void) {
    assert(!lines && (checks == 1 || checks == 3));
    assert(reads == (checks == 3 ? length : 0));
    return checks == 3;
}
static EFI_STATUS EFIAPI source_period(EFI_TIMER_ARCH_PROTOCOL *self, UINT64 *value) {
    unsigned i = phase();
    assert(self == &timer[i] && *value == UINT64_MAX && locates == (i ? 6 : 1));
    ++getters;
    *value = 100000;
    return EFI_SUCCESS;
}
static EFI_STATUS state(unsigned v2, UINTN id, BOOLEAN *out, unsigned pos) {
    static const UINTN ids[] = {26, 27, 29, 30};
    unsigned i = phase();
    assert(id == ids[pos%4] && *out == 0xff && locates == (i ? 4 : 2)+v2);
    if (scenario == 6 && id == 27) { *out = TRUE; return EFI_DEVICE_ERROR; }
    if (scenario == 7 && id == 29) return EFI_SUCCESS;
    if (scenario == 8 && id == 30) { *out = 2; return EFI_SUCCESS; }
    *out = (BOOLEAN)(scenario == 9 ? (id == ids[i*2+v2]) : id == 27);
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI get1(EFI_HARDWARE_INTERRUPT_PROTOCOL *self, UINTN id, BOOLEAN *out) {
    assert(self == &irq1[phase()]);
    return state(0, id, out, v1_reads++);
}
static EFI_STATUS EFIAPI get2(EFI_HARDWARE_INTERRUPT2_PROTOCOL *self, UINTN id, BOOLEAN *out) {
    assert(self == &irq2[phase()]);
    return state(1, id, out, v2_reads++);
}
static EFI_STATUS EFIAPI locate_source(EFI_GUID *id, void *registration, void **interface) {
    static const EFI_GUID guids[] = {EFI_TIMER_ARCH_PROTOCOL_GUID,
        EFI_HARDWARE_INTERRUPT_PROTOCOL_GGUID, EFI_HARDWARE_INTERRUPT2_PROTOCOL_GUID};
    static const unsigned order[] = {0,1,2,1,2,0};
    unsigned i = phase();
    assert(locates < 6 && !registration && interface && !*interface && i == (locates >= 3));
    unsigned kind = order[locates++];
    assert(!memcmp(id, &guids[kind], sizeof *id));
    if (!kind) {
        if (scenario == 12) return EFI_NOT_FOUND;
        *interface = &timer[i];
        return EFI_SUCCESS;
    }
    if (scenario == 2 || (scenario == 10 && i && kind == 1) || (scenario == 11 && kind == 2))
        return EFI_NOT_FOUND;
    if (scenario == 3) return EFI_SUCCESS;
    *interface = kind == 1 ? (void *)&irq1[i] : (void *)&irq2[i];
    if (scenario == 4) *interface = (unsigned char *)*interface+1;
    return EFI_SUCCESS;
}
static void init_timer(void) {
    if (scenario != 1) services.LocateProtocol = locate_source;
    for (unsigned i = 0; i < 2; ++i) {
        timer[i].GetTimerPeriod = source_period;
        if (scenario != 5) {
            irq1[i].GetInterruptSourceState = get1;
            irq2[i].GetInterruptSourceState = get2;
        }
    }
}
