/* Host-only protocol mock. Only the getter is populated. Two different
 * instances catch code that reuses a cached interface across the window. */
#include <string.h>
static EFI_BOOT_SERVICES services;
static EFI_TIMER_ARCH_PROTOCOL timer[2];
static uint32_t scenario, locates, getters;

static void check_position(unsigned index) {
    assert(!lines && index < 2 && checks == index+1 && reads == (index ? length : 0));
}

static EFI_STATUS EFIAPI get_period(EFI_TIMER_ARCH_PROTOCOL *self, UINT64 *value) {
    check_position(locates-1);
    assert(self == &timer[locates-1] && value && *value == UINT64_MAX);
    ++getters;
    if (scenario == 6) return EFI_SUCCESS; /* no output value */
    *value = scenario == 7 ? 0 : scenario == 8 && locates == 2 ? 50000 :
             scenario == 9 ? UINT64_C(0x100000001) : 100000;
    return scenario == 5 ? EFI_DEVICE_ERROR : EFI_SUCCESS;
}

static EFI_STATUS EFIAPI locate_timer(EFI_GUID *id, void *registration, void **interface) {
    static const EFI_GUID expected = EFI_TIMER_ARCH_PROTOCOL_GUID;
    check_position(locates);
    assert(!registration && !memcmp(id, &expected, sizeof expected) && interface && !*interface);
    unsigned i = locates++;
    if (scenario == 2 || (scenario == 10 && i)) return EFI_NOT_FOUND;
    if (scenario == 3) return EFI_SUCCESS;
    *interface = scenario == 11 ? (void *)((unsigned char *)&timer[i]+1) : (void *)&timer[i];
    return EFI_SUCCESS;
}

static void init_timer(void) {
    assert(!locates && !getters);
    if (scenario != 1) services.LocateProtocol = locate_timer;
    if (scenario != 4) timer[0].GetTimerPeriod = timer[1].GetTimerPeriod = get_period;
}
