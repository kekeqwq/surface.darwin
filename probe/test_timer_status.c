/* Scripted host calls. No setter, handler, MMIO or exit entry points. */
#define PAIR_HOST_TEST 1
#include "denali_timer_status.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned scenario, checks, locates, count[2], lines;
static EFI_HARDWARE_INTERRUPT_PROTOCOL a;
static EFI_HARDWARE_INTERRUPT2_PROTOCOL b;
static struct pair_sample pair_sample_now(void) { abort(); }
static void pair_mask_after_success(void) { abort(); }
static uint32_t cadence_daif(void) { abort(); }
static int pair_context(void) { return scenario != 20 + ++checks; }

static EFI_STATUS state(unsigned version, UINTN source, BOOLEAN *value) {
    static const UINTN ids[] = {26, 27, 29, 30, 27, 27};
    unsigned i = count[version]++;
    assert(locates == version+1 && checks == locates && !lines && i < 6 && source == ids[i]);
    assert(!((uintptr_t)value & 7) && *value == (i < 4 ? 0xff : i-4));
    if (scenario == 6) return EFI_UNSUPPORTED;
    if (scenario == 7) { *value = TRUE; return EFI_DEVICE_ERROR; }
    if (scenario == 8 && *value == 0xff) return EFI_INVALID_PARAMETER;
    if (scenario == 9) return EFI_SUCCESS; /* no output */
    if (scenario == 10) { *value = 2; return EFI_SUCCESS; }
    if (scenario == 11) return 3; /* nonzero without error bit */
    if (scenario == 12) return UINT64_C(0xc123456780000003)+i;
    if (scenario == 13 && !version) return EFI_ACCESS_DENIED;
    if (scenario == 14 && !version && i == 1) { value[1] = 0; return EFI_SUCCESS; }
    if (scenario == 15 && version && i == 5) { value[8] = 0; return EFI_DEVICE_ERROR; }
    if (scenario == 16 && version && i == 0) { value[-1] = 0; return EFI_SUCCESS; }
    if (scenario == 17) { *value = (BOOLEAN)((i+version) & 1); return EFI_SUCCESS; }
    if (scenario == 18) return EFI_NOT_READY;
    *value = (BOOLEAN)(source == 27);
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI first(EFI_HARDWARE_INTERRUPT_PROTOCOL *self, UINTN source, BOOLEAN *value) {
    assert(self == &a);
    return state(0, source, value);
}
static EFI_STATUS EFIAPI second(EFI_HARDWARE_INTERRUPT2_PROTOCOL *self, UINTN source, BOOLEAN *value) {
    assert(self == &b);
    return state(1, source, value);
}
static EFI_STATUS EFIAPI locate(EFI_GUID *guid, void *reg, void **out) {
    static const EFI_GUID ids[] = {EFI_HARDWARE_INTERRUPT_PROTOCOL_GGUID, EFI_HARDWARE_INTERRUPT2_PROTOCOL_GUID};
    unsigned which = locates++;
    assert(which < 2 && checks == locates && !lines && !reg && !*out && !memcmp(guid, &ids[which], sizeof *guid));
    if (scenario == 2 || (which && (scenario == 6 || scenario == 13))) return EFI_NOT_FOUND;
    if (scenario == 3) return EFI_SUCCESS;
    *out = which ? (void *)&b : (void *)&a;
    if (scenario == 4) *out = (char *)*out+1;
    if (scenario == 19) return which ? EFI_UNSUPPORTED : 3;
    if (scenario == 20 && !which) return EFI_NOT_FOUND;
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI emit(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out, CHAR16 *s) {
    assert(out && s && ++lines <= 5);
    if (scenario == 23+lines) return EFI_DEVICE_ERROR;
    unsigned i = 0;
    while (s[i]) { assert(i < 80 && s[i] < 128); putchar(s[i++]); }
    assert(i >= 2 && s[i-2] == '\r' && s[i-1] == '\n');
    return EFI_SUCCESS;
}
int main(int argc, char **argv) {
    assert(argc == 2);
    scenario = (unsigned)atoi(argv[1]);
    EFI_BOOT_SERVICES bs = {0};
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL out = {0};
    if (scenario != 1) bs.LocateProtocol = locate;
    if (scenario != 5) { a.GetInterruptSourceState = first; b.GetInterruptSourceState = second; }
    assert(!status_before_map(NULL, &bs) && !status_before_map(&out, &bs) && !checks && !locates);
    out.OutputString = emit;
    int ok = status_before_map(&out, &bs);
    printf("RESULT %d %u %u %u %u %u\n", ok, checks, locates, count[0], count[1], lines);
    return 0;
}
