#include "../probe/pci_visible.c"
#include <assert.h>
static unsigned calls, ticks, fail;
static EFI_STATUS status;
static EFI_STATUS EFIAPI stall(UINTN micros) {
    assert(calls == 1 && micros == 1000000);
    return ++ticks == fail ? EFI_DEVICE_ERROR : EFI_SUCCESS;
}
EFI_STATUS EFIAPI p2_run(EFI_HANDLE image, EFI_SYSTEM_TABLE *st) {
    assert(image == st && ++calls == 1 && !ticks);
    return status;
}
int main(void) {
    EFI_BOOT_SERVICES bs = {.Hdr = {.Signature = EFI_BOOT_SERVICES_SIGNATURE, .HeaderSize = sizeof(bs)}};
    EFI_SYSTEM_TABLE st = {.Hdr = {.Signature = EFI_SYSTEM_TABLE_SIGNATURE, .HeaderSize = sizeof(st)}, .BootServices = &bs};
    assert(efi_main(&st, &st) == EFI_INVALID_PARAMETER && !calls);
    bs.Stall = stall;
    assert(efi_main(&st, &st) == EFI_SUCCESS && ticks == 15);
    calls = ticks = 0; status = EFI_UNSUPPORTED;
    assert(efi_main(&st, &st) == status && ticks == 15);
    calls = ticks = 0; fail = 3; status = EFI_SUCCESS;
    assert(efi_main(&st, &st) == EFI_DEVICE_ERROR && ticks == 3);
}
