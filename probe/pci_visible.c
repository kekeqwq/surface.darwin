/* Separate field variant: leave the original P2 and its calibration untouched. */
#include "pci_identity.h"

EFI_STATUS EFIAPI p2_run(EFI_HANDLE image, EFI_SYSTEM_TABLE *st);

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st) {
    if (!image || !st || st->Hdr.Signature != EFI_SYSTEM_TABLE_SIGNATURE ||
        st->Hdr.HeaderSize < sizeof(*st) || !st->BootServices ||
        st->BootServices->Hdr.Signature != EFI_BOOT_SERVICES_SIGNATURE ||
        st->BootServices->Hdr.HeaderSize < sizeof(EFI_BOOT_SERVICES) ||
        !st->BootServices->Stall) return EFI_INVALID_PARAMETER;
    EFI_STATUS result = p2_run(image, st);
    /* Hold even on console failure: elapsed time may be the only visible clue. */
    for (unsigned i = 0; i < 15; ++i) {
        EFI_STATUS delay = st->BootServices->Stall(1000000);
        if (delay != EFI_SUCCESS) return result == EFI_SUCCESS ? delay : result;
    }
    return result;
}
