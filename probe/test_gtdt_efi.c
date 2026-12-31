/* Isolated test app for QEMU. Never part of the field menu. */
#include <Uefi.h>
#include <IndustryStandard/Acpi65.h>
#define DENALI_GTDT_EFI 1
#include "denali_timer_gtdt.h"

typedef EFI_ACPI_6_5_GENERIC_TIMER_DESCRIPTION_TABLE GT;
_Static_assert(offsetof(GT, VirtualTimerGSIV) == 64 && offsetof(GT, VirtualTimerFlags) == 68 &&
               offsetof(GT, NonSecurePL1TimerGSIV) == 56 && sizeof(GT) == 104, "GTDT prefix");
static EFI_MEMORY_DESCRIPTOR buffer[4096];
static EFI_MEMORY_DESCRIPTOR *volatile scratch = buffer;

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st) {
    (void)image;
    struct timer_gtdt t;
    enum gtdt_status rc = denali_efi_gtdt(st, scratch, sizeof(buffer), &t);
    CHAR16 *line = L"GTDT rejected\r\n";
    if (rc == GTDT_NO_ACPI) line = L"GTDT no ACPI\r\n";
    if (rc == GTDT_OK && t.virtual_id == 27 && t.physical_id == 30 && !(t.flags & 1))
        line = L"GTDT virtual=27 physical=30 level\r\n";
    st->ConOut->OutputString(st->ConOut, line);
    return EFI_SUCCESS;
}
