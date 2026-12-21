/* Pre-exit only. Require a fresh keystroke, never a queued menu selection. */
#ifndef DENALI_MARKER_CONFIRM_H
#define DENALI_MARKER_CONFIRM_H
#include <Uefi.h>
static BOOLEAN MarkerConfirmed(EFI_SIMPLE_TEXT_INPUT_PROTOCOL *in, EFI_STALL stall) {
    EFI_INPUT_KEY key;
    if (!in || !in->ReadKeyStroke || !stall || in->ReadKeyStroke(in, &key) != EFI_NOT_READY)
        return FALSE;
    for (UINTN tick = 0; tick < 300; ++tick) {
        if (stall(100000) != EFI_SUCCESS) return FALSE;
        EFI_STATUS s = in->ReadKeyStroke(in, &key);
        if (s == EFI_NOT_READY) continue;
        return s == EFI_SUCCESS && !key.ScanCode && (key.UnicodeChar == 'M' || key.UnicodeChar == 'm');
    }
    return FALSE;
}
#endif
