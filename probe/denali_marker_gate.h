/* Synthetic marker only. No Boot Services table, map allocation, or XNU API. */
#ifndef DENALI_MARKER_GATE_H
#define DENALI_MARKER_GATE_H
#include <Uefi.h>
#include "denali_boot_window.h"

/* Only REFUSE is a normal return to the loader. PARK and ENTER are terminal.
 * Caller supplies a dedicated preallocated map buffer, and snapshots from the
 * actual allocation, loaded marker and GOP. No callback may log or allocate. */
enum marker_action { MARKER_REFUSE, MARKER_PARK, MARKER_ENTER };
struct marker_request {
    EFI_HANDLE image;
    EFI_GET_MEMORY_MAP get_map;
    EFI_EXIT_BOOT_SERVICES leave;
    EFI_MEMORY_DESCRIPTOR *map;
    UINTN capacity;
    UINT64 base, allocated, args_pa, entry_pa;
    const DARWIN_BOOT_ARGS *args;
    struct denali_gop_snapshot gop;
};
enum marker_action denali_marker_gate(const struct marker_request *request);
#endif
