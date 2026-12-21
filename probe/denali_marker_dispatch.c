/* Isolated terminal path. No UEFI table access after the gate. */
#include "denali_marker_dispatch.h"

VOID EFIAPI DarwinEnter(UINT64 args, UINT64 entry, UINT64 base, UINT64 size,
                       UINT64 video, UINT64 video_bytes);
#ifdef MARKER_DISPATCH_HOST_TEST
extern void marker_test_park(void);
#else
static void marker_test_park(void) {
    __asm__ volatile ("msr daifset, #15\n1: wfe\nb 1b" ::: "memory");
    __builtin_unreachable();
}
#endif

void denali_marker_dispatch(const struct marker_request *r) {
    /* Freeze all branch arguments before any firmware exit callback. */
    const UINT64 args = r->args_pa, entry = r->entry_pa;
    const UINT64 base = r->base, head = r->allocated;
    const UINT64 video = r->gop.base, bytes = r->gop.bytes;
    enum marker_action action = denali_marker_gate(r);
    if (action == MARKER_REFUSE) return;
    if (action == MARKER_ENTER) DarwinEnter(args, entry, base, head, video, bytes);
    /* Includes unexpected actions and even an unexpected DarwinEnter return. */
    for (;;) marker_test_park();
}
