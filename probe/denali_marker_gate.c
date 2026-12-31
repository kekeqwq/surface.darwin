/* Restricted to one fixed terminal probe layout per build.
 * Never iterate across or flush the 6 GiB projection. No page ownership claim. */
#include "denali_marker_gate.h"

#define BASE UINT64_C(0x880004000)
#ifdef DENALI_FIRST_CPU_ONLY
#define HEAD UINT64_C(0xe878000)
#define ARGS_OFFSET UINT64_C(0x8804000)
#ifdef DENALI_C_ENTRY_ONLY
#define ENTRY_OFFSET UINT64_C(0x4b92488)
#else
#define ENTRY_OFFSET UINT64_C(0x4b93488)
#endif
#else
#define HEAD UINT64_C(0x6008000)
#define ARGS_OFFSET 0x4000
#define ENTRY_OFFSET 512
#endif
#define END (BASE + HEAD)
#define FB UINT64_C(0xe4800000)
#define MAX_MAP (128u << 10)

#ifdef DENALI_TIMER_PAIR
#if defined(DENALI_FIRST_CPU_ONLY) || !defined(DENALI_FIELD_HEAD) || !defined(DENALI_FIELD_TAIL)
#error The PAIR mailbox is exclusive to the synthetic one-page Denali marker
#endif
#include "denali_timer_pair.h"
#define PAIR_OFFSET 0x3000
_Static_assert(PAIR_OFFSET >= 4096 && PAIR_OFFSET + sizeof(struct pair_record) <= ARGS_OFFSET &&
               ARGS_OFFSET - PAIR_OFFSET == 4096, "PAIR must be in alignment padding");
#endif

static int layout(const struct marker_request *r) {
    const DARWIN_BOOT_ARGS *a = r->args;
    const struct denali_gop_snapshot *g = &r->gop;
    return a && r->base == BASE && r->allocated == HEAD && r->args_pa == BASE+ARGS_OFFSET &&
        r->entry_pa == BASE+ENTRY_OFFSET && a->Revision == 2 && a->Version == 2 &&
        a->PhysicalBase == BASE && a->VirtualBase == UINT64_C(0xfffffff007004000) &&
        a->MemorySize == DENALI_WINDOW_BYTES && a->TopOfKernelData == END-DENALI_WINDOW_RESERVE_BYTES &&
        g->base == FB && g->width == 2880 && g->height == 1920 && g->stride_pixels == 2880 &&
        g->format == 1 && g->bytes >= 11520u*1920u && g->bytes <= BASE-FB &&
        a->Video[0] == FB && a->Video[1] == 1 && a->Video[2] == 11520 &&
        a->Video[3] == 2880 && a->Video[4] == 1920 && a->Video[5] == 32;
}

static int final_head(const struct marker_request *r, UINTN size, UINTN stride, UINT32 version) {
    if (version != EFI_MEMORY_DESCRIPTOR_VERSION || !size || size > r->capacity ||
        stride < sizeof(EFI_MEMORY_DESCRIPTOR) || stride > 128 || stride % 8 || size % stride) return 0;
    int found = 0;
    for (UINTN i = 0; i < size; i += stride) {
        const EFI_MEMORY_DESCRIPTOR *d = (const void *)((const UINT8 *)r->map+i);
        UINT64 start = d->PhysicalStart;
        if (d->VirtualStart || (start & 4095) || !d->NumberOfPages ||
            d->NumberOfPages > (MAX_UINT64-start)/4096) return 0;
        UINT64 end = start + 4096*d->NumberOfPages;
        if (start >= END || end <= BASE) continue;
        if (found || start != BASE || end != END || d->Type != EfiLoaderCode ||
            d->Attribute != (EFI_MEMORY_WP | EFI_MEMORY_WB | EFI_MEMORY_WT | EFI_MEMORY_WC | EFI_MEMORY_UC)) return 0;
        found = 1;
    }
    return found;
}

enum marker_action denali_marker_gate(const struct marker_request *r) {
    if (!r || !r->image || !r->map || ((UINTN)r->map & 7) || !r->capacity || r->capacity > MAX_MAP ||
        !r->get_map || !r->leave || !layout(r)) return MARKER_REFUSE;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        UINTN size = r->capacity, key = 0, stride = 0;
        UINT32 version = 0;
        EFI_STATUS status = r->get_map(&size, r->map, &key, &stride, &version);
        if (status != EFI_SUCCESS || !layout(r) || !final_head(r, size, stride, version))
            return attempt ? MARKER_PARK : MARKER_REFUSE;
#ifdef DENALI_TIMER_PAIR
        volatile struct pair_record *slot = (volatile struct pair_record *)(UINTN)(BASE + PAIR_OFFSET);
        if ((UINTN)r->args != r->args_pa || !pair_ready(slot))
            return attempt ? MARKER_PARK : MARKER_REFUSE;
        status = pair_leave(r->leave, r->image, key, slot, attempt + 1);
#else
        status = r->leave(r->image, key);
#endif
        if (status == EFI_SUCCESS) return MARKER_ENTER;
        if (status != EFI_INVALID_PARAMETER) return MARKER_PARK;
    }
    return MARKER_PARK;
}
