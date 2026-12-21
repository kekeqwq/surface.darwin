/* Commit only validated exclusions to the pinned DarwinBoot byte layout. */
#include "denali_boot_window.h"

#define APERTURE UINT64_C(32768)
extern int denali_publish_stage;

#define RESERVE DENALI_WINDOW_RESERVE_BYTES

static void put64(unsigned char *to, uint64_t value) {
    for (unsigned n = 0; n < 8; n++) to[n] = (unsigned char)(value >> (8*n));
}

/* Insert the page-rounded GOP keep-out in a sorted non-overlapping list.
 * Merge overlapping or touching intervals; memory reserved by either stays reserved. */
static int sorted_add(struct denali_range *list, size_t *used, uint64_t a, uint64_t b) {
    if (*used) {
        struct denali_range *last = &list[*used-1];
        uint64_t end = last->base+last->bytes;
        if (a < last->base) { denali_publish_stage = 1; return 0; }
        if (a <= end) {
            if (b > end) last->bytes = b-last->base;
            return 1;
        }
    }
    if (*used == DENALI_EXCLUSIONS) { denali_publish_stage = 2; return 0; }
    list[*used].base = a;
    list[*used].bytes = b-a;
    ++*used;
    return 1;
}

int denali_boot_window_publish(const void *map, size_t length, size_t stride,
                               unsigned version, uint64_t head_bytes,
                               const struct denali_gop_snapshot *gop,
                               const struct denali_range *keep, size_t count,
                               const unsigned char *outside, size_t outside_bytes,
                               unsigned char *exclude, size_t exclude_bytes, DARWIN_BOOT_ARGS *args) {
    if (version != 1 || !args || args->Revision != 2 || args->Version != 2 || args->MemorySize != DENALI_WINDOW_BYTES ||
        !exclude || exclude_bytes != 16*DENALI_EXCLUSIONS || !gop || !keep || !count || count >= DENALI_EXCLUSIONS ||
        (outside ? outside_bytes != 16*DENALI_EXCLUSIONS : outside_bytes != 0) ||
        (args->TopOfKernelData & 0x3fff) || args->TopOfKernelData <= args->PhysicalBase ||
        args->TopOfKernelData > UINT64_MAX-RESERVE || args->PhysicalBase > UINT64_MAX-head_bytes ||
        args->TopOfKernelData+RESERVE != args->PhysicalBase+head_bytes) { denali_publish_stage = 3; return 0; }
    for (size_t i = 0; i < outside_bytes; i++) if (outside[i]) { denali_publish_stage = 4; return 0; }
    if (gop->format != 1 || !gop->base || (gop->base & 3) || !gop->width || !gop->height ||
        gop->width > gop->stride_pixels || gop->stride_pixels > APERTURE || gop->height > APERTURE ||
        4*(uint64_t)gop->stride_pixels*gop->height > gop->bytes ||
        gop->base > UINT64_MAX-(DENALI_PAGE-1) || gop->bytes > UINT64_MAX-(DENALI_PAGE-1)-gop->base ||
        args->Video[0] != gop->base || args->Video[1] != 1 || args->Video[2] != 4*(uint64_t)gop->stride_pixels ||
        args->Video[3] != gop->width || args->Video[4] != gop->height || args->Video[5] != 32) { denali_publish_stage = 5; return 0; }
    const uint64_t mask = DENALI_PAGE-1;
    const uint64_t video_start = gop->base & ~mask, video_end = (gop->base+gop->bytes+mask) & ~mask;
    struct denali_range regions[DENALI_EXCLUSIONS];
    size_t used = 0;
    int added = 0;
    for (size_t i = 0; i < count; i++) {
        uint64_t a = keep[i].base, span = keep[i].bytes;
        if (!span || ((a | span) & mask) || span > UINT64_MAX-a ||
            (i && a < keep[i-1].base+keep[i-1].bytes)) { denali_publish_stage = 6; return 0; }
        if (!added && video_start <= a) {
            if (!sorted_add(regions, &used, video_start, video_end)) { denali_publish_stage = 7; return 0; }
            added = 1;
        }
        if (!sorted_add(regions, &used, a, a+span)) { denali_publish_stage = 8; return 0; }
    }
    if (!added && !sorted_add(regions, &used, video_start, video_end)) { denali_publish_stage = 9; return 0; }
    struct denali_window projected;
    if (!denali_window_project(map, length, stride, args->PhysicalBase, head_bytes, regions, used, &projected)) { denali_publish_stage = 10; return 0; }
    for (size_t i = 0; i < DENALI_EXCLUSIONS; i++) {
        put64(exclude+16*i, projected.excluded[i].base);
        put64(exclude+16*i+8, projected.excluded[i].bytes);
    }
    args->MemorySizeActual = projected.actual;
    return 1;
}
