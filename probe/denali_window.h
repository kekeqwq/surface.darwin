/* Pure final-map projection for a future Denali loader variant. No EFI calls. */
#ifndef DENALI_WINDOW_H
#define DENALI_WINDOW_H

#include <stddef.h>
#include <stdint.h>

#define DENALI_EXCLUSIONS 64u
#define DENALI_PAGE 4096u
#ifdef DENALI_SHADOW_TCG
#define DENALI_WINDOW_BYTES (UINT64_C(256) << 20)
#define DENALI_WINDOW_RESERVE_BYTES (UINT64_C(32) << 20)
#else
#define DENALI_WINDOW_BYTES (UINT64_C(6) << 30)
#define DENALI_WINDOW_RESERVE_BYTES (DENALI_WINDOW_BYTES / 64)
#endif

struct denali_range {
    uint64_t base;
    uint64_t bytes;
};

struct denali_window {
    struct denali_range excluded[DENALI_EXCLUSIONS];
    uint64_t actual;
    size_t count;
};

/* Map must be the ordered, final EFI descriptor buffer (pre-EBS VA == 0), with
 * an exact WB EfiLoaderCode head. Keep-outs are explicitly sorted and already
 * page-rounded (including the complete GOP aperture if present). On failure
 * discard the output: no EBS or XNU handoff. Output must not alias either input.
 * No ownership is established here. */
int denali_window_project(const void *map, size_t length, size_t stride,
                          uint64_t base, uint64_t head_bytes,
                          const struct denali_range *keep, size_t keep_count,
                          struct denali_window *window);

#endif
