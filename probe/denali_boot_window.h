/* Offline-tested adapter to the pinned DarwinBoot boot_args ABI. */
#ifndef DENALI_BOOT_WINDOW_H
#define DENALI_BOOT_WINDOW_H

#include "denali_window.h"
#include "BootArgs.h"

struct denali_gop_snapshot {
    uint64_t base, bytes;
    uint32_t width, height, stride_pixels, format;
};

/* All memory is caller-owned and argument regions must not alias. Supply GOP mode
 * and verified DMA/firmware keep-outs captured before the final GetMemoryMap.
 * The exclusion ADT property must have exactly 64 pairs. If an outside ADT
 * property exists it must already be all-zero and remain so. Failed validation
 * writes nothing to args or ADT. Does not authorize or invoke ExitBootServices. */
int denali_boot_window_publish(const void *map, size_t length, size_t stride,
                               unsigned version, uint64_t head_bytes,
                               const struct denali_gop_snapshot *gop,
                               const struct denali_range *keep, size_t count,
                               const unsigned char *outside, size_t outside_bytes,
                               unsigned char *exclude, size_t exclude_bytes, DARWIN_BOOT_ARGS *args);

#endif
