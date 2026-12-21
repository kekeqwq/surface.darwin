/* Host and EFI share this observer. No allocator, page-table or MMIO operations. */
#ifndef DENALI_MAP_H
#define DENALI_MAP_H
#include <stdint.h>
#include <stddef.h>

#define DENALI_BASE UINT64_C(0x880000000)
#define DENALI_END  UINT64_C(0xc00000000)
#define REQUEST     (UINT64_C(6) << 30)
#define MAP_BYTES   (128u * 1024u)
#define GRANULE     (UINT64_C(2) << 20)

struct observation {
    uint64_t start, size;
};

/* A v1 descriptor may have extra trailing bytes; the firmware controls the stride. */
static inline uint64_t le64(const uint8_t *p) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= (uint64_t)p[i] << (8 * i);
    return value;
}

/* Only report a whole, aligned subrange of ONE descriptor within the measured
 * high bank. Neither the Linux bank nor this sample grants ownership. */
static inline int observe(const uint8_t *map, size_t bytes, size_t stride, uint32_t version,
                          uint64_t bank_end, uint64_t fb, uint64_t fb_size, struct observation *out) {
    out->start = out->size = 0;
    if (!map || !bytes || bytes > MAP_BYTES || version != 1 || stride < 40 || (stride & 7) ||
        bytes % stride || bank_end <= DENALI_BASE || bank_end % GRANULE ||
        !fb_size || fb_size > UINT64_MAX - fb) return 0;
    uint64_t best = 0, start = 0;
    for (size_t i = 0; i < bytes; i += stride) {
        const uint8_t *p = map + i;
        uint32_t type = (uint32_t)le64(p);
        uint64_t lo = le64(p + 8), pages = le64(p + 24), attr = le64(p + 32);
        if ((lo & 4095) || !pages || pages > ((UINT64_MAX - lo) >> 12)) return 0;
        uint64_t hi = lo + (pages << 12);
        /* Check *every* descriptor, even reserved/runtime ones and unordered maps. */
        for (size_t j = 0; j < i; j += stride) {
            uint64_t prev = le64(map + j + 8), length = le64(map + j + 24) << 12;
            if (prev < hi && lo < prev + length) return 0;
        }
        /* ConventionalMemory, WB capable, no attributes outside cache capabilities.
         * Deliberately conservative: reject the whole run on framebuffer overlap. */
        if (type != 7 || !(attr & 8) || (attr & ~UINT64_C(0x1f)) ||
            (lo < fb + fb_size && fb < hi) || hi <= DENALI_BASE || lo >= bank_end) continue;
        if (lo < DENALI_BASE) lo = DENALI_BASE;
        if (hi > bank_end) hi = bank_end;
        lo = (lo + GRANULE - 1) & ~(GRANULE - 1);
        hi &= ~(GRANULE - 1);
        if (hi > lo && hi - lo > best) {
            best = hi - lo;
            start = lo;
        }
    }
    out->start = start;
    out->size = best;
    return 1;
}
#endif
