/* Strict Denali memory exclusions, evaluated on stable post-allocation EFI map. */
#include "denali_window.h"

int denali_publish_stage;
#if defined(DENALI_FIELD_TAIL) && (!defined(DENALI_FIELD_HEAD) || defined(DENALI_SHADOW_TCG))
#error "Denali tail comparison is confined to the hardware return-only field variant"
#endif
#ifdef DENALI_FIELD_HEAD
uint64_t denali_head_detail[4];
/* Clipped tail pages: conventional/standard attrs, conventional/0x100f,
 * conventional/other attrs, other types, and remaining usable tail. */
uint64_t denali_tail_detail[5];
#endif

#define WB UINT64_C(8)
#define CACHE_BITS UINT64_C(31)
#ifdef DENALI_SHADOW_TCG
#define BANK UINT64_C(0x40000000)
#define BANK_END UINT64_C(0x70000000)
#else
#define BANK UINT64_C(0x880000000)
#define BANK_END UINT64_C(0xc00000000)
#endif
#define MAX_MAP_BYTES (128u << 10)

static uint64_t le(const unsigned char *at, unsigned bytes) {
    uint64_t value = 0;
    for (unsigned n = 0; n < bytes; n++) value |= (uint64_t)at[n] << (8 * n);
    return value;
}

static int interval(uint64_t a, uint64_t bytes) {
    return bytes && !((a | bytes) & (DENALI_PAGE - 1)) && bytes <= UINT64_MAX - a;
}

static int add(struct denali_window *w, uint64_t a, uint64_t b) {
    if (a >= b) return 1;
    if (w->count) {
        struct denali_range *last = &w->excluded[w->count - 1];
        uint64_t end = last->base + last->bytes;
        if (a < end) { denali_publish_stage = 101; return 0; }
        if (a == end) {
            last->bytes = b - last->base;
            w->actual -= b - a;
            return 1;
        }
    }
    if (w->count == DENALI_EXCLUSIONS) { denali_publish_stage = 102; return 0; }
    w->excluded[w->count].base = a;
    w->excluded[w->count].bytes = b - a;
    w->count++;
    w->actual -= b - a;
    return 1;
}

int denali_window_project(const void *map, size_t length, size_t stride,
                          uint64_t base, uint64_t head_bytes,
                          const struct denali_range *keep, size_t keep_count,
                          struct denali_window *w) {
    if (!w) { denali_publish_stage = 103; return 0; }
    w->count = 0;
    w->actual = 0;
    for (size_t i = 0; i < DENALI_EXCLUSIONS; i++) {
        w->excluded[i].base = 0;
        w->excluded[i].bytes = 0;
    }
    if (!map || stride < 40 || stride > 128 || stride % 8 || !length || length > MAX_MAP_BYTES || length % stride ||
        base < BANK || base > BANK_END - DENALI_WINDOW_BYTES || (base & ((UINT64_C(2) << 20)-1)) != 0x4000 ||
        !interval(base, head_bytes) || head_bytes <= DENALI_WINDOW_RESERVE_BYTES || head_bytes >= DENALI_WINDOW_BYTES ||
        !keep || !keep_count || keep_count > DENALI_EXCLUSIONS) { denali_publish_stage = 104; return 0; }
    const uint64_t head = base + head_bytes, limit = base + DENALI_WINDOW_BYTES;
    for (size_t k = 0; k < keep_count; k++) {
        const uint64_t a = keep[k].base, n = keep[k].bytes;
        if (!interval(a, n) || (k && keep[k-1].base + keep[k-1].bytes > a) || (a < head && base < a+n)) { denali_publish_stage = 105; return 0; }
    }
#ifdef DENALI_FIELD_HEAD
    for (size_t i = 0; i < 5; ++i) denali_tail_detail[i] = 0;
#endif
    uint64_t cursor = head;
    int seen_head = 0;
    size_t k = 0;
    w->actual = DENALI_WINDOW_BYTES;
    for (size_t off = 0; off < length; off += stride) {
        const unsigned char *d = (const unsigned char *)map + off;
        uint64_t kind = le(d, 4), a = le(d+8, 8), pages = le(d+24, 8), attr = le(d+32, 8);
        if (kind > 15 || le(d+16, 8) || pages > (UINT64_MAX-a)/DENALI_PAGE ||
            !interval(a, pages*DENALI_PAGE)) { denali_publish_stage = 106; return 0; }
        const uint64_t b = a + pages*DENALI_PAGE;
        const int wb = (attr & WB) && !(attr & ~(CACHE_BITS | UINT64_C(0x8000000000000000)));
        if (a < head && base < b) {
            int head_wb = wb;
#ifdef DENALI_FIELD_HEAD
            /* Denali field 02: exact allocated EfiLoaderCode descriptor carries
             * UC|WC|WT|WB|WP capabilities. Shadow only: this does not qualify
             * execution, transfer ownership or change the conventional tail. */
            if (kind == 1 && attr == UINT64_C(0x100f)) head_wb = 1;
#endif
            if (a != base || b != head || (kind != 1 && kind != 2) || !head_wb || seen_head) {
#ifdef DENALI_FIELD_HEAD
                /* Capture only the rejecting descriptor, not physical addresses. */
                denali_head_detail[0] = (a != base) | ((b != head) << 1) |
                    ((kind != 1 && kind != 2) << 2) | ((!head_wb) << 3) | (seen_head << 4);
                denali_head_detail[1] = kind;
                denali_head_detail[2] = pages;
                denali_head_detail[3] = attr;
#endif
                denali_publish_stage = 107;
                return 0;
            }
            seen_head = 1;
        }
        if (b <= head || a >= limit) continue;
        const uint64_t lo = a < head ? head : a, hi = b > limit ? limit : b;
        if (!add(w, cursor, lo)) { denali_publish_stage = 108; return 0; }
#ifdef DENALI_FIELD_HEAD
        denali_tail_detail[kind != 7 ? 3 : wb ? 0 : attr == UINT64_C(0x100f) ? 1 : 2] += (hi-lo)/DENALI_PAGE;
#endif
        int conventional_wb = kind == 7 && wb;
#ifdef DENALI_FIELD_TAIL
        /* Compare this exact capability mask, not arbitrary attributes. The
         * page ownership and effective settings are not established here. */
        if (lo < cursor) { denali_publish_stage = 113; return 0; }
        if (kind == 7 && attr == UINT64_C(0x100f)) conventional_wb = 1;
#endif
        if (!conventional_wb) {
            if (!add(w, lo, hi)) { denali_publish_stage = 109; return 0; }
        } else {
            while (k < keep_count) {
                const uint64_t s = keep[k].base, e = s+keep[k].bytes;
                if (s >= hi) break;
                if (!add(w, s < lo ? lo : s, e < hi ? e : hi)) { denali_publish_stage = 110; return 0; }
                if (e > hi) break;
                k++;
            }
        }
        cursor = hi;
    }
#ifdef DENALI_FIELD_HEAD
    if (!seen_head) { denali_publish_stage = 111; return 0; }
    if (!add(w, cursor, limit)) return 0;
    if (w->actual <= head_bytes) { denali_publish_stage = 112; return 0; }
    denali_tail_detail[4] = (w->actual-head_bytes)/DENALI_PAGE;
    return 1;
#else
    return seen_head && add(w, cursor, limit) && w->actual > head_bytes;
#endif
}
