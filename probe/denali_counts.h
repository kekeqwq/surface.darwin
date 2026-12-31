#ifndef DENALI_COUNTS_H
#define DENALI_COUNTS_H
#include "denali_ec0_field_display.h"

/* Read the existing XNU post-success counters on the boot CPU, not the
 * trust-cache buffers or AMFI state. These are definitions in kern_trustcache.c.
 * No counter, boolean or display result is an input to a boot decision. */
extern unsigned num_static_trust_caches, num_engineering_trust_caches;
extern _Bool trust_cache_static_init, trust_cache_static_loaded;

static int
denali_counts_pack(struct denali_ec0_packet *out, unsigned step, unsigned phase,
    unsigned saved, unsigned result)
{
    if (!out || step < 46 || step > 49 || (saved & 9) != 9 ||
        phase > 15 || (saved & phase) != saved) return 0;
    const unsigned fixed = num_static_trust_caches;
    const unsigned engineering = num_engineering_trust_caches;
    /* 0xff is a saturation sentinel. Never truncate an unexpected count to zero. */
    const unsigned first = 0xd2800000u | ((unsigned)trust_cache_static_init << 20) |
        ((unsigned)trust_cache_static_loaded << 21) | (saved << 16) |
        ((fixed < 255 ? fixed : 255) << 8) | (engineering < 255 ? engineering : 255);
    const unsigned header = 0xf000u | (phase << 8) | step;
    out->offset = first;
    out->instruction = result;
    out->context = (header << 16) | denali_ec0_crc(first, result, header);
    return 1;
}
#endif
