#ifndef DENALI_DEBUG_REQUEST_H
#define DENALI_DEBUG_REQUEST_H
#include "denali_ec0_packet.h"
/* Input values are never dereferenced. Never emit addresses outside the fixed
 * fileset; low 28 bits are an offset, or an invalid sentinel. */
static inline unsigned
denali_request_offset(unsigned long long p, unsigned align)
{
    const unsigned long long base = 0xfffffff007004000ULL;
    return p >= base && p-base < DENALI_EC0_KC_BYTES && !(p & align) ? (unsigned)(p-base) : 0xfffffff;
}

static inline int
denali_request_pack(struct denali_ec0_packet *out, unsigned phase, unsigned operation,
    unsigned long long caller, unsigned long long fallback, unsigned long long format, unsigned long long message)
{
    if (!out || !(phase & 1) || (phase & ~7u) || operation > 5) return 0;
    unsigned off = denali_request_offset(caller, 3);
    unsigned primary = off != 0xfffffff;
    if (!primary) off = denali_request_offset(fallback, 3);
    unsigned first = 0xb0000000 | off;
    unsigned second = 0xc0000000 | denali_request_offset(format ? format : message, 0);
    unsigned header = 0xe000 | (phase << 8) | (operation << 4) | (primary << 3) |
        ((caller != 0) << 2) | ((format != 0) << 1) | (message != 0);
    out->offset = first;
    out->instruction = second;
    out->context = (header << 16) | denali_ec0_crc(first, second, header);
    return 1;
}
#endif
