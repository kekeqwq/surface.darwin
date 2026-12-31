#ifndef DENALI_EC0_FIELD_DISPLAY_H
#define DENALI_EC0_FIELD_DISPLAY_H
#include "denali_ec0_packet.h"

/* Four independent observations after the final packet delimiter, x=2800..2879.
 * In order: dispatch armed, first interface published, v2 published, returned.
 * No tag for entering third-party code: a pre-call tag cannot prove entry. */
static inline int
denali_field_render(volatile unsigned *row, unsigned pitch, unsigned phase,
    const struct denali_ec0_packet *packet)
{
    if (!row || pitch != 2880 || !(phase & 1) || (phase & ~15u)) return 0;
    if (packet && !denali_ec0_draw(row, pitch, 32, *packet)) return 0;
    for (unsigned y = 0; y < 32; ++y) {
        for (unsigned x = 0; x < 80; ++x) {
            unsigned color = (phase & (1u << (x / 20))) ? 0xff20e040 : 0xffb04040;
            row[y*pitch+2800+x] = y >= 4 && y < 28 && x % 20 < 16 ? color : 0xff000000;
        }
    }
    return 1;
}
#endif
