#ifndef DENALI_EC0_PACKET_H
#define DENALI_EC0_PACKET_H

/* A bounded, non-address-bearing diagnostic. The word is an input from
 * XNU's existing successful COPYIN; this encoder NEVER dereferences ELR. */
#define DENALI_EC0_KC_BYTES 0x8804000U
struct denali_ec0_packet {
    unsigned offset, instruction, context;
};

/* CRC-16/CCITT-FALSE over the two little-endian words and the high half of
 * the third. Detects transcription errors, not an authentication mechanism. */
static inline unsigned
denali_ec0_crc(unsigned first, unsigned second, unsigned header)
{
    unsigned crc = 0xffff;
    for (unsigned i = 0; i < 10; i++) {
        unsigned word = i < 4 ? first : i < 8 ? second : header;
        crc ^= ((word >> (8 * (i & 3))) & 255) << 8;
        for (unsigned j = 0; j < 8; j++)
            crc = ((crc << 1) ^ ((crc & 0x8000) ? 0x1021 : 0)) & 0xffff;
    }
    return crc;
}

/* Only 64-bit EL1t/h, EC=Unknown with RES0 ISS, intact KC and no slide.
 * PSTATE: report saved mode and DAIF only. FPEN was sampled on entry to
 * the observer, not from the faulting instruction's saved state. */
static inline int
denali_ec0_pack(struct denali_ec0_packet *out, unsigned long long base, unsigned long long end,
    unsigned long long pc, unsigned long long esr, unsigned psr, unsigned fpen, unsigned instruction)
{
    if (!out || base != 0xfffffff007004000ULL || end != base + DENALI_EC0_KC_BYTES ||
        pc < base || pc >= end || (pc & 3) || (esr != 0 && esr != 0x02000000) ||
        ((psr & 31) != 4 && (psr & 31) != 5) || fpen > 3) return 0;
    unsigned first = 0xa0000000 | (unsigned)(pc - base);
    unsigned header = 0xd000 | ((unsigned)(esr >> 25) << 11) | (fpen << 9) |
        (((psr >> 6) & 15) << 5) | (psr & 31);
    out->offset = first;
    out->instruction = instruction;
    out->context = (header << 16) | denali_ec0_crc(first, instruction, header);
    return 1;
}

/* QEMU: only the last eight scanlines below the 37-row text console.
 * A host-only geometry test also covers the existing 32-line, 2880-wide
 * error bank. x < 128 (including the status label) is never touched. */
static inline int
denali_ec0_draw(volatile unsigned *row, unsigned pitch, unsigned height, struct denali_ec0_packet p)
{
    if (!row || !((pitch == 800 && height == 8) || (pitch == 2880 && height == 32))) return 0;
    const unsigned scale = pitch == 800 ? 1 : 4;
    for (unsigned i = 0; i < 98; ++i) {
        unsigned n = i == 97 ? 95 : i ? i-1 : 0;
        unsigned slot = i + n/8 + n/32;
        unsigned word = n < 32 ? p.offset : n < 64 ? p.instruction : p.context;
        unsigned color = i == 0 ? 0xff20e040 : i == 97 ? 0xffd040ff :
            (word >> (n & 31)) & 1 ? 0xff00e0ff : 0xffffb020;
        volatile unsigned *cell = row + 128 + slot*6*scale;
        for (unsigned y = 0; y < height; y++) {
            for (unsigned x = 0; x < 6*scale; x++)
                cell[y*pitch+x] = x < 5*scale && y >= scale && y < height-scale ? color : 0xff000000;
        }
    }
    return 1;
}
#endif
