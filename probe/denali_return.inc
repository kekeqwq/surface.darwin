#include "denali_return.h"

/* Single boot CPU, serialized startup thread. The validity word is written
 * last: even a successful zero return is distinct from a BSS default. */
static unsigned stored_result, stored_phase, loads;

void denali_return_save(unsigned result, unsigned phase)
{
    if ((phase & 9u) != 9u || phase > 15 || stored_phase) return;
    stored_result = result;
    stored_phase = phase;
}

/* Bits 0..7 and 8..15 correspond to the existing before/after load marks.
 * They do not encode load success. No pointers, boot args or log payloads. */
void denali_return_note(unsigned step)
{
    if (step >= 72 && step <= 87)
        loads |= 1u << (step-72);
}

static int denali_return_pack(struct denali_ec0_packet *out, unsigned step, unsigned phase)
{
    if (!out || !stored_phase || (stored_phase & phase) != stored_phase || phase > 15 ||
        (step != 111 && step != 54 && step != 59 && step != 46) ||
        (step == 111 && phase != stored_phase) || ((loads >> 8) & ~loads)) return 0;
    const unsigned first = 0xd1a00000u | (stored_phase << 16) | loads;
    const unsigned header = 0xf000u | (phase << 8) | step;
    out->offset = first;
    out->instruction = stored_result;
    out->context = (header << 16) | denali_ec0_crc(first, stored_result, header);
    return 1;
}

void denali_return_draw(volatile unsigned *row, unsigned step, unsigned phase)
{
    struct denali_ec0_packet record;
    if (denali_return_pack(&record, step, phase))
        denali_field_render(row, 2880, phase, &record);
}
