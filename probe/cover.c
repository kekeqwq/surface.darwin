/* Adapt the two measured Denali descriptor layouts to the pinned SP11 decoders. No feature writes. */
#include "cover.h"

static int ready(const struct cover_input *st, const struct cover_sink *out)
{
    return st && st->keys.nkeys <= 6 && out && out->key && out->pointer && out->scroll;
}

static uint16_t word(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static int keyboard(struct cover_input *st, const struct cover_sink *out, const uint8_t *p, size_t len)
{
    if (p[0] == 3) {
        if (len != 3) return COVER_INVALID;
        uint16_t usage = word(p + 1);
        /* The source consumer array extends to 0x3ff; the bridge only advertises through 0x2ff. */
        if (usage > 0x3ff) return COVER_INVALID;
        if (usage != st->consumer && st->consumer) out->key(out->ctx, 12, st->consumer, 0);
        if (usage > 0x2ff) {
            st->consumer = 0;
            return COVER_OTHER;
        }
        if (usage && usage != st->consumer) out->key(out->ctx, 12, usage, 1);
        st->consumer = usage;
        return COVER_ACCEPTED;
    }
    if (p[0] != 1) return COVER_OTHER;
    if (len != 24) return COVER_INVALID;
    /* Scan all 22 positions, including zero-filled gaps. Never fake releases from a truncated array. */
    uint8_t compact[8] = {1, p[1]};
    unsigned n = 2;
    for (unsigned i = 2; i < 24; ++i) {
        uint8_t key = p[i];
        if (!key) continue;
        if (key <= 3) return COVER_ROLLOVER;
        if (key > 0x91) return COVER_INVALID;
        unsigned j = 2;
        while (j < n && compact[j] != key) ++j;
        if (j < n) continue;
        if (n == sizeof(compact)) return COVER_ROLLOVER;
        compact[n++] = key;
    }
    return sam_kbd_decode(&st->keys, compact, sizeof(compact), out->key, out->ctx) >= 0 ? COVER_ACCEPTED : COVER_INVALID;
}

static void release_pad(struct cover_input *st, const struct cover_sink *out)
{
    if (st->pad.prev_buttons || st->pad.mode == 2) out->pointer(out->ctx, 0, 0, 0);
    st->pad = (struct sam_ptp_state){0};
}

static int touchpad(struct cover_input *st, const struct cover_sink *out, const uint8_t *p, size_t len)
{
    if (p[0] == 2) {
        if (len != 4 || p[1] > 3 || p[2] == 128 || p[3] == 128) return COVER_INVALID;
        st->pad = (struct sam_ptp_state){0};
        st->pad.prev_buttons = p[1];
        return sam_ptr_decode(p, len, out->pointer, out->ctx) ? COVER_ACCEPTED : COVER_INVALID;
    }
    if (p[0] != 4) return COVER_OTHER;
    if (len != 30 || p[28] > 5 || p[29] > 1) return COVER_INVALID;
    /* Five parallel slots, not the 0x81 two-slot hybrid wire format. Only the first count
     * are current. Treat lift and lost confidence as inactive. Preserve IDs across reordering. */
    const uint8_t *slots[6] = {0};
    unsigned active = 0;
    for (unsigned i = 0; i < p[28]; ++i) {
        const uint8_t *q = p + 1 + 5 * i;
        if ((q[0] & 3u) != 3u) continue;
        unsigned id = q[0] >> 2;
        if (id > 5 || slots[id] || word(q + 1) > 1924 || word(q + 3) > 1049) return COVER_INVALID;
        slots[id] = q;
        ++active;
    }
    /* The first release supports relative pointing, not 3/4/5-finger gesture recognition. */
    if (active > 2) {
        release_pad(st, out);
        return COVER_MULTIPLE;
    }
    uint8_t sample[15] = {0x81};
    unsigned cursor = 1;
    for (unsigned id = 0; id < 6; ++id) {
        if (slots[id]) {
            /* The hybrid decoder treats a second (0,0) as missing. Our validated active slots
             * have an explicit count and tip. Bias every internal X by one, preserving relative
             * and centroid deltas including for a legitimate top-left contact. */
            uint16_t x = (uint16_t)(word(slots[id] + 1) + 1u);
            sample[cursor++] = slots[id][0];
            sample[cursor++] = (uint8_t)x;
            sample[cursor++] = (uint8_t)(x >> 8);
            sample[cursor++] = slots[id][3];
            sample[cursor++] = slots[id][4];
        }
    }
    sample[11] = p[26];
    sample[12] = p[27];
    sample[13] = (uint8_t)active;
    sample[14] = p[29];
    /* The relative bridge clears accumulated fractional scroll on pointer delivery. */
    if (st->pad.mode == 2 && !st->pad.prev_buttons && !p[29] &&
        (active != 2 || (sample[1] >> 2) != st->pad.prev_id0 || (sample[6] >> 2) != st->pad.prev_id1))
        out->pointer(out->ctx, 0, 0, 0);
    return sam_ptp_decode(&st->pad, sample, sizeof(sample), out->pointer, out->scroll, out->ctx)
        ? COVER_ACCEPTED : COVER_INVALID;
}

int cover_report(struct cover_input *st, const struct cover_sink *out, const struct sam_command *cmd,
                 const uint8_t *data, size_t len)
{
    if (!ready(st, out) || !cmd || !data || !len) return COVER_INVALID;
    /* KIP -> host, event registration requested with RQID 0x15. A test contract, not a wire capture. */
    if (cmd->tc != 0x15 || cmd->tid != 0 || cmd->sid != 2 || cmd->rqid != 0x15 || cmd->cid != 0) return COVER_OTHER;
    if (cmd->iid == 1) return keyboard(st, out, data, len);
    if (cmd->iid == 3) return touchpad(st, out, data, len);
    return COVER_OTHER;
}

int cover_release(struct cover_input *st, const struct cover_sink *out)
{
    if (!ready(st, out)) return COVER_INVALID;
    sam_kbd_release_all(&st->keys, out->key, out->ctx);
    if (st->consumer) out->key(out->ctx, 12, st->consumer, 0);
    release_pad(st, out);
    *st = (struct cover_input){0};
    return COVER_ACCEPTED;
}
