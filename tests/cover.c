/* Test only synthetic input. No device or file access. */
#include <assert.h>
#include <stdio.h>
#define DENALI_COVER_TEST 1
#include "cover_stream.h"

static void key(void *ctx, uint32_t page, uint32_t usage, uint32_t down)
{
    assert(sample(ctx, 1, (int32_t)page, (int32_t)usage, down));
}
static void pointer(void *ctx, int32_t x, int32_t y, uint32_t buttons)
{
    assert(sample(ctx, 2, x, y, buttons));
}
static void scroll(void *ctx, int32_t v, int32_t h)
{
    assert(sample(ctx, 3, v, h, 0));
}

static void controls(void)
{
    struct cover_test t = {0};
    t.sink = (struct cover_sink){&t, key, pointer, scroll};
    struct sam_command k = {21, 0, 2, 1, 21, 0}, p = {21, 0, 2, 3, 21, 0};
    uint8_t last[24] = {1, [23]=4}, touch[30] = {4, 3, 100, 0, 50, [28]=1, [29]=1};
    struct sam_kbd_state raw = {0};
    struct sam_ptp_state ptp = {0};
    /* Real unmodified decoders miss both of these packets. Do not relax these controls. */
    assert(sam_kbd_decode(&raw, last, sizeof(last), key, &t) == 0 && !raw.nkeys);
    assert(sam_ptp_decode(&ptp, touch, sizeof(touch), pointer, scroll, &t) == 0);
    assert(sam_ptr_decode(touch, sizeof(touch), pointer, &t) == 0 && !t.events);
    assert(cover_report(NULL, &t.sink, &k, last, sizeof(last)) == COVER_INVALID);
    assert(cover_report(&t.state, NULL, &k, last, sizeof(last)) == COVER_INVALID);
    assert(cover_report(&t.state, &t.sink, NULL, last, sizeof(last)) == COVER_INVALID);
    assert(cover_report(&t.state, &t.sink, &k, NULL, sizeof(last)) == COVER_INVALID);
    for (size_t i = 0; i < 24; ++i) assert(cover_report(&t.state, &t.sink, &k, last, i) == COVER_INVALID);
    for (size_t i = 0; i < 30; ++i) assert(cover_report(&t.state, &t.sink, &p, touch, i) == COVER_INVALID);
    last[1] = 2;
    assert(cover_report(&t.state, &t.sink, &k, last, 24) == COVER_ACCEPTED && t.events == 2);
    struct cover_input before = t.state;
    struct sam_command wrong[] = {{3,0,2,1,21,0}, {21,2,2,1,21,0}, {21,0,0,1,21,0},
                                  {21,0,2,2,21,0}, {21,0,2,1,22,0}, {21,0,2,1,21,1}};
    last[1] = last[23] = 0;
    for (unsigned i = 0; i < COVER_COUNT(wrong); ++i)
        assert(cover_report(&t.state, &t.sink, &wrong[i], last, 24) == COVER_OTHER);
    last[23] = 0x92;
    assert(cover_report(&t.state, &t.sink, &k, last, 24) == COVER_INVALID);
    for (unsigned i = 0; i < 6; ++i) {
        uint8_t bad[30];
        memcpy(bad, touch, sizeof(bad));
        switch (i) {
        case 0: bad[28] = 6; break;
        case 1: bad[1] = 27; break;
        case 2: bad[3] = 8; break;
        case 3: bad[5] = 5; break;
        case 4: bad[29] = 2; break;
        case 5: bad[6] = 3; bad[28] = 2; break;
        }
        assert(cover_report(&t.state, &t.sink, &p, bad, 30) == COVER_INVALID);
    }
    assert(!memcmp(&before, &t.state, sizeof(before)) && t.events == 2);
    t.state.keys.nkeys = 7;
    assert(cover_release(&t.state, &t.sink) == COVER_INVALID && t.events == 2);
}

static const struct sample_event edge[] = {
    {1, 12, 767, 1}, {1, 12, 767, 0}, {1, 12, 1, 1}, {1, 12, 1, 0},
    {2, -127, 127, 3}, {2, 0, 0, 0}, {2, 0, 0, 2}, {2, 0, 0, 0},
    {3, 32768, -32768, 0}, {2, 0, 0, 0}, {2, 0, 0, 0}, {2, 0, 0, 1}, {2, 0, 0, 0}
};
static void check_edge(void *ctx, unsigned kind, int32_t a, int32_t b, uint32_t c)
{
    unsigned *i = ctx;
    assert(*i < COVER_COUNT(edge));
    const struct sample_event *s = &edge[(*i)++];
    assert(s->kind == kind && s->a == a && s->b == b && s->c == c);
}
static void edge_key(void *ctx, uint32_t page, uint32_t usage, uint32_t down)
{
    check_edge(ctx, 1, (int32_t)page, (int32_t)usage, down);
}
static void edge_pointer(void *ctx, int32_t x, int32_t y, uint32_t buttons)
{
    check_edge(ctx, 2, x, y, buttons);
}
static void edge_scroll(void *ctx, int32_t v, int32_t h)
{
    check_edge(ctx, 3, v, h, 0);
}
static void boundaries(void)
{
    unsigned i = 0;
    struct cover_input state = {0};
    struct cover_sink sink = {&i, edge_key, edge_pointer, edge_scroll};
    struct sam_command k = {21, 0, 2, 1, 21, 0}, p = {21, 0, 2, 3, 21, 0};
    uint8_t consumer[] = {3, 255, 2};
    assert(cover_report(&state, &sink, &k, consumer, 2) == COVER_INVALID);
    for (unsigned n = 0; n < 2; ++n) assert(cover_report(&state, &sink, &k, consumer, 3) == COVER_ACCEPTED);
    assert(i == 1 && state.consumer == 767);
    consumer[2] = 4;
    assert(cover_report(&state, &sink, &k, consumer, 3) == COVER_INVALID && state.consumer == 767);
    consumer[2] = 0; consumer[1] = 1;
    assert(cover_report(&state, &sink, &k, consumer, 3) == COVER_ACCEPTED && i == 3);
    consumer[2] = 3;
    assert(cover_report(&state, &sink, &k, consumer, 3) == COVER_OTHER && !state.consumer && i == 4);
    uint8_t mouse[] = {2, 3, 129, 127};
    assert(cover_report(&state, &sink, &p, mouse, 4) == COVER_ACCEPTED);
    for (unsigned j = 1; j <= 3; ++j) {
        uint8_t bad[] = {2, 0, 0, 0};
        bad[j] = j == 1 ? 4 : 128;
        assert(cover_report(&state, &sink, &p, bad, 4) == COVER_INVALID);
    }
    assert(state.pad.prev_buttons == 3 && cover_release(&state, &sink) == COVER_ACCEPTED && i == 6);
    /* Valid ID 5 at (0,0) is not a hybrid continuation packet or uninitialized padding. */
    uint8_t pad[30] = {4, 3, 100, 0, 100, 0, 23, [28]=2, [29]=1};
    assert(cover_report(&state, &sink, &p, pad, 30) == COVER_ACCEPTED && state.pad.mode == 2);
    pad[29] = 0;
    assert(cover_report(&state, &sink, &p, pad, 30) == COVER_ACCEPTED && i == 8);
    pad[2] = 80; pad[4] = 120;
    assert(cover_report(&state, &sink, &p, pad, 30) == COVER_ACCEPTED && i == 9);
    pad[6] = 19; /* Different pair: clear old fractional scroll without a delta. */
    assert(cover_report(&state, &sink, &p, pad, 30) == COVER_ACCEPTED && i == 10);
    pad[6] = 18; /* Tip with no confidence returns to one contact. */
    assert(cover_report(&state, &sink, &p, pad, 30) == COVER_ACCEPTED && state.pad.mode == 1 && i == 11);
    pad[29] = 1;
    assert(cover_report(&state, &sink, &p, pad, 30) == COVER_ACCEPTED && state.pad.prev_buttons == 1);
    pad[6] = 19; pad[11] = 7; pad[28] = 3;
    assert(cover_report(&state, &sink, &p, pad, 30) == COVER_MULTIPLE && !state.pad.mode && !state.pad.prev_buttons);
    assert(cover_release(&state, &sink) == COVER_ACCEPTED && i == COVER_COUNT(edge));
}

int main(void)
{
    controls();
    boundaries();
    assert(sizeof(wire_bad) == sizeof(wire_ok) && COVER_COUNT(sample_reports) + 1 == COVER_COUNT(sample_events));
    for (unsigned n = 1; n <= 256; ++n) {
        for (int corrupt = 0; corrupt <= 1; ++corrupt) {
            struct cover_test t = {0};
            t.sink = (struct cover_sink){&t, key, pointer, scroll};
            int rc = run_samples(&t, n, corrupt);
            if (rc) fprintf(stderr, "chunk=%u rc=%d frames=%u events=%u\n", n, rc, t.frames, t.events);
            assert(!rc);
        }
    }
    printf("PASS: %zu frames, %zu events, 256 fragment sizes, CRC and detached controls\n",
           COVER_COUNT(frame_specs), COVER_COUNT(sample_events));
}
