/* Test only. The only RX sources are two compile-time constants; ACK bytes never leave memory. */
#ifndef DENALI_COVER_TEST
#error "isolated cover test only"
#endif
#include "cover.h"
#include <string.h>
struct frame_spec { uint8_t kind, seq; int status; unsigned events; uint8_t ack[10]; };
struct sample_event { unsigned kind; int32_t a, b; uint32_t c; };
struct sample_report { unsigned count; uint8_t bytes[9]; };
#include "cover_vectors.h"
#define COVER_COUNT(a) (sizeof(a)/sizeof((a)[0]))

struct cover_test {
    struct cover_input state;
    struct cover_sink sink;
    struct sam_parser parser;
    uint8_t buffer[1024];
    unsigned frames, ack, events, mismatches;
};

static int sample(struct cover_test *t, unsigned kind, int32_t a, int32_t b, uint32_t c)
{
    if (t->events < COVER_COUNT(sample_events)) {
        const struct sample_event *e = &sample_events[t->events++];
        if (e->kind == kind && e->a == a && e->b == b && e->c == c) return 1;
    }
    ++t->mismatches;
    return 0;
}

static int run_samples(struct cover_test *t, size_t chunk, int corrupt)
{
    const uint8_t *wire = corrupt ? wire_bad : wire_ok;
    struct sam_parser *parser = &t->parser;
    if (!chunk || chunk > 256 || t->frames || t->events || t->mismatches || t->ack ||
        sam_parser_init(parser, t->buffer, sizeof(t->buffer), 512) != SAM_OK) return 1;
    for (size_t offset = 0; offset < sizeof(wire_ok);) {
        size_t n = sizeof(wire_ok)-offset;
        if (n > chunk) n = chunk;
        if (sam_parser_push(parser, wire + offset, n) != n) return 2;
        offset += n;
        struct sam_frame f;
        int rc;
        while ((rc = sam_parser_next(parser, &f)) == SAM_OK) {
            if (corrupt || t->frames >= COVER_COUNT(frame_specs)) return 3;
            const struct frame_spec *spec = &frame_specs[t->frames++];
            if (f.type != spec->kind || f.seq != spec->seq) return 4;
            if (f.type == SAM_FRAME_DATA_SEQ) {
                uint8_t ack[10];
                size_t len = 0;
                if (sam_build_ack(ack, sizeof(ack), f.seq, &len) != SAM_OK || len != sizeof(ack) ||
                    memcmp(ack, spec->ack, len)) return 5;
                ++t->ack;
            }
            struct sam_command command;
            const uint8_t *data = NULL;
            size_t size = 0;
            if (sam_command_decode(f.payload, f.payload_len, &command, &data, &size) != SAM_OK) return 6;
            if (cover_report(&t->state, &t->sink, &command, data, size) != spec->status ||
                t->events != spec->events || t->mismatches) return 7;
        }
        if (rc != SAM_NEED_MORE) return 8;
    }
    if (sam_parser_flush(parser) != SAM_OK) return 9;
    const struct sam_stats *s = &parser->stats;
    unsigned expected = corrupt ? 0 : COVER_COUNT(frame_specs);
    unsigned rejected = corrupt ? COVER_COUNT(frame_specs) : 0;
    if (t->frames != expected || s->bytes_in != sizeof(wire_ok) || s->bytes_frames != (corrupt ? 0 : sizeof(wire_ok)) ||
        s->bytes_skipped != (corrupt ? sizeof(wire_bad) : 0) || s->frames_data_seq != t->ack ||
        s->frames_data_nsq + t->ack != expected || s->rej_payload_crc != rejected || sam_stats_rejects(s) != rejected) return 10;
    for (unsigned i = 0; i < 2; ++i) {
        if (cover_release(&t->state, &t->sink) != COVER_ACCEPTED || t->mismatches ||
            t->events != (corrupt ? 0 : COVER_COUNT(sample_events)) || t->state.keys.nkeys || t->state.keys.mods ||
            t->state.consumer || t->state.pad.mode || t->state.pad.prev_buttons) return 11;
    }
    return 0;
}
