/* Denali 045e:09ae / 09af only. Pure decoder; no UART, commands, user data or device handles.
 * Caller serializes delivery and reset, owns the zero-initialized state and immutable callbacks. */
#ifndef DENALI_COVER_H
#define DENALI_COVER_H
#ifdef __cplusplus
extern "C" {
#endif
#include "sam-frame.h"
#include "sam-hid-parse.h"

struct cover_input {
    struct sam_kbd_state keys;
    struct sam_ptp_state pad;
    uint16_t consumer;
};
struct cover_sink {
    void *ctx;
    sam_kbd_emit_fn key;
    sam_ptr_emit_fn pointer;
    sam_scroll_emit_fn scroll;
};
enum cover_result { COVER_INVALID = -1, COVER_OTHER = 0, COVER_ACCEPTED = 1, COVER_ROLLOVER = 2, COVER_MULTIPLE = 3 };
int cover_report(struct cover_input *, const struct cover_sink *, const struct sam_command *, const uint8_t *, size_t);
int cover_release(struct cover_input *, const struct cover_sink *);
#ifdef __cplusplus
}
#endif
#endif
