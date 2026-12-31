/* One private TCG create transaction. This observation is not a write ticket. */
#ifndef DENALI_FEEDBACK_H
#define DENALI_FEEDBACK_H
#if !defined(DENALI_TCG_FEEDBACK)
#error "only for the standalone TCG receipt fixture"
#endif

enum {
    FB_UNKNOWN = 0, FB_PENDING = 1, FB_CHECKED = 2, FB_FAILED = 3,
    FB_READBACK = 4, FB_ERROR = 5, FB_INVALID = 6
};

static inline unsigned
feedback_public(unsigned state)
{
    if (state == FB_CHECKED || state == FB_FAILED) return state;
    if (state == FB_PENDING || state == FB_READBACK || state == FB_ERROR) return FB_PENDING;
    return FB_UNKNOWN;
}

static inline unsigned
feedback_next(unsigned state, unsigned kind, unsigned a, unsigned b, unsigned c)
{
    /* Begin: fresh phase, qualification result, controller read count. */
    if (state == FB_UNKNOWN && kind == 1 && a == 1 && b == 0 && c == 292)
        return FB_PENDING;
    /* End of data path: persistence state, sticky failure, written pages.
     * The ticket fixture attempts readback before event 2. A successful
     * readback alone is still not a receipt: the controller is running. */
    if (state == FB_PENDING && kind == 2 && c && c <= 4096) {
        if (b == 1) return FB_ERROR;
        if (b == 0 && a == 3) return FB_READBACK;
    }
    /* STOP reports successful writes, Flush count and quiescence. */
    if (kind == 3 && a && a <= 2048 && c == 1) {
        if (state == FB_ERROR) return FB_FAILED;
        if (state == FB_READBACK && b == 3) return FB_CHECKED;
    }
    /* A partial, inconsistent or repeated sequence can never grant success. */
    return FB_INVALID;
}
#endif
