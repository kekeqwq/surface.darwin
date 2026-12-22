#ifndef DENALI_DISPATCH_FAULT_H
#define DENALI_DISPATCH_FAULT_H

/* One-shot coarse observation for the single-CPU diagnostic, never a handler. */
enum denali_dispatch_state {
    DENALI_DISPATCH_IDLE = 0,
    DENALI_DISPATCH_ARMED,
    DENALI_DISPATCH_INSN_ABORT,
    DENALI_DISPATCH_DATA_ABORT,
    DENALI_DISPATCH_OTHER_SYNC,
    DENALI_DISPATCH_UNDEFINED,
    DENALI_DISPATCH_SYSTEM_TRAP,
    DENALI_DISPATCH_BREAKPOINT,
    DENALI_DISPATCH_PANIC,
};

static inline unsigned
denali_dispatch_sync_class(unsigned long long esr)
{
    switch ((esr >> 26) & 63) {
    case 0x00:
        return DENALI_DISPATCH_UNDEFINED;
    case 0x18:
        return DENALI_DISPATCH_SYSTEM_TRAP;
    case 0x3c:
        return DENALI_DISPATCH_BREAKPOINT;
    case 0x20: case 0x21:
        return DENALI_DISPATCH_INSN_ABORT;
    case 0x24: case 0x25:
        return DENALI_DISPATCH_DATA_ABORT;
    default:
        return DENALI_DISPATCH_OTHER_SYNC;
    }
}

static inline int
denali_dispatch_note(unsigned *state, unsigned outcome)
{
    unsigned expected = DENALI_DISPATCH_ARMED;
    return __atomic_compare_exchange_n(state, &expected, outcome, 0,
        __ATOMIC_RELAXED, __ATOMIC_RELAXED);
}

#endif
