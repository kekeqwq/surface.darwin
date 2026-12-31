/* Appended only to the private ticket guest's generated power observer.
 * No modification of cycle decisions, syscall returns, DMA or controller state. */
#if !DEVELOPMENT || !defined(DENALI_TCG_COMMIT) || !defined(DENALI_TCG_CYCLE)
#error "not a production sysctl"
#endif
#define DENALI_TCG_FEEDBACK 1
#include "virt_feedback.h"

static unsigned denali_feedback_state;
_Static_assert(sizeof(unsigned) == 4, "receipt width");

static __attribute__((noinline,used)) void
denali_feedback_event(unsigned kind, unsigned before, unsigned after, unsigned value)
{
    __asm__ volatile("" : : "r"(kind), "r"(before), "r"(after), "r"(value) : "memory");
}

static void
denali_feedback_observe(unsigned kind, unsigned a, unsigned b, unsigned c)
{
    /* The only producer holds the fixture's existing controller lock. */
    unsigned before = __atomic_load_n(&denali_feedback_state, __ATOMIC_RELAXED);
    unsigned after = feedback_next(before, kind, a, b, c);
    __atomic_store_n(&denali_feedback_state, after, __ATOMIC_RELEASE);
    denali_feedback_event(kind, before, after, feedback_public(after));
}

static __attribute__((noinline,used)) void
denali_feedback_copy(unsigned state, unsigned value, unsigned bytes, int error)
{
    __asm__ volatile("" : : "r"(state), "r"(value), "r"(bytes), "r"(error) : "memory");
}

static __attribute__((noinline)) int
sysctl_denali_store_receipt SYSCTL_HANDLER_ARGS
{
    if (!req->p || req->p != initproc || req->newptr || req->newlen) return EPERM;
    if (!req->oldptr || req->oldlen != sizeof(unsigned)) return EINVAL;
    unsigned state = __atomic_load_n(&denali_feedback_state, __ATOMIC_ACQUIRE);
    unsigned value = feedback_public(state);
    int error = SYSCTL_OUT(req, &value, sizeof(value));
    denali_feedback_copy(state, value, sizeof(value), error);
    return error;
}
SYSCTL_PROC(_kern, OID_AUTO, denali_store_receipt,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_LOCKED, 0, 0, sysctl_denali_store_receipt, "I",
    "Read-only result of the single disposable TCG Data transaction");
