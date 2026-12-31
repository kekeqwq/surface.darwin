#if !DEVELOPMENT || !defined(DENALI_FIELD_REQUEST) || defined(DENALI_TCG_EC0)
#error wrong debugger request profile
#endif
#include "denali_dispatch_fault.h"
#include "denali_debug_request.h"
_Static_assert(DBOP_NONE == 0 && DBOP_STACKSHOT == 1 && DBOP_RESET_PGO_COUNTERS == 2 &&
    DBOP_PANIC == 3 && DBOP_DEBUGGER == 4 && DBOP_BREAKPOINT == 5, "unexpected debugger ops");
extern unsigned denali_dispatch_state, denali_field_phase;
extern vm_offset_t segLOWESTKC, segHIGHESTKC, vm_kernel_slide;
unsigned denali_request_ready;
struct denali_ec0_packet denali_request_packet;
static __attribute__((noinline)) void
denali_request_observe(unsigned op, unsigned long caller, unsigned long fallback,
    const char *format, const char *message)
{
    if (__atomic_load_n(&denali_dispatch_state, __ATOMIC_ACQUIRE) != DENALI_DISPATCH_ARMED ||
        vm_kernel_slide || segLOWESTKC != 0xfffffff007004000ULL ||
        segHIGHESTKC != segLOWESTKC + DENALI_EC0_KC_BYTES) return;
    unsigned expected = 0;
    if (!__atomic_compare_exchange_n(&denali_request_ready, &expected, 1, 0,
        __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return;
    if (denali_request_pack(&denali_request_packet, __atomic_load_n(&denali_field_phase, __ATOMIC_RELAXED),
        op, caller, fallback, (unsigned long)format, (unsigned long)message))
        __atomic_store_n(&denali_request_ready, 2, __ATOMIC_RELEASE);
}
