#if !DEVELOPMENT || !defined(DENALI_FIELD_REQUEST) || !defined(DENALI_FIELD_REASON)
#error wrong panic text observer
#endif
#include <stdint.h>
#include "denali_dispatch_fault.h"
#include "denali_ec0_packet.h"
#define EARLY_PANIC_BUFLEN 256
#define DBOP_PANIC 3
#define DENALI_REASON_IMPL 1
#include "denali_reason.h"
extern unsigned denali_request_ready, denali_field_phase, denali_dispatch_state;
extern unsigned long segLOWESTKC, segHIGHESTKC, vm_kernel_slide;
extern void consdebug_putc(char);
struct denali_reason denali_fragment;
extern void denali_startup_mark(unsigned);
static int denali_late_active;

static int
denali_reason_match(unsigned long caller, const char *format)
{
    return caller == 0xfffffff0095a48d4ULL && (unsigned long)format == 0xfffffff0074ec489ULL &&
        !vm_kernel_slide && segLOWESTKC == 0xfffffff007004000ULL &&
        segHIGHESTKC == segLOWESTKC + DENALI_EC0_KC_BYTES &&
        __atomic_load_n(&denali_field_phase, __ATOMIC_RELAXED) == 3 && !denali_fragment.source;
}

/* Only read the already formatted, terminated local array. */
__attribute__((noinline)) void
denali_reason_early(unsigned op, unsigned long caller, const char *format, const char *buf)
{
    if (op != DBOP_PANIC || !denali_reason_match(caller, format) ||
        __atomic_load_n(&denali_dispatch_state, __ATOMIC_RELAXED) != DENALI_DISPATCH_ARMED) return;
    denali_fragment.source = 1;
    for (unsigned n = 0; n < EARLY_PANIC_BUFLEN && !denali_fragment.sealed; ++n)
        denali_reason_push(&denali_fragment, (unsigned char)buf[n]);
}

void
denali_reason_putc(char c)
{
    if (denali_late_active) denali_reason_push(&denali_fragment, (unsigned char)c);
    consdebug_putc(c);
}

__attribute__((noinline)) void
denali_reason_begin(unsigned long caller, const char *format)
{
    if (denali_reason_match(caller, format) &&
        __atomic_load_n(&denali_request_ready, __ATOMIC_ACQUIRE) == 2 &&
        __atomic_load_n(&denali_dispatch_state, __ATOMIC_RELAXED) == DENALI_DISPATCH_UNDEFINED) {
        denali_fragment.source = 2;
        denali_late_active = 1;
    }
}

__attribute__((noinline)) void
denali_reason_end(void)
{
    if (!denali_late_active) return;
    denali_late_active = 0;
    denali_fragment.sealed = 1;
    uint64_t par;
    __asm__ volatile("mrs %0, PAR_EL1" : "=r"(par) :: "memory");
    denali_startup_mark(115);
    __asm__ volatile("msr PAR_EL1, %0\n\tisb" :: "r"(par) : "memory");
}
