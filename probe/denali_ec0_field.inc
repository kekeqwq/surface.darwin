/* DEVELOPMENT, Denali single-CPU split profile only. No test instruction here.
 * The only source of the instruction is the original successful COPYIN in
 * handle_uncategorized. Keep the first exception and original XNU decision. */
#if !DEVELOPMENT || !defined(DENALI_FIELD_EC0) || defined(DENALI_TCG_EC0)
#error wrong EC0 observer
#endif
#include "denali_dispatch_fault.h"
#include "denali_ec0_packet.h"
extern vm_offset_t segLOWESTKC, segHIGHESTKC, vm_kernel_slide;
extern unsigned denali_dispatch_state, denali_field_phase, denali_field_valid;
extern struct denali_ec0_packet denali_field_packet;
extern void denali_startup_mark(unsigned);
static struct {
    arm_saved_state_t *frame;
    uint64_t pc, esr;
    unsigned psr, fpen;
} denali_field_first;

static __attribute__((noinline)) void
denali_field_mark(unsigned step)
{
    uint64_t par;
    __asm__ volatile("mrs %0, PAR_EL1" : "=r"(par) :: "memory");
    denali_startup_mark(step);
    __asm__ volatile("msr PAR_EL1, %0\n\tisb" :: "r"(par) : "memory");
}

static __attribute__((noinline)) void
denali_field_observe(arm_saved_state_t *state, uint64_t esr)
{
    if (__atomic_load_n(&denali_dispatch_state, __ATOMIC_RELAXED) != DENALI_DISPATCH_ARMED) return;
    unsigned reason = denali_dispatch_sync_class(esr);
    if (!denali_dispatch_note(&denali_dispatch_state, reason)) return;
    if (reason == DENALI_DISPATCH_UNDEFINED) {
        uint64_t reg;
        __asm__ volatile("mrs %0, CPACR_EL1" : "=r"(reg) :: "memory");
        denali_field_first.fpen = (unsigned)(reg >> 20) & 3;
        denali_field_first.pc = get_saved_state_pc(state);
        denali_field_first.psr = get_saved_state_cpsr(state);
        denali_field_first.esr = esr;
        denali_field_first.frame = state;
    }
    denali_field_mark(112 + reason - DENALI_DISPATCH_INSN_ABORT);
}

static __attribute__((noinline)) void
denali_field_copied(arm_saved_state_t *state, uint32_t word, int error)
{
    if (!denali_field_first.frame || denali_field_first.frame != state) return;
    denali_field_first.frame = NULL;
    if (error || vm_kernel_slide || denali_field_first.pc != get_saved_state_pc(state) ||
        denali_field_first.psr != get_saved_state_cpsr(state) ||
        __atomic_load_n(&denali_dispatch_state, __ATOMIC_RELAXED) != DENALI_DISPATCH_UNDEFINED ||
        !denali_ec0_pack(&denali_field_packet, segLOWESTKC, segHIGHESTKC,
            denali_field_first.pc, denali_field_first.esr, denali_field_first.psr, denali_field_first.fpen, word)) return;
    __atomic_store_n(&denali_field_valid, 1, __ATOMIC_RELEASE);
    denali_field_mark(115);
}
