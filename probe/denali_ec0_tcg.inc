/* Never a field hook. Only the private TCG test kernel includes this file.
 * The exception path remains XNU's; no saved PC, instruction, syndrome,
 * return value or interrupt state is changed here. */
#if !DEVELOPMENT || !defined(DENALI_TCG_EC0) || defined(DENALI_VM_SPLIT)
#error TCG-only undefined-instruction observation
#endif
#include <console/video_console.h>
#include "denali_dispatch_fault.h"
#include "denali_ec0_packet.h"

extern vm_offset_t segLOWESTKC, segHIGHESTKC, vm_kernel_slide;
extern struct vc_info vinfo;
void denali_ec0_trial(void);
static unsigned denali_ec0_state;
static struct {
    arm_saved_state_t *frame;
    unsigned long long pc, esr;
    unsigned psr, fpen;
} denali_ec0_first;

static __attribute__((noinline,used)) void
denali_ec0_event(unsigned step, unsigned a, unsigned b, unsigned c)
{
    __asm__ volatile("" :: "r"(step), "r"(a), "r"(b), "r"(c) : "memory");
}

static inline unsigned
denali_ec0_fpen(void)
{
    uint64_t reg;
    __asm__ volatile("mrs %0, CPACR_EL1" : "=r"(reg) :: "memory");
    return (unsigned)(reg >> 20) & 3;
}

static __attribute__((noinline)) void
denali_ec0_observe(arm_saved_state_t *state, uint64_t esr)
{
    if (__atomic_load_n(&denali_ec0_state, __ATOMIC_RELAXED) != DENALI_DISPATCH_ARMED) return;
    unsigned reason = denali_dispatch_sync_class(esr);
    if (!denali_dispatch_note(&denali_ec0_state, reason) || reason != DENALI_DISPATCH_UNDEFINED) return;
    denali_ec0_first.fpen = denali_ec0_fpen();
    denali_ec0_first.pc = get_saved_state_pc(state);
    denali_ec0_first.esr = esr;
    denali_ec0_first.psr = get_saved_state_cpsr(state);
    denali_ec0_first.frame = state;
    denali_ec0_event(1, (unsigned)esr, denali_ec0_first.psr & 0x3df, denali_ec0_first.fpen);
}

static __attribute__((noinline)) void
denali_ec0_copied(arm_saved_state_t *state, uint32_t word, int copy_error)
{
    if (!denali_ec0_first.frame || denali_ec0_first.frame != state || copy_error ||
        denali_ec0_first.pc != get_saved_state_pc(state) || denali_ec0_first.psr != get_saved_state_cpsr(state)) return;
    denali_ec0_first.frame = NULL;
    struct denali_ec0_packet packet;
    if (!denali_ec0_pack(&packet, segLOWESTKC, segHIGHESTKC, denali_ec0_first.pc, denali_ec0_first.esr,
            denali_ec0_first.psr, denali_ec0_first.fpen, word)) return;
    volatile unsigned *row = (volatile unsigned *)(uintptr_t)vinfo.v_baseaddr + 592*800;
    if (!denali_ec0_draw(row, 800, 8, packet)) return;
    __asm__ volatile("dsb sy" ::: "memory");
    denali_ec0_event(2, packet.offset, packet.instruction, packet.context);
}

/* Normal startup through initialize_screen, then one repository-defined
 * instruction. No injection in any external module or production path. */
__attribute__((noinline)) void
denali_ec0_trial(void)
{
    unsigned test = 0;
    const boot_args *args = (const boot_args *)PE_state.bootArgs;
    if (!args || args->physBase != 0x48004000 || args->Video.v_baseAddr != 0x7c7a0000 ||
        !PE_parse_boot_argn("tcgec", &test, sizeof(test)) || test < 1 || test > 4) return;
    bool layout = !vm_kernel_slide && segLOWESTKC == args->virtBase && segHIGHESTKC == segLOWESTKC + DENALI_EC0_KC_BYTES;
    bool screen = vinfo.v_physaddr == 0x7c7a0000 && vinfo.v_width == 800 && vinfo.v_height == 600 &&
        vinfo.v_depth == 32 && vinfo.v_rowbytes == 3200 && !vinfo.v_rotate && vinfo.v_baseaddr && vinfo.v_rows == 37;
    denali_ec0_event(0, test, layout, screen);
    if (!layout || !screen) return;
    if (test != 2) __atomic_store_n(&denali_ec0_state, DENALI_DISPATCH_ARMED, __ATOMIC_RELAXED);
    denali_ec0_event(3, test, denali_ec0_state, denali_ec0_fpen());
    if (test == 1) {
        __asm__ volatile(".globl _denali_ec0_nop\n_denali_ec0_nop:\n\tnop" ::: "memory");
    } else if (test == 3) {
        __asm__ volatile(".globl _denali_ec0_zero\n_denali_ec0_zero:\n\t.long 0x00000000" ::: "memory");
    } else {
        __asm__ volatile(".globl _denali_ec0_high\n_denali_ec0_high:\n\t.long 0xffffffff" ::: "memory");
    }
    __atomic_store_n(&denali_ec0_state, DENALI_DISPATCH_IDLE, __ATOMIC_RELAXED);
    denali_ec0_event(4, test, 0, 0);
}
