// Only in the QEMU virt DEVELOPMENT storage lifecycle kernel. The board's
// SMC wrapper and sheng_pmgr_run stay dormant. No panic/reset fallback.
#if !DEVELOPMENT || !defined(DENALI_TCG_COMMIT) || !defined(DENALI_TCG_CYCLE)
#error unexpected PSCI harness
#endif
#include <IOKit/IOPlatformExpert.h>
#include "sp11_power_core.h"
_Static_assert((unsigned)kPEHaltCPU == SP11_PE_HALT_CPU, "halt mapping");
_Static_assert((unsigned)kPERestartCPU == SP11_PE_RESTART_CPU, "restart mapping");

// Passive tap in the private copy of denali_commit_event. Never touch MMIO,
// write permissions or their checks. Only a stopped controller can permit a
// terminal HVC. After a stale phase-2 claim, only power-off is allowed.
static unsigned cycle_phase, cycle_ready;
__attribute__((noinline)) void cycle_observe(unsigned kind, unsigned a, unsigned b, unsigned c);
void
cycle_observe(unsigned kind, unsigned a, unsigned b, unsigned c)
{
    if (kind == 1 && !cycle_phase && c == 292 && (a == 1 || a == 2)) {
        cycle_phase = b == 0 ? a : (a == 2 && b == 15 ? 3 : 99);
    } else if (kind == 2 && !b && ((cycle_phase == 1 && a == 3 && c) ||
               (cycle_phase == 2 && a == 2 && c) || (cycle_phase == 3 && !a && !c))) {
        cycle_phase += 3;
    } else if (kind == 3 && c == 1 && ((cycle_phase == 4 && a && b == 3) ||
               (cycle_phase == 5 && a && b == 1) || (cycle_phase == 6 && !a && !b))) {
        cycle_ready = cycle_phase == 6 ? 2 : 1;
        cycle_phase = 7;
    } else {
        cycle_phase = 99;
        cycle_ready = 0;
    }
}

static __attribute__((noinline)) int32_t
cycle_hvc(uint32_t fid, uint32_t arg)
{
    register uint64_t x0 __asm__("x0") = fid;
    register uint64_t x1 __asm__("x1") = arg;
    register uint64_t x2 __asm__("x2") = 0;
    register uint64_t x3 __asm__("x3") = 0;
    __asm__ volatile("hvc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3) : :
        "memory", "cc", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
        "x13", "x14", "x15", "x16", "x17");
    return (int32_t)x0;
}

static __attribute__((noinline)) int
cycle_invoke(uint32_t fid, __unused void *ctx)
{
    if (fid != SP11_PSCI_SYSTEM_OFF && fid != SP11_PSCI_SYSTEM_RESET) return -1;
    (void)cycle_hvc(fid, 0);
    return -1; // Neither successful operation returns.
}

static int
cycle_action(unsigned type)
{
    if (type != kPEHaltCPU && type != kPERestartCPU) return -1;
    if (denali_el0_scratch || native_ram_block_failures) return -1;
    if (cycle_ready != 1 && !(cycle_ready == 2 && type == kPEHaltCPU)) return -1;
    return sp11_power_dispatch(type, 1, 1, cycle_invoke, NULL);
}

static __attribute__((noinline)) void
cycle_install(void)
{
    unsigned enabled = 0;
    if (!(denali_el0_scratch ? cycle_phase == 1 || cycle_phase == 2 : cycle_ready == 2)) return;
    if (!PE_parse_boot_argn("tcgp", &enabled, sizeof(enabled)) || enabled != 1) return;
    int32_t version = cycle_hvc(SP11_PSCI_VERSION, 0);
    int32_t off = cycle_hvc(SP11_PSCI_FEATURES, SP11_PSCI_SYSTEM_OFF);
    int32_t reset = cycle_hvc(SP11_PSCI_FEATURES, SP11_PSCI_SYSTEM_RESET);
    if (version < 0x10000 || off < 0 || reset < 0) return;
    int (*empty)(unsigned) = NULL;
    if (__atomic_compare_exchange_n(&PE_halt_restart, &empty, cycle_action, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        printf("TCG: PSCI power via HVC ready\n");
}
