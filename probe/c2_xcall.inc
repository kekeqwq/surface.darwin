/* Included only by the private QEMU C2 xcall build. No MMIO or field mode. */
#include <arm/machine_routines.h>
#include <kern/cpu_data.h>
#include <kern/clock.h>

#define C2_XCALL_COOKIE 0xc21a1101U
static struct {
	unsigned cookie;
	unsigned suppress_reply;
	unsigned done;
	unsigned error;
} c2_xcall;

static unsigned
c2_xcall_affinity(void)
{
	return (unsigned)(__builtin_arm_rsr64("MPIDR_EL1") & 0xffffffU);
}

void denali_c2_xcall_event(unsigned, unsigned, unsigned);
__attribute__((noinline, used)) void
denali_c2_xcall_event(unsigned stage, unsigned affinity, unsigned value)
{
	__asm__ volatile("" :: "r"(stage), "r"(affinity), "r"(value) : "memory");
}

static void
c2_xcall_reply(void *arg)
{
	unsigned cpu = c2_xcall_affinity();
	unsigned cookie = __atomic_load_n(&c2_xcall.cookie, __ATOMIC_ACQUIRE);
	if (arg != &c2_xcall || cpu != 0 || !ml_at_interrupt_context() || cookie != C2_XCALL_COOKIE) {
		__atomic_store_n(&c2_xcall.error, 1, __ATOMIC_RELEASE);
		return;
	}
	denali_c2_xcall_event(3, cpu, cookie);
	__atomic_store_n(&c2_xcall.done, cookie, __ATOMIC_RELEASE);
}

static void
c2_xcall_request(void *arg)
{
	unsigned cpu = c2_xcall_affinity();
	unsigned cookie = __atomic_load_n(&c2_xcall.cookie, __ATOMIC_ACQUIRE);
	if (arg != &c2_xcall || cpu != 1 || !ml_at_interrupt_context() || cookie != C2_XCALL_COOKIE) {
		__atomic_store_n(&c2_xcall.error, 2, __ATOMIC_RELEASE);
		return;
	}
	denali_c2_xcall_event(2, cpu, cookie);
	if (!c2_xcall.suppress_reply && cpu_immediate_xcall(0, c2_xcall_reply, arg) != KERN_SUCCESS) {
		__atomic_store_n(&c2_xcall.error, 3, __ATOMIC_RELEASE);
	}
}

static void
c2_xcall_run(void)
{
	unsigned mode = 0;
	if (!PE_parse_boot_argn("denali-c2-xcall", &mode, sizeof(mode)) || (mode != 1 && mode != 2)) {
		return;
	}
	disable_preemption();
	unsigned cpu = c2_xcall_affinity();
	if (cpu != 0 || ml_get_max_cpu_number() != 1 || !ml_get_interrupts_enabled()) {
		enable_preemption();
		denali_c2_xcall_event(5, cpu, 4);
		return;
	}
	c2_xcall.suppress_reply = mode == 2;
	__atomic_store_n(&c2_xcall.cookie, C2_XCALL_COOKIE, __ATOMIC_RELEASE);
	denali_c2_xcall_event(1, cpu, C2_XCALL_COOKIE);
	kern_return_t rv = cpu_immediate_xcall(1, c2_xcall_request, &c2_xcall);
	enable_preemption();
	if (rv != KERN_SUCCESS) {
		denali_c2_xcall_event(5, cpu, (unsigned)rv);
		return;
	}
	const uint64_t start = __builtin_arm_rsr64("CNTVCT_EL0");
	const uint64_t budget = __builtin_arm_rsr64("CNTFRQ_EL0") * 2;
	unsigned done, error;
	do {
		done = __atomic_load_n(&c2_xcall.done, __ATOMIC_ACQUIRE);
		error = __atomic_load_n(&c2_xcall.error, __ATOMIC_ACQUIRE);
		if (done || error) break;
		delay(1000);
	} while (__builtin_arm_rsr64("CNTVCT_EL0") - start < budget);
	if (error) {
		denali_c2_xcall_event(5, c2_xcall_affinity(), error);
	} else {
		denali_c2_xcall_event(done ? 4 : 6, c2_xcall_affinity(), done);
	}
}
