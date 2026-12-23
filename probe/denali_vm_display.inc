/* Diagnostic only: program a display-only TTBR0 while all IRQs are masked.
 * The drawing loop and its stack use TTBR1. Invalidate and restore TTBR0
 * before returning, on both the success and refusal paths. */
extern uint8_t bootstrap_pagetables[];

#ifdef DENALI_VM_SPLIT
__attribute__((noinline)) bool
denali_vm_mark(const boot_args *args, unsigned step)
{
#ifdef DENALI_SMP_SCREEN
	const bool sample = (step >= 200 && step <= 215) || (step >= 300 && step <= 315);
#else
	const bool sample = false;
#endif
	if ((!sample && step > 125) || (step >= 26 && args->physBase != 0x880004000ULL)) return false;
	const unsigned requested = step;
	uint32_t color = UINT32_MAX;
	if (step >= 112) color = 0xffff4040U;
	else if (step >= 104) color = step >= 108 ? 0xff4080ffU : 0xffffa000U;
	else if (step >= 96) color = step >= 100 ? 0xff00ff00U : 0xffff00ffU;
	else if ((step >= 80 && step <= 87) || step >= 92) color = 0xff00ffffU;
	if (step >= 118) step = 25 + (step-118); /* EC0 word-class tiles 25..32 */
	else if (step >= 112) step = step >= 114 ? 24 : 22 + (step-112); /* legacy fault tiles */
	else if (step >= 88) step = 80 + (step-88)%4; /* generic loader slots */
	else if (step >= 80) step -= 8; /* recolor the matching request slot */
	if (requested == 22) {
		static unsigned exec_ok;
		if (++exec_ok == 2) step = 25; /* second success; PID and path are not identified */
	}
	const bool finished = step >= 4;
#else
static __attribute__((noinline)) bool
denali_vm_mark(const boot_args *args, bool finished)
{
#endif
	const uint64_t pa = args->physBase;
	const uint64_t row = args->Video.v_rowBytes;
	const uint64_t fb = args->Video.v_baseAddr;
	if (!((pa == 0x48004000 && row == 3200 && fb == 0x7c7a0000) ||
	    (pa == 0x880004000ULL && row == 11520 && fb == 0xe4800000))) return false;
#ifdef DENALI_VM_SPLIT
	/* Keep the first row stable; use the other 32 rows already mapped. */
	const uint64_t bank = sample || step >= 42 ? 32*row : 0;
	const unsigned column = step >= 42 ? step-42 : step;
#else
	const uint64_t bank = 0;
#endif
	const uint64_t alias = 0x3e800000 + bank;
	const uint64_t root = (uintptr_t)bootstrap_pagetables-args->virtBase+pa;
	uint64_t daif, save, par, restored;
	__asm__ volatile("mrs %0, DAIF\n\tmrs %1, TTBR0_EL1" : "=r"(daif), "=r"(save));
	if ((daif & 0x3c0) != 0x3c0 || (root & 4095) != 0 || root < pa || root-pa > 0x8804000-65536 ||
	    (save & 0x0000fffffffff000ULL) != (finished ? invalid_ttep : root)) return false;
#ifdef DENALI_SMP_SCREEN
	uint64_t old_par = 0;
	if (sample) {
		uint64_t mpidr;
		__asm__ volatile("mrs %0, MPIDR_EL1\n\tmrs %1, PAR_EL1" : "=r"(mpidr), "=r"(old_par));
		if ((mpidr & 0xff00ffffffULL) != 0) return false;
	}
#endif
	__asm__ volatile("dsb sy\n\tmsr TTBR0_EL1, %0\n\tisb\n\ttlbi vmalle1\n\tdsb sy\n\tisb"
	    :: "r"(root+6*4096) : "memory");
	__asm__ volatile("at s1e1w, %1\n\tisb\n\tmrs %0, PAR_EL1" : "=r"(par) : "r"(alias) : "memory");
	const bool ok = !(par & 1) && (par & 0x0000fffffffff000ULL) == fb+64*row+bank;
#ifdef DENALI_SMP_SCREEN
	if (ok && sample) {
		denali_smp_status_draw((volatile unsigned *)(uintptr_t)alias, (unsigned)(row/4), requested);
	}
#endif
	if (ok
#ifdef DENALI_VM_SPLIT
	    && !sample
#endif
	    ) {
		for (unsigned y = 0; y < 32; ++y) {
#ifdef DENALI_VM_SPLIT
			volatile uint32_t *p = (volatile uint32_t *)(alias+y*row+(128+64*column)*4);
#else
			volatile uint32_t *p = (volatile uint32_t *)(alias+y*row+(finished ? 192 : 128)*4);
#endif
#ifndef DENALI_VM_SPLIT
			const uint32_t color = UINT32_MAX;
#endif
			for (unsigned x = 0; x < 64; ++x) p[x] = x < 32 ? color : 0;
		}
	}
#ifdef DENALI_VM_SPLIT
	if (ok && !sample && pa == 0x880004000ULL && requested >= 9) {
		/* Verify the readout alias independently when it is in the other bank.
		 * A failed optional readout must never change the original marker result. */
		const bool error = requested >= 112;
		const uint64_t label_bank = error ? 32*row : 0;
		const uint64_t label = 0x3e800000 + label_bank;
		if (label != alias) {
			__asm__ volatile("at s1e1w, %1\n\tisb\n\tmrs %0, PAR_EL1" : "=r"(par) : "r"(label) : "memory");
		}
		if (!(par & 1) && (par & 0x0000fffffffff000ULL) == fb+64*row+label_bank) {
			denali_status_draw((volatile unsigned *)(uintptr_t)label, (unsigned)(row/4),
			    error, error ? requested-111 : (requested == 22 ? step : requested),
			    error ? 0xffff4040U : UINT32_MAX);
		}
	}
#endif
	__asm__ volatile("dsb sy\n\tmsr TTBR0_EL1, %0\n\tisb\n\ttlbi vmalle1\n\tdsb sy\n\tisb"
	    :: "r"(save) : "memory");
	__asm__ volatile("mrs %0, TTBR0_EL1" : "=r"(restored));
#ifdef DENALI_SMP_SCREEN
	if (sample) __asm__ volatile("msr PAR_EL1, %0\n\tisb" :: "r"(old_par) : "memory");
#endif
	return ok && restored == save;
}
