/* Diagnostic tiles in the 64 display rows already mapped by start.s. */
static __attribute__((noinline)) void
denali_prevm_tile(const boot_args *args, unsigned step)
{
	const uint64_t pa = args->physBase, row = args->Video.v_rowBytes;
	if (step >= 4 || !((pa == 0x880004000ULL && row == 11520) ||
	    (pa == 0x48004000ULL && row == 3200))) {
		for (;;) __asm__ volatile("wfe");
	}
	const uintptr_t alias = (pa & ~0x3fffffffULL) + 0x3e800000;
	for (unsigned y = 0; y < 32; ++y) {
		volatile uint32_t *p = (volatile uint32_t *)(alias + y*row + (128+64*step)*4);
		/* Set intervening pixels black even if old console text was there. */
		for (unsigned x = 0; x < 64; ++x) p[x] = x < 32 ? UINT32_MAX : 0;
	}
	__asm__ volatile("dsb sy" ::: "memory");
}

static __attribute__((noinline)) void
denali_prevm_clock(const boot_args *args)
{
	uint64_t rate, start, now;
	__asm__ volatile("mrs %0, CNTFRQ_EL0\n\tisb\n\tmrs %1, CNTVCT_EL0" : "=r"(rate), "=r"(start) :: "memory");
	if (rate == 19200000) {
		for (unsigned i = 0; i < 1024; ++i) {
			__asm__ volatile("isb\n\tmrs %0, CNTVCT_EL0" : "=r"(now) :: "memory");
			if (now > start) {
				denali_prevm_tile(args, 2);
				return;
			}
		}
	}
	for (;;) __asm__ volatile("wfe");
}