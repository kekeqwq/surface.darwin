/* Terminal C-entry diagnostic, before collection fixups or platform init. */
	const volatile uint32_t *outer = (const volatile uint32_t *)(uintptr_t)args->virtBase;
	const volatile uint32_t *inner = (const volatile uint32_t *)((uintptr_t)outer + 0x198000);
	const uint64_t pa = args->physBase;
	const uint64_t row = args->Video.v_rowBytes;
	if (args->virtBase != 0xfffffff007004000ULL ||
	    !((pa == 0x880004000ULL && row == 11520) || (pa == 0x48004000ULL && row == 3200)) ||
	    outer[0] != 0xfeedfacf || outer[3] != 12 || outer[4] != 94 || outer[5] > 8160 ||
	    inner[0] != 0xfeedfacf || inner[3] != 2 || inner[4] != 26 || inner[5] > 8160) {
		for (;;) __asm__ volatile("wfe");
	}
	/* Ten bars via the same device alias, without touching other rows. */
	const uintptr_t alias = (pa & ~0x3fffffffULL) + 0x3e800000;
	for (unsigned y = 0; y < 64; ++y) {
		volatile uint32_t *p = (volatile uint32_t *)(alias + y * row + 512);
		for (unsigned x = 0; x < 304; ++x) p[x] = (x & 16) ? 0 : UINT32_MAX;
	}
	__asm__ volatile("dsb sy\n1: wfe\nb 1b" ::: "memory");
	__builtin_unreachable();
