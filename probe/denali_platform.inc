/* After the original pre-VM platform initialization, not the IRQ phase. */
	DTEntry denali_cpu;
	const void *denali_frequency;
	unsigned int denali_size;
	const uint64_t pa = args->physBase;
	const uint64_t row = args->Video.v_rowBytes;
	if (args != &const_boot_args || BootArgs != args || args == denali_received ||
	    memcmp(args, denali_received, sizeof(*args)) != 0 || !PE_state.initialized ||
	    PE_state.bootArgs != args || PE_state.deviceTreeHead != args->deviceTreeP ||
	    PE_state.deviceTreeSize != args->deviceTreeLength ||
	    kSuccess != SecureDTLookupEntry(NULL, "/cpus/cpu0", &denali_cpu) ||
	    kSuccess != SecureDTGetProperty(denali_cpu, "timebase-frequency", &denali_frequency, &denali_size) ||
	    denali_size != sizeof(uint32_t) || *(const uint32_t *)denali_frequency != 19200000 ||
	    !((pa == 0x880004000ULL && row == 11520) || (pa == 0x48004000ULL && row == 3200))) {
		for (;;) __asm__ volatile("wfe");
	}
	const uintptr_t alias = (pa & ~0x3fffffffULL) + 0x3e800000;
	for (unsigned y = 0; y < 64; ++y) {
		volatile uint32_t *p = (volatile uint32_t *)(alias + y * row + 512);
		for (unsigned x = 0; x < 432; ++x) p[x] = (x & 16) ? 0 : UINT32_MAX;
	}
	__asm__ volatile("dsb sy\n1: wfe\nb 1b" ::: "memory");
	__builtin_unreachable();
