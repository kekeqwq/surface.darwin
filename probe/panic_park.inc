// TCG-only, one vCPU. Keep fatal errors fatal, without running the debugger,
// corefile, platform sync or restart handlers. No IO, allocation or return.
#if !defined(DENALI_TCG_RECOVERY_GUARD) || !defined(__arm64__) || !DEVELOPMENT
#error Single-vCPU recovery test only
#endif
__asm__ volatile("msr daifset, #0xf\n\tisb" : : "r"(panic_format_str), "r"(panic_args),
                 "r"(reason), "r"(ctx), "r"(panic_options_mask), "r"(panic_data_ptr) : "memory");
panic_spin_forever();
