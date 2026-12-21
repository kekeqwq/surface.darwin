// Only for disposable TCG probes. A request to change the next boot is a terminal test failure.
// Do not replace it with success, retry a fallback root, access /options or call into runtime services.
#if !defined(DENALI_TCG_RECOVERY_GUARD) || (!DEVELOPMENT && !DEBUG)
#error Standalone recovery refusal is only for a development TCG image
#endif
extern "C" __attribute__((noinline, used, noreturn)) void
denali_recovery_stop(unsigned mode, unsigned has_volume, unsigned reboot)
{
    __asm__ volatile("" : : "r"(mode), "r"(has_volume), "r"(reboot) : "memory");
    panic("Denali TCG: refusing recovery boot request");
}

__attribute__((noinline)) boolean_t
IOSetRecoveryBoot(bsd_bootfail_mode_t mode, uuid_t volume_uuid, boolean_t reboot)
{
    denali_recovery_stop(static_cast<unsigned>(mode), volume_uuid != nullptr, reboot != 0);
}

