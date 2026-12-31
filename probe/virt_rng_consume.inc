/* Local single-CPU DEVELOPMENT observer. Do not export any seed data,
 * entropy counts, digests, random state, or pointers to seed buffers. */
#if !DEVELOPMENT || !defined(DENALI_TCG_RNG) || CONFIG_SPTM
#error Unexpected entropy observation target
#endif
static struct {
    unsigned calls, requested, returned, flags;
} tcg_seed_status;

/* Called much later, from XNU's load_init_program. The observation point
 * never runs with the seed as a parameter and does not affect its use. */
void denali_seed_report(void);
static __attribute__((noinline,used)) void
denali_seed_event(unsigned calls, unsigned requested, unsigned returned, unsigned flags)
{
    __asm__ volatile("" :: "r"(calls), "r"(requested), "r"(returned), "r"(flags) : "memory");
}
void
denali_seed_report(void)
{
    denali_seed_event(tcg_seed_status.calls, tcg_seed_status.requested,
        tcg_seed_status.returned, tcg_seed_status.flags);
}
