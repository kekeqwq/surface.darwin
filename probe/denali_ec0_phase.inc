/* C2 DEVELOPMENT, OSKext.cpp only. The probe itself stays in the same
 * sleh.o in both placements. Do not modify any external module or result. */
#if !DEVELOPMENT || !defined(DENALI_TCG_EC0) || !defined(DENALI_TCG_PHASE) || defined(DENALI_VM_SPLIT)
#error isolated C2 calibration only
#endif
extern "C" void denali_ec0_trial(void);
static inline unsigned
denali_phase_fpen(void)
{
    uint64_t reg;
    __asm__ volatile("mrs %0, CPACR_EL1" : "=r"(reg) :: "memory");
    return (unsigned)(reg >> 20) & 3;
}
extern "C" __attribute__((noinline,used)) void
denali_phase_point(unsigned stage, unsigned placement, unsigned result, unsigned fpen)
{
    __asm__ volatile("" :: "r"(stage), "r"(placement), "r"(result), "r"(fpen) : "memory");
}
