#ifndef DENALI_SMP_BITS_H
#define DENALI_SMP_BITS_H

/* Passive, monotone observations for one boot epoch. Never a CPU or IRQ handler. */
enum denali_smp_bit {
    DENALI_CPU_ON_OK = 1U,
    DENALI_SECONDARY_AFFINITY_OK = 2U,
    DENALI_SECONDARY_TIMER_IRQ = 4U,
    DENALI_SECONDARY_SGI0 = 8U,
};

static inline int denali_smp_affinity_matches(unsigned long long mpidr, unsigned long long target)
{
    const unsigned long long affinity = 0xff00ffffffULL;
    return (mpidr & affinity) == (target & affinity);
}

static inline void denali_smp_note(unsigned *slot, unsigned bit)
{
    __atomic_fetch_or(slot, bit, __ATOMIC_RELAXED);
}

static inline unsigned denali_smp_summary(const unsigned *slot)
{
    return __atomic_load_n(slot, __ATOMIC_RELAXED) & 15U;
}
#endif
