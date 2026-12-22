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

/* The registering CPU and secondary can report in either order. */
static inline void denali_smp_advance(volatile unsigned *slot, unsigned milestone)
{
    unsigned seen = __atomic_load_n(slot, __ATOMIC_RELAXED);
    while (seen < milestone && !__atomic_compare_exchange_n(slot, &seen, milestone,
            0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
}

static inline unsigned denali_smp_summary(const unsigned *slot)
{
    return __atomic_load_n(slot, __ATOMIC_RELAXED) & 15U;
}

/* 0 means no unique matching registration. 200..215 encode only observed bits. */
static inline unsigned denali_smp_sample(const unsigned *affinities, const unsigned *bits,
    unsigned slots, unsigned target)
{
    if ((target != 0x100U && target != 0x10000U) || slots != 12U) return 0;
    unsigned selected = slots;
    for (unsigned i = 0; i < slots; ++i) {
        if (__atomic_load_n(&affinities[i], __ATOMIC_ACQUIRE) != target) continue;
        if (selected != slots) return 0;
        selected = i;
    }
    return selected == slots ? 0U : 200U + denali_smp_summary(&bits[selected]);
}
#endif
