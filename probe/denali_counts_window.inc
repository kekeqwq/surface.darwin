/* virt ramfb only. Test the lifetime of the three display tables across the
 * real protection transition. An AT permission query never writes the pool. */
#ifndef DENALI_COUNTS_WINDOW_TCG
#error Only for the narrow virt guest
#endif
void denali_window_report(unsigned, unsigned, unsigned, unsigned);
__attribute__((noinline,used)) void
denali_window_report(unsigned step, unsigned readable, unsigned writable, unsigned mapped)
{
    __asm__ volatile("" :: "r"(step), "r"(readable), "r"(writable), "r"(mapped) : "memory");
}

static bool
denali_window_query(unsigned step, uint64_t root)
{
    unsigned readable = 0, writable = 0, mapped = 0;
    uint64_t save, par;
    __asm__ volatile("mrs %0, PAR_EL1" : "=r"(save));
    for (unsigned i = 6; i <= 8; ++i) {
        uint64_t va = (uintptr_t)bootstrap_pagetables + i*4096;
        __asm__ volatile("at s1e1r, %1\n\tisb\n\tmrs %0, PAR_EL1" : "=r"(par) : "r"(va) : "memory");
        if (!(par & 1) && (par & 0x0000fffffffff000ULL) == root+i*4096) readable |= 1U << (i-6);
        __asm__ volatile("at s1e1w, %1\n\tisb\n\tmrs %0, PAR_EL1" : "=r"(par) : "r"(va) : "memory");
        if (!(par & 1) && (par & 0x0000fffffffff000ULL) == root+i*4096) writable |= 1U << (i-6);
    }
    for (unsigned i = 0; i < 50; ++i) {
        uint64_t va = 0x3e800000ULL + i*4096;
        __asm__ volatile("at s1e1w, %1\n\tisb\n\tmrs %0, PAR_EL1" : "=r"(par) : "r"(va) : "memory");
        if (!(par & 1) && (par & 0x0000fffffffff000ULL) == 0x7c7a0000ULL+64*3200+i*4096) ++mapped;
    }
    __asm__ volatile("msr PAR_EL1, %0\n\tisb" :: "r"(save) : "memory");
    denali_window_report(step, readable, writable, mapped);
    return readable == 7 && mapped == 50;
}
