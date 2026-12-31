/* Diskless C2 only: no framebuffer is mapped. Feed the field renderer a guarded
 * RAM bank and observe its actual output at a filtered function entry. */
#ifndef DENALI_RETURN_SIM
#error C2 simulation only
#endif
extern unsigned denali_field_phase;
static volatile unsigned simulated_bank[2880*32+2];
void denali_sim_report(unsigned, unsigned, unsigned, unsigned, unsigned, unsigned);
void denali_sim_stop(unsigned);

__attribute__((noinline,used)) void
denali_sim_report(unsigned step, unsigned a, unsigned b, unsigned c, unsigned tags, unsigned checksum)
{
    __asm__ volatile("" :: "r"(step), "r"(a), "r"(b), "r"(c), "r"(tags), "r"(checksum) : "memory");
}

__attribute__((noinline,used)) void
denali_sim_stop(unsigned step)
{
    __asm__ volatile("" :: "r"(step) : "memory");
}

__attribute__((noinline)) bool denali_vm_mark(const boot_args *args, unsigned step)
{
    (void)args;
    if (step != 111 && step != 54 && step != 59 && step != 46) return true;
    for (unsigned i = 0; i < 2880*32+2; ++i) simulated_bank[i] = 0x12345678;
    denali_return_draw(simulated_bank+1, step, __atomic_load_n(&denali_field_phase, __ATOMIC_RELAXED));
    volatile unsigned *row = simulated_bank+1+2880*16;
    unsigned words[3] = {0}, flags = 0;
    for (unsigned i = 0; i < 96; ++i) {
        const unsigned color = row[138+24*(1+i+i/8+i/32)];
        if (color == 0xff00e0ffu) words[i/32] |= 1u << (i%32);
    }
    for (unsigned i = 0; i < 4; ++i)
        if (row[2808+i*20] == 0xff20e040u) flags |= 1u << i;
    unsigned checksum = 2166136261u;
    for (unsigned i = 0; i < 2880*32+2; ++i)
        checksum = (checksum ^ simulated_bank[i])*16777619u;
    denali_sim_report(step, words[0], words[1], words[2], flags, checksum);
    return true;
}
