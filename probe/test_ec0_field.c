/* QEMU-only EL1 unit test. Mock the saved frame, COPYIN result and display bank;
 * don't execute an external module or include this test in a kernel. */
#include <stdint.h>
#include <stddef.h>
#define DEVELOPMENT 1
#define DENALI_FIELD_EC0 1
#include "denali_ec0_field_display.h"
typedef uint64_t vm_offset_t;
typedef struct { uint64_t pc; unsigned psr; } arm_saved_state_t;
static uint64_t get_saved_state_pc(arm_saved_state_t *s) { return s->pc; }
static unsigned get_saved_state_cpsr(arm_saved_state_t *s) { return s->psr; }
#include "denali_ec0_field.inc"

vm_offset_t segLOWESTKC = 0xfffffff007004000ULL, segHIGHESTKC = 0xfffffff00f808000ULL, vm_kernel_slide;
unsigned denali_dispatch_state, denali_field_phase, denali_field_valid;
struct denali_ec0_packet denali_field_packet;
static volatile unsigned pixels[32*2880+2];
static unsigned marks, last;

void denali_startup_mark(unsigned step)
{
    ++marks;
    last = step;
    __asm__ volatile("msr PAR_EL1, xzr" ::: "memory");
    if (step == 115 || step == 111)
        denali_field_render(&pixels[1], 2880, denali_field_phase, denali_field_valid ? &denali_field_packet : NULL);
}
static void uart(unsigned c)
{
    volatile unsigned *u = (volatile unsigned *)0x09000000;
    while (u[6] & 32) {}
    *u = c;
}
static void put(unsigned value)
{
    for (int n = 28; n >= 0; n -= 4) uart("0123456789abcdef"[(value >> n) & 15]);
}
static void run(unsigned test)
{
    arm_saved_state_t state = {segLOWESTKC+0x4b90138, 0x3c4}, other = state;
    unsigned word = test == 1 ? 0 : 0xffffffff;
    denali_field_phase = test == 1 ? 3 : test == 2 ? 7 : test == 11 ? 11 : 1;
    denali_dispatch_state = test == 3 ? DENALI_DISPATCH_IDLE : DENALI_DISPATCH_ARMED;
    denali_field_valid = marks = last = 0;
    denali_field_packet = (struct denali_ec0_packet){0};
    for (unsigned i = 0; i < 32*2880+2; ++i) pixels[i] = 0x12345678;
    uint64_t par = 0x40000000;
    __asm__ volatile("msr PAR_EL1, %0\n\tisb" :: "r"(par) : "memory");
    vm_kernel_slide = test == 8 ? 4096 : 0;
    if (test == 9) state.pc = segHIGHESTKC;
    if (test == 10) state.psr = 0;
    if (test == 11) {
        denali_startup_mark(111);
    } else {
        denali_field_observe(&state, test == 4 ? 0x96000000 : 0x02000000);
        denali_field_observe(&other, 0x96000000);
        denali_field_copied(&other, 0x1234, 0);
        if (test == 6) state.pc += 4;
        if (test == 7) state.psr ^= 64;
        denali_field_copied(&state, word, test == 5 ? 14 : 0);
        denali_field_copied(&state, ~word, 0);
        __asm__ volatile("mrs %0, PAR_EL1" : "=r"(par) :: "memory");
    }
    unsigned checksum = 2166136261u;
    for (unsigned i = 0; i < 32*2880+2; ++i) checksum = (checksum ^ pixels[i])*16777619u;
    put(test); put(marks); put(last); put(denali_field_valid); put(denali_field_packet.offset);
    put(denali_field_packet.instruction); put(denali_field_packet.context); put(checksum); put((unsigned)par); uart('\n');
}
void main_test(void)
{
    for (unsigned i = 0; i < 12; ++i) run(i);
    while (*(volatile unsigned *)0x09000018 & 8) {}
    __asm__ volatile("mov x0, #8\n\tmovk x0, #0x8400, lsl #16\n\thvc #0" ::: "x0", "memory");
    for (;;) __asm__ volatile("wfe");
}
__asm__(".text\n.global _start\n_start:\n\tmov x0,#0x47000000\n\tmov sp,x0\n\tmov x0,#0x300000\n\tmsr cpacr_el1,x0\n\tisb\n\tb main_test");
