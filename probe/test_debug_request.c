/* Standalone virt EL1 only. The input addresses are numbers, not mappings. */
#define main_test old_main_test
#include "test_ec0_field.c"
#undef main_test
#define DENALI_FIELD_REQUEST 1
enum { DBOP_NONE, DBOP_STACKSHOT, DBOP_RESET_PGO_COUNTERS, DBOP_PANIC, DBOP_DEBUGGER, DBOP_BREAKPOINT };
#include "denali_debug_request.inc"

void main_test(void)
{
    for (unsigned i = 0; i < 12; ++i) {
        denali_request_ready = 0;
        denali_request_packet = (struct denali_ec0_packet){0};
        denali_dispatch_state = i == 6 ? DENALI_DISPATCH_IDLE : DENALI_DISPATCH_ARMED;
        denali_field_phase = i == 7 ? 11 : 3;
        vm_kernel_slide = i == 8 ? 0x1000 : 0;
        unsigned long caller = i == 3 ? segLOWESTKC+0x1234568 : i == 9 ? 1 : 0;
        unsigned long fallback = i == 10 ? segHIGHESTKC : segLOWESTKC+0x49715b4;
        const char *fmt = i == 3 ? (const char *)(segLOWESTKC+0x112233) : i == 9 ? (const char *)1 : NULL;
        const char *msg = i >= 3 ? (const char *)(segLOWESTKC+0x234567) : NULL;
        denali_request_observe(i < 6 ? i : i == 11 ? 6 : 3, caller, fallback, fmt, msg);
        if (denali_request_ready == 2) denali_request_observe(4, 0, 0, NULL, NULL);
        for (unsigned j = 0; j < 32*2880+2; ++j) pixels[j] = 0x12345678;
        if (denali_request_ready == 2) denali_field_render(&pixels[1], 2880, denali_field_phase, &denali_request_packet);
        unsigned checksum = 2166136261u;
        for (unsigned j = 0; j < 32*2880+2; ++j) checksum = (checksum ^ pixels[j])*16777619u;
        put(i); put(denali_request_ready); put(denali_request_packet.offset); put(denali_request_packet.instruction);
        put(denali_request_packet.context); put(checksum); uart('\n');
    }
    while (*(volatile unsigned *)0x09000018 & 8) {}
    __asm__ volatile("mov x0, #8\n\tmovk x0, #0x8400, lsl #16\n\thvc #0" ::: "x0", "memory");
    for (;;) __asm__ volatile("wfe");
}
