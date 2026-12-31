/* Diskless control. No XNU panic, console or hardware is invoked. */
#define main_test old_main_test
#include "test_ec0_field.c"
#undef main_test
#define DENALI_FIELD_REQUEST 1
#define DENALI_FIELD_REASON 1
#include "denali_reason.inc"
unsigned denali_request_ready;
static unsigned forwarded, count;
void consdebug_putc(char c) { forwarded = (forwarded ^ (unsigned char)c)*16777619u; ++count; }
void main_test(void)
{
    for (unsigned i = 0; i < 12; ++i) {
        const char *message = "Missing  123: board-key_Foo.\nignore";
        if (i == 2) message = "DATA 123456789abcdefABCDEF00123 stop";
        if (i == 3) message = "";
        if (i == 4) message = "ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC ABC";
        unsigned long caller = 0xfffffff0095a48d4UL + (i == 5 ? 4 : 0);
        const char *fmt = (const char *)(0xfffffff0074ec489UL + (i == 6));
        denali_field_phase = i == 7 ? 1 : 3;
        denali_request_ready = i == 8 ? 1 : 2;
        denali_dispatch_state = i == 9 ? DENALI_DISPATCH_IDLE : DENALI_DISPATCH_ARMED;
        vm_kernel_slide = i == 10 ? 4096 : 0;
        denali_fragment = (struct denali_reason){0};
        forwarded = 2166136261u;
        marks = last = count = 0;
        if (i == 0 || i == 2 || i == 4 || i == 9 || i == 11)
            denali_reason_early(i == 11 ? 4 : 3, caller, fmt, message);
        else {
            denali_dispatch_state = DENALI_DISPATCH_UNDEFINED;
            denali_reason_begin(caller, fmt);
            for (unsigned j = 0; message[j]; ++j) denali_reason_putc(message[j]);
            denali_reason_end();
        }
        for (unsigned j = 0; j < 32*2880+2; ++j) pixels[j] = 0x12345678;
        denali_reason_draw(&pixels[1], &denali_fragment);
        unsigned checksum = 2166136261u;
        for (unsigned j = 0; j < 32*2880+2; ++j) checksum = (checksum ^ pixels[j])*16777619u;
        put(i); put(marks); put(last); put(denali_fragment.source); put(denali_fragment.truncated);
        put(count); put(forwarded); put(checksum);
        for (unsigned j = 0; j < denali_fragment.length; ++j) uart(denali_fragment.text[j]);
        uart('\n');
    }
    while (*(volatile unsigned *)0x09000018 & 8) {}
    __asm__ volatile("mov x0, #8\n\tmovk x0, #0x8400, lsl #16\n\thvc #0" ::: "x0", "memory");
    for (;;) __asm__ volatile("wfe");
}
