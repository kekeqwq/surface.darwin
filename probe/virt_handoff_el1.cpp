/* Standalone diskless virt PCI experiment, not an XNU driver. The inputs at
 * FINISH entry are a fixture, not a claim that a disk has been checked. */
#if !defined(DENALI_TCG_TICKET) || !defined(DENALI_HANDOFF_EL1) || !defined(__aarch64__)
#error private EL1 control only
#endif
#include <stdint.h>
#include <stddef.h>
#include "virt_ticket.h"

extern "C" {
extern const unsigned handoff_selection;
[[noreturn]] void receiver_off();
int dispatch_restart();
unsigned cycle_ready, native_ram_block_failures;
void *denali_el0_scratch;

void *memcpy(void *to, const void *from, size_t size) {
    for (size_t i = 0; i < size; ++i)
        static_cast<unsigned char *>(to)[i] = static_cast<const unsigned char *>(from)[i];
    return to;
}
}

static void fence() { __asm__ volatile("dsb sy" ::: "memory"); }
static volatile uint32_t *ticketCfg, *ticketRam;
static unsigned ticketNumber, ticketState, ticketWords[TICKET_WORDS];
static uint8_t ticketNext[32];
static struct { unsigned allow_write, fence_armed; } ctrl;
static bool failed, qualified, opened, enabled;
static unsigned snapshot[TICKET_WORDS];

static void put(unsigned c) {
    volatile auto *uart = reinterpret_cast<volatile uint32_t *>(0x09000000);
    while (uart[6] & 32) {}
    uart[0] = c;
}
static void word(unsigned x) {
    for (int shift = 28; shift >= 0; shift -= 4) put("0123456789abcdef"[(x >> shift) & 15]);
}
extern "C" [[noreturn]] __attribute__((noinline)) void park(unsigned tag) {
    put('P'); word(tag); put('\n');
    for (;;) __asm__ volatile("wfi" ::: "memory");
}
static void check(bool ok, unsigned tag) {
    if (!ok) park(0xe0000000 | tag);
}
static void configuration() {
    for (unsigned i = 0; i < 12; ++i) word(ticketCfg[i]);
}
static void sample() {
    check(ticketCfg[1] == 2, 1);
    fence();
    for (unsigned i = 0; i < TICKET_WORDS; ++i) snapshot[i] = ticketRam[i];
    fence();
}
static void page() {
    for (unsigned i : snapshot) word(i);
    put('\n');
}

/* Reads never reopen a closed BAR. The last full snapshot for stages 25+
 * was taken at 24, not at the later point. A second entry reads it afresh. */
extern "C" __attribute__((noinline)) void boundary(unsigned n) {
    if (n == 24) sample();
    if (n != handoff_selection && !(n == 31 && handoff_selection == 32)) return;
    if (n < 24) sample();
    put('C'); word(n); word(ticketState); word(n < 24 ? n : 24);
    configuration(); page();
    if (n == handoff_selection) park(n);
}
#include "finish.inc"
#include "candidate.inc"

extern "C" [[noreturn]] void handoff_entry() {
    uint64_t el;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    check(el == 4, 2);
    ticketCfg = reinterpret_cast<volatile uint32_t *>(0x3f028000);
    ticketRam = reinterpret_cast<volatile uint32_t *>(TICKET_BAR);
    put('B'); word(handoff_selection); configuration(); put('\n');
    check(ticketCfg[0] == TICKET_PCI && !ticketCfg[1] && ticketCfg[2] == 0xff0000 &&
          ticketCfg[11] == 0x11001af4, 3);
    ticketCfg[4] = 0x1000d000;
    ticketCfg[7] = 0;
    ticketCfg[6] = TICKET_BAR;
    fence();
    check(ticketCfg[4] == 0x1000d000 && ticketCfg[6] == (TICKET_BAR | 12) && !ticketCfg[7], 4);
    ticketCfg[1] = 2;
    fence();
    sample();
    int generation = ticket_generation(snapshot);
    put('R'); word(unsigned(generation)); configuration(); page();
    if (generation != 0) {
        ticketCfg[1] = 0;
        fence();
        check(!ticketCfg[1] && generation == 1 && handoff_selection == 32, 5);
        for (unsigned i = 0; i < sizeof(candidate); ++i)
            check(reinterpret_cast<uint8_t *>(&snapshot[2])[i] == candidate[i], 6);
        put('O'); put('\n');
        receiver_off();
    }

    /* Synthetic predecessor. No table, mount, media, write fence or STOP. */
    for (unsigned i = 0; i < TICKET_WORDS; ++i) ticketWords[i] = snapshot[i];
    ticketRam[0] = TICKET_BUSY;
    check(ticketCheck(TICKET_BUSY), 7);
    ticketNumber = 0;
    ticketState = 2;
    memcpy(ticketNext, candidate, sizeof(ticketNext));
    failed = qualified = opened = false;
    enabled = true;
    ctrl.allow_write = ctrl.fence_armed = 0;
    denali_el0_scratch = nullptr;
    native_ram_block_failures = 0;
    cycle_ready = handoff_selection == 34 ? 0 : 1;
    if (handoff_selection == 33) {
        ticketRam[TICKET_WORDS-1] = 1;
        fence();
    }
    check(dispatch_restart() == -1 && (handoff_selection == 33 || handoff_selection == 34), 8);
    sample();
    put('D'); word(ticketState); configuration(); page();
    park(handoff_selection);
}
