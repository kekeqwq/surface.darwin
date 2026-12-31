/* Only included by the private DEVELOPMENT virt_commit.cpp derivative.
 * A ticket never comes from the disk it qualifies. Mark it busy before the
 * write fence. Do not publish a successor until the final PSCI reset path. */
#if !DEVELOPMENT || !defined(DENALI_TCG_COMMIT)
#error not a board driver
#endif
#include "virt_ticket.h"
static_assert(sizeof(unsigned) == 4 && TICKET_WORDS * sizeof(unsigned) == Page, "test RAM ABI");
static volatile uint32_t *ticketCfg, *ticketRam;
static unsigned ticketNumber, ticketState;
static unsigned ticketWords[TICKET_WORDS];
static uint8_t ticketPages[Blocks][32], ticketNext[32];

extern "C" __attribute__((used,noinline)) void denali_ticket_in(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    __asm__ volatile("" : : "r"(a), "r"(b), "r"(c), "r"(d) : "memory");
}
extern "C" __attribute__((used,noinline)) void denali_ticket_out(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    __asm__ volatile("" : : "r"(a), "r"(b), "r"(c), "r"(d) : "memory");
}
extern "C" __attribute__((used,noinline)) void denali_ticket_event(unsigned tag, unsigned n, unsigned a, unsigned b) {
    __asm__ volatile("" : : "r"(tag), "r"(n), "r"(a), "r"(b) : "memory");
}
static void ticketReceipt(const uint8_t *hash, bool final) {
    uint64_t v[4];
    memcpy(v, hash, sizeof(v));
    if (final) denali_ticket_out(v[0], v[1], v[2], v[3]);
    else denali_ticket_in(v[0], v[1], v[2], v[3]);
}
static bool ticketCheck(unsigned first) {
    fence();
    if (ticketRam[0] != first) return false;
    for (unsigned i = 1; i < TICKET_WORDS; ++i) if (ticketWords[i] != ticketRam[i]) return false;
    return true;
}
static bool ticketConsume(const uint8_t *expected) {
    if (ticketState || ctrl.allow_write || ctrl.fence_armed) return false;
    ticketCfg = map(0x3f028000, Page);
    if (!ticketCfg || ticketCfg[0] != TICKET_PCI || ticketCfg[1] || ticketCfg[2] != 0xff0000 ||
        ticketCfg[4] != 0x1000d000 || ticketCfg[6] != (TICKET_BAR | 12) || ticketCfg[7] ||
        ticketCfg[11] != 0x11001af4 || cfg[4] != 0x10008004) return false;
    ticketRam = map(TICKET_BAR, Page);
    if (!ticketRam) return false;
    ticketCfg[1] = 2; // MSE only on 00:05.0, no bus mastering
    fence();
    if (ticketCfg[1] != 2) return false;
    for (unsigned i = 0; i < TICKET_WORDS; ++i) ticketWords[i] = ticketRam[i];
    int gen = ticket_generation(ticketWords);
    if (gen < 0 || (phase == 1) != (gen == 0) || memcmp(expected, gen ? (void *)&ticketWords[2] : blank_hash, 32)) return false;
    ticketNumber = unsigned(gen);
    ticketRam[0] = TICKET_BUSY;
    if (!ticketCheck(TICKET_BUSY)) return false;
    ticketState = 1;
    ticketReceipt(expected, false);
    denali_ticket_event(1, ticketNumber, phase, unsigned(ctrl.reads));
    return true;
}
// Per-page expectations start with the complete qualified window. Only a
// successful bounded FUA write may change them. Never just bless a rescan.
static void ticketRemember(unsigned block, unsigned count, const uint8_t *src) {
    for (unsigned i = 0; i < count; ++i) {
        SHA256_CTX h;
        SHA256_Init(&h); SHA256_Update(&h, src + i*Page, Page); SHA256_Final(ticketPages[block+i], &h);
    }
}
static bool ticketReadback() {
    if (ticketState != 1 || !ticketCheck(TICKET_BUSY) || ctrl.reads > 4096-259 ||
        !ctrl.flushes || !ctrl.writes || !tables()) return false;
    SHA256_CTX h;
    SHA256_Init(&h);
    for (unsigned block = 0; block < Blocks;) {
        unsigned n = Blocks-block;
        if (n > sizeof(scratch)/Page) n = sizeof(scratch)/Page;
        if (sp11_nvme_read(&ctrl, First+block*8, n*8, scratch)) return false;
        for (unsigned k = 0; k < n; ++k) {
            if (!matches(scratch+k*Page, Page, ticketPages[block+k])) return false;
        }
        SHA256_Update(&h, scratch, n*Page);
        block += n;
    }
    SHA256_Final(ticketNext, &h);
    if (!memcmp(ticketNext, blank_hash, 32) || (ticketNumber && !memcmp(ticketNext, &ticketWords[2], 32))) return false;
    ticketState = 2;
    ticketReceipt(ticketNext, true);
    denali_ticket_event(2, ticketNumber, Blocks, unsigned(ctrl.reads));
    return true;
}
extern "C" int denali_ticket_finish(unsigned reset) {
    if (reset > 1 || ticketState != 2 || failed || qualified || opened || ctrl.allow_write || ctrl.fence_armed ||
        !enabled || !ticketCheck(TICKET_BUSY) || ticketCfg[1] != 2 ||
        (reset && ticketNumber >= TICKET_LAST)) return 0;
    if (reset) {
        ticketWords[0] = TICKET_VALID;
        ticketWords[1] = ticketNumber+1;
        memcpy(&ticketWords[2], ticketNext, 32);
        for (unsigned i = 0; i < 10; ++i) ticketWords[i+10] = ~ticketWords[i];
        if (ticket_generation(ticketWords) != (int)ticketNumber+1) return 0;
        for (unsigned i = 1; i < 20; ++i) ticketRam[i] = ticketWords[i];
        if (!ticketCheck(TICKET_BUSY)) return 0;
        fence();
        ticketRam[0] = TICKET_VALID;
        if (!ticketCheck(TICKET_VALID)) return 0;
    }
    ticketCfg[1] = 0;
    fence();
    if (ticketCfg[1]) return 0;
    ticketState = 3;
    denali_ticket_event(3, ticketNumber, reset, reset ? ticketNumber+1 : 0);
    return 1;
}
