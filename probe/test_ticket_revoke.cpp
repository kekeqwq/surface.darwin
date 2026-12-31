// Mock volatile arrays only. test_ticket_api.inc is the pinned original
// Consume, Check and Finish code. No real PCI, NVMe, XNU, or external device.
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define DEVELOPMENT 1
#define DENALI_TCG_COMMIT 1
#define DENALI_TCG_TICKET 1
#define DENALI_TCG_REVOKE 1
static const unsigned Page = 4096, Blocks = 8194;
static uint32_t nvme[12], pci[12], ram[1024];
static volatile uint32_t *cfg;
static bool enabled, qualified, opened, failed;
static unsigned phase, barriers, inject;
static uint8_t blank_hash[32];
static struct { bool allow_write, fence_armed; unsigned reads; } ctrl;
static volatile uint32_t *map(uint64_t address, unsigned n)
{
    assert(n == Page);
    if (address == 0x3f028000) return pci;
    assert(address == 0x1000c000);
    return ram;
}
static void fence()
{
    ++barriers;
    if (barriers == 3 && inject == 1) pci[4] ^= 0x1000; // BAR changed before the command write
    if (barriers == 4 && inject == 2) pci[1] = 2;       // clear did not take
    if (barriers == 4 && inject == 3) pci[0] = 0;       // different function at readback
}
#include "test_ticket_api.inc"
#include "virt_ticket_revoke.inc"

static void begin()
{
    memset(nvme, 0, sizeof(nvme));
    memset(pci, 0, sizeof(pci));
    memset(ram, 0, sizeof(ram));
    ticketPages[0][0] = 0x5a;
    ticketPages[Blocks-1][31] = 0xa5;
    cfg = nvme;
    nvme[0] = 0x00101b36;
    nvme[1] = 0x403;
    nvme[4] = 0x10008004;
    pci[0] = TICKET_PCI;
    pci[2] = 0xff0000;
    pci[4] = 0x1000d000;
    pci[6] = TICKET_BAR | 12;
    pci[11] = 0x11001af4;
    enabled = true;
    opened = qualified = failed = false;
    ctrl = {false, false, 292};
    phase = 1;
    inject = barriers = ticketNumber = ticketState = 0;
    assert(ticketConsume(blank_hash) && ticketState == 1 && ticketNumber == 0);
    assert(ram[0] == TICKET_BUSY && ticket_generation(ram) == -1 && pci[1] == 2);
    barriers = 0;
    failed = true;
}

static void check(unsigned stopped, unsigned expected)
{
    uint32_t snapshot[1024], before[12];
    memcpy(snapshot, ram, sizeof(ram));
    memcpy(before, nvme, sizeof(nvme));
    const unsigned command = pci[1];
    ticketRevoke(stopped);
    assert(ticketState == expected && !memcmp(before, nvme, sizeof(nvme)));
    assert(!memcmp(snapshot, ram, sizeof(ram)));
    assert(ticketPages[0][0] == 0x5a && ticketPages[Blocks-1][31] == 0xa5);
    if (expected == TICKET_REVOKED) assert(!pci[1] && barriers == 4);
    else if (inject != 3) assert(pci[1] == command);
    if (expected == TICKET_UNCERTAIN || expected == TICKET_REVOKED) {
        const unsigned count = barriers;
        assert(!denali_ticket_finish(1) && !denali_ticket_finish(0));
        assert(!ticketConsume(blank_hash));
        ticketRevoke(1);
        assert(barriers == count && ticketState == expected && !memcmp(snapshot, ram, sizeof(ram)));
    }
}

int main()
{
    begin(); check(1, TICKET_REVOKED);
    assert(ticket_generation(ram) == -1 && ram[0] == TICKET_BUSY);
    begin(); failed = false; check(1, 1);
    begin(); ticketState = 2; check(1, 2);
    begin(); phase = 2; check(1, 1);
    begin(); ticketNumber = 1; check(1, 1);
    begin(); check(0, TICKET_UNCERTAIN);
    begin(); check(2, TICKET_UNCERTAIN);
    begin(); qualified = true; check(1, TICKET_UNCERTAIN);
    begin(); opened = true; check(1, TICKET_UNCERTAIN);
    begin(); enabled = false; check(1, TICKET_UNCERTAIN);
    begin(); ctrl.allow_write = true; check(1, TICKET_UNCERTAIN);
    begin(); ctrl.fence_armed = true; check(1, TICKET_UNCERTAIN);
    begin(); ticketCfg = nullptr; check(1, TICKET_UNCERTAIN);
    begin(); ticketRam = nullptr; check(1, TICKET_UNCERTAIN);
    begin(); cfg = nullptr; check(1, TICKET_UNCERTAIN);
    begin(); ticketCfg = cfg; check(1, TICKET_UNCERTAIN);
    begin(); ticketRam = cfg; check(1, TICKET_UNCERTAIN);
    begin(); ticketRam = ticketCfg; check(1, TICKET_UNCERTAIN);
    begin(); ticketWords[2] = 1; check(1, TICKET_UNCERTAIN);
    begin(); nvme[1] |= 4; check(1, TICKET_UNCERTAIN);
    begin(); nvme[0] ^= 1; check(1, TICKET_UNCERTAIN);
    begin(); nvme[4] ^= 0x1000; check(1, TICKET_UNCERTAIN);
    const unsigned fields[] = {0, 1, 2, 4, 6, 7, 11};
    for (unsigned offset : fields) for (unsigned bit = 0; bit < 32; ++bit) {
        begin(); pci[offset] ^= 1U << bit; check(1, TICKET_UNCERTAIN);
    }
    for (unsigned i = 0; i < TICKET_WORDS; ++i) for (unsigned bit = 0; bit < 32; ++bit) {
        begin(); ram[i] ^= 1U << bit; check(1, TICKET_UNCERTAIN);
    }
    for (unsigned i = 1; i <= 3; ++i) {
        begin(); inject = i; check(1, TICKET_UNCERTAIN);
        assert(barriers == (i == 1 ? 3U : 4U));
    }
}
