/* Volatile QEMU pci-testdev BAR2, not firmware variables or disk storage.
 * 0 = never used. 1..3 = completed reset. Damaged / consumed = refuse.
 * Redundancy detects torn or accidental writes, NOT malicious devices. */
#ifndef DENALI_TCG_TICKET
#error only for the private TCG warm fixture
#endif
#define TICKET_VALID 0x44574d31U
#define TICKET_BUSY  0x44574d32U
#define TICKET_WORDS 1024U
#define TICKET_BAR   0x1000c000U
#define TICKET_PCI   0x00051b36U
#define TICKET_LAST  3U

static int ticket_generation(const unsigned *p)
{
    unsigned i, any = 0;
    for (i = 20; i < TICKET_WORDS; ++i) if (p[i]) return -1;
    if (!p[0]) {
        for (i = 1; i < 20; ++i) if (p[i]) return -1;
        return 0;
    }
    if (p[0] != TICKET_VALID || !p[1] || p[1] > TICKET_LAST) return -1;
    for (i = 0; i < 10; ++i) if (p[i+10] != ~p[i]) return -1;
    for (i = 2; i < 10; ++i) any |= p[i];
    return any ? (int)p[1] : -1;
}
