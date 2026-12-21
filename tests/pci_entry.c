/* Exercise the real P2 wrapper with fake text and observation callbacks. */
#define P2_HOST 1
#include "../probe/pci_entry.c"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static char serial[256], token;
static size_t used, writes, reads, fail_at;
static enum denali_pci_result result;
static EFI_SYSTEM_TABLE fixture;
static struct denali_pci_observation sample;

static EFI_STATUS EFIAPI emit_text(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *con, CHAR16 *s) {
    assert(con == fixture.ConOut && s && ++writes <= 4);
    if (writes == fail_at) return EFI_DEVICE_ERROR;
    for (size_t i = 0; s[i]; ++i) {
        assert(s[i] < 128 && used+1 < sizeof(serial));
        serial[used++] = (char)s[i];
    }
    serial[used] = '\0';
    return EFI_SUCCESS;
}

enum denali_pci_result denali_pci_observe(EFI_HANDLE image, EFI_SYSTEM_TABLE *st, struct denali_pci_observation *out) {
    assert(image == &token && st == &fixture && out && reads++ == 0);
    *out = sample;
    return result;
}

static void start(enum denali_pci_result next, size_t fail) {
    used = writes = reads = 0;
    serial[0] = '\0';
    result = next;
    fail_at = fail;
}

int main(void) {
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL con = {.OutputString = emit_text};
    fixture = (EFI_SYSTEM_TABLE){
        .Hdr = {.Signature = EFI_SYSTEM_TABLE_SIGNATURE, .HeaderSize = sizeof(fixture)}, .ConOut = &con};
#ifdef P2_TCG
    const UINT64 good = 0x414fd0b1, bad = 0x512f0011;
#else
    const UINT64 good = 0x512f0011, bad = 0x414fd0b1;
#endif
    start(DENALI_PCI_MISSING, 0);
    assert(report(NULL, &fixture, 4, good, 19200000) == EFI_INVALID_PARAMETER);
    assert(report(&token, NULL, 4, good, 19200000) == EFI_INVALID_PARAMETER);
    --fixture.Hdr.HeaderSize;
    assert(report(&token, &fixture, 4, good, 19200000) == EFI_INVALID_PARAMETER);
    ++fixture.Hdr.HeaderSize;
    assert(!writes && !reads);
    for (unsigned i = 0; i < 3; ++i) {
        start(DENALI_PCI_OBSERVED, 0);
        assert(report(&token, &fixture, i == 0 ? 8 : 4, i == 1 ? bad : good, i == 2 ? 24000000 : 19200000) == EFI_SUCCESS);
        assert(!reads && writes == 3 && !strcmp(serial, "\r\nDENALI-P2 ENTER\r\nP2 CPU\r\nDENALI-P2 DONE\r\n"));
    }
    const char *const labels[] = {"OBSERVED", "TABLE", "ENUMERATION", "HANDLE", "OPEN", "LOCATION", "CLOSE", "MISSING",
                                  "AMBIGUOUS", "CONFIG", "IDENTITY", "BUS", "BAR", "CHANGED"};
    _Static_assert(sizeof(labels)/sizeof(*labels) == DENALI_PCI_CHANGED+1, "result cases");
    for (enum denali_pci_result r = DENALI_PCI_TABLE; r <= DENALI_PCI_CHANGED; ++r) {
        start(r, 0);
        EFI_STATUS status = r == DENALI_PCI_CLOSE ? EFI_DEVICE_ERROR : EFI_SUCCESS;
        assert(report(&token, &fixture, 4, good, 19200000) == status);
        char expected[128];
        snprintf(expected, sizeof(expected), "\r\nDENALI-P2 ENTER\r\nP2 %s\r\n%s", labels[r],
                 r == DENALI_PCI_CLOSE ? "" : "DENALI-P2 DONE\r\n");
        assert(reads == 1 && writes == (r == DENALI_PCI_CLOSE ? 2u : 3u) && !strcmp(serial, expected));
    }
    start(DENALI_PCI_OBSERVED, 0);
    sample = (struct denali_pci_observation){.bar0_bus = 0xfeedc0decafef000ULL, .bridge_command = 2, .endpoint_command = 4,
                                             .bar0_64bit = TRUE, .bar0_prefetchable = TRUE};
#ifdef P2_TCG
    assert(report(&token, &fixture, 4, good, 19200000) == EFI_UNSUPPORTED);
    assert(reads == 1 && writes == 2 && !strcmp(serial, "\r\nDENALI-P2 ENTER\r\nP2 OBSERVED\r\n"));
#else
    assert(report(&token, &fixture, 4, good, 19200000) == EFI_SUCCESS);
    assert(reads == 1 && writes == 4 && !strcmp(serial,
           "\r\nDENALI-P2 ENTER\r\nP2 OBSERVED\r\nP2 MSE/BME=1001 BAR=64 PF=1\r\nDENALI-P2 DONE\r\n"));
    start(DENALI_PCI_OBSERVED, 0);
    sample = (struct denali_pci_observation){.bar0_bus = 0x74000000, .bridge_command = 6, .endpoint_command = 2};
    assert(report(&token, &fixture, 4, 0x511f0011, 19200000) == EFI_SUCCESS);
    assert(writes == 4 && strstr(serial, "P2 MSE/BME=1110 BAR=32 PF=0\r\n"));
#endif
    for (size_t i = 1; i <= 3; ++i) {
        start(DENALI_PCI_MISSING, i);
        assert(report(&token, &fixture, 4, good, 19200000) == EFI_DEVICE_ERROR);
        assert(writes == i && reads == (i == 1 ? 0u : 1u) && !strstr(serial, "DENALI-P2 DONE"));
    }
    start((enum denali_pci_result)800, 0);
    assert(report(&token, &fixture, 4, good, 19200000) == EFI_DEVICE_ERROR && writes == 1 && reads == 1);
    puts("PASS: P2 wrapper CPU, all result labels, console failure and no identifier disclosure");
}
