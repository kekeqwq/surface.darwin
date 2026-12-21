/* Exercise the real drain wrapper with fake text and drain callbacks. */
#define DRAIN_HOST 1
#include "../probe/pci_drain_entry.c"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static char serial[256], token;
static size_t used, writes, reads, fail_at;
static enum denali_pci_drain_result result;
static EFI_SYSTEM_TABLE fixture;
static struct denali_pci_drain sample;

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

enum denali_pci_drain_result denali_pci_drain(EFI_HANDLE image, EFI_SYSTEM_TABLE *st, struct denali_pci_drain *out) {
    assert(image == &token && st == &fixture && out && reads++ == 0);
    *out = sample;
    return result;
}

static void start(enum denali_pci_drain_result next, size_t fail) {
    used = writes = reads = 0;
    serial[0] = '\0';
    result = next;
    fail_at = fail;
}

int main(void) {
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL con = {.OutputString = emit_text};
    fixture = (EFI_SYSTEM_TABLE){
        .Hdr = {.Signature = EFI_SYSTEM_TABLE_SIGNATURE, .HeaderSize = sizeof(fixture)}, .ConOut = &con};
#ifdef DRAIN_TCG
    const UINT64 good = 0x414fd0b1, bad = 0x512f0011;
#else
    const UINT64 good = 0x512f0011, bad = 0x414fd0b1;
#endif
    start(DENALI_DRAIN_ACTIVE, 0);
    assert(report(NULL, &fixture, 4, good, 19200000) == EFI_INVALID_PARAMETER);
    assert(report(&token, NULL, 4, good, 19200000) == EFI_INVALID_PARAMETER);
    --fixture.Hdr.HeaderSize;
    assert(report(&token, &fixture, 4, good, 19200000) == EFI_INVALID_PARAMETER);
    ++fixture.Hdr.HeaderSize;
    assert(!writes && !reads);
    for (unsigned i = 0; i < 3; ++i) {
        start(DENALI_DRAIN_ACTIVE, 0);
        assert(report(&token, &fixture, i == 0 ? 8 : 4, i == 1 ? bad : good, i == 2 ? 24000000 : 19200000) == EFI_SUCCESS);
        assert(!reads && writes == 3 && !strcmp(serial, "\r\nDENALI-DRAIN ENTER\r\nDRAIN CPU\r\nDENALI-DRAIN DONE\r\n"));
    }
    const char *const labels[] = {"DRAINED", "ACTIVE", "OBSERVE", "CAP", "CONFIG", "TABLE", "ENUMERATION", "HANDLE",
                                  "OPEN", "CLOSE", "LOCATION", "MISSING", "AMBIGUOUS", "CHANGED"};
    _Static_assert(sizeof(labels)/sizeof(*labels) == DENALI_DRAIN_CHANGED+1, "result cases");
    for (enum denali_pci_drain_result r = DENALI_DRAIN_OBSERVE; r <= DENALI_DRAIN_CHANGED; ++r) {
        start(r, 0);
        EFI_STATUS status = r == DENALI_DRAIN_CLOSE ? EFI_DEVICE_ERROR : EFI_SUCCESS;
        assert(report(&token, &fixture, 4, good, 19200000) == status);
        char expected[128];
        snprintf(expected, sizeof(expected), "\r\nDENALI-DRAIN ENTER\r\nDRAIN %s\r\n%s", labels[r],
                 r == DENALI_DRAIN_CLOSE ? "" : "DENALI-DRAIN DONE\r\n");
        assert(reads == 1 && writes == (r == DENALI_DRAIN_CLOSE ? 2u : 3u) && !strcmp(serial, expected));
    }
    start(DENALI_DRAIN_DRAINED, 0);
    sample = (struct denali_pci_drain){.polls = 4, .link_down = TRUE, .bridge_command = 6, .endpoint_command = 2};
    assert(report(&token, &fixture, 4, good, 19200000) == EFI_SUCCESS);
    assert(reads == 1 && writes == 4 && !strcmp(serial,
           "\r\nDENALI-DRAIN ENTER\r\nDRAIN DRAINED\r\nDRAIN LINK=1 POLLS=004 BME=10\r\nDENALI-DRAIN DONE\r\n"));
    start(DENALI_DRAIN_ACTIVE, 0);
    sample = (struct denali_pci_drain){.polls = 200, .link_down = FALSE, .bridge_command = 2, .endpoint_command = 6};
    assert(report(&token, &fixture, 4, good, 19200000) == EFI_SUCCESS);
    assert(reads == 1 && writes == 4 && !strcmp(serial,
           "\r\nDENALI-DRAIN ENTER\r\nDRAIN ACTIVE\r\nDRAIN LINK=0 POLLS=200 BME=01\r\nDENALI-DRAIN DONE\r\n"));
    for (size_t i = 1; i <= 3; ++i) {
        start(DENALI_DRAIN_ACTIVE, i);
        assert(report(&token, &fixture, 4, good, 19200000) == EFI_DEVICE_ERROR);
        assert(writes == i && reads == (i == 1 ? 0u : 1u) && !strstr(serial, "DENALI-DRAIN DONE"));
    }
    start((enum denali_pci_drain_result)800, 0);
    assert(report(&token, &fixture, 4, good, 19200000) == EFI_DEVICE_ERROR && writes == 1 && reads == 1);
    puts("PASS: drain wrapper CPU, all result labels, console failure and no identifier disclosure");
}
