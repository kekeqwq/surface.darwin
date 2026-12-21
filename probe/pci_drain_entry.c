/* Drain entry wrapper. Do not combine with P1, payload dispatch, media access,
 * direct MMIO, runtime services, EBS, or any configuration write. */
#include "pci_drain.h"

static const char enter[] = "\r\nDENALI-DRAIN ENTER\r\n";
static const char *volatile relocated = enter;

static EFI_STATUS say(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out, const char *msg) {
    CHAR16 word[64];
    UINTN n = 0;
    while (*msg && n < 63) word[n++] = (UINT8)*msg++;
    if (*msg) return EFI_INVALID_PARAMETER;
    word[n] = 0;
    return out->OutputString(out, word);
}

static const char *outcome(enum denali_pci_drain_result result) {
    switch (result) {
    case DENALI_DRAIN_DRAINED: return "DRAIN DRAINED\r\n";
    case DENALI_DRAIN_ACTIVE: return "DRAIN ACTIVE\r\n";
    case DENALI_DRAIN_OBSERVE: return "DRAIN OBSERVE\r\n";
    case DENALI_DRAIN_CAP: return "DRAIN CAP\r\n";
    case DENALI_DRAIN_CONFIG: return "DRAIN CONFIG\r\n";
    case DENALI_DRAIN_TABLE: return "DRAIN TABLE\r\n";
    case DENALI_DRAIN_ENUMERATION: return "DRAIN ENUMERATION\r\n";
    case DENALI_DRAIN_HANDLE: return "DRAIN HANDLE\r\n";
    case DENALI_DRAIN_OPEN: return "DRAIN OPEN\r\n";
    case DENALI_DRAIN_CLOSE: return "DRAIN CLOSE\r\n";
    case DENALI_DRAIN_LOCATION: return "DRAIN LOCATION\r\n";
    case DENALI_DRAIN_MISSING: return "DRAIN MISSING\r\n";
    case DENALI_DRAIN_AMBIGUOUS: return "DRAIN AMBIGUOUS\r\n";
    case DENALI_DRAIN_CHANGED: return "DRAIN CHANGED\r\n";
    }
    return NULL;
}

static int platform(UINT64 el, UINT64 midr, UINT64 frequency) {
    if (el != 4 || frequency != 19200000) return 0;
#ifdef DRAIN_TCG
    return midr == 0x414fd0b1;
#else
    return midr == 0x512f0011 || midr == 0x511f0011;
#endif
}

static EFI_STATUS report(EFI_HANDLE image, EFI_SYSTEM_TABLE *st, UINT64 el, UINT64 midr, UINT64 frequency) {
    if (!image || !st || st->Hdr.Signature != EFI_SYSTEM_TABLE_SIGNATURE || st->Hdr.HeaderSize < sizeof(*st) ||
        !st->ConOut || !st->ConOut->OutputString || relocated != enter) return EFI_INVALID_PARAMETER;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *con = st->ConOut;
    if (say(con, relocated) != EFI_SUCCESS) return EFI_DEVICE_ERROR;
    if (!platform(el, midr, frequency)) {
        if (say(con, "DRAIN CPU\r\n") != EFI_SUCCESS) return EFI_DEVICE_ERROR;
    } else {
        struct denali_pci_drain drain;
        enum denali_pci_drain_result result = denali_pci_drain(image, st, &drain);
        const char *msg = outcome(result);
        if (!msg || say(con, msg) != EFI_SUCCESS || result == DENALI_DRAIN_CLOSE) return EFI_DEVICE_ERROR;
        if (result == DENALI_DRAIN_DRAINED || result == DENALI_DRAIN_ACTIVE) {
            /* Link-down state, poll count and bus-master bits only; no address. */
            char line[] = "DRAIN LINK=0 POLLS=000 BME=00\r\n";
            line[11] += !!drain.link_down;
            line[19] += (drain.polls / 100) % 10;
            line[20] += (drain.polls / 10) % 10;
            line[21] += drain.polls % 10;
            line[27] += (drain.bridge_command >> 2) & 1;
            line[28] += (drain.endpoint_command >> 2) & 1;
            if (say(con, line) != EFI_SUCCESS) return EFI_DEVICE_ERROR;
        }
    }
    return say(con, "DENALI-DRAIN DONE\r\n") == EFI_SUCCESS ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}

#ifndef DRAIN_HOST
EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st) {
    UINT64 el, midr, frequency;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    __asm__ volatile("mrs %0, MIDR_EL1" : "=r"(midr));
    __asm__ volatile("mrs %0, CNTFRQ_EL0" : "=r"(frequency));
    return report(image, st, el, midr, frequency);
}
#endif
