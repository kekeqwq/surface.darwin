/* P2 entry wrapper for the passive PCIe6a source audit. Do not combine with P1,
 * payload dispatch, media access, direct MMIO, runtime services or EBS. */
#include "pci_identity.h"

static const char enter[] = "\r\nDENALI-P2 ENTER\r\n";
static const char *volatile relocated = enter;

static EFI_STATUS say(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out, const char *msg) {
    CHAR16 word[64];
    UINTN n = 0;
    while (*msg && n < 63) word[n++] = (UINT8)*msg++;
    if (*msg) return EFI_INVALID_PARAMETER;
    word[n] = 0;
    return out->OutputString(out, word);
}

static const char *outcome(enum denali_pci_result result) {
    switch (result) {
    case DENALI_PCI_OBSERVED: return "P2 OBSERVED\r\n";
    case DENALI_PCI_TABLE: return "P2 TABLE\r\n";
    case DENALI_PCI_ENUMERATION: return "P2 ENUMERATION\r\n";
    case DENALI_PCI_HANDLE: return "P2 HANDLE\r\n";
    case DENALI_PCI_OPEN: return "P2 OPEN\r\n";
    case DENALI_PCI_LOCATION: return "P2 LOCATION\r\n";
    case DENALI_PCI_CLOSE: return "P2 CLOSE\r\n";
    case DENALI_PCI_MISSING: return "P2 MISSING\r\n";
    case DENALI_PCI_AMBIGUOUS: return "P2 AMBIGUOUS\r\n";
    case DENALI_PCI_CONFIG: return "P2 CONFIG\r\n";
    case DENALI_PCI_IDENTITY: return "P2 IDENTITY\r\n";
    case DENALI_PCI_BUS: return "P2 BUS\r\n";
    case DENALI_PCI_BAR: return "P2 BAR\r\n";
    case DENALI_PCI_CHANGED: return "P2 CHANGED\r\n";
    }
    return NULL;
}

static int platform(UINT64 el, UINT64 midr, UINT64 frequency) {
    if (el != 4 || frequency != 19200000) return 0;
#ifdef P2_TCG
    /* Separate build. Never authorize a Denali endpoint on the simulator. */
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
        if (say(con, "P2 CPU\r\n") != EFI_SUCCESS) return EFI_DEVICE_ERROR;
    } else {
        struct denali_pci_observation obs;
        enum denali_pci_result result = denali_pci_observe(image, st, &obs);
        const char *msg = outcome(result);
        if (!msg || say(con, msg) != EFI_SUCCESS || result == DENALI_PCI_CLOSE) return EFI_DEVICE_ERROR;
        if (result == DENALI_PCI_OBSERVED) {
#ifdef P2_TCG
            /* This simulator fixture is only for the no-target return. */
            return EFI_UNSUPPORTED;
#else
            /* Encoded MSE/BME for root port and endpoint, BAR width and prefetch flag.
             * Never emit a bus address or any device, machine or user identifier. */
            char line[] = "P2 MSE/BME=0000 BAR=32 PF=0\r\n";
            line[11] += (obs.bridge_command >> 1) & 1;
            line[12] += (obs.bridge_command >> 2) & 1;
            line[13] += (obs.endpoint_command >> 1) & 1;
            line[14] += (obs.endpoint_command >> 2) & 1;
            if (obs.bar0_64bit) { line[20] = '6'; line[21] = '4'; }
            line[26] += !!obs.bar0_prefetchable;
            if (say(con, line) != EFI_SUCCESS) return EFI_DEVICE_ERROR;
#endif
        }
    }
    return say(con, "DENALI-P2 DONE\r\n") == EFI_SUCCESS ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}

#ifndef P2_HOST
EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st) {
    UINT64 el, midr, frequency;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    __asm__ volatile("mrs %0, MIDR_EL1" : "=r"(midr));
    __asm__ volatile("mrs %0, CNTFRQ_EL0" : "=r"(frequency));
    return report(image, st, el, midr, frequency);
}
#endif
