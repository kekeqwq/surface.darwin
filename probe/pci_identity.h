/* Read-only PCI identity observation, not a handoff or ownership decision. */
#ifndef DENALI_PCI_IDENTITY_H
#define DENALI_PCI_IDENTITY_H
#include <Uefi.h>

#define DENALI_PCI_HANDLES 256u

enum denali_pci_result {
    DENALI_PCI_OBSERVED = 0,
    DENALI_PCI_TABLE, DENALI_PCI_ENUMERATION, DENALI_PCI_HANDLE,
    DENALI_PCI_OPEN, DENALI_PCI_LOCATION, DENALI_PCI_CLOSE,
    DENALI_PCI_MISSING, DENALI_PCI_AMBIGUOUS, DENALI_PCI_CONFIG,
    DENALI_PCI_IDENTITY, DENALI_PCI_BUS, DENALI_PCI_BAR, DENALI_PCI_CHANGED
};

struct denali_pci_observation {
    UINT64 bar0_bus; /* PCI bus address only: not a CPU PA, extent, or device authorization. */
    UINT16 bridge_command, endpoint_command;
    UINT8 bridge_revision, endpoint_revision, subordinate_bus;
    BOOLEAN bar0_64bit, bar0_prefetchable;
};

/* Uses only the caller image handle, the system's existing PCI I/O handles,
 * a bounded caller stack and a report. No EFI entry point or boot media. */
enum denali_pci_result denali_pci_observe(EFI_HANDLE image, EFI_SYSTEM_TABLE *system,
                                        struct denali_pci_observation *result);
#endif
