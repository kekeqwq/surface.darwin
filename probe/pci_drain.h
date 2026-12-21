/* Read-only PCIe link-drain observation for segment 6. Never writes config.
 * A report of DRAINED means the root-port Link Status CSTS.RDY bit read 0
 * within the bounded poll window; ACTIVE means it stayed 1 (link still up).
 * Neither is a DMA-ownership decision: BME and the link bit are reported,
 * not trusted, and no reset, power or bus-master state is touched. */
#ifndef DENALI_PCI_DRAIN_H
#define DENALI_PCI_DRAIN_H
#include <Uefi.h>

enum denali_pci_drain_result {
    DENALI_DRAIN_DRAINED = 0, DENALI_DRAIN_ACTIVE, DENALI_DRAIN_OBSERVE,
    DENALI_DRAIN_CAP, DENALI_DRAIN_CONFIG, DENALI_DRAIN_TABLE,
    DENALI_DRAIN_ENUMERATION, DENALI_DRAIN_HANDLE, DENALI_DRAIN_OPEN,
    DENALI_DRAIN_CLOSE, DENALI_DRAIN_LOCATION, DENALI_DRAIN_MISSING,
    DENALI_DRAIN_AMBIGUOUS, DENALI_DRAIN_CHANGED
};

struct denali_pci_drain {
    UINT16 polls;                  /* CSTS.RDY polls performed (<= 200) */
    BOOLEAN link_down;             /* CSTS.RDY read 0 within the window */
    UINT16 bridge_command, endpoint_command;
};

/* Uses only the caller image handle, the system's existing PCI I/O handles,
 * a bounded caller stack and a report. No EFI entry point or boot media. */
enum denali_pci_drain_result denali_pci_drain(EFI_HANDLE image, EFI_SYSTEM_TABLE *system,
                                             struct denali_pci_drain *result);
#endif
