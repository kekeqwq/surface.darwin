/* Read only the 4 KiB RAM BAR of the fixed QEMU test function. The loader
 * never reads the NVMe contents to decide what digest it should accept. */
#include <Protocol/PciIo.h>
#include "virt_ticket.h"

STATIC EFI_STATUS
TcgReadTicket (UINT32 *Words)
{
  EFI_GUID Guid = EFI_PCI_IO_PROTOCOL_GUID;
  EFI_HANDLE *Handles = NULL;
  EFI_PCI_IO_PROTOCOL *Found = NULL;
  UINTN Count, Index;
  UINT32 Cfg[12];
  EFI_STATUS Status;
  Status = gBS->LocateHandleBuffer (ByProtocol, &Guid, NULL, &Count, &Handles);
  if (EFI_ERROR (Status)) { return Status; }
  for (Index = 0; Index < Count; ++Index) {
    EFI_PCI_IO_PROTOCOL *Io;
    UINTN Seg, Bus, Slot, Func;
    Status = gBS->HandleProtocol (Handles[Index], &Guid, (VOID **)&Io);
    if (EFI_ERROR (Status) || EFI_ERROR (Io->GetLocation (Io, &Seg, &Bus, &Slot, &Func))) {
      Found = NULL; break;
    }
    if ((Seg == 0) && (Bus == 0) && (Slot == 5) && (Func == 0)) {
      if (Found != NULL) { Found = NULL; break; }
      Found = Io;
    }
  }
  FreePool (Handles);
  if ((Found == NULL) || EFI_ERROR (Found->Pci.Read (Found, EfiPciIoWidthUint32, 0, 12, Cfg)) ||
      (Cfg[0] != TICKET_PCI) || (Cfg[1] != 0) || (Cfg[2] != 0xff0000) || (Cfg[4] != 0x1000d000) ||
      (Cfg[6] != (TICKET_BAR | 12)) || Cfg[7] || (Cfg[11] != 0x11001af4)) { return EFI_UNSUPPORTED; }
  UINT16 Cmd = 2;
  Status = Found->Pci.Write (Found, EfiPciIoWidthUint16, 4, 1, &Cmd);
  if (EFI_ERROR (Status)) { return Status; }
  Status = Found->Mem.Read (Found, EfiPciIoWidthUint32, 2, 0, TICKET_WORDS, Words);
  Cmd = 0;
  if (EFI_ERROR (Found->Pci.Write (Found, EfiPciIoWidthUint16, 4, 1, &Cmd)) ||
      EFI_ERROR (Found->Pci.Read (Found, EfiPciIoWidthUint16, 4, 1, &Cmd)) || Cmd) { return EFI_DEVICE_ERROR; }
  return Status;
}

STATIC EFI_STATUS
TcgWarm (UINT8 *Claim, CHAR8 *Line)
{
  STATIC CONST UINT8 Blank[32] = {
    145,69,129,32,42,12,147,19,72,180,35,41,34,230,119,244,194,94,195,5,188,70,216,80,117,191,148,211,15,70,47,28
  };
  STATIC CONST CHAR8 Prefix[] = "-v serial=3 serial-device-name=uart vc-text=1 timebase-hz=19200000 debug=0x14e "
    "cpus=1 smp=0 armcpu-spi-ipi=0 armcpu-self-ipi=0 window-auto=0 use_contiguous_hint=0 ml-timeout-global-scale=100 "
    "rd=md0 offline-apfs-load=1 tcgapfs=1 data-fua=1 ";
  STATIC CONST CHAR8 First[] = "tcgcommit=1 data-reset=1 launchdsuffix=denali tcgp=1";
  STATIC CONST CHAR8 Next[] = "tcgcommit=2 launchdsuffix=denali tcgp=1";
  UINT32 Words[TICKET_WORDS];
  EFI_STATUS Status;
  INT32 Generation;
  if ((CompareMem (Claim, Blank, sizeof (Blank)) != 0) ||
      (AsciiStrnCmp (Line, Prefix, sizeof (Prefix)-1) != 0) ||
      (AsciiStrCmp (Line + sizeof (Prefix)-1, First) != 0)) { return EFI_COMPROMISED_DATA; }
  Status = TcgReadTicket (Words);
  if (EFI_ERROR (Status)) { Print (L"TCG-TICKET: device %r\n", Status); return Status; }
  Generation = ticket_generation (Words);
  if (Generation < 0) { return EFI_COMPROMISED_DATA; }
  if (Generation != 0) {
    if (CompareMem (&Words[2], Blank, 32) == 0) { return EFI_COMPROMISED_DATA; }
    CopyMem (Claim, &Words[2], 32);
    ZeroMem (Line + sizeof (Prefix)-1, sizeof (First));
    CopyMem (Line + sizeof (Prefix)-1, Next, sizeof (Next));
  }
  Print (L"TCG-TICKET: generation %u\n", (UINT32)Generation);
  return EFI_SUCCESS;
}
