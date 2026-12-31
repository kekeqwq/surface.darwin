/* Only for the separate TCG read-only receiver. The caller supplies the empty
 * denali-retained-sha256 slot, never the writable profile's store property.
 * No phase-1 fallback or command-line rewrite. A page is a read hint, not
 * evidence of STOP, reset delivery, freshness, or a right to consume it. */
#if !defined(DENALI_TCG_RETAINED_READER) || !defined(DENALI_TCG_TICKET)
#error "private retained-page reader only"
#endif
STATIC EFI_STATUS
TcgRetained (UINT8 *Slot, CONST CHAR8 *Line)
{
  STATIC CONST CHAR8 Reader[] = "-v serial=3 serial-device-name=uart vc-text=1 timebase-hz=19200000 debug=0x14e "
    "cpus=1 smp=0 armcpu-spi-ipi=0 armcpu-self-ipi=0 window-auto=0 use_contiguous_hint=0 ml-timeout-global-scale=100 "
    "rd=md0 offline-apfs-load=1 tcgapfs=1 data-fua=1 tcgcommit=2 launchdsuffix=denali";
  STATIC CONST UINT8 Zero[32] = {0};
  UINT32 Words[TICKET_WORDS];
  EFI_STATUS Status;
  if (!Slot || !Line || AsciiStrCmp (Line, Reader) || CompareMem (Slot, Zero, sizeof (Zero))) {
    return EFI_COMPROMISED_DATA;
  }
  Status = TcgReadTicket (Words);
  if (EFI_ERROR (Status)) { return Status; }
  if (ticket_generation (Words) <= 0 || CompareMem (&Words[2], blank_hash, 32) == 0) {
    return EFI_COMPROMISED_DATA;
  }
  CopyMem (Slot, &Words[2], 32);
  return EFI_SUCCESS;
}
