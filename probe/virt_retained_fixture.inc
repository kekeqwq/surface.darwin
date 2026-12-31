/* Test setup only. Reconstruct an old page in fresh pci-testdev RAM.
 * No disk access through the NVMe driver and no ADT digest from the host.
 * Compare all 4096 bytes before and after the unmodified receiver. */
#if !defined(DENALI_TCG_RETAINED_READER) || !defined(DENALI_TCG_TICKET)
#error "synthetic retained RAM only"
#endif
STATIC EFI_STATUS
TcgFixture (EFI_FILE_PROTOCOL *Root, UINT8 *Slot, CONST CHAR8 *Line)
{
  VOID *Page = NULL;
  UINTN Size;
  UINT32 Words[TICKET_WORDS];
  EFI_STATUS Result, Status;
  Status = ReadFile (Root, L"\\retained.bin", sizeof (Words), &Page, &Size);
  if (EFI_ERROR (Status)) { return Status; }
  if (!Page || Size != sizeof (Words)) {
    if (Page) { FreePool (Page); }
    return EFI_BAD_BUFFER_SIZE;
  }
  Result = EFI_DEVICE_ERROR;
  if (EFI_ERROR (TcgReadTicket (Words)) || !IsZeroBuffer (Words, Size) ||
      EFI_ERROR (TcgPrime (Page)) || EFI_ERROR (TcgReadTicket (Words)) ||
      CompareMem (Words, Page, Size)) { goto Done; }
  Print (L"TCG-RETAINED: restored %08x generation %u\n", Words[0], Words[1]);
  Result = TcgRetained (Slot, Line);
  if (EFI_ERROR (TcgReadTicket (Words)) || CompareMem (Words, Page, Size) ||
      (EFI_ERROR (Result) ? !IsZeroBuffer (Slot, 32) : CompareMem (Slot, &Words[2], 32) != 0)) {
    Result = EFI_DEVICE_ERROR;
    goto Done;
  }
  Print (L"TCG-RETAINED: unchanged, reader %r\n", Result);
Done:
  FreePool (Page);
  return Result;
}
