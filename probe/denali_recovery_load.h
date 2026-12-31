/* UEFI imports one fixed Apple BaseSystem from the same volume as this entry.
 * Read directly into its final, page-aligned RAM extent. No host partitions,
 * file writes, filesystem mounting or firmware calls after the final map.
 */
#ifndef DENALI_RECOVERY_LOAD_H
#define DENALI_RECOVERY_LOAD_H

STATIC EFI_STATUS
Y91LoadRecovery(EFI_FILE_PROTOCOL *Root, VOID *Dest, UINTN Size)
{
    EFI_FILE_PROTOCOL *file = NULL;
    UINT8 *data = (UINT8 *)Dest;
    UINTN done = 0;
    UINTN actual;
    UINT8 extra;
    EFI_STATUS status;
    if (!Root || !Dest || ((UINTN)Dest & 4095) || Size != 0x6e200000U) {
        return EFI_INVALID_PARAMETER;
    }
    status = Root->Open(Root, &file, L"\\Y91BASE.BIN", EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(status)) return status;
    Print(L"Y91  Loading Apple macOS Recovery 27.3.1 (26C91) from USB\n");
    while (done < Size) {
        UINTN n = Size - done;
        if (n > SIZE_1MB) n = SIZE_1MB;
        actual = n;
        status = file->Read(file, &actual, data + done);
        if (EFI_ERROR(status)) break;
        if (actual != n) { status = EFI_BAD_BUFFER_SIZE; break; }
        done += n;
        if (!(done % (128U*SIZE_1MB)) || done == Size) {
            Print(L"Y91  Recovery %lu / %lu MiB\n", (UINT64)(done>>20), (UINT64)(Size>>20));
        }
    }
    if (!EFI_ERROR(status)) {
        actual = 1;
        status = file->Read(file, &actual, &extra);
        if (!EFI_ERROR(status) && actual) status = EFI_BAD_BUFFER_SIZE;
    }
    EFI_STATUS closed = file->Close(file);
    if (EFI_ERROR(status)) return status;
    if (EFI_ERROR(closed)) return closed;
    if (done != Size || CompareMem(data+32,"NXSB",4) || ReadUnaligned32((UINT32 *)(data+36)) != 4096U ||
        ReadUnaligned64((UINT64 *)(data+40)) != (UINT64)(Size>>12)) return EFI_COMPROMISED_DATA;
    Print(L"Y91  Checking complete Apple recovery image\n");
    if (!hash_ok(data,(unsigned)Size,RecoveryHash)) return EFI_COMPROMISED_DATA;
    Print(L"Y91  BaseSystem verified. RAM root, internal NVMe read only.\n");
    return EFI_SUCCESS;
}
#endif
