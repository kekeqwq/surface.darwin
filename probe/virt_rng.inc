/* Private virt fixture only. No stage-2 board mapping or user-supplied RNG.
 * The EFI files contain ONLY an empty /chosen/random-seed placeholder.
 * Fill the loader's final in-memory copy before the final-map transaction. */
#ifndef DENALI_TCG_RNG
#error Not a board driver
#endif
#include <Protocol/Rng.h>

#define TCG_SEED_BYTES 256U
STATIC EFI_STATUS
TcgFillSeed (UINT8 *Slot)
{
  EFI_GUID          Guid = EFI_RNG_PROTOCOL_GUID;
  EFI_RNG_PROTOCOL  *Rng = NULL;
  EFI_STATUS        Status;

  if ((Slot == NULL) || !IsZeroBuffer (Slot, TCG_SEED_BYTES)) { return EFI_COMPROMISED_DATA; }
  Status = gBS->LocateProtocol (&Guid, NULL, (VOID **)&Rng);
  if ((Status != EFI_SUCCESS) || (Rng == NULL) || (Rng->GetRNG == NULL)) {
    Print (L"TCG-RNG: unavailable %r\n", Status);
    return EFI_UNSUPPORTED;
  }
  Status = Rng->GetRNG (Rng, NULL, TCG_SEED_BYTES, Slot);
  if ((Status != EFI_SUCCESS) || IsZeroBuffer (Slot, TCG_SEED_BYTES)) {
    ZeroMem (Slot, TCG_SEED_BYTES);
    Print (L"TCG-RNG: no usable seed %r\n", Status);
    return EFI_DEVICE_ERROR;
  }
  Print (L"TCG-RNG: in-memory seed 256\n");
  return EFI_SUCCESS;
}
