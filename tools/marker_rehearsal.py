"""Source overlay for the *non-exiting* Denali marker gate rehearsal only."""
import hashlib
import re
import denali_handoff_marker
from r0 import require

MARKER_SHA = '3a9a8841e762680b11de73cc7d0b98cd72b7bffd6360aba1ec1953a96db31af2'


def overlay(src, work, replace):
    expected = denali_handoff_marker.assemble(work)
    require(hashlib.sha256(expected).hexdigest() == MARKER_SHA, 'unreviewed marker')
    (work/'marker.macho').write_bytes(expected)
    # The driver never transfers control. Bind both the input and the copied bytes.
    src = replace(src, '#include "denali_head_attrs.h"', '''#include "denali_head_attrs.h"
#include "denali_marker_gate.h"
STATIC CONST UINT8 ExpectedMarker[4096] = {'''+','.join(map(str, expected))+'''};
STATIC UINTN RehearsalCalls;
STATIC EFI_STATUS EFIAPI SimulatedLeave (EFI_HANDLE Image, UINTN Key) {
  (VOID)Image;
  (VOID)Key;
  return ++RehearsalCalls == 1 ? EFI_INVALID_PARAMETER : EFI_SUCCESS;
}''')
    src = replace(src, '  UINTN                           ShadowLine = 0;', '''  UINTN                           ShadowLine = 0;
  UINTN                           GateResult = 99;
  RehearsalCalls = 0;''')
    src = replace(src, '  Status = ParseKernel (Image, ImageSize, &Kernel);', '''  if (ImageSize != sizeof (ExpectedMarker) || CompareMem (Image, ExpectedMarker, sizeof (ExpectedMarker)) != 0) {
    Status = EFI_LOAD_ERROR; goto Fail;
  }
  Status = ParseKernel (Image, ImageSize, &Kernel);''')
    src = replace(src, '    ShadowValidated = TRUE;', '''    if (HeadAttrs.locate != EFI_SUCCESS || HeadAttrs.status[0] != EFI_SUCCESS || HeadAttrs.status[1] != EFI_SUCCESS ||
        HeadAttrs.attrs[0] || HeadAttrs.attrs[1] || Allocated != HeadSize ||
        CompareMem ((VOID *)(UINTN)Address, ExpectedMarker, sizeof (ExpectedMarker)) != 0) {
      Status = EFI_COMPROMISED_DATA; goto Fail;
    }
    CONST struct marker_request Rehearsal = {
      mImage, gBS->GetMemoryMap, SimulatedLeave, Map, Capacity, Address, Allocated,
      ArgsAddress, Address + (Kernel.Entry - Kernel.Base), Args, ShadowGop
    };
    GateResult = denali_marker_gate (&Rehearsal);
    if (GateResult != MARKER_ENTER || RehearsalCalls != 2) {
      Status = EFI_ABORTED; goto Fail;
    }
    ShadowValidated = TRUE;''')
    src = replace(src, '  if (gBS->Stall != NULL) {', '''  Print (L"MARKER-DRY accepted=%u simulated=%u gate=%u; no EBS or jump\\n",
         (UINT32)ShadowValidated, (UINT32)RehearsalCalls, (UINT32)GateResult);
  if (gBS->Stall != NULL) {''')
    require(not re.search(r'->ExitBootServices|\bDarwin(?:Enter|Flush)\b', src) and
            src.count('SimulatedLeave') == 2, 'unexpected live transfer path')
    return src
