"""Source overlay for the *non-exiting* Denali marker gate rehearsal only."""
import hashlib
import re
import denali_handoff_marker
from r0 import require

MARKER_SHA = '3a9a8841e762680b11de73cc7d0b98cd72b7bffd6360aba1ec1953a96db31af2'


SIMD_MARKER_SHA = 'd6774c0c7f05fc942a3afcfe17fb6013294941c5cc57eb7ed8c7651963a5bea9'


GIC_MARKER_SHA = 'e89a0f1c14efc391dd0635b1b9f158fecc2eb9a7e422c6f8e60c71867a3c646c'
TIMER_MARKER_SHA = 'aa551769f8d433077cef3f9c724c345a58d07905903a0fb6b02ebb4744402941'
PROBE_MARKER_SHA = '70371ddb3d638405cf3967c54155d31d5d733fcf8b9997b4417a604d332bea71'
WAKE_MARKER_SHA = 'b8006e42b97cd59ed521534dbf73472251d028096d4b0ab78cf45c6475d6616a'
CLEAR_MARKER_SHA = '27abe7236ef38c8e2f1bdcc447a38b40efbbc4db7435470194e6d22b1b6a28e5'
CLEAR_ACTIVE_MARKER_SHA = 'd42c59abe45e4c164cf9eb713238a4afbbba2c105b2e618e8dd288ad78aa7e2d'


SNAPSHOT_MARKER_SHA = '9f4927cacbcd6c76838e3c020acbc75abcec5d64b36e5bbd455efa409df5224c'
MASK_MARKER_SHA = '89227390a30a0a890239eb24717491db4ca65f22b2854d24a982b707f06b60a9'
DWELL_MARKER_SHA = 'a212c9d4d9851febdea7c1b65dedd9daa3a8256466f6c58d471d58132bcfd06d'
ROUTE_MARKER_SHA = 'dfc1575ab7fe433f6e752cb67879f601aeba4548d767cc1ca7bcbe1195d62dbe'
ECHO_MARKER_SHA = 'e7acb81793c53cf2dc4db57c9cbe6f0c6e0507c610ef84697007e3368675d00f'
BPR_MARKER_SHA = '92324ed46859ba1b31952ea7c823414c4c68052331ca318ade3f14da375ac6b1'
SYNDROME_MARKER_SHA = '4fd5dcbfb8632dded84cbb4791f640e08934e04724aab738085709bbf7706a6d'
ICC_MARKER_SHA = '35cf71308e8d04d1a43a718bc09e38c85fecc57acea0bd768be9a9043f1a9f58'
IIDR_MARKER_SHA = '4a15d84524333d602adc11fdf02207617c48dbf25437f6e051828a79d920445c'
PAIR_MARKER_SHA = 'e47488f3ac20e1a392dc62c9aab2eefec5e33f32d0310deeaa73d004770e915e'


def overlay(src, work, replace, *, simd=False, gic=False, timer=False, probe=False, wake=False,
            clear=False, clear_active=False, snapshot=False, mask=False, dwell=False, route=False, icc=False,
            syndrome=False, bpr=False, echo=False, iidr=False, pair=False):
    expected = denali_handoff_marker.assemble(work, simd=simd, gic=gic, timer=timer,
                                              probe=probe or wake, wake=wake, clear=clear,
                                              clear_active=clear_active, snapshot=snapshot, mask=mask, dwell=dwell,
                                              route=route, icc=icc, syndrome=syndrome, bpr=bpr, echo=echo,
                                              iidr=iidr, pair=pair)
    digest = (SIMD_MARKER_SHA if simd else GIC_MARKER_SHA if gic else TIMER_MARKER_SHA if timer else
              PAIR_MARKER_SHA if pair else ECHO_MARKER_SHA if echo else BPR_MARKER_SHA if bpr else
              SYNDROME_MARKER_SHA if syndrome else ICC_MARKER_SHA if icc else
              IIDR_MARKER_SHA if iidr else ROUTE_MARKER_SHA if route else DWELL_MARKER_SHA if dwell else MASK_MARKER_SHA if mask else
              SNAPSHOT_MARKER_SHA if snapshot else
              CLEAR_ACTIVE_MARKER_SHA if clear_active else CLEAR_MARKER_SHA if clear else WAKE_MARKER_SHA if wake else PROBE_MARKER_SHA if probe else MARKER_SHA)
    require(hashlib.sha256(expected).hexdigest() == digest,
            'unreviewed marker')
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
