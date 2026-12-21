"""Build only: manually armed Denali synthetic EBS marker. Never export or deploy here."""
import hashlib
import os
from pathlib import Path
import tempfile

import denali_shadow as shadow
import marker_rehearsal as dry
from denali_shadow import replace
from r0 import require, sha
from sources import ROOT

DRY_SOURCE = '4d9ad30616a4b95d1db8afb47e78fd2c0a5b39a285346229bda06c5b467a6ffc'
ENTRY = '75b59a2a47bbf0576f1390bf2657367cd6473551ad1ed638f227b5006145604d'


def overlay(src):
    require(hashlib.sha256(src.encode()).hexdigest() == DRY_SOURCE, 'not the field-tested dry derivative')
    src = replace(src, src[src.index('STATIC UINTN RehearsalCalls;'):src.index('\n}', src.index('STATIC UINTN RehearsalCalls;'))+2],
                  '#include "denali_marker_dispatch.h"\n#include "denali_marker_confirm.h"')
    src = replace(src, '  UINTN                           GateResult = 99;\n  RehearsalCalls = 0;', '')
    src = replace(src, '  BOOLEAN                         ShadowValidated = FALSE;', '')
    src = replace(src, 'inputs validated; projection only, no EBS', 'MARKER LIVE: synthetic only, NOT XNU')
    src = replace(src, '  for (Attempt = 0; Attempt < 3; Attempt++) {\n    MapSize = Capacity;', r'''  if (Print (L"MARKER LIVE: M within 30s = exit UEFI and halt. Other key cancels.\n") == 0 ||
      !MarkerConfirmed (gST->ConIn, gBS->Stall)) {
    Status = EFI_ABORTED; ShadowLine = __LINE__; goto Fail;
  }
  Print (L"MARKER ARMED: final checks, then EBS. Expected: top-left checkerboard.\n");
  for (Attempt = 0; Attempt < 3; Attempt++) {
    MapSize = Capacity;''')
    src = replace(src, '  /* Deliberately return after replaying the final-map publication; there is no EBS path. */', '')
    a = src.index('    CONST struct marker_request Rehearsal')
    b = src.index('    Status = EFI_ABORTED;', src.index('    ShadowValidated = TRUE;', a))
    src = replace(src, src[a:b], '''    CONST struct marker_request Live = {
      mImage, gBS->GetMemoryMap, gBS->ExitBootServices, Map, Capacity, Address, Allocated,
      ArgsAddress, Address + (Kernel.Entry - Kernel.Base), Args, ShadowGop
    };
    denali_marker_dispatch (&Live);
    // Only a pre-attempt refusal can return here.
''')
    src = replace(src, 'Status = Released; ShadowValidated = FALSE;', 'Status = Released;')
    src = replace(src, '  if (ShadowValidated) { Print (L"DENALI-SHADOW projection accepted; no EBS\\n"); }', '')
    src = replace(src, ' || ShadowValidated)', ')')
    src = replace(src, src[src.index('  Print (L"MARKER-DRY'):src.index('  if (gBS->Stall != NULL) {')], '')
    require(src.count('->ExitBootServices') == src.count('denali_marker_dispatch (') == 1 and
            not any(s in src for s in ('SimulatedLeave', 'ShadowValidated', 'GateResult', 'RehearsalCalls', 'MARKER-DRY')),
            'unexpected transfer path')
    return src


def build(work):
    pinned, make, flags, includes = shadow.build_inputs()
    src = shadow.field_overlay(shadow.overlay((pinned/'DarwinBoot.c').read_text()))
    src = shadow.attr_overlay(replace(src, 'SHADOW-FIELD line=', 'SHADOW-TAIL-COMPARE line='))
    source = work/'DarwinBoot.c'
    source.write_text(overlay(dry.overlay(src, work, replace)))
    entry = shadow.MODULE/'OUTPUT/Entry.obj'
    require(sha(entry) == ENTRY, 'entry object changed')
    pe = work/'MarkerLive.dll'
    raw, layout, _ = shadow.link_driver(pe, source, make, flags, includes,
        ['-DDENALI_FIELD_HEAD=1', '-DDENALI_FIELD_TAIL=1'],
        [ROOT/'probe/denali_marker_gate.c', ROOT/'probe/denali_marker_dispatch.c'], [entry])
    require(all(x in layout for x in ('denali_marker_gate', 'denali_marker_dispatch', 'DarwinEnter')) and
            'SimulatedLeave' not in layout and (work/'marker.macho').read_bytes() in raw and
            'MARKER LIVE: M within 30s'.encode('utf-16le') in raw, 'missing transfer components')
    return sha(pe)


if __name__ == '__main__':
    require(os.geteuid() != 0, 'non-root build only')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='marker-live-', dir=ROOT/'build'))
    print(work, flush=True)
    digest = build(work)
    with tempfile.TemporaryDirectory() as other:
        require(build(Path(other).resolve()) == digest, 'marker driver rebuild mismatch')
    print('Raw link only, no firmware execution:', digest)
