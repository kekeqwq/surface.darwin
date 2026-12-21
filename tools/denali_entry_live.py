"""Link a manually armed terminal first-CPU driver. No deployment or media writes."""
import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile

import denali_c2_dry
import denali_entry_tcg as tcg
import denali_shadow as shadow
from denali_shadow import replace
import lease
import marker_live
from r0 import require, sha
from sources import ROOT


def overlay(src, code):
    require(hashlib.sha256(src.encode()).hexdigest() == 'e6b5937075d17812b4bbac0f3850ee22fba4ae93acf31c0031047358b5e60b5c',
            'not the observed C2Dry loader')
    require(len(code) == 332 and hashlib.sha256(code).hexdigest() == '14481116c4fecf9f7f55f21b6351af0c6b9682d6ec8a7815b8dd2760eaf2f366',
            'unexpected first-CPU path')
    src = replace(src, '#include "denali_head_attrs.h"', '''#include "denali_head_attrs.h"
#include "denali_marker_confirm.h"
#include "denali_marker_dispatch.h"
STATIC CONST UINT8 FirstCpuCode[] = {'''+','.join(map(str, code))+'''};
STATIC BOOLEAN Unprotected (struct denali_head_attrs A) {
  return A.locate == EFI_SUCCESS && A.status[0] == EFI_SUCCESS && A.status[1] == EFI_SUCCESS &&
         A.attrs[0] == 0 && A.attrs[1] == 0;
}''')
    for a, b in [('ImageSize != 0x8800000', 'ImageSize != 0x8804000'), ('Address + 0x8800000', 'Address + 0x8804000'),
                 ('143081472', '143097856'), ('243744768', '243761152'), ('136970240', '136986624')]:
        src = replace(src, a, b)
    src = replace(src, 'inputs validated; projection only, no EBS', 'XNU FIRST CPU: terminal diagnostic, not a system boot')
    src = replace(src, '  for (Attempt = 0; Attempt < 3; Attempt++) {\n    MapSize = Capacity;', r'''  if (!Print (L"XNU ENTRY: M within 30s = exit UEFI, run first CPU and halt; other key cancels.\n") ||
      !MarkerConfirmed (gST->ConIn, gBS->Stall)) {
    Status = EFI_ABORTED; ShadowLine = __LINE__; goto Fail;
  }
  Print (L"XNU ENTRY ARMED: expect four white bars near top left.\n");
  for (Attempt = 0; Attempt < 3; Attempt++) {
    MapSize = Capacity;''')
    src = replace(src, '  /* Deliberately return after replaying the final-map publication; there is no EBS path. */', '')
    src = replace(src, '    ShadowValidated = TRUE;', '''    // Check the actual entry and first-CPU code pages, not only the head endpoints.
    if (!Unprotected (HeadAttrs) || !Unprotected (denali_head_query (gBS, Address + 0x4b93000, 0x3000)) ||
        U32 ((VOID *)(UINTN)(Address + 0x4b93488)) != 0x140006f5 ||
        CompareMem ((VOID *)(UINTN)(Address + 0x4b9505c), FirstCpuCode, sizeof (FirstCpuCode)) != 0) {
      Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
    }
    CONST struct marker_request Live = {
      mImage, gBS->GetMemoryMap, gBS->ExitBootServices, Map, Capacity, Address, Allocated,
      ArgsAddress, Address + (Kernel.Entry - Kernel.Base), Args, ShadowGop
    };
    denali_marker_dispatch (&Live);''')
    for a in ('  BOOLEAN                         ShadowValidated = FALSE;', ' ShadowValidated = FALSE;',
              '  if (ShadowValidated) { Print (L"DENALI-SHADOW projection accepted; no EBS\\n"); }',
              ' || ShadowValidated', '  Print (L"C2-DRY accepted=%u; copy + projection only, no EBS or XNU jump\\n", (UINT32)ShadowValidated);'):
        src = replace(src, a, '')
    require(src.count('->ExitBootServices') == src.count('denali_marker_dispatch (') == 1 and
            'ShadowValidated' not in src, 'unexpected entry path')
    return src


def build(work, code):
    pinned, make, flags, includes = shadow.build_inputs()
    src = shadow.field_overlay(shadow.overlay((pinned/'DarwinBoot.c').read_text()))
    src = shadow.attr_overlay(replace(src, 'SHADOW-FIELD line=', 'SHADOW-TAIL-COMPARE line='))
    source = work/'DarwinBoot.c'
    source.write_text(overlay(denali_c2_dry.overlay(src), code))
    entry = shadow.MODULE/'OUTPUT/Entry.obj'
    require(sha(entry) == marker_live.ENTRY, 'entry object changed')
    pe = work/'FirstCpu.dll'
    raw, symbols, _ = shadow.link_driver(pe, source, make, flags, includes,
        ['-DDENALI_FIELD_HEAD=1', '-DDENALI_FIELD_TAIL=1', '-DDENALI_FIRST_CPU_ONLY=1'],
        [ROOT/'probe/denali_marker_gate.c', ROOT/'probe/denali_marker_dispatch.c'], [entry])
    require(code in raw and 'XNU ENTRY: M within 30s'.encode('utf-16le') in raw and
            all(s in symbols for s in ('denali_marker_gate', 'denali_marker_dispatch', 'DarwinEnter')), 'transfer not linked')
    return sha(pe)


if __name__ == '__main__':
    require(len(sys.argv) == 3 and os.geteuid() != 0, 'non-root: build directory, TCG capture')
    os.umask(0o077)
    bundle = Path(sys.argv[1]).resolve()/'denali-entry-fileset'
    image = bundle/'kernel.macho'
    run = Path(sys.argv[2]).resolve()
    require(lease.digest(image) == lease.digest(run/'synthetic/EFI/UniXNU/Payloads/kernel.macho') == tcg.IMAGE and
            lease.digest(bundle/'kernel.macho.trustcache') == tcg.span.CACHE, 'unapproved input')
    tcg.validate([int(x, 16) for x in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', (run/'trace.log').read_bytes())])
    tcg.pixels((run/'frame.ppm').read_bytes())
    with image.open('rb') as f:
        f.seek(0x4b93488)
        require(f.read(4) == bytes.fromhex('f5060014'), 'unexpected __start branch')
        f.seek(0x4b9505c)
        code = f.read(332)
    dest = Path(tempfile.mkdtemp(prefix='first-cpu-', dir=ROOT/'build'))
    print(dest, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        require(build(dest, code) == build(Path(tmp).resolve(), code), 'driver rebuild mismatch')
    from denali_shadow_stage import CONFIG
    config = CONFIG.replace(b'DenaliShadow.efi', b'FirstCpu.efi').replace(b'inert-shadow.macho', b'first.macho')
    config = config.replace(b'Denali memory projection - returns without XNU', b'XNU first CPU - terminal test')
    config = config.replace(b'Diagnostic only. No EBS or installed system. Confirm once?', b'XNU first CPU. Manual power off required. Continue?')
    (dest/'unixnu.toml').write_bytes(config)
