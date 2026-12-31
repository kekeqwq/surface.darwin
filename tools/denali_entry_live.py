"""Link a manually armed terminal first-CPU driver. No deployment or media writes."""
import hashlib
import os
import re
import sys
import tempfile
from pathlib import Path

import denali_c2_dry
import denali_entry_tcg as tcg
import denali_shadow as shadow
import lease
import marker_live
from denali_shadow import replace
from r0 import require, sha
from sources import ROOT


def overlay(src, code, *, tables=False, mmu=False, c_body=None, rebase=None, platform=False, prevm=False, bounds=False, vm_display=False, full_cpus=False, field_ec0=False, tree_size=11544, trust_offset=10296):
    digest = hashlib.sha256(src.encode()).hexdigest()
    require(digest == denali_c2_dry.geometry(tree_size, trust_offset) and (tree_size == 11544 or field_ec0),
            'not the observed C2Dry loader or wrong profile')
    expected = ((1160, '99bf49fdfec31f983dff1e521aada984233d11f512de6a335fb91e739e703d13') if tables else
                (332, '14481116c4fecf9f7f55f21b6351af0c6b9682d6ec8a7815b8dd2760eaf2f366'))
    if mmu:
        require(tables, 'MMU needs table guards')
        expected = (2060, '8490af6c4c7072b1235fcdca95e13b6a678af8881ef1af4b4930118489818287')
    if c_body is not None:
        require(mmu and len(c_body) == 284 and hashlib.sha256(c_body).hexdigest() ==
                '42e395d20aa3d8d26920f55890480fcdeba67b311e6ab240af6ebeb8d524bada', 'unexpected arm_init body')
        expected = (2140, '677b350ad2f3572b486fb01a0d0b5772366c59d5acf090ebeb744762322f4ebf')
    if rebase is not None:
        require(mmu and tables and c_body is None, 'invalid relocation profile')
        expected = (2132, 'a5404e851aaf17b70aaa9e724790fd25f3e1671b1b2c1ae05cbd908c8f04c8f9' if prevm else
                    '98527ce877012ab4b0cb9d8370271c4c7566420058b487c7e1b1efe32e4063b9')
    if vm_display:
        expected = (1644, '7c9a52c3a9d777e321ee3b485368ed6cdf59c9856ca219f4343df1e3be0315ce')
    if field_ec0:
        require(vm_display and tables and mmu and rebase is not None and c_body is None and
                not any((platform, prevm, bounds, full_cpus)), 'invalid EC0 driver configuration')
        import denali_counts_pins as counts
        import denali_return_pins as ret
        from denali_vm_live import REASON_CHECKS
        expected = (1644, 'eaef11282d021c6ab5946a809988126a66cfe6f672f74574c30d4e7dc8501a94' if
                    len(rebase) == len(REASON_CHECKS) else '2100fb8473c4c0782f92500aefca7c442b3da021596174552683033714b00721')
        if len(rebase) in (len(ret.CHECKS), len(counts.CHECKS)):
            require(tree_size == 11592, 'return observer needs the method profile')
            expected = (1644, ret.FIRST if len(rebase) == len(ret.CHECKS) else counts.FIRST)
    require((len(code), hashlib.sha256(code).hexdigest()) == expected, 'unexpected first-CPU path')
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
    if tables:
        import denali_tables_tcg as t
        t.check_pool(code, c_entry=c_body is not None)
        require(t.geometry(0x880004000, tcg.span.VA, 6 << 30)[:2] == (3072, (6, 7)), 'Denali bootstrap layout')
        src = replace(src, 'XNU FIRST CPU: terminal', 'XNU TABLES: terminal')
        src = replace(src, 'run first CPU and halt', 'build tables and halt')
        src = replace(src, 'expect four white bars', 'expect six white bars')
        src = replace(src, '    CONST struct marker_request Live = {', '''    // Every page of the 64 KiB bootstrap pool must permit data access.
    for (UINTN Page = 0; Page < 16; Page += 2) {
      struct denali_head_attrs Pair = denali_head_query (gBS, Address + 0xdd7000 + Page * EFI_PAGE_SIZE, 2 * EFI_PAGE_SIZE);
      if (Pair.locate != EFI_SUCCESS || Pair.status[0] != EFI_SUCCESS || Pair.status[1] != EFI_SUCCESS ||
          ((Pair.attrs[0] | Pair.attrs[1]) & (EFI_MEMORY_RP | EFI_MEMORY_RO))) {
        Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
      }
    }
    CONST struct marker_request Live = {''')
    if mmu:
        import denali_mmu_tcg as m
        m.mappings(0x880004000, 6 << 30, 0xe4800000, 11520, 0xe878000)
        src = replace(src, 'XNU TABLES: terminal', 'XNU MMU: terminal')
        src = replace(src, 'build tables and halt', 'enable MMU and halt')
        src = replace(src, 'expect six white bars', 'expect square + eight white bars')
        src = replace(src, '    CONST struct marker_request Live = {', '''    // The sole out-of-line call on the expected cold path: set_mmu_ttb.
    STATIC CONST UINT8 SetTtb[16] = {0x9f,0x3b,3,0xd5,0,0x20,0x18,0xd5,0xdf,0x3f,3,0xd5,0xc0,3,0x5f,0xd6};
    if (!Unprotected (denali_head_query (gBS, Address + 0x4b9a000, 0x2000)) ||
        CompareMem ((VOID *)(UINTN)(Address + 0x4b9b760), SetTtb, sizeof (SetTtb)) != 0) {
      Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
    }
    CONST struct marker_request Live = {''')
    if c_body is not None:
        # The collection kept its full span but lost four KiB of copied __TEXT_EXEC.
        require(src.count('0x4b93488') == 3, 'unexpected old entry guard count')
        src = src.replace('0x4b93488', '0x4b92488')
        for before, after in [('0x4b93000, 0x3000', '0x4b92000, 0x3000'),
                              ('0x4b9505c', '0x4b9405c'), ('0x4b9a000, 0x2000', '0x4b99000, 0x2000'),
                              ('0x4b9b760', '0x4b9a7a0'), ('136986624', '136970240'),
                              ('XNU MMU: terminal', 'XNU C ENTRY: terminal'),
                              ('enable MMU and halt', 'run arm_init diagnostic and halt'),
                              ('expect square + eight white bars', 'expect square + ten white bars')]:
            src = replace(src, before, after)
        src = replace(src, '    CONST struct marker_request Live = {', '''    STATIC CONST UINT8 ArmInit[] = {'''+','.join(map(str, c_body))+'''};
    if (!Unprotected (denali_head_query (gBS, Address + 0x5292000, 2 * EFI_PAGE_SIZE)) ||
        CompareMem ((VOID *)(UINTN)(Address + 0x5292400), ArmInit, sizeof (ArmInit)) != 0 ||
        U32 ((VOID *)(UINTN)Address) != 0xfeedfacf || U32 ((VOID *)(UINTN)(Address+12)) != 12 ||
        U32 ((VOID *)(UINTN)(Address+16)) != 94 || U32 ((VOID *)(UINTN)(Address+20)) != 6840 ||
        U32 ((VOID *)(UINTN)(Address+0x198000)) != 0xfeedfacf || U32 ((VOID *)(UINTN)(Address+0x19800c)) != 2 ||
        U32 ((VOID *)(UINTN)(Address+0x198010)) != 26 || U32 ((VOID *)(UINTN)(Address+0x198014)) != 6032) {
      Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
    }
    CONST struct marker_request Live = {''')
    if rebase is not None:
        from denali_rebase_live import bind_rebase
        if vm_display:
            from denali_vm_live import bind
            src = bind(src, rebase, replace, full_cpus=full_cpus, field_ec0=field_ec0,
                        tree_size=tree_size, trust_offset=trust_offset)
        else:
            src = bind_rebase(src, rebase, replace, platform=platform, prevm=prevm, bounds=bounds)
    return src


def build(work, code, *, tables=False, mmu=False, c_body=None, rebase=None, platform=False, prevm=False, bounds=False, vm_display=False, full_cpus=False, field_ec0=False, tree_size=11544, trust_offset=10296):
    require(not full_cpus or vm_display, 'full CPU diagnostics require VM display')
    require(not vm_display or (tables and mmu and rebase is not None and c_body is None), 'VM display prerequisites')
    require((not platform or rebase is not None) and (not prevm or platform) and (not bounds or prevm),
            'platform requires relocation layout')
    pinned, make, flags, includes = shadow.build_inputs()
    src = shadow.field_overlay(shadow.overlay((pinned/'DarwinBoot.c').read_text()))
    src = shadow.attr_overlay(replace(src, 'SHADOW-FIELD line=', 'SHADOW-TAIL-COMPARE line='))
    source = work/'DarwinBoot.c'
    source.write_text(overlay(denali_c2_dry.overlay(src, tree_size=tree_size, trust_offset=trust_offset), code, tables=tables, mmu=mmu, c_body=c_body, rebase=rebase, platform=platform, prevm=prevm, bounds=bounds, vm_display=vm_display, full_cpus=full_cpus, field_ec0=field_ec0, tree_size=tree_size, trust_offset=trust_offset))
    entry = shadow.MODULE/'OUTPUT/Entry.obj'
    require(sha(entry) == marker_live.ENTRY, 'entry object changed')
    pe = work/('VmDisplay.dll' if vm_display else 'PreVmBounds.dll' if bounds else 'PreVm.dll' if prevm else 'Platform.dll' if platform else 'Rebase.dll' if rebase is not None else 'CEntry.dll' if c_body is not None else
               'Mmu.dll' if mmu else 'Tables.dll' if tables else 'FirstCpu.dll')
    defines = ['-DDENALI_FIELD_HEAD=1', '-DDENALI_FIELD_TAIL=1', '-DDENALI_FIRST_CPU_ONLY=1']
    if c_body is not None:
        defines.append('-DDENALI_C_ENTRY_ONLY=1')
    raw, symbols, _ = shadow.link_driver(pe, source, make, flags, includes, defines,
        [ROOT/'probe/denali_marker_gate.c', ROOT/'probe/denali_marker_dispatch.c'], [entry])
    require(code in raw and (c_body is None or c_body in raw) and all(b in raw for b in rebase or ()) and 'XNU ENTRY: M within 30s'.encode('utf-16le') in raw and
            all(s in symbols for s in ('denali_marker_gate', 'denali_marker_dispatch', 'DarwinEnter')), 'transfer not linked')
    return sha(pe)


if __name__ == '__main__':
    require(len(sys.argv) >= 3 and sys.argv[3:] in ([], ['--tables'], ['--mmu']) and os.geteuid() != 0,
            'non-root: build directory, TCG capture [--tables|--mmu]')
    tables = len(sys.argv) == 4
    mmu = sys.argv[3:] == ['--mmu']
    if mmu:
        import denali_mmu_tcg as variant
    elif tables:
        import denali_tables_tcg as variant
    else:
        variant = tcg
    os.umask(0o077)
    bundle = Path(sys.argv[1]).resolve()/('denali-mmu-fileset' if mmu else 'denali-tables-fileset' if tables else 'denali-entry-fileset')
    image = bundle/'kernel.macho'
    run = Path(sys.argv[2]).resolve()
    require(lease.digest(image) == lease.digest(run/'synthetic/EFI/UniXNU/Payloads/kernel.macho') == variant.IMAGE and
            lease.digest(bundle/'kernel.macho.trustcache') == tcg.span.CACHE, 'unapproved input')
    variant.validate([int(x, 16) for x in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', (run/'trace.log').read_bytes())])
    tcg.pixels((run/'frame.ppm').read_bytes(), tables=tables, mmu=mmu)
    with image.open('rb') as f:
        f.seek(0x4b93488)
        require(f.read(4) == bytes.fromhex('f5060014'), 'unexpected __start branch')
        f.seek(0x4b9505c)
        code = f.read(2060 if mmu else 1160 if tables else 332)
        if mmu:
            f.seek(0x4b9b760)
            require(f.read(16) == bytes.fromhex('9f3b03d5002018d5df3f03d5c0035fd6'), 'unexpected set_mmu_ttb')
    dest = Path(tempfile.mkdtemp(prefix='first-cpu-', dir=ROOT/'build'))
    print(dest, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        require(build(dest, code, tables=tables, mmu=mmu) == build(Path(tmp).resolve(), code, tables=tables, mmu=mmu),
                'driver rebuild mismatch')
    from denali_shadow_stage import CONFIG
    config = CONFIG.replace(b'DenaliShadow.efi', b'FirstCpu.efi').replace(b'inert-shadow.macho', b'first.macho')
    config = config.replace(b'Denali memory projection - returns without XNU', b'XNU first CPU - terminal test')
    config = config.replace(b'Diagnostic only. No EBS or installed system. Confirm once?', b'XNU first CPU. Manual power off required. Continue?')
    if tables:
        config = config.replace(b'FirstCpu.efi', b'Tables.efi').replace(b'first.macho', b'tables.macho')
        config = config.replace(b'XNU first CPU', b'XNU bootstrap tables')
    if mmu:
        config = config.replace(b'Tables.efi', b'Mmu.efi').replace(b'tables.macho', b'mmu.macho')
        config = config.replace(b'XNU bootstrap tables', b'XNU MMU + stacks')
    (dest/'unixnu.toml').write_bytes(config)
