"""Build a separate Denali return-only DarwinBoot link candidate. No execution or staging."""
import argparse
import json
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

import efi
from r0 import require, sha
from sources import ROOT, check

BASE = Path(os.environ.get('DENALI_EFI_BASE', os.path.expanduser('~/.cache/surface.darwin/work/denali-efi-q4of67g5')))
MODULE = BASE/'tree/build/DarwinBoot/RELEASE_CLANGPDB/AARCH64/DarwinBootPkg/Driver/DarwinBoot'
SOURCE_SHA = '0b207e6b2ea04746389a5ad44544b9e2fb5bf13cc1633da370db6c44936e844b'
EFI_SHA = 'd06cc12f902e6a9e92683d8d22ff51634c3cc9d87db3411ac1a770adad650352'

SHADOW = '''  /* Deliberately return after replaying the final-map publication; there is no EBS path. */
  {
    UINT64 NowVideo[6];
    CONST UINT64 PageMask = EFI_PAGE_SIZE - 1;
    struct denali_range Keep;
    Status = ReadBootVideo (NowVideo, &ShadowGop);
    if (EFI_ERROR (Status)) { goto Fail; }
    Status = GetMap (&Map, &Capacity, &MapSize, &Key, &Stride);
    if (EFI_ERROR (Status)) { goto Fail; }
    MapSize = Capacity;
    Status = gBS->GetMemoryMap (&MapSize, Map, &Key, &Stride, &Version);
    if (EFI_ERROR (Status)) { goto Fail; }
    if ((UINT64)(UINTN)Map > MAX_UINT64 - PageMask ||
        Capacity > MAX_UINT64 - PageMask - (UINT64)(UINTN)Map) { Status = EFI_COMPROMISED_DATA; goto Fail; }
    Keep.base = (UINT64)(UINTN)Map & ~PageMask;
    Keep.bytes = (((UINT64)(UINTN)Map + Capacity + PageMask) & ~PageMask) - Keep.base;
    if (!denali_boot_window_publish (Map, MapSize, Stride, Version, HeadSize, &ShadowGop, &Keep, 1,
                                     NULL, 0, (UINT8 *)(UINTN)(TreeAddress + ExcludedOffset), 16 * ExcludedCapacity, Args)) {
      Status = EFI_COMPROMISED_DATA;
      goto Fail;
    }
    ShadowValidated = TRUE;
    Status = EFI_ABORTED;
    goto Fail;
  }
'''


def replace(src, old, new):
    require(src.count(old) == 1, 'unexpected pinned source anchor: '+old[:80])
    return src.replace(old, new)


def overlay(src, *, tcg=False):
    # Replace only the EBS/enter tail; ADT parse, allocation, Args setup and
    # DescribeWindow must run first so HeadSize/Args/TreeAddress are valid.
    tail = '    Status = gBS->ExitBootServices (mImage, Key);'
    require(src.count(tail) == 1, 'unexpected original handoff location')
    end = src.index('\nFail:', src.index(tail))
    src = src[:src.index(tail)]+SHADOW+'  }\n'+src[end:]
    src = replace(src, '#include "BootArgs.h"', '#include "BootArgs.h"\n#include "denali_boot_window.h"')
    src = replace(src, 'ReadBootVideo (UINT64 Video[6])', 'ReadBootVideo (UINT64 Video[6], struct denali_gop_snapshot *Snapshot)')
    src = replace(src, '  return DarwinBootVideoFromGop (Gop, Video);', '''  Status = DarwinBootVideoFromGop (Gop, Video);
  if (EFI_ERROR (Status)) { return Status; }
  Snapshot->base = Gop->Mode->FrameBufferBase;
  Snapshot->bytes = Gop->Mode->FrameBufferSize;
  Snapshot->width = Gop->Mode->Info->HorizontalResolution;
  Snapshot->height = Gop->Mode->Info->VerticalResolution;
  Snapshot->stride_pixels = Gop->Mode->Info->PixelsPerScanLine;
  Snapshot->format = Gop->Mode->Info->PixelFormat;
  return EFI_SUCCESS;''')
    src = replace(src, '  if (Status == EFI_NOT_FOUND) { return EFI_SUCCESS; }\n  if (EFI_ERROR (Status)) { return Status; }\n  Status = DarwinBootVideoFromGop',
                  '  if (EFI_ERROR (Status)) { return Status; }\n  Status = DarwinBootVideoFromGop')
    src = replace(src, '  UINT64                          Video[6];', '''  UINT64                          Video[6];
  struct denali_gop_snapshot      ShadowGop;
  BOOLEAN                         ShadowValidated = FALSE;''')
    src = replace(src, '  Status = ReadBootVideo (Video);', '  Status = ReadBootVideo (Video, &ShadowGop);')
    src = replace(src, '  if (!RamdiskLayout (Request->Ramdisk,', '''  {
    CONST UINT64 Midr = READ_SYSREG (midr_el1);
    if ((Midr != 0x512f0011 && Midr != 0x511f0011) || READ_SYSREG (cntfrq_el0) != 19200000) { return EFI_UNSUPPORTED; }
  }
  if (!RamdiskLayout (Request->Ramdisk,''')

    src = replace(src, '  if (!FindOutsideTable (Tree, TreeSize, &OutsideOffset, &OutsideCapacity)) { OutsideOffset = MAX_UINTN; }', '''  /* Reject the outside-property name even if its value would be malformed. */
  for (UINTN I = 0; I + 32 <= TreeSize; I += 4) {
    STATIC CONST CHAR8 Name[32] = "darwinboot-memory-outside";
    if (CompareMem ((CONST UINT8 *)Tree + I, Name, sizeof (Name)) == 0) { Status = EFI_UNSUPPORTED; goto Fail; }
  }''')
    src = replace(src, '  if (WindowSize == 0) { WindowSize = WINDOW_SIZE; }', '''  if ((WindowSize != DENALI_WINDOW_BYTES) || (ExcludedOffset == MAX_UINTN) ||
      (ExcludedCapacity != DENALI_EXCLUSIONS) || (InputsOffset != MAX_UINTN) ||
      (Request->Ramdisk != NULL)) { Status = EFI_UNSUPPORTED; goto Fail; }''')
    src = replace(src, '  if (Address != 0) { gBS->FreePages (Address, EFI_SIZE_TO_PAGES (Allocated)); }', '''  if (Address != 0) {
    EFI_STATUS Released = gBS->FreePages (Address, EFI_SIZE_TO_PAGES (Allocated));
    if (EFI_ERROR (Released)) { Status = Released; ShadowValidated = FALSE; }
  }
  if (ShadowValidated) { Print (L"DENALI-SHADOW projection accepted; no EBS\\n"); }''')
    # Original variables now made redundant by the removed transfer path.
    for name in ('Attempt', 'Cursor', 'OutsideBytes', 'OutsideCount', 'ExcludedCount', 'VideoBytes', 'Excluded',
                 'OutsideOffset', 'OutsideCapacity', 'FirmwareFdt', 'ReleaseOutsidePayload', 'OutsideBootServices', 'ReleaseOutsideSplashTail',
                 'ReleaseOutsideUnusedPil', 'SplashTailBytes', 'UnusedPilBytes', 'UnusedPil', 'UnusedPilCount', 'Inputs', 'Index'):
        pattern = r'^  [A-Z_0-9]+ {6,}\*?'+name+r'(?:\[[^\n]*\])?(?: = [^;\n]*)?;\n'
        # Restrict removal to the Boot definition and keep any variable actually used there.
        start = src.index('  struct denali_gop_snapshot      ShadowGop;')
        boot = src.rfind('EFI_STATUS', 0, src.rfind('\nBoot (', 0, start))
        fail = src.index('\nFail:', start)
        fragment = src[boot:fail]
        if len(re.findall(r'\b'+name+r'\b', fragment)) == 1:
            fragment, n = re.subn(pattern, '', fragment, flags=re.MULTILINE)
            require(n == 1, 'unused variable removal: '+name)
            src = src[:boot]+fragment+src[fail:]
    src = replace(src, 'UINT64 EFIAPI DarwinCurrentEl (VOID);', '''STATIC UINT64 DarwinCurrentEl (VOID) {
  UINT64 El;
  __asm__ volatile ("mrs %0, CurrentEL" : "=r" (El));
  return El;
}''')
    src, removed = re.subn(r'^VOID EFIAPI Darwin(?:Enter|Flush) \([^\n]+;\n', '', src, flags=re.MULTILINE)
    require(removed == 2 and not re.search(r'\b(?:ExitBootServices|DarwinEnter|DarwinFlush)\s*\(', src),
            'unexpected remaining handoff call')
    if tcg:
        src = replace(src, '(Midr != 0x512f0011 && Midr != 0x511f0011)', '(Midr != 0x414fd0b1)')
        src = replace(src, 'DENALI-SHADOW projection accepted; no EBS', 'TCG-SHADOW projection accepted; no EBS')
    return src


def field_overlay(src):
    # Preserve failure branches and cleanup. Print only after releasing resources.
    start = src.index('\nBoot (')
    end = src.index('\nFail:', start)
    body = src[start:end]
    require(body.count('goto Fail;') >= 10, 'missing field diagnostic branches')
    body = body.replace('goto Fail;', 'do { ShadowLine = __LINE__; goto Fail; } while (0);')
    body = replace(body, 'BOOLEAN                         ShadowValidated = FALSE;', '''BOOLEAN                         ShadowValidated = FALSE;
  UINTN                           ShadowLine = 0;
  extern int denali_publish_stage;
  extern uint64_t denali_head_detail[4];
  extern uint64_t denali_tail_detail[5];''')
    body = replace(body, 'inputs validated; exiting boot services', 'inputs validated; projection only, no EBS')
    body = replace(body, '  if (!denali_boot_window_publish (', '  denali_publish_stage = 100;\n    if (!denali_boot_window_publish (')
    body = replace(body, '    ShadowValidated = TRUE;', '    denali_publish_stage = 0;\n    ShadowValidated = TRUE;')
    body = replace(body, '  if (!RamdiskLayout (Request->Ramdisk,', '  denali_publish_stage = 0;\n  if (!RamdiskLayout (Request->Ramdisk,')
    src = src[:start]+body+src[end:]
    return replace(src, '  return Status;\n}\n\nSTATIC UNIXNU_LOADER_PROTOCOL mLoader', '''  Print (L"SHADOW-FIELD line=%u stage=%u status=%r\\n", (UINT32)ShadowLine, (UINT32)denali_publish_stage, Status);
  if (denali_publish_stage == 107) {
    Print (L"HEAD mask=0x%x type=%u pages=%Lu attr=0x%Lx\\n",
           (UINT32)denali_head_detail[0], (UINT32)denali_head_detail[1],
           (UINT64)denali_head_detail[2], (UINT64)denali_head_detail[3]);
  }
  if (denali_publish_stage == 111 || denali_publish_stage == 112 || ShadowValidated) {
    Print (L"TAIL pages WB=%Lu WP100F=%Lu otherAttr=%Lu otherType=%Lu usable=%Lu\\n",
           (UINT64)denali_tail_detail[0], (UINT64)denali_tail_detail[1], (UINT64)denali_tail_detail[2],
           (UINT64)denali_tail_detail[3], (UINT64)denali_tail_detail[4]);
  }
  if (gBS->Stall != NULL) {
    for (UINTN Tick = 0; Tick < 15; ++Tick) {
      if (EFI_ERROR (gBS->Stall (1000000))) { break; }
    }
  }
  return Status;
}

STATIC UNIXNU_LOADER_PROTOCOL mLoader''')


def attr_overlay(src):
    src = replace(src, '#include "denali_boot_window.h"', '#include "denali_boot_window.h"\n#include "denali_head_attrs.h"')
    src = replace(src, '  UINTN                           ShadowLine = 0;', '''  UINTN                           ShadowLine = 0;
  struct denali_head_attrs        HeadAttrs = { EFI_NOT_READY, { EFI_NOT_READY, EFI_NOT_READY }, { 0, 0 } };''')
    src = replace(src, '    ShadowValidated = TRUE;', '''    HeadAttrs = denali_head_query (gBS, Address, HeadSize);
    ShadowValidated = TRUE;''')
    return replace(src, '  if (gBS->Stall != NULL) {', '''  Print (L"HEAD-PROT locate=%r first=%r/0x%Lx last=%r/0x%Lx\\n",
         HeadAttrs.locate, HeadAttrs.status[0], HeadAttrs.attrs[0], HeadAttrs.status[1], HeadAttrs.attrs[1]);
  if (gBS->Stall != NULL) {''')


def build_inputs():
    pinned = check('DarwinBoot')/'DarwinBootPkg/Driver'
    require(sha(pinned/'DarwinBoot.c') == SOURCE_SHA and sha(MODULE/'OUTPUT/DarwinBoot.efi') == EFI_SHA,
            'original DarwinBoot source or release changed')
    make = (MODULE/'GNUmakefile').read_text()
    compile_flags = shlex.split(re.search(r'^CC_FLAGS = (.+)$', make, re.MULTILINE)[1].replace('$(BASE_NAME)', 'DarwinBoot'))
    mu = check('edk2')/'MdePkg/Include'
    package = check('core')/'package/UniXNUPkg'
    includes = ['-I'+str(p) for p in (pinned, MODULE/'DEBUG', mu, mu/'AArch64', package, package/'Include', ROOT/'probe')]
    return pinned, make, compile_flags, includes


def build(work, *, tcg=False, field=False, field_tail=False, field_attrs=False, rehearse=False):
    pinned, make, compile_flags, includes = build_inputs()
    src = work/'DarwinBoot.c'
    require(not (field and tcg) and (not field_tail or field) and (not field_attrs or field_tail),
            'field variant is Denali only; attribute observation requires the tail comparison')
    derivative = overlay((pinned/'DarwinBoot.c').read_text(), tcg=tcg)
    if field:
        derivative = field_overlay(derivative)
    if field_tail:
        derivative = replace(derivative, 'SHADOW-FIELD line=', 'SHADOW-TAIL-COMPARE line=')
    if field_attrs:
        derivative = attr_overlay(derivative)
    extra = []
    if rehearse:
        import marker_rehearsal
        require(field_attrs, 'rehearsal needs head protection observations')
        derivative = marker_rehearsal.overlay(derivative, work, replace)
        extra.append(ROOT/'probe/denali_marker_gate.c')
    src.write_text(derivative)
    macros = ['-DDENALI_SHADOW_TCG=1'] if tcg else []
    if field:
        macros.append('-DDENALI_FIELD_HEAD=1')
    if field_tail:
        macros.append('-DDENALI_FIELD_TAIL=1')
    pe = work/('AttrShadow.dll' if field_attrs else 'TailShadow.dll' if field_tail else 'FieldShadow.dll' if field
               else 'TcgShadow.dll' if tcg else 'DenaliShadow.dll')
    if rehearse:
        pe = work/'MarkerDry.dll'
    raw, layout, output = link_driver(pe, src, make, compile_flags, includes, macros, extra)
    check_shadow(pe, src, raw, layout, output, tcg, field_tail, rehearse)


def link_driver(pe, src, make, compile_flags, includes, macros, extra, objects=()):
    work = pe.parent
    cc = BASE/'toolchain/clang'
    env = {**os.environ, 'SOURCE_DATE_EPOCH': '1704067200', 'LC_ALL': 'C'}
    output = []
    for path in (src, ROOT/'probe/denali_window.c', ROOT/'probe/denali_boot_window.c', *extra):
        obj = work/(path.stem+'.obj')
        # Preserve the gate boundary and its two callbacks in the final link map.
        audit_flags = ['-fno-lto'] if path in extra else []
        subprocess.run([cc, *compile_flags, *audit_flags, *macros, '-Wno-unused-function', *includes,
                        '-c', path, '-o', obj], cwd=work, env=env, timeout=25, check=True)
        output.append(obj)
    flags = shlex.split(re.search(r'^DLINK_FLAGS = (.+)$', make, re.MULTILINE)[1].replace('$(IMAGE_ENTRY_POINT)', '_ModuleEntryPoint'))
    library_list = shlex.split((MODULE/'OUTPUT/static_library_files.lst').read_text())
    original_base = Path('/private/tmp/denali-efi-q4of67g5')
    library_list = [str(BASE/Path(p).relative_to(original_base)) if Path(p).is_relative_to(original_base) else p for p in library_list]
    require(len(library_list) == 15 and Path(library_list[0]) == MODULE/'OUTPUT/DarwinBoot.lib' and
            all(Path(p).is_file() and Path(p).is_relative_to(BASE) for p in library_list), 'archived RELEASE inputs drift')
    # Never link the original module archive. Return-only callers supply no entry object.
    output.extend(objects)
    link = BASE/'toolchain/lld-link'
    subprocess.run([link, *flags, '/timestamp:0', f'/OUT:{pe}', *output, MODULE/'OUTPUT/AutoGen.obj',
                    *library_list[1:]], cwd=work, env=env, timeout=25, check=True)
    raw = pe.read_bytes()
    efi.inspect(raw, pe.stem+' raw link (before GenFw)', 11)
    layout = pe.with_suffix('.map').read_text()
    return raw, layout, output


def check_shadow(pe, src, raw, layout, output, tcg, field_tail, rehearse):
    work = pe.parent
    marker = 'TCG-SHADOW' if tcg else 'DENALI-SHADOW'
    require((marker+' projection accepted; no EBS').encode('utf-16-le') in raw and
            not re.search(r'\bDarwin(?:Enter|Flush)\b', layout), 'shadow marker or unloaded transfer code')
    if rehearse:
        require('MARKER-DRY accepted='.encode('utf-16le') in raw and (work/'marker.macho').read_bytes() in raw and
                'denali_marker_gate' in layout and 'SimulatedLeave' in layout, 'missing gate, marker or simulated exit')
    print(json.dumps({'marker_rehearsal': rehearse, 'source_sha256': sha(src), 'objects': {p.name: sha(p) for p in output},
                      'firmware_executed': False, 'ebs_path': False, 'linked': True, 'genfw': False, 'tcg': tcg,
                      'field_tail_comparison': field_tail, 'raw_pe_sha256': sha(pe)}, sort_keys=True))
    require(sha(MODULE/'OUTPUT/DarwinBoot.efi') == EFI_SHA, 'original release changed during compile')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--keep', action='store_true')
    parser.add_argument('--tcg', action='store_true', help='separate return-only QEMU virt driver, never the Denali driver')
    parser.add_argument('--field', action='store_true', help='Denali failure location and bounded console hold')
    parser.add_argument('--field-tail', action='store_true', help='with --field: compare exact Denali conventional RAM capability mask; no EBS')
    parser.add_argument('--field-attrs', action='store_true', help='also query first and last allocated head page protections')
    parser.add_argument('--rehearse-marker', action='store_true', help='Denali only: gate with simulated stale-key retry, no EBS')
    args = parser.parse_args()
    if args.rehearse_marker:
        args.field = args.field_tail = args.field_attrs = True
    if args.field_tail and not args.field or args.field and args.tcg or args.field_attrs and not args.field_tail:
        parser.error('--field-attrs requires --field-tail, which requires --field; --field cannot be used with --tcg')
    require(os.geteuid() != 0, 'build as non-root')
    os.umask(0o077)
    if args.keep:
        work = Path(tempfile.mkdtemp(prefix='denali-shadow-', dir=ROOT/'build'))
        print('Independent derivative:', work, flush=True)
        build(work, tcg=args.tcg, field=args.field, field_tail=args.field_tail, field_attrs=args.field_attrs, rehearse=args.rehearse_marker)
    else:
        with tempfile.TemporaryDirectory(prefix='denali-shadow-') as tmp:
            build(Path(tmp).resolve(), tcg=args.tcg, field=args.field, field_tail=args.field_tail, field_attrs=args.field_attrs, rehearse=args.rehearse_marker)


if __name__ == '__main__':
    main()
