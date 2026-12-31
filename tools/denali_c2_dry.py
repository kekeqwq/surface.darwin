"""Build an isolated return-only Denali C2 copy/placement test, never an XNU launcher."""
import json
import os
import re
import sys
import tempfile
from pathlib import Path

import denali_c2_layout as layout
import denali_shadow as shadow
import denali_shadow_stage as stage
import denali_single
from denali_shadow import replace
from r0 import require, sha
from sources import ROOT

GEOMETRY = {
    (11544, 10296): 'e6b5937075d17812b4bbac0f3850ee22fba4ae93acf31c0031047358b5e60b5c',
    (11592, 10344): 'e9b0e36ff6b93424560745ae4b56a25c87a82bcc23e69032b44bd47cedf93024',
}


def geometry(tree_size, trust_offset):
    require(type(tree_size) is type(trust_offset) is int and (tree_size, trust_offset) in GEOMETRY,
            'unsupported ADT/trust geometry')
    return GEOMETRY[tree_size, trust_offset]


def overlay(src, *, tree_size=11544, trust_offset=10296):
    geometry(tree_size, trust_offset)
    guard = '''  if (ImageSize != 0x8800000 || Kernel.Count != 10 || Kernel.Base != 0xfffffff007004000ULL ||
      Kernel.End - Kernel.Base != ImageSize || Kernel.Entry - Kernel.Base != 0x4b93488 ||
      TreeSize != @TREE@ || TrustCacheOffset != @TRUST@ || TrustCaches == NULL || TrustCacheSize != 451264 ||
      Addon != NULL || Policies != NULL) {
    Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
  }
  Status = ReadBootVideo (Video, &ShadowGop);'''
    guard = guard.replace('@TREE@', str(tree_size)).replace('@TRUST@', str(trust_offset))
    src = replace(src, '  Status = ReadBootVideo (Video, &ShadowGop);', guard)
    src = replace(src, '  ZeroMem ((VOID *)(UINTN)Address, (UINTN)Used);', '''  if (Used != 143081472 || HeadSize != 243744768 || Allocated != HeadSize ||
      ArgsAddress != Address + 0x8800000 || TreeAddress != ArgsAddress + 4096 ||
      TrustCacheAddress != TreeAddress + 12288 || Address > MAX_UINT64 - HeadSize) {
    Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
  }
  ZeroMem ((VOID *)(UINTN)Address, (UINTN)Used);''')
    src = replace(src, '  Args = (DARWIN_BOOT_ARGS *)(UINTN)ArgsAddress;', '''  UINT64 Copied = 0;
  for (Index = 0; Index < Kernel.Count; Index++) {
    CONST SEGMENT *S = &Kernel.Segments[Index];
    if (CompareMem ((VOID *)(UINTN)(Address + (S->Address - Kernel.Base)),
                    (UINT8 *)Image + S->FileOffset, (UINTN)S->FileSize) != 0) {
      Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
    }
    Copied += S->FileSize;
  }
  if (Copied != 136970240 || U32 ((VOID *)(UINTN)(Address + 0x4b93488)) != 0x140006f5) {
    Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
  }
  Args = (DARWIN_BOOT_ARGS *)(UINTN)ArgsAddress;''')
    src = replace(src, '    FreePool (TrustCaches); TrustCaches = NULL;', '''    if (CompareMem ((VOID *)(UINTN)TrustCacheAddress, TrustCaches, TrustCacheSize) != 0 ||
        U64 ((VOID *)(UINTN)(TreeAddress + TrustCacheOffset)) != TrustCacheAddress ||
        U64 ((VOID *)(UINTN)(TreeAddress + TrustCacheOffset + 8)) != TrustCacheSize) {
      Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
    }
    FreePool (TrustCaches); TrustCaches = NULL;''')
    src = replace(src, '  if (gBS->Stall != NULL) {', r'''  Print (L"C2-DRY accepted=%u; copy + projection only, no EBS or XNU jump\n", (UINT32)ShadowValidated);
  if (gBS->Stall != NULL) {''')
    require(not re.search(r'->ExitBootServices|\bDarwin(?:Enter|Flush)\b', src), 'unexpected exit or transfer')
    return src


def build(work):
    pinned, make, flags, includes = shadow.build_inputs()
    src = shadow.field_overlay(shadow.overlay((pinned/'DarwinBoot.c').read_text()))
    src = shadow.attr_overlay(replace(src, 'SHADOW-FIELD line=', 'SHADOW-TAIL-COMPARE line='))
    source = work/'DarwinBoot.c'
    source.write_text(overlay(src))
    pe = work/'C2Dry.dll'
    raw, symbols, _ = shadow.link_driver(pe, source, make, flags, includes,
        ['-DDENALI_FIELD_HEAD=1', '-DDENALI_FIELD_TAIL=1'], [])
    require('C2-DRY accepted='.encode('utf-16le') in raw and not re.search(r'\bDarwin(?:Enter|Flush)\b', symbols),
            'missing dry marker or transfer linked')
    return sha(pe)


if __name__ == '__main__':
    require(os.geteuid() != 0 and len(sys.argv) == 2, 'non-root: denali_c2_dry.py WORKSPACE')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='c2-dry-', dir=ROOT/'build'))
    print(work, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        report = layout.audit(Path(sys.argv[1]).resolve()/'out', Path(tmp).resolve())
    require(report == json.loads((ROOT/'evidence/denali-c2-layout.json').read_text()), 'C2 layout changed')
    with tempfile.TemporaryDirectory() as tmp:
        _, normalized = denali_single.projection(Path(tmp).resolve())
        tree = layout.template(stage.projection(normalized))
        require(layout.span.digest(tree) == report['adt_sha256'], 'ADT mismatch')
        (work/'c2.macho.adt').write_bytes(tree)
        require(build(work) == build(Path(tmp).resolve()), 'C2 dry link mismatch')
    config = stage.CONFIG.replace(b'DenaliShadow.efi', b'C2Dry.efi').replace(b'inert-shadow.macho', b'c2.macho')
    config = config.replace(b'Denali memory projection - returns without XNU', b'Denali C2 copy test - no jump')
    (work/'unixnu.toml').write_bytes(config)
