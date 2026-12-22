"""Build a manually armed Denali VM batch from a qualified TCG capture."""
import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile

import denali_prevm_bounds as bounds
import denali_single
import denali_rebase_live as shared
from denali_shadow_stage import CONFIG
import denali_vm_tcg as tcg
from denali_vm_layout import BASE, HEAD, VA, bootstrap_model
import lease
from r0 import require
from sources import ROOT

CHECKS = (
    (0x5293220, 3164, '8ed459f5acb957fb3fa71d5ddc7d96c9ff7638caea557844fa5e17b5fe862b93'),
    (0x4b872ec, 392, 'a23ea0358143ced245f668d31042ab900ea64281ba8b5e4952fb3ed76cfc2a8c'),
    (0x4b88768, 7656, 'acf1119e0c51eae542448412b4e58fbed546a716f03bb392e448f345e066703f'),
    (0x4b9b5b0, 32, '912ebc9d63928178b3b30805590aab0488b43cda9a89b4372d89b0ccdced371b'),
)

SPLIT_CHECKS = (
    (0x5293484, 3208, '41c56b9c93e7c151c16b8cf6ef47f753508f2e61bcb67795fa82a2d233226f13'),
    (0x4b872cc, 384, 'b55c421262ebca8788ad6d3c7c33e0b584da5e3cd61a9f6dabe7bbf8f7f5bce3'),
    (0x4b88760, 7756, '249e2bdff86cc1c20d37d6d6146afb908324c301743154fef8ed6f8b6fbd9d8f'),
    CHECKS[-1],
)


VM_TTB_OFFSET = 0x4b9b5c8
VM_TTB_BYTES = bytes.fromhex('9f3f03d5202018d5df3f03d5c0035fd6')


def bind(src, blocks, replace, *, full_cpus=False):
    split = len(blocks[0]) == 3208
    require(not full_cpus or split, 'full CPU diagnostics require staged VM markers')
    checks = SPLIT_CHECKS if split else CHECKS
    require(len(bootstrap_model(BASE, VA, HEAD, BASE+0xdd7000)) == 6, 'invalid Denali VM geometry')
    for a, b in [('XNU MMU: terminal', 'XNU VM BATCH: terminal'), ('enable MMU and halt', 'run VM batch and halt'),
                 ('expect square + eight white bars', 'expect seven white squares' if split else 'expect two white squares'),
                 ('0x4b9b760', f'{VM_TTB_OFFSET:#x}')]:
        src = replace(src, a, b)
    src = replace(src, '{0x9f,0x3b,3,0xd5,0,0x20,0x18,0xd5,0xdf,0x3f,3,0xd5,0xc0,3,0x5f,0xd6}',
                  '{'+','.join(f'{b:#04x}' for b in VM_TTB_BYTES)+'}')
    src = replace(src, 'TreeSize != 11544 || TrustCacheOffset', '''TreeSize != 11544 ||
      U64 ((CONST UINT8 *)Tree+700) != 0x880000000ULL || U64 ((CONST UINT8 *)Tree+744) != 0x180004000ULL ||
      U64 ((CONST UINT8 *)Tree+9136) != 0x180000000ULL || TrustCacheOffset''')
    if full_cpus:
        src = replace(src, 'TreeSize != 11544 ||', f'TreeSize != {bounds.FULL_TREE_SIZE} ||')
        src = replace(src, 'TrustCacheAddress != TreeAddress + 12288',
                      f'TrustCacheAddress != TreeAddress + {bounds.FULL_TREE_PAGES_BYTES}')
    check = []
    for i, ((off, n, digest), block) in enumerate(zip(checks, blocks, strict=True)):
        require(len(block) == n and hashlib.sha256(block).hexdigest() == digest and off+n <= 0x8804000,
                'VM body drift')
        first, end = off & -4096, (off+n+4095) & -4096
        check.append(f'    STATIC CONST UINT8 VmBody{i}[] = {{'+','.join(map(str, block))+'};')
        check.append(f'''    for (UINTN Off = {first:#x}; Off < {end:#x}; Off += 4096) {{
      if (!Unprotected (denali_head_query (gBS, Address + Off, 8192))) {{
        Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
      }}
    }}
    if (CompareMem ((VOID *)(UINTN)(Address + {off:#x}), VmBody{i}, sizeof (VmBody{i})) != 0) {{
      Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
    }}''')
    return replace(src, '    CONST struct marker_request Live = {', '\n'.join(check)+'\n    CONST struct marker_request Live = {')


def main():
    from denali_entry_live import build
    require(len(sys.argv) >= 4 and sys.argv[4:] in ([], ['--split'], ['--split', '--full-cpus']) and
            os.geteuid() != 0, 'non-root: build, TCG capture, previous Denali ADT [--split [--full-cpus]]')
    os.umask(0o077)
    split = len(sys.argv) >= 5
    full_cpus = len(sys.argv) == 6
    require(not full_cpus, 'full-CPU field packaging disabled: no qualified 12-slot ArmCpu integrated in this fileset')
    profile = 'denali-vm-split-tcg' if split else 'denali-vm-display-tcg'
    image = Path(sys.argv[1]).resolve()/(profile+'-fileset/kernel.macho')
    run = Path(sys.argv[2]).resolve()
    seed = os.urandom(256)
    if full_cpus:
        # Denali-only: the 12-CPU ADT (PSCI + GIC) the single-core TCG gate
        # cannot exercise. The kernel still boots from the same fileset.
        with tempfile.TemporaryDirectory(prefix='denali-full-adt-') as tmp:
            _, full = denali_single.full_projection(Path(tmp))
        tree = bounds.field_adt_full(Path(sys.argv[3]).read_bytes(), full, seed)
    else:
        tree = bounds.field_adt(Path(sys.argv[3]).read_bytes(), seed)
    (dst := Path(tempfile.mkdtemp(prefix='vm-live-', dir=ROOT/'build')))
    print(dst, flush=True)
    (dst/'seed.sha256').write_text(hashlib.sha256(seed).hexdigest()+'  random-seed (never staged in git)\n')
    require(lease.digest(image) == (tcg.SPLIT_IMAGE if split else tcg.DISPLAY_IMAGE) == lease.digest(run/'synthetic/EFI/UniXNU/Payloads/kernel.macho') and
            lease.digest(image.with_name('kernel.macho.trustcache')) == tcg.span.CACHE, 'VM input qualification')
    trace = run/'trace.log'
    require(trace.stat().st_size < 1 << 20 and (run/'frame.ppm').stat().st_size < 2 << 20, 'oversized capture')
    tcg.validate([int(p,16) for p in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', trace.read_bytes())], display=True, split=split)
    require(tcg.pixels((run/'frame.ppm').read_bytes(), split=split) ==
            ('da8df351f16da6ebbb59a7d72c208287c61f5cd0401f1ba892451f94ae108084' if split else
             '3af51b09ed79f4d6f07bcb89ec3e7b1401bc6de54f29226ebd60c8cf291c71dd'),
            'wrong VM visual capture')
    with image.open('rb') as f:
        shared.validate_layout(f.read(0x19a000), platform=True)
        def at(p, n):
            f.seek(p)
            return f.read(n)
        require(at(0x4b93488, 4) == bytes.fromhex('f5060014') and
                at(VM_TTB_OFFSET, len(VM_TTB_BYTES)) == VM_TTB_BYTES, 'VM transfer drift')
        code, bodies = at(0x4b9505c, 1644), tuple(at(o, n) for o,n,_ in (SPLIT_CHECKS if split else CHECKS))
    flags = dict(tables=True, mmu=True, rebase=bodies, vm_display=True, full_cpus=full_cpus)
    with tempfile.TemporaryDirectory() as tmp:
        require(build(dst, code, **flags) == build(Path(tmp).resolve(), code, **flags), 'non-reproducible VM driver')
    config = CONFIG.replace(b'DenaliShadow.efi', b'VmDisplay.efi').replace(b'inert-shadow.macho', b'vm.macho')
    config = config.replace(b'Denali memory projection - returns without XNU', b'XNU full VM - batch test')
    config = config.replace(b'Diagnostic only. No EBS or installed system. Confirm once?', b'XNU full VM batch. Manual power off required. Continue?')
    if split:
        config = config.replace(b'VmDisplay.efi', b'VmStages.efi').replace(b'vm.macho', b'vmsplit.macho')
        config = config.replace(b'XNU full VM - batch test', b'XNU VM stages - batch test')
    (dst/'unixnu.toml').write_bytes(config)
    (dst/('vmsplit.macho.adt' if split else 'vm.macho.adt')).write_bytes(tree)


if __name__ == '__main__':
    main()
