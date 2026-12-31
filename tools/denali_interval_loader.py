"""Bind only the new interval image to the already qualified manual, single-CPU EFI path."""
import hashlib
import os
import shutil
import sys
import tempfile
from pathlib import Path

import denali_counts_bundle as prior
import denali_counts_usb as archive
import denali_interval_layout as layout
import denali_interval_pins as pins
import denali_tables_tcg as tables
from denali_interval import one
from r0 import require, sha
from sources import ROOT

old = prior.prior.old
DRIVER = 'LockInterval.efi'
FIRST = 0x4b9505c
TTB = 0x4b9b5d8


def bodies(data, checks):
    blocks = []
    for off, n, pin in checks:
        block = data[off:off+n]
        require(0 < off < off+n <= 0x8804000 and len(block) == n and hashlib.sha256(block).hexdigest() == pin,
                'unexpected EFI comparison body')
        blocks.append(block)
    return blocks


def array(name, blob):
    return 'STATIC CONST UINT8 '+name+'[] = {'+','.join(map(str, blob))+'};'


def comparisons(blocks, checks):
    lines = []
    for i, ((off, n, _), block) in enumerate(zip(checks, blocks, strict=True)):
        first, end = off & -4096, (off+n+4095) & -4096
        require(len(block) == n and end+4096 <= 0x8804000, 'unbounded body')
        lines.append('    '+array('VmBody'+str(i), block))
        lines.append(f'''    for (UINTN Off = {first:#x}; Off < {end:#x}; Off += 4096) {{
      if (!Unprotected (denali_head_query (gBS, Address + Off, 8192))) {{
        Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
      }}
    }}
    if (CompareMem ((VOID *)(UINTN)(Address + {off:#x}), VmBody{i}, sizeof (VmBody{i})) != 0) {{
      Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
    }}''')
    return '\n'.join(lines)


def bootstrap(data, previous):
    code = data[FIRST:FIRST+1644]
    before = previous[FIRST:FIRST+1644]
    # The ADD to the new arm_init and the BL to set_mmu_ttb are the only differences.
    require(hashlib.sha256(code).hexdigest() == pins.FIRST and hashlib.sha256(before).hexdigest() == prior.pins.FIRST
            and code == before[:108]+bytes.fromhex('de330c91')+before[112:1060]+bytes.fromhex('5a180094')+before[1064:]
            and tables.check_pool(code) == 0xdd7000, 'unexpected first CPU delta')
    adrp = int.from_bytes(code[104:108], 'little')
    pages = ((((adrp >> 5) & 0x7ffff) << 2 | ((adrp >> 29) & 3)) ^ 0x100000)-0x100000
    require(adrp & 0x9f00001f == 0x9000001e and ((FIRST+104) & -4096)+4096*pages+0x30c == pins.CHECKS[0][0],
            'other arm_init target')
    layout.branch(data, 0x4b93488, FIRST, 5)
    layout.branch(data, FIRST+1060, TTB+16)
    at = old.live.VM_TTB_OFFSET
    require(TTB == at+16 == pins.CHECKS[3][0] and data[TTB:TTB+32] == previous[at:at+32] and
            data[TTB:TTB+16] == old.live.VM_TTB_BYTES and data[at:at+16] != old.live.VM_TTB_BYTES,
            'TTB code or guard drift')
    for off, n in ((0x4e8489, 3), (0x257e740, 0x2599c)):
        require(data[off:off+n] == previous[off:off+n], 'different component or panic format')
    return code, before


def source():
    template = archive.WORK/'DarwinBoot.c'
    prior_image = archive.WORK/'overlay'/prior.PAYLOAD/prior.STEM
    image = layout.fileset(layout.FIELDS[0])
    require(sha(template) == prior.LOADER and sha(prior_image) == prior.pins.IMAGE and sha(image) == pins.IMAGE and
            sha(old.GENFW) == old.LOCAL_GENFW, 'other loader or images')
    data, previous = image.read_bytes(), prior_image.read_bytes()
    old.live.shared.validate_layout(data[:0x19a000], platform=True)
    code, before = bootstrap(data, previous)
    blocks = bodies(data, pins.CHECKS)
    old_blocks = bodies(previous, prior.pins.CHECKS)
    require(blocks[14].count(bytes.fromhex('ffdeffe7')) == 1 and blocks[14][0x124:0x128] == bytes.fromhex('ffdeffe7'),
            'debugger path drift')
    # Match the entire old comparison program, not a regex or an unverified section of private C.
    src = one(template.read_text(), comparisons(old_blocks, prior.pins.CHECKS), comparisons(blocks, pins.CHECKS))
    src = one(src, array('FirstCpuCode', before), array('FirstCpuCode', code))
    src = one(src, f'Address + {old.live.VM_TTB_OFFSET:#x}), SetTtb', f'Address + {TTB:#x}), SetTtb')
    src = one(src, 'XNU COUNTS: terminal', 'XNU INTERVAL: terminal')
    require(src.count('STATIC CONST UINT8 VmBody') == src.count('sizeof (VmBody') == len(pins.CHECKS) and
            src.count('->ExitBootServices') == src.count('denali_marker_dispatch (') == 1 and
            src.count('XNU ENTRY: M within 30s') == src.count('MarkerConfirmed (') == 1 and
            '0x4b9b5c8' not in src and src.count('0x4b9b5d8') == 2 and
            src.count('TreeSize != 11592 ||') == src.count('TrustCacheOffset != 10344 ||') == 1, 'manual loader drift')
    return src, code, blocks


def link(work, src, code, blocks):
    shadow = old.driver.shadow
    _, make, flags, includes = shadow.build_inputs()
    entry = shadow.MODULE/'OUTPUT/Entry.obj'
    require(sha(entry) == old.driver.marker_live.ENTRY and not any(work.iterdir()), 'other EFI inputs')
    path, pe = work/'DarwinBoot.c', work/'VmDisplay.dll'
    with path.open('x') as f:
        f.write(src)
    raw, symbols, _ = shadow.link_driver(pe, path, make, flags, includes,
        ['-DDENALI_FIELD_HEAD=1', '-DDENALI_FIELD_TAIL=1', '-DDENALI_FIRST_CPU_ONLY=1'],
        [ROOT/'probe/denali_marker_gate.c', ROOT/'probe/denali_marker_dispatch.c'], [entry])
    require(code in raw and all(block in raw for block in blocks) and 'XNU ENTRY: M within 30s'.encode('utf-16le') in raw
            and all(key in symbols for key in ('denali_marker_gate', 'denali_marker_dispatch', 'DarwinEnter')),
            'missing EFI guards')
    old.gic.convert(old.GENFW, pe, work/DRIVER)
    final = (work/DRIVER).read_bytes()
    require(code in final and all(block in final for block in blocks), 'GenFw lost comparison bytes')
    return sha(path), sha(pe), sha(work/DRIVER)


if __name__ == '__main__':
    require(os.geteuid() and len(sys.argv) == 1 and shutil.disk_usage(ROOT).free > 12 << 30, 'private builds only')
    os.umask(0o077)
    layout.verify()
    recipe = source()
    with tempfile.TemporaryDirectory(dir=ROOT/'build') as tmp:
        print(link(Path(tmp), *recipe))
