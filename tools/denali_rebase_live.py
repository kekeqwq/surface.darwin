"""Link a manually armed Denali relocation diagnostic against the captured fileset."""
import hashlib
import os
from pathlib import Path
import re
import struct
import sys
import tempfile

import collection
import denali_rebase_tcg as tcg
from denali_shadow_stage import CONFIG
import lease
from r0 import require
from sources import ROOT

CHECKS = (
    (0x5293400, 392, '513deee402c002663e282051cf9bfb181f2b2e2f4adef01a4b75a0d3fdcde263'),
    (0x4b872cc, 1660, 'd74e9867534d550dee1861647de428e639e1edd212d6a58ff3d434a4b6602fe8'),
    (0x51ecc94, 224, '8c2a021df2dbc74fc431e3a5c52ec56f5043fc05853a1024b9820ab782fc4904'),
)


def bind_rebase(src, blocks, replace):
    from denali_mmu_tcg import mappings
    pa = 0x880004000
    lo, hi, *_ = mappings(pa, 6 << 30, 0xe4800000, 11520, 0xe878000)
    src = replace(src, 'XNU MMU: terminal', 'XNU REBASE: terminal')
    src = replace(src, 'enable MMU and halt', 'run collection relocation and halt')
    src = replace(src, 'expect square + eight white bars', 'expect square + twelve white bars')
    src = replace(src, '136986624', '136970240')
    src = replace(src, '0x4b9b760', '0x4b9b7a0')
    check = []
    for i, ((offset, n, digest), block) in enumerate(zip(CHECKS, blocks, strict=True)):
        require(len(block) == n and hashlib.sha256(block).hexdigest() == digest and
                lo <= pa+offset < pa+offset+n <= hi and (offset & 4095)+n <= 4096, 'unrecognized relocated body')
        check.append(f'    STATIC CONST UINT8 Body{i}[] = {{'+','.join(map(str, block))+'};')
        check.append(f'''    if (!Unprotected (denali_head_query (gBS, Address + {offset & -4096:#x}, 2 * EFI_PAGE_SIZE)) ||
        CompareMem ((VOID *)(UINTN)(Address + {offset:#x}), Body{i}, sizeof (Body{i})) != 0) {{
      Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
    }}''')
    return replace(src, '    CONST struct marker_request Live = {', '\n'.join(check)+'''
    CONST struct marker_request Live = {''')


def validate_layout(header):
    require(len(header) == 0x19a000 and struct.unpack_from('<4I', header, 12) == (12, 94, 6840, 0) and
            struct.unpack_from('<5I', header, 0x198000)[0] == 0xfeedfacf and
            struct.unpack_from('<3I', header, 0x19800c) == (2, 26, 6112), 'Mach-O geometry changed')
    segs, inner = [], []
    for cmd, off, size in collection.commands(header, 0, 12):
        if cmd == 0x19:
            va, vsize, start, size_bytes = struct.unpack_from('<4Q', header, off+24)
            require(va == tcg.entry.span.VA+start and size_bytes == vsize > 0, 'copy coordinates')
            segs.append((start, start+size_bytes))
        if cmd == 0x80000035:
            va, foff, name = struct.unpack_from('<QQI', header, off+8)
            require(32 <= name < size, 'invalid fileset name')
            if header[off+name:off+size].split(b'\0', 1)[0] == b'com.apple.kernel':
                inner.append((va, foff))
    segs.sort()
    require(len(segs) == 10 and segs[0][0] == 0 and segs[-1][1] == 0x8804000 and
            all(a[1] <= b[0] for a,b in zip(segs, segs[1:])) and sum(b-a for a,b in segs) == 136970240 and
            inner == [(tcg.entry.span.VA+0x198000, 0x198000)], 'unexpected relocation copy layout')
    for offset, n, _ in CHECKS:
        require(any(a <= offset < offset+n <= b for a,b in segs), 'bound function outside copied ranges')


def inputs(image, run):
    require(lease.digest(image) == lease.digest(run/'synthetic/EFI/UniXNU/Payloads/kernel.macho') == tcg.IMAGE and
            lease.digest(image.with_name('kernel.macho.trustcache')) == tcg.entry.span.CACHE, 'unqualified relocation inputs')
    tcg.validate([int(x, 16) for x in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', (run/'trace.log').read_bytes())])
    require(tcg.entry.pixels((run/'frame.ppm').read_bytes(), rebase=True) ==
            '894d6138bb19ca6af8929c2551f9dc240486ad8aaeb3bb7b3af3a71e6cc03676', 'wrong relocation marker')
    with image.open('rb') as f:
        validate_layout(f.read(0x19a000))
        def at(offset, n):
            f.seek(offset)
            return f.read(n)
        require(at(0x4b93488, 4) == bytes.fromhex('f5060014') and
                at(0x4b9b7a0, 16) == bytes.fromhex('9f3b03d5002018d5df3f03d5c0035fd6') and
                at(tcg.DONE-4-tcg.entry.span.VA, 12) == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'unexpected entry instructions')
        return at(0x4b9505c, 2132), tuple(at(o, n) for o,n,_ in CHECKS)


def main():
    from denali_entry_live import build
    require(len(sys.argv) == 3 and os.geteuid() != 0, 'non-root: build directory and relocation TCG capture')
    os.umask(0o077)
    image = Path(sys.argv[1]).resolve()/'denali-rebase-fileset/kernel.macho'
    first, blocks = inputs(image, Path(sys.argv[2]).resolve())
    dest = Path(tempfile.mkdtemp(prefix='rebase-live-', dir=ROOT/'build'))
    print(dest, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        require(build(dest, first, tables=True, mmu=True, rebase=blocks) ==
                build(Path(tmp).resolve(), first, tables=True, mmu=True, rebase=blocks), 'different rebuilt driver')
    config = CONFIG.replace(b'DenaliShadow.efi', b'Rebase.efi').replace(b'inert-shadow.macho', b'rebase.macho')
    config = config.replace(b'Denali memory projection - returns without XNU', b'XNU collection relocation - terminal test')
    config = config.replace(b'Diagnostic only. No EBS or installed system. Confirm once?', b'XNU collection relocation. Manual power off required. Continue?')
    (dest/'unixnu.toml').write_bytes(config)


if __name__ == '__main__':
    main()
