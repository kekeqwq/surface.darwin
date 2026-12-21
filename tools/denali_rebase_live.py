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


PLATFORM_CHECKS = (
    (0x5293400, 2172, 'a7de0b3a31568c57ff1cc1087b16da2080080d2f019d0e7b9c30b82f06092404'),
    (0x51edff4, 1076, 'd3541bc1ff6a881d79e94f4d6696a18539cb557d6cc1e28cae4f345198455c42'),
    (0x51eadd4, 108, '4ae4527152b8ba25ff0404eaa4d104a4d32296f1ed9d7cc8f1698eaee9acdeec'),
    (0x49c17e4, 196, '2772e4ddcd5918bf7e94c5c74863a0c432b30961cca6b780aa9ddbc21acbdc63'),
    (0x53176b0, 432, '20273376ef40ad01d55d5089dfae349251eb3e659fc19a9fa3c1c4aa33208701'),
    (0x51eb2ac, 500, 'd4538c7c5e5b52fb473953499fd62a070a6b6373ea690abff64d654ab255632b'),
)


PREVM_CHECKS = (
    (0x49a504c, 508, '1124700c430a77d98b59697e4ff522dc69e9184f4719194300c0c0a7fde5caf5'),
    (0x4b872cc, 3168, '245d0e54bbff30b09744f7fbc0d4ecb9a99e46343f656366e066bc34ebc82e75'),
    (0x4b87f2c, 84, '6327225b4cc464f9fc1f0d10204966916f9ac178c7a27a02967eed1bf197c932'),
    (0x4b9868c, 3064, 'b8bb710246854bcb637ecd4050e4139eb9cd0effd4dd196b4ca863d988d1b0f0'),
    (0x4ba0cb0, 120, 'eaf16760c5c8039f59942b2c845d60bf918b93e244f2c1b9a6e772ee3ce01cf7'),
    (0x51edff4, 1076, '043255a0f5baead29977889901290df336590abf4383ecb1e5060697b5ab5235'),
    (0x5264900, 108, '5f8b23616fef728d243d2770739ba4931a1d1b87a530565b56a2bafafd13d620'),
    (0x5293400, 156, '7cfb56f6bd2a208085becd93056cc04e6ace687e4b9ec9e64ca79b463e348e30'),
)


BOUNDS_CHECKS = (
    (0x49a504c, 508, '81be9e497afea8d665036c8a0fc37445b4bbec944c74a40ff9841563bf05004a'),
    (0x49e8ef4, 788, '132179bdb7f92f30827fabee67b2faeacf467e92433df0fdc189b6ca69c67a1c'),
    (0x4b872cc, 3224, 'fc6a84527ede810b178b520c3d3e521d323f5068746f8e2bf1bbee6ed74fe1c2'),
    (0x4b87f64, 84, '3c854d3c42f1d2f99f96a0f92e1e8750ab771d5412597c8e271b24e7ce635d1a'),
    *PREVM_CHECKS[3:7],
    (0x52626c4, 220, '63bb67aae1246be247b83c40972230ecd3cb7b30a4da7621eb7ef552162cdb3b'),
    (0x5293400, 156, '2db069c4ab14514f784571da6f1c4063dff6191d7d7775405337fe37274a76ec'),
)


def checks(platform, prevm, bounds=False):
    return BOUNDS_CHECKS if bounds else PREVM_CHECKS if prevm else PLATFORM_CHECKS if platform else CHECKS


def bind_rebase(src, blocks, replace, *, platform=False, prevm=False, bounds=False):
    from denali_mmu_tcg import mappings
    pa = 0x880004000
    lo, hi, *_ = mappings(pa, 6 << 30, 0xe4800000, 11520, 0xe878000)
    src = replace(src, 'XNU MMU: terminal', 'XNU PLATFORM: terminal' if platform else 'XNU REBASE: terminal')
    src = replace(src, 'enable MMU and halt', 'run pre-VM platform init and halt' if platform else 'run collection relocation and halt')
    src = replace(src, 'expect square + eight white bars',
                  'expect square + fourteen white bars' if platform else 'expect square + twelve white bars')
    if prevm:
        src = replace(src, 'XNU PLATFORM: terminal', 'XNU PRE-VM BATCH: terminal')
        src = replace(src, 'run pre-VM platform init and halt', 'run pre-VM batch and halt')
        src = replace(src, 'expect square + fourteen white bars', 'expect five white squares')
    if bounds:
        src = replace(src, 'expect five white squares', 'expect eight white squares')
        src = replace(src, 'TreeSize != 11544 || TrustCacheOffset', '''TreeSize != 11544 ||
      U64 ((CONST UINT8 *)Tree+700) != 0x880000000ULL || U64 ((CONST UINT8 *)Tree+744) != 0x180004000ULL ||
      U64 ((CONST UINT8 *)Tree+9136) != 0x180000000ULL || TrustCacheOffset''')
    if not platform or prevm:
        src = replace(src, '136986624', '136970240')
    src = replace(src, '0x4b9b760', '0x4b9b7a0')
    check = []
    for i, ((offset, n, digest), block) in enumerate(zip(checks(platform, prevm, bounds), blocks, strict=True)):
        require(len(block) == n and hashlib.sha256(block).hexdigest() == digest and
                lo <= pa+offset < pa+offset+n <= hi and (offset & 4095)+n <= 8192, 'unrecognized relocated body')
        check.append(f'    STATIC CONST UINT8 Body{i}[] = {{'+','.join(map(str, block))+'};')
        check.append(f'''    if (!Unprotected (denali_head_query (gBS, Address + {offset & -4096:#x}, 2 * EFI_PAGE_SIZE)) ||
        CompareMem ((VOID *)(UINTN)(Address + {offset:#x}), Body{i}, sizeof (Body{i})) != 0) {{
      Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
    }}''')
    return replace(src, '    CONST struct marker_request Live = {', '\n'.join(check)+'''
    CONST struct marker_request Live = {''')


def validate_layout(header, *, platform=False, prevm=False, bounds=False):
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
            all(a[1] <= b[0] for a,b in zip(segs, segs[1:])) and sum(b-a for a,b in segs) == (136986624 if platform and not prevm else 136970240) and
            inner == [(tcg.entry.span.VA+0x198000, 0x198000)], 'unexpected relocation copy layout')
    for offset, n, _ in checks(platform, prevm, bounds):
        require(any(a <= offset < offset+n <= b for a,b in segs), 'bound function outside copied ranges')


def inputs(image, run, *, platform=False, prevm=False, bounds=False):
    if bounds:
        import denali_prevm_bounds as variant
    elif prevm:
        import denali_prevm_tcg as variant
    elif platform:
        import denali_platform_tcg as variant
    else:
        variant = tcg
    require(lease.digest(image) == lease.digest(run/'synthetic/EFI/UniXNU/Payloads/kernel.macho') == variant.IMAGE and
            lease.digest(image.with_name('kernel.macho.trustcache')) == tcg.entry.span.CACHE, 'unqualified relocation inputs')
    variant.validate([int(x, 16) for x in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', (run/'trace.log').read_bytes())])
    require(tcg.entry.pixels((run/'frame.ppm').read_bytes(), rebase=True, platform=platform, prevm=prevm, bounds=bounds) ==
            ('da8df351f16da6ebbb59a7d72c208287c61f5cd0401f1ba892451f94ae108084' if bounds else
             'abfad3de4b058c21d96e32c70993111b098adc5e3f19a0df4ef86d21383e9249' if prevm else
             '0eea96e4cb66c943932857a1a542aee2a1026bdb430879541740ce4a2c1dd525' if platform else
             '894d6138bb19ca6af8929c2551f9dc240486ad8aaeb3bb7b3af3a71e6cc03676'), 'wrong terminal marker')
    with image.open('rb') as f:
        validate_layout(f.read(0x19a000), platform=platform, prevm=prevm, bounds=bounds)
        def at(offset, n):
            f.seek(offset)
            return f.read(n)
        require(at(0x4b93488, 4) == bytes.fromhex('f5060014') and
                at(0x4b9b7a0, 16) == bytes.fromhex('9f3b03d5002018d5df3f03d5c0035fd6') and
                at(variant.DONE-4-tcg.entry.span.VA, 12) == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'unexpected entry instructions')
        return at(0x4b9505c, 2132), tuple(at(o, n) for o,n,_ in checks(platform, prevm, bounds))


def main():
    from denali_entry_live import build
    require(len(sys.argv) >= 3 and sys.argv[3:] in ([], ['--platform'], ['--prevm']) and os.geteuid() != 0,
            'non-root: build directory and TCG capture [--platform|--prevm]')
    platform = len(sys.argv) == 4
    os.umask(0o077)
    prevm = sys.argv[3:] == ['--prevm']
    profile = 'denali-prevm-fileset' if prevm else 'denali-platform-fileset' if platform else 'denali-rebase-fileset'
    image = Path(sys.argv[1]).resolve()/profile/'kernel.macho'
    first, blocks = inputs(image, Path(sys.argv[2]).resolve(), platform=platform, prevm=prevm)
    dest = Path(tempfile.mkdtemp(prefix='rebase-live-', dir=ROOT/'build'))
    print(dest, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        require(build(dest, first, tables=True, mmu=True, rebase=blocks, platform=platform, prevm=prevm) ==
                build(Path(tmp).resolve(), first, tables=True, mmu=True, rebase=blocks, platform=platform, prevm=prevm), 'different rebuilt driver')
    config = CONFIG.replace(b'DenaliShadow.efi', b'Rebase.efi').replace(b'inert-shadow.macho', b'rebase.macho')
    config = config.replace(b'Denali memory projection - returns without XNU', b'XNU collection relocation - terminal test')
    config = config.replace(b'Diagnostic only. No EBS or installed system. Confirm once?', b'XNU collection relocation. Manual power off required. Continue?')
    if platform:
        config = config.replace(b'Rebase.efi', b'Platform.efi').replace(b'rebase.macho', b'platform.macho')
        config = config.replace(b'XNU collection relocation', b'XNU pre-VM platform init')
    if prevm:
        config = config.replace(b'Platform.efi', b'PreVm.efi').replace(b'platform.macho', b'prevm.macho')
        config = config.replace(b'XNU pre-VM platform init', b'XNU pre-VM batch')
    (dest/'unixnu.toml').write_bytes(config)


if __name__ == '__main__':
    main()
