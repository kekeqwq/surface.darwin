"""Build a manually armed Denali VM batch from a qualified TCG capture."""
import hashlib
import os
import re
import sys
import tempfile
from pathlib import Path

import denali_prevm_bounds as bounds
import denali_rebase_live as shared
import denali_single
import denali_vm_tcg as tcg
import lease
from denali_shadow_stage import CONFIG
from denali_vm_layout import BASE, HEAD, VA, bootstrap_model
from r0 import require
from sources import ROOT

CHECKS = (
    (0x5293220, 3164, '8ed459f5acb957fb3fa71d5ddc7d96c9ff7638caea557844fa5e17b5fe862b93'),
    (0x4b872ec, 392, 'a23ea0358143ced245f668d31042ab900ea64281ba8b5e4952fb3ed76cfc2a8c'),
    (0x4b88768, 7656, 'acf1119e0c51eae542448412b4e58fbed546a716f03bb392e448f345e066703f'),
    (0x4b9b5b0, 32, '912ebc9d63928178b3b30805590aab0488b43cda9a89b4372d89b0ccdced371b'),
)

SPLIT_CHECKS = (
    (0x5293484, 3208, '89236fd7603c4f5e1df1d3e0845063e775c449e5a0b61830033b4482ad1c7515'),
    (0x4b8730c, 384, 'b55c421262ebca8788ad6d3c7c33e0b584da5e3cd61a9f6dabe7bbf8f7f5bce3'),
    (0x4b887bc, 7756, '5557a8b58317e0e9c5dfe066fce2829546db4fab9dbd2996debe91c730851121'),
    CHECKS[-1],
)


VM_TTB_OFFSET = 0x4b9b5c8
VM_TTB_BYTES = bytes.fromhex('9f3f03d5202018d5df3f03d5c0035fd6')


FIELD_CHECKS = (
    (0x52936c8, 3792, 'a45fb91b9659261bc347434d62e83ec80f6edd31811353dcbac902837787abcb'),
    (0x4b8744c, 1064, '76fcd639b8d22b8bce637172c50b58227d8c3672d0482a982d4460a5f9ecec74'),
    (0x4b88ff4, 7756, '3caefe7c61770189b5cbcbe962690c81ff3b6df57b852aebcc48095c235563c0'),
    CHECKS[-1],
    (0x4b87a3c, 656, '3d21d629a35033e76ce0aeea0a790ccf6b20a7df275e5decd1eb523aa9dffb85'),
    (0x4b90098, 260, '115ccc287eef9f06cf879411b4cacd0e597c35f43aeff156b5416762c726c651'),
    (0x4b92068, 44, '529194e79024bd0c0f115bf5b68fde98333287e35b9aafb8d4d6513b691ab676'),
    (0x4b92094, 584, 'b158e5c3d4bebab3b2a106650125f4c723759bca3880c7d9e60d909bd26bf568'),
    (0x49c07e8, 148, '52f626f242f9f3cbf34ad5f52adc3a957ed7ab02b180c06df906018fc86e3c34'),
    (0x49c087c, 80, '54bae0e16541a3ccd7928d1f4cd9439ee234a7730c9a67327b7d23398da52421'),
    (0x49c08cc, 40, '1815661902a9afd6540a4e71196145c7c148e3942c431ad7f63096d0c4a25fa8'),
    (0x5295414, 2992, '79c06008f05124e9e815199ca0b5b8adefde02ea868c81566746baa2ba46591f'),
    (0x50d1594, 64, '5bed34824dc726eb3b440b20ba2a3a04e16de1fc2421a35351e736747fe3f78d'),
    (0x50d1618, 64, '6efbb9e386215dad7f8d1bdb1b19cd554694f8a6ce0b37ceda701d4572015d1a'),
)


REQUEST_CHECKS = (
    (0x52936c8, 3792, 'db40921b4c4bce08d4cea8cbd2002b7b27be08debc47b32f9bbe6c1050da0233'),
    (0x4b876cc, 1204, 'cb45d317d4f951f65baaecbccff94f814afe7cb397dea95d678e733fc3b26b7d'),
    (0x4b89300, 7756, '490e203c53e0a70b8b665a8ebb8cfcca0e2ddc522a04e0c264a76096567bac0e'),
    CHECKS[-1],
    (0x4b87d48, 656, FIELD_CHECKS[4][2]),
    FIELD_CHECKS[5],
    (0x4b92068, 44, 'a519edb5207b78ab223bece37ac0232ed94cc38d800f2ee8294dc2864af2af06'),
    FIELD_CHECKS[7],
    (0x49c0a50, 148, '8a4b86992ecf796efc9f9d06b00c451cbaea4b60e440e2d88182e1da986bdee4'),
    (0x49c0ae4, 80, FIELD_CHECKS[9][2]),
    (0x49c0b34, 40, FIELD_CHECKS[10][2]),
    (0x5295414, 2992, '04e1f5dce56faf42d583c5f635a894474554fe1aa7bf675ba08832ed5bdaff68'),
    *FIELD_CHECKS[12:],
    (0x49714d0, 420, '816dc7988881eb186066e599196948f996b4db13b1b4139e4d774a78f65525a2'),
    (0x4971674, 556, '2490c7726d6109eabdbae5b280e1c1046d9cfb5732f5f83cf046185e891fb8a9'),
)


REASON_CHECKS = (
    (0x5293d94, 3792, '501debc13355c224256cbdf8ec9019f81e5d5ce0f318c3ee2508b346fd390e3a'),
    (0x4b8770c, 1248, 'd0e19bfa3d99c64eebf3f3abf0c2bd729139f5e217cc8678a6db58fce71a6fa9'),
    (0x4b8936c, 7756, 'b75022c9557adaefc5caed2c9e21ebd7f1b9b49a8002eb1d8ddf2488cc02e4ab'),
    CHECKS[-1],
    (0x4b87db4, 656, '3d21d629a35033e76ce0aeea0a790ccf6b20a7df275e5decd1eb523aa9dffb85'),
    (0x4b90098, 260, '115ccc287eef9f06cf879411b4cacd0e597c35f43aeff156b5416762c726c651'),
    (0x4b92068, 44, '1a78dcde19c3629bd77641cdec047d6917b82ee8d2ed6e09d7de8424c999aea4'),
    (0x4b92094, 584, 'b158e5c3d4bebab3b2a106650125f4c723759bca3880c7d9e60d909bd26bf568'),
    (0x49c0a84, 148, 'bf9d81c0f6a53a1ee9826b741997c8c54fdd0f04b4d2130bc3d481be865ea96b'),
    (0x49c0b18, 80, '54bae0e16541a3ccd7928d1f4cd9439ee234a7730c9a67327b7d23398da52421'),
    (0x49c0b68, 40, '1815661902a9afd6540a4e71196145c7c148e3942c431ad7f63096d0c4a25fa8'),
    (0x5295ae0, 2992, '6766c63326b8fe63ba842859f38192f3406d744d15bcdce7a25167517ee9988e'),
    (0x50d1594, 64, '50ea4774532bf54c3200e6e1bd41be60721062769bdfae85c01757cb02c506e8'),
    (0x50d1618, 64, '065edf3b4a4e1e1e13ecb5ea186f4883f5c82521b48ff8a7f4226ee3cb1f6952'),
    (0x49714d0, 440, '7cbfc4874bcaf9258c842e76b1c585ab4e9e7c28bc813e68852851f6756c674d'),
    (0x4971688, 556, '2490c7726d6109eabdbae5b280e1c1046d9cfb5732f5f83cf046185e891fb8a9'),
    (0x5212414, 572, '0896d799999765f6e42df8cb0029f3e3d92b1968626bd503afdcd8a257234419'),
    (0x5212650, 540, '93d278365f228117fbd93af5e66b49abd00711ef0e76ada9417a69af7e31a7a0'),
    (0x521286c, 328, '3d43311b440477611e07208b5870767301d52d171d30d10f70f662124d1d789a'),
    (0x52129b4, 216, '09eb23c1555970897eb298b9dfbfb324961232b28e15605ad877a0f09dace162'),
    (0x5212a8c, 84, '31f79b440ab4c4edc5ffbfd8bca66bac614666fd5df198e1f3886c94bdf84b09'),
)


def bind(src, blocks, replace, *, full_cpus=False, field_ec0=False, tree_size=11544, trust_offset=10296):
    split = len(blocks[0]) == 3208
    require(not full_cpus or split, 'full CPU diagnostics require staged VM markers')
    request = field_ec0 and len(blocks) == len(REQUEST_CHECKS)
    checks = REQUEST_CHECKS if request else FIELD_CHECKS if field_ec0 else SPLIT_CHECKS if split else CHECKS
    reason = field_ec0 and len(blocks) == len(REASON_CHECKS)
    if reason:
        checks = REASON_CHECKS
    import denali_counts_pins as counts
    import denali_return_pins as ret
    from denali_c2_dry import geometry
    returning = field_ec0 and len(blocks) == len(ret.CHECKS)
    counting = field_ec0 and len(blocks) == len(counts.CHECKS)
    if returning or counting:
        require(tree_size == 11592 and not full_cpus, 'return observer geometry')
        checks = counts.CHECKS if counting else ret.CHECKS
    geometry(tree_size, trust_offset)
    require((tree_size == 11544 or (reason or returning or counting) and not full_cpus) and
            src.count(f'TreeSize != {tree_size} || TrustCacheOffset != {trust_offset} ||') == 1,
            'unexpected field layout')
    require(len(bootstrap_model(BASE, VA, HEAD, BASE+0xdd7000)) == 6, 'invalid Denali VM geometry')
    for a, b in [('XNU MMU: terminal', 'XNU VM BATCH: terminal'), ('enable MMU and halt', 'run VM batch and halt'),
                 ('expect square + eight white bars', 'expect seven white squares' if split else 'expect two white squares'),
                 ('0x4b9b760', f'{VM_TTB_OFFSET:#x}')]:
        src = replace(src, a, b)
    src = replace(src, '{0x9f,0x3b,3,0xd5,0,0x20,0x18,0xd5,0xdf,0x3f,3,0xd5,0xc0,3,0x5f,0xd6}',
                  '{'+','.join(f'{b:#04x}' for b in VM_TTB_BYTES)+'}')
    src = replace(src, f'TreeSize != {tree_size} || TrustCacheOffset',
                f'''TreeSize != {tree_size} ||
      U64 ((CONST UINT8 *)Tree+700) != 0x880000000ULL || U64 ((CONST UINT8 *)Tree+744) != 0x180004000ULL ||
      U64 ((CONST UINT8 *)Tree+9136) != 0x180000000ULL || TrustCacheOffset''')
    if field_ec0:
        require(not full_cpus and not split, 'field observer only on single CPU')
        src = replace(src, 'XNU VM BATCH: terminal', 'XNU COUNTS: terminal' if counting else
                      'XNU RETURN: terminal' if returning else
                      'XNU PANIC REASON: terminal' if reason else
                      'XNU DEBUG REQUEST: terminal' if request else 'XNU EC0 RECORD: terminal')
        src = replace(src, 'run VM batch and halt', 'run single CPU diagnostic')
        src = replace(src, 'expect two white squares', 'photograph both top rows')
    if full_cpus:
        src = replace(src, f'TreeSize != {tree_size} ||', f'TreeSize != {bounds.FULL_TREE_SIZE} ||')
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
    dst = Path(tempfile.mkdtemp(prefix='vm-live-', dir=ROOT/'build'))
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
    flags = {'tables': True, 'mmu': True, 'rebase': bodies, 'vm_display': True, 'full_cpus': full_cpus}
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
