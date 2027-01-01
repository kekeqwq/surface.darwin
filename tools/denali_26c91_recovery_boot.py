"""Assemble a manual 26C91 Surface Recovery entry. No access to a physical disk."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
import tomllib

import adt
import denali_26c91_disk_boot as boot
from denali_26c91_disk_boot import base, one, kernel, layout, install, PROFILE, TEMPLATE
import denali_26c91_recovery as recovery
import denali_26c91_recovery_kernel as rk
from denali_26c91_recovery_media import CHECK
from denali_26c91_transfer import usb, prior
from r0 import require, sha
from sources import ROOT

DRIVER = 'Y91Boot.efi'
STEM = 'Y91Kernel.macho'
TREE = STEM+'.adt'
TRUST = STEM+'.trustcache'
PAYLOAD = 'EFI/UniXNU/Payloads/'
TITLE = 'Y91 - macOS 27.3.1 Recovery - internal NVMe read only'
ARGS = 'rd=md0 -v window-auto=0 smp=0 armcpu-self-ipi=0 armcpu-spi-ipi=0'
KEYS = {'__DATA_CONST': ('_bootstrap_pagetables',), '__DATA': ('_denali_ssd_arena',),
        '__TEXT_EXEC': ('_start_first_cpu', '_set_mmu_ttb_alternate', '_denali_ssd_native',
                        '_denali_ssd_observe', '_denali_recovery_read', '_denali_recovery_disk',
                        '_native_source_storage_start', '_denali_boot_ready', '_bsd_init',
                        '_IOFindBSDRoot', '_mdevadd', '_load_init_program', '_arm_vm_init',
                        '_machine_lockdown', '_arm_vm_prot_finalize', '_denali_narrow_tables')}


def menu():
    old = TEMPLATE/'overlay'/usb.ACTIVE
    receipt = json.loads((prior.WORK/'usb-readback.json').read_bytes())
    require(sha(old) == receipt['read_only_remount_sha256'][usb.ACTIVE], 'wrong SSD09 configuration')
    original = tomllib.loads(old.read_text())
    txt = one(old.read_text(), 'Payloads/'+base.DRIVER, 'Payloads/'+DRIVER)
    txt = kernel.substitute(txt, '[[entry]]', '[[entry]]\nid = "ssd-ns7"', f'''[[entry]]
id = "y91-recovery"
title = "{TITLE}"
type = "xnu"
path = "Payloads/{STEM}"
args = "{ARGS}"
confirm = "Start Apple Recovery in memory? Samsung stays read only. Press M at the next prompt."

''')
    data = tomllib.loads(txt)
    require(data['boot'] == {'timeout': -1, 'default': 'cpu-features'} and not data['kits']['autoload']
            and data['entry'][1:] == original['entry'][1:] and data['driver'] == [{'path': 'Payloads/'+DRIVER}]
            and data['entry'][0]['args'] == ARGS and 'initrd' not in data['entry'][0]
            and all('SsdTen' not in str(k) for k in data['entry']), 'unexpected menu')
    return txt


def trust_cache(original, *, apple=None):
    require(sha(original) == base.release.TRUST, 'unexpected 26C91 trust inputs')
    raw = original.read_bytes()
    if apple is None:
        _, _, apple = recovery.metadata()
    require(hashlib.sha256(apple).hexdigest() ==
            'de5f553290bf93ce06db15ac60344a14449bc7326a8e52007ffaccbdbd59924c', 'wrong BaseSystem trust cache')
    count, a, b, c = struct.unpack_from('<4I', raw)
    require(count == 3 and a == 16 and a < b < c < len(raw), 'module table')
    offsets = (a, b, c, len(raw))
    modules = [raw[i:j] for i, j in zip(offsets, offsets[1:])] + [apple]
    for module in modules:
        version, entries = struct.unpack_from('<I16xI', module)
        hashes = [module[i:i+20] for i in range(24, len(module), 24)]
        require(version == 2 and entries*24+24 == len(module) and hashes == sorted(set(hashes)) and
                all(1 <= module[i+20] <= 4 for i in range(24, len(module), 24)), 'malformed Apple trust cache')
    result = struct.pack('<5I', 4, *(x+4 for x in offsets)) + b''.join(modules)
    require(len(result) == rk.TRUST_BYTES and result[20:len(raw)+4] == raw[16:] and
            result[len(raw)+4:] == apple, 'changed trust module')
    return result


def tree():
    original = base.old.method.tree(base.old.live.bounds.field_adt(base.old.ORIGINAL.read_bytes(), os.urandom(256)))
    base.old.fixed_tree(original)
    b = bytearray(original)
    nodes = adt.decode(b)
    require(len(b) == 11592 and b[408:664] == nodes['/chosen']['random-seed'] and
            struct.unpack_from('<II', b, 10252) == (2, 0) and
            list(nodes['/chosen/memory-map']) == ['name', 'TrustCache'], 'unexpected SSD09 ADT')
    b[408:664] = bytes(256)
    struct.pack_into('<I', b, 10252, 3)
    b[10360:10360] = boot.prop('RAMDisk', bytes(16))
    result = adt.decode(b)
    require(len(b) == 11644 and result['/chosen/memory-map']['RAMDisk'] == bytes(16)
            and b[10360:10396] == boot.prop('RAMDisk', bytes(16))[:36] and
            base.tcg.gic.input_tree(b) == (0x17000000, 0x10000, 0x17080000, 0x300000, 0x40000),
            'unexpected recovery ADT')
    return bytes(b)


def recovery_tree(tag, *, record=None):
    original = tree()
    if tag in ('Y91', 'Y92', 'Y93'):
        return original
    # This is the exact Apple BaseSystem csys payload for both md0 and IOKit.
    # Never reuse it for an installed System volume.
    if record is None:
        _, record, _ = recovery.metadata(full_record=True)
    require(len(record) == 208 and hashlib.sha256(record).hexdigest() ==
            '0585cb284060652046cf5efcca34d8144d18dd0343c9e7fad75c298873972e4b' and
            sha(recovery.REPORT) == CHECK and json.loads(recovery.REPORT.read_bytes())[
                'catalog_root_matches_manifest_member'] is True, 'unverified volume payload')
    props = {'system-volume-auth-blob': record, 'base-system-volume-auth-blob': record,
             'osenvironment': b'recoveryos\0'}
    if tag >= 'Y96':
        from denali_26c91_base import media_tree
        return media_tree(original, record, secure_hashes=tag >= 'Y97', base_mount=tag >= 'Y98')
    before = adt.decode(original)
    require(struct.unpack_from('<II', original, 320) == (11, 2) and
            not props.keys() & before['/chosen'].keys() and
            struct.unpack_from('<II', original, 10252) == (3, 0), 'unexpected chosen node')
    added = b''.join(boot.prop(name, data) for name, data in props.items())
    result = bytearray(original)
    struct.pack_into('<I', result, 320, 11 + len(props))
    result[10252:10252] = added
    before['/chosen'].update(props)
    require(len(result) <= 12288 and adt.decode(result) == before and
            result[10252+len(added):] == original[10252:], 'recovery tree changed geometry')
    return bytes(result)


def relocate_tree_fields(src, blob):
    # /chosen properties precede memory-map. The seed, DRAM and exclusions
    # precede the insertion, so only the two memory-map slots move.
    delta = len(blob) - 11644
    require((0 <= delta <= 644 or delta in (884, 1060, 1396)) and delta % 4 == 0, 'ADT page count')
    if delta in (884, 1060, 1396):
        src = one(src, 'RamdiskAddress != TreeAddress + 12288', 'RamdiskAddress != TreeAddress + 16384')
    name = 'DenaliBase' if 'DenaliBase' in adt.decode(blob)['/chosen/memory-map'] else 'RAMDisk'
    if name != 'RAMDisk':
        src = one(src, '"RAMDisk"', '"DenaliBase"')
    for key, offset in (('TrustCache', 10344), (name, 10396)):
        require(blob[offset+delta-36:offset+delta+16] == boot.prop(key, bytes(16)),
                'changed memory-map slot')
    for address, occurrences in ((11644, 2), (10344, 1), (10396, 3), (10404, 2)):
        pattern = rf'\b{address}\b'
        src, count = re.subn(pattern, str(address+delta), src)
        require(count == occurrences, 'unexpected loader reference to '+str(address))
    return src


def source(paths, g, first):
    src = (TEMPLATE/'DarwinBoot.c').read_text()
    includes = '''#include "denali_marker_confirm.h"
#include "denali_26c91_entropy.h"
static int same(const void *a,const void *b,unsigned n) { return CompareMem(a,b,n)==0; }
#include "denali_26c91_hash.h"'''
    src = one(src, '#include "denali_marker_confirm.h"', includes)
    hashes = {'KernelHash': sha(paths[STEM]), 'TreeHash': sha(paths[TREE]),
              'TrustHash': sha(paths[TRUST]), 'RecoveryHash': recovery.DIGEST}
    arrays = ''.join('static '+install.arr(k, bytes.fromhex(d)) for k, d in hashes.items())
    src = kernel.substitute(src, 'STATIC CONST UINT8 FirstCpuCode[]', 'STATIC BOOLEAN Unprotected',
                            arrays+'static '+install.arr('FirstCpuCode', first)+
                            '\n#include "denali_recovery_load.h"\n')
    src = one(src, '  Status = ParseKernel (Image, ImageSize, &Kernel);', f'''  if (ImageSize != {g["end"]} || !qualify_sha() ||
      !hash_ok((CONST UINT8 *)Image,(unsigned)ImageSize,KernelHash)) {{
    Print(L"Y91 STOP: kernel integrity\\n");
    Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
  }}
  Status = ParseKernel (Image, ImageSize, &Kernel);''')
    src = kernel.substitute(src, '  if (Request->Ramdisk != NULL) {\n    if ((RamdiskOffset',
                            '  CopyMem (TreePath, Request->KernelPath, Length);', f'''  if (KeepPacked || RamdiskPacked || Request->RamdiskSize || RamdiskOffset != 10396 ||
      TreeSize != 11644 || ExcludedOffset != 9180 || AsciiStrCmp(CommandLine,"{ARGS}") ||
      U64((CONST UINT8 *)Tree+10396) || U64((CONST UINT8 *)Tree+10404)) {{
    Status = EFI_UNSUPPORTED; ShadowLine = __LINE__; goto Fail;
  }}
  RamdiskExpandedSize = {recovery.SIZE}U;
''')
    src = one(src, 'TreeSize != 11592', 'TreeSize != 11644')
    src = one(src, 'TrustCacheSize != 451480', f'TrustCacheSize != {rk.TRUST_BYTES}')
    src = one(src, '      Addon != NULL || Policies != NULL) {', '''      Addon != NULL || Policies != NULL ||
      !hash_ok(Tree,(unsigned)TreeSize,TreeHash) ||
      !hash_ok(TrustCaches,(unsigned)TrustCacheSize,TrustHash)) {''')
    src = one(src, '  Status = ReadBootVideo (Video, &ShadowGop);', r'''  if (!d91_entropy((UINT8 *)Tree+408)) {
    Print(L"Y91 STOP: no boot entropy\n");
    Status = EFI_DEVICE_ERROR; ShadowLine = __LINE__; goto Fail;
  }
  if (!Print(L"Y91: Press M within 30s to load Recovery. Other key cancels.\n") ||
      !MarkerConfirmed(gST->ConIn,gBS->Stall)) {
    Status = EFI_ABORTED; ShadowLine = __LINE__; goto Fail;
  }
  Status = ReadBootVideo (Video, &ShadowGop);''')
    src = one(src, 'Used != 143179776 || HeadSize != 243843072',
              f'Used != {g["used"]} || HeadSize != {g["head"]}')
    src = one(src, 'TrustCacheAddress != TreeAddress + 12288',
              f'''RamdiskAddress != TreeAddress + 12288 || RamdiskBytes != {recovery.SIZE}U ||
      TrustCacheAddress != RamdiskAddress + RamdiskBytes''')
    src = one(src, 'Copied != 137084928', f'Copied != {g["copied"]}')
    src = kernel.substitute(src, '  if (Request->Ramdisk != NULL) {\n    if (KeepPacked)',
                            '  if (TrustCaches != NULL) {', r'''  Status = Y91LoadRecovery(Root,(VOID *)(UINTN)RamdiskAddress,RamdiskBytes);
  if (EFI_ERROR(Status)) {
    Print(L"Y91 STOP: Recovery %r\n",Status);
    ShadowLine = __LINE__; goto Fail;
  }
  WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress+RamdiskOffset),RamdiskAddress);
  WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress+RamdiskOffset+8),RamdiskBytes);
  if (U64((VOID *)(UINTN)(TreeAddress+10396))!=RamdiskAddress ||
      U64((VOID *)(UINTN)(TreeAddress+10404))!=RamdiskBytes) {
    Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
  }
''')
    src = one(src, '  FreePool (Image); Image = NULL;', '''  if (!hash_ok((UINT8 *)(UINTN)TrustCacheAddress,(unsigned)TrustCacheSize,TrustHash)) {
    Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
  }
  FreePool (Image); Image = NULL;''')
    src = one(src, 'SSD09 26C91 XNU NVMe 4 KiB: terminal diagnostic, not a system boot',
              'Y91  macOS 27.3.1 Recovery, RAM root, NVMe read only')
    src = kernel.substitute(src, '  if (!Print (L"XNU ENTRY: M within 30s', '  for (Attempt = 0; Attempt < 3; Attempt++)',
                            '  Print (L"Y91: entering XNU. If stopped, photograph the entire top edge.\\n");\n')
    return boot.handoff_checks(src, g, 'Y91')


# Only the dedicated display collection may bind the 212 graphics exports.
PREBOOT_TAGS = frozenset({'Z14', 'Z15', 'Z16', 'Z17', 'Z18', 'Z19', 'Z20', 'Z21', 'Z22', 'Z23', 'Z24', 'Z25', 'Z26', 'Z27', 'Z28', 'Z29', 'Z30'})
AES_TAGS = frozenset({'Z11', 'Z12', 'Z13'}) | PREBOOT_TAGS
COVER_TAGS = frozenset({'Z06', 'Z07', 'Z08', 'Z09', 'Z10'}) | AES_TAGS
PANEL_TAGS = frozenset({'Z04', 'Z05'}) | COVER_TAGS


def pinned(folder, generate=rk.sources, *, tag='Y91'):
    require(sha(TEMPLATE/'DarwinBoot.c') == boot.LOADER and sha(recovery.REPORT) == CHECK
            and folder.resolve(strict=True) == folder and folder.parent == ROOT/'build', 'recovery inputs')
    image = layout.fileset(folder)
    report = json.loads(image.with_name('verified.json').read_text())
    expected_branches = 0
    if tag in PANEL_TAGS:
        if tag == 'Z30':
            import denali_26c91_z30_pacfix as panel
        elif tag == 'Z29':
            import denali_26c91_z29_pacfix as panel
        elif tag == 'Z28':
            import denali_26c91_z28_userabort as panel
        elif tag == 'Z27':
            import denali_26c91_z27_exitreason as panel
        elif tag == 'Z26':
            import denali_26c91_z26_bastion as panel
        elif tag == 'Z25':
            import denali_26c91_z25_stackcache as panel
        elif tag == 'Z24':
            import denali_26c91_z24_execfail as panel
        elif tag == 'Z23':
            import denali_26c91_z23_pacdiag as panel
        elif tag == 'Z22':
            import denali_26c91_z22_user39 as panel
        elif tag == 'Z21':
            import denali_26c91_z21_strip as panel
        elif tag == 'Z20':
            import denali_26c91_z20_chain as panel
        elif tag == 'Z19':
            import denali_26c91_z19_map as panel
        elif tag in ('Z17', 'Z18'):
            import denali_26c91_yoga_aes as panel
        elif tag == 'Z16':
            import denali_26c91_service_result as panel
        elif tag == 'Z15':
            import denali_26c91_start_status as panel
        elif tag == 'Z13' or tag in PREBOOT_TAGS:
            import denali_26c91_image_services as panel
        elif tag == 'Z12':
            import denali_26c91_media_identity as panel
        elif tag == 'Z11':
            import denali_26c91_accelerator as panel
        elif tag == 'Z10':
            import denali_26c91_route as panel
        elif tag == 'Z09':
            import denali_26c91_sysctl as panel
        elif tag == 'Z08':
            import denali_26c91_progress as panel
        elif tag == 'Z07':
            import denali_26c91_launch as panel
        elif tag == 'Z06':
            import denali_26c91_cover_kernel as panel
        elif tag == 'Z05':
            import denali_26c91_ramfile as panel
        else:
            import denali_26c91_dual_panel as panel
        require(generate is panel.sources and panel.verify(folder) == report, 'wrong display collection')
        expected_branches = 291 if tag in AES_TAGS else 281 if tag in COVER_TAGS else 212
    require(report['sha256'] == sha(image) and report['members'] == 80 and report['closure'] == 87 and
            report['missing'] == report['stubbed'] == 0 and report['branches'] == expected_branches and
            report['native_sha256'] == sha(folder/PROFILE/'mach.development.bcm2837') and
            report['trust_sha256'] == base.release.TRUST, 'recovery kernel qualification')
    for name, text in generate(image.stat().st_size).items():
        require((folder/PROFILE/name).read_text() == text, 'different kernel source '+name)
    return image, report


def arguments(tag):
    require(re.fullmatch(r'(?:Y9[1-9]|Z[0-9]{2})', tag), 'recovery variant')
    args = ARGS if tag in ('Y91', 'Y92') else ARGS+' dtrace_kernel_symbol_mode=0'
    if tag in PANEL_TAGS:
        from denali_26c91_dual_panel import BOOT_ARGUMENTS
        args += ' '+BOOT_ARGUMENTS
        if tag in COVER_TAGS:
            from denali_26c91_cover_kernel import ARGUMENTS
            args += ' '+ARGUMENTS
    return args.removeprefix('rd=md0 ') if tag >= 'Y96' else args


def variant(tag):
    entry = tag.lower()+'-recovery'
    text = menu().replace(ARGS, arguments(tag)).replace('Y91', tag).replace('y91-recovery', entry)
    if tag >= 'Z02':
        text = text.split('[[entry]]\nid = "ssd-ns7"', 1)[0].rstrip()+'\n'
        text = one(text, 'default = "cpu-features"', f'default = "{entry}"')
        cfg = tomllib.loads(text)
        require(cfg['boot'] == {'timeout': -1, 'default': entry} and not cfg['kits']['autoload']
                and len(cfg['entry']) == 1 and cfg['entry'][0]['id'] == entry
                and cfg['entry'][0]['confirm'] and cfg['entry'][0]['type'] == 'xnu'
                and cfg['entry'][0]['path'] == 'Payloads/'+STEM.replace('Y91', tag)
                and cfg['driver'] == [{'path': 'Payloads/'+DRIVER.replace('Y91', tag)}],
                'manual single-entry Recovery menu required')
    return text


def package(folder, generate=rk.sources, tag='Y91'):
    config = variant(tag)
    image, report = pinned(folder, generate, tag=tag)
    geometry = rk.memory
    if tag >= 'Z03':
        import denali_26c91_two_boot as dual
        geometry = dual.dual.memory
    g, first = boot.measure(image, report, folder, KEYS, geometry)
    dest = Path(tempfile.mkdtemp(dir=recovery.WORK, prefix='boot-'))
    print(dest.name, 'head', hex(g['head']), 'entry', hex(g['entry']), flush=True)
    overlay = dest/'overlay'
    out = overlay/PAYLOAD
    out.mkdir(parents=True)
    paths = {k: out/k.replace('Y91', tag) for k in (TREE, TRUST, STEM)}
    # One verified manifest read per package keeps both inputs on the same identity.
    _, record, apple = recovery.metadata(full_record=True)
    blob = recovery_tree(tag, record=record)
    if tag >= 'Z03':
        blob = dual.tree(blob, g['end'], record)
        if tag in PREBOOT_TAGS:
            import denali_26c91_preboot as preboot
            blob = preboot.extend(blob)
    paths[TREE].write_bytes(blob)
    paths[TRUST].write_bytes(trust_cache(image.with_name('kernel.macho.trustcache'), apple=apple))
    shutil.copyfile(image, paths[STEM])
    src = relocate_tree_fields(source(paths, g, first), blob)
    if arguments(tag) != ARGS:
        src = one(src, ARGS, arguments(tag))
    if tag != 'Y91':
        # Share the same verified Y91BASE.BIN, with distinct on-screen boot and driver names.
        header = (ROOT/'probe/denali_recovery_load.h').read_text().replace('L"Y91 ', 'L"'+tag+' ')
        src = one(src, '#include "denali_recovery_load.h"', header)
        src = src.replace('L"Y91', 'L"'+tag).replace('DARWINBOOT: Y91', 'DARWINBOOT: '+tag)
    if tag >= 'Z03':
        src = dual.source(src, tag, g)
    name = DRIVER.replace('Y91', tag)
    exe = boot.link(dest, src, g, first, driver=name)
    shutil.copyfile(exe, out/name)
    paths[DRIVER] = out/name
    (overlay/usb.ACTIVE).write_text(config)
    digests = {PAYLOAD+v.name: sha(v) for v in paths.values()} | {usb.ACTIVE: sha(overlay/usb.ACTIVE)}
    raw = exe.read_bytes()
    require(all(bytes.fromhex(k) in raw for k in (recovery.DIGEST, *(sha(paths[t]) for t in (TREE, TRUST, STEM))))
            and 'Y91BASE.BIN'.encode('utf-16le') in raw, 'missing EFI input pin')
    m = {'kernel_folder': folder.name, 'input': CHECK, 'geometry': g, 'loader_source': sha(dest/'DarwinBoot.c'),
         'files': digests, 'kernel_report': sha(image.with_name('verified.json'))}
    (dest/'bundle.json').write_text(json.dumps(m, indent=2)+'\n')
    print('Recovery EFI', dest.name, sha(dest/'bundle.json'), flush=True)
    return dest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kernel')
    args = parser.parse_args()
    require(re.fullmatch('y91-kernel-[a-z0-9_]{8}', args.kernel), 'private recovery build name')
    os.umask(0o077)
    package(ROOT/'build'/args.kernel)
