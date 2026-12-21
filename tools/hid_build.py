"""Reproduce just the Type Cover bridge and its IOHIDFamily bindings, never the hardware bus."""
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import apfs
import bootstrap
import collection
import cover
import gui
import runtime
from hid_fixture import SAM, header, vectors
from objects import load_target
from r0 import CORE, require, sha
from sources import ROOT

from probe import run

PROFILE = 'virt-hid'
ARCHIVE = 'libDenaliVirtHid.a'
DEVICE = 'SP11SamHidDevice'
STAGE = 'tree/build/sp11-stage2'
DRIVER = SAM/(DEVICE+'.cpp')
LATE = '__GLOBAL__sub_I_'+DRIVER.name
TEST_FILES = ('virt_hid.cpp', 'cover.c', 'cover.h', 'cover_stream.h')
HID = 'com.apple.iokit.IOHIDFamily'
C_OBJECTS = ('sam-frame.o', 'sam-hid-parse.o', 'sam-mt2.o')


def inputs(out):
    info = cover.audit()
    require(info['keyboard_slots'] == 22 and info['pad_slots'] == 5 and not info['pad_mode_features_84_85'],
            'Denali sample required')
    meta = gui.inputs()
    baseline = json.loads((ROOT/'evidence/gui-abi.json').read_text())
    current = gui.archive(out/'gui', out/gui.PROFILE, meta, False)
    require(all(baseline[k] == v for k, v in current.items()) and
            baseline['sources'][DRIVER.name] == sha(DRIVER) and int(meta['hid-device']['instance_size'], 16) == 208,
            'HID GUI inputs changed')
    interface = out/'gui'/gui.FOLDER/'sp11-sam-hid/include/IOKit/hid/IOHIDInterface.h'
    require(sha(interface) == 'ec9c0f19a79b82d0e014ff82d7ea31632cf52f5b4a8216f2bb09848b464d7972',
            'public interface header mismatch')
    lib = out/STAGE/'libSP11SamHid.a'
    name = json.loads((ROOT/'evidence/xnu.json').read_text())['build']['archives'][lib.name]
    require(sha(lib) == name['sha256'] and name['members'] == 4 and all(
            subprocess.check_output(['xcrun', 'ar', 'p', lib, obj], timeout=30) == (lib.parent/obj).read_bytes()
            for obj in C_OBJECTS), 'stage2 codec archive')


def sources(out):
    bsd = (out/'tree/.cache/xnu-work/bsd/kern/bsd_init.c').read_text()
    call = '\tkern_return_t result = IOKitBSDInit();\n'
    bsd = apfs.substitute(bsd, call, call+'\textern void sp11_sam_hid_device_probe(void);\n'
                         '\tif (result == KERN_SUCCESS) sp11_sam_hid_device_probe();\n')
    # Leave registration, dispatch, descriptor, workloop, command gate and report generation in the
    # original implementation. Add a pre-construction size check and a post-handleReport observer.
    text = DRIVER.read_text()
    site = 'extern "C" kmod_info_t g_kernel_kmod_info;'
    text = apfs.substitute(text, site, 'static bool denali_hid_abi(void);\n'
                           'extern "C" void denali_hid_witness(IOService *, IOBufferMemoryDescriptor *, uintptr_t, IOReturn);\n'+site)
    site = '    (void)OSKextLoadKextWithIdentifier("com.apple.driver.AppleMultitouchDriver");'
    text = apfs.substitute(text, site, '    if (!denali_hid_abi()) panic("Denali HID: incompatible device");\n'+site)
    site = '        self->fReporting = false;\n        if (rc == kIOReturnSuccess)\n            __atomic_fetch_add'
    text = apfs.substitute(text, site, '        denali_hid_witness(self, buf, count, rc);\n'+site)
    return {'bsd_init.c': bsd, DRIVER.name: text+'\n#include "virt_hid.cpp"\n', 'cover_vectors.h': header()}


def commands(out):
    dest = out/PROFILE
    common = ['-DDENALI_TCG_HID=1', '-iquote', str(dest), '-iquote', str(ROOT/'probe'), '-iquote', str(SAM)]
    bsd, cwd = next(apfs.bsd_commands(out, dest, []))
    require({'XNU_SHENG_PMGR=0', 'XNU_NATIVE_LEGACY_DISPLAY=0', 'DEVELOPMENT'} <= set(bsd), 'unexpected BSD flags')
    yield bsd, cwd
    decoder = bsd.copy()
    decoder[decoder.index(str(dest/'bsd_init.c'))] = str(ROOT/'probe/cover.c')
    decoder[decoder.index(str(dest/'bsd_init.o'))] = str(dest/'cover.o')
    yield decoder+common, cwd
    rows = [json.loads(line) for line in (out/'gui/build/commands.jsonl').read_text().splitlines()]
    row, = (r for r in rows if r['args'][1:3] == ['-xc++', str(DRIVER)])
    args = row['args']
    require(row['cwd'] == str(out/'tree'/bootstrap.OBJ/'iokit/DEVELOPMENT') and args[3:5] == ['-o',
            str(out/'gui'/gui.FOLDER/'sp11-sam-hid'/(DEVICE+'.o'))] and {'-mkernel', '-Werror', 'DEVELOPMENT'} <= set(args)
            and not set(args).intersection(('-MD', '-MJ', '-MMD', '-MF')), 'HID formal compile flags')
    args[2], args[4] = str(dest/DRIVER.name), str(dest/(DEVICE+'.o'))
    yield args+common, row['cwd']


def members(out):
    return [out/PROFILE/(DEVICE+'.late.o'), out/PROFILE/'cover.o', *(out/STAGE/n for n in C_OBJECTS),
            out/gui.PROFILE/'hid-bindings.o', out/gui.PROFILE/'hid-addresses.o']


def descriptor():
    text = DRIVER.read_text()
    body = text.split('kSp11TypeCoverDescriptor[] = {')[1].split('};')[0]
    body = re.sub(r'/\*.+?\*/', '', body, flags=re.DOTALL)
    for key, val in re.findall(r'constexpr uint8_t (kReport\w+)\s*= (0x[0-9A-F]+)u;', text):
        body = body.replace(key, val)
    data = bytes(int(x.strip(), 16) for x in body.split(',') if x.strip())
    sizes, _ = cover.parse(data)
    require(len(data) == 163 and hashlib.sha256(data).hexdigest() ==
            'dd14382e5a55aa57709565b2a066b9aa13c17642ee0de59b09587b055e13c3fe' and
            sizes == {(128, 5): 9, (128, 6): 3, (128, 26): 8} and
            all(len(packet) == sizes[128, packet[0]] for packet in vectors()[2]), 'bridge descriptor or report layout')
    return data


def provenance(out):
    dest = out/PROFILE
    record = bootstrap.verify_kernel(dest/'mach.development.bcm2837', PROFILE)
    record.update(archive=sha(dest/ARCHIVE), probe={name: sha(ROOT/'probe'/name) for name in TEST_FILES},
                  derived={n: sha(dest/n) for n in sources(out)}, cover=sha(cover.EVIDENCE))
    return record


def build(out):
    dest, tree = out/PROFILE, out/'tree'
    require(shutil.disk_usage(out).free > 11*2**30 and not dest.is_symlink(), 'HID workspace or space')
    dest.mkdir(exist_ok=True)
    files = apfs.compile_probe(out, dest, sources(out), commands(out), bsd_members=('bsd_init.o',))
    subprocess.run(['llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol='+LATE,
                    dest/(DEVICE+'.o'), members(out)[0]], check=True, timeout=30)
    archive = dest/ARCHIVE
    archive.unlink(missing_ok=True)
    env = dict(runtime.environment(), ZERO_AR_DATE='1')
    subprocess.run(['xcrun', 'ar', 'rcs', archive, *members(out)], check=True, env=env, timeout=45)
    kernel = dest/'mach.development.bcm2837'
    link = bootstrap.link_argv(tree, files, kernel, PROFILE)
    (dest/'link.argv.json').write_text(json.dumps(link, indent=2))
    with (dest/'link.log').open('w') as log:
        result = subprocess.run(link, cwd=tree, env=env, timeout=180, stdout=log, stderr=subprocess.STDOUT, check=False)
    require(not result.returncode, (dest/'link.log').read_text()[-3600:])
    seal = tree/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(CORE/'scripts'/seal.name), 'kernel sealer drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=tree, env=env, timeout=120, check=True)
    report = provenance(out)
    (dest/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print('linked', report['sha256'])
    collection.build(out, PROFILE, *collection.inputs(False))


def targets(out):
    folder = out/(PROFILE+'-fileset')
    info = json.loads((folder/'kernel.json').read_text())
    bindings = info['native_original_branches']
    reference = out/'gui'/gui.FOLDER/'sp11-sam-hid/hid-addresses.S'
    expected = {n: int(v, 16) for n, v in re.findall(r'^\.set (\S+)\.original, (0x[0-9a-f]+)$',
                                                     reference.read_text(), re.MULTILINE)}
    values = {row['symbol']: int(row['target'], 16) for row in bindings if row['owner'] == HID}
    require(len(bindings) == len(values) == 69 and values == expected, 'IOHIDFamily original branch owner or target')
    return values


def audit(out):
    dest, tree = out/PROFILE, out/'tree'
    archive, kernel = dest/ARCHIVE, dest/'mach.development.bcm2837'
    original = out/'gui'/gui.FOLDER/'sp11-sam-hid'/(DEVICE+'.late.o')
    derived = members(out)[0]
    record = provenance(out)
    require(record == json.loads((dest/'verified.json').read_text()) and record['requires_external_collection'] and
            all((dest/n).read_text() == s for n, s in sources(out).items()), 'HID source provenance')
    for cmd, _ in commands(out):
        obj = Path(cmd[cmd.index('-o')+1])
        require(cmd == json.loads((dest/(obj.name+'.argv.json')).read_text()), 'HID compile recipe: '+obj.name)
    files = [Path(p) for p in (tree/bootstrap.OBJ/'link.filelist').read_text().splitlines()]
    source = tree/bootstrap.OBJ/'bsd/DEVELOPMENT/bsd_init.o'
    require(len(files) == 1088 and files.count(source) == 1 and (dest/'link.filelist').read_text() ==
            ''.join(str(dest/'bsd_init.o' if p == source else p)+'\n' for p in files) and
            bootstrap.link_argv(tree, files, kernel, PROFILE) == json.loads((dest/'link.argv.json').read_text()), 'HID link recipe')
    require('_sp11_sam_hid_device_probe' in run('xcrun', 'nm', '-uj', dest/'bsd_init.o').splitlines() and
            LATE in bootstrap.defined_symbols(derived) and '__mod_init_func' not in run('xcrun', 'otool', '-l', derived),
            'BSD hook or delayed registration missing')
    for cls in (DEVICE, 'SP11SamTrackpadDevice'):
        symbol = f'__ZTV{len(cls)}{cls}'
        require(bootstrap.object_vtable(derived, symbol, 334) == bootstrap.object_vtable(original, symbol, 334),
                'HID vtable or PAC metadata changed: '+cls)
    names = [n for n in run('xcrun', 'ar', 't', archive).splitlines() if n not in ('__.SYMDEF', 'SORTED', '__.SYMDEF SORTED')]
    require(names == [p.name for p in members(out)], 'HID membership')
    for obj in members(out):
        data = obj.read_bytes()
        load_target().check_object(data, obj.name)
        require(data == subprocess.check_output(['xcrun', 'ar', 'p', archive, obj.name], timeout=30), 'member '+obj.name)
    linked = kernel.with_suffix('.map').read_bytes().partition(b'# Sections:')[0].decode()
    require(re.findall(r'libDenaliVirtHid\.a\(([^)]+)\)', linked) == names and
            not any(x in linked for x in ('SP11SamBus', 'libSP11SamHid', 'libShengSourceStorage', 'SP11GuiSupport27')),
            'unexpected bus or archive')
    data = descriptor()
    require((out/(PROFILE+'-fileset')/'kernel.macho').read_bytes().count(data) == 1, 'compiled bridge descriptor')
    return {'profile': PROFILE, 'kernel': record['sha256'], 'archive': record['archive'], 'members': names,
            'bridge_descriptor_sha256': hashlib.sha256(data).hexdigest(),
            'probe': record['probe'], 'derived': record['derived'], 'descriptor_evidence': record['cover'],
            'original_driver': sha(DRIVER), 'codec_members': {p.name: sha(p) for p in members(out)[2:5]},
            'fileset': sha(out/(PROFILE+'-fileset')/'kernel.macho'), 'branches': len(targets(out))}
