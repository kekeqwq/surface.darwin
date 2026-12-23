"""Link and execute the composite read-only probe on the fixed single-vCPU C2 fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import bootstrap
import c2
import collection
import install_gpt_plan as gpt
import install_nvme_group_rehearsal as group
from lease import firmware
from nvme import EXTRA
from r0 import require, sha
from sources import ROOT, check

PROFILE = 'virt-ro'
OLD = '/private/tmp/denali-xsn4s0os/out/'
HOST_RECORD = ROOT/'evidence/denali-install-nvme-composite-probe-host.json'
BASE = {
    'link.argv.json': '6c91938146e43428b854c52c7bfd635a92316f0568995ce48f1d38160f4304ea',
    'link.filelist': '79bafdbca5c1c31910b5ff06f6c62779a8c26ceb4725ebf2683266d7661afc7c',
    'virt_nvme.o.argv.json': '91ccb6edc536eca5b25a193fa29c146ef29e2cfef1ae6eef850cc1179768f8c2',
    'bsd_init.o': '26e5eda62eed17975847c9779001d3f180052d5b74a37504d04372bcd7e46124',
}
GLUE = 'fb913b49d7fe7e5465660d65ceca09434851609891cb239842f87981f43c37cc'
WINDOW_RECORD = ROOT/'evidence/denali-install-nvme-composite-window-host.json'
WINDOW_EXTRA = ('_denali_ro_start', '_denali_composite_open', '_denali_ro_result')


def glue_source(source, window):
    anchor = 'const ro_expect expected = {"QEMU NVMe Ctrl", 131072, 512};'
    require(source.count(anchor) == 1, 'wrong NVMe glue signature')
    if not window:
        return source.replace(anchor, 'const ro_expect expected = {"QEMU NVMe Ctrl", 2000409264ULL, 512};')
    require(source.count('    ro_probe probe;') == source.count('return denali_ro_scan(&s.probe, &bus, &expected);') == 1,
            'window glue anchors drifted')
    source = (source.replace('#include "nvme_ro.h"', '#include "nvme_composite_window.h"')
              .replace('    ro_probe probe;', '    ro_composite_window window;')
              .replace(anchor+'\n    return denali_ro_scan(&s.probe, &bus, &expected);',
                       'return denali_composite_open(&s.window, &bus);'))
    anchor = '#else\nextern "C" __attribute__((noinline, used)) void denali_ro_result'
    require(source.count(anchor) == 1, 'window result hook anchor drifted')
    return source.split(anchor)[0]+'#else\n#include "nvme_composite_window_tcg.inc"\n#endif\n'


def private(path):
    s = path.stat()
    require(path.resolve(strict=True) == path and path.parent == ROOT/'build' and
            s.st_uid == os.getuid() and s.st_mode & 0o077 == 0, 'private direct child under build required')


def validate_map(text, archive, window=False):
    owners = {}
    for name in ('nvme_ro.o', 'fixture.o', 'virt_nvme.o'):
        match = re.findall(r'^\[\s*(\d+)\]\s+'+re.escape(f'{archive}({name})')+r'$', text, re.M)
        require(len(match) == 1, 'expected one linked member: '+name)
        owners[name] = match[0]
    scan = [('denali_composite_'+fn, 'nvme_ro.o', None) for fn in ('open', 'read', 'close')] if window else [
        ('denali_ro_scan', 'nvme_ro.o', None)]
    for symbol, member, size in (*scan,
        ('denali_ro_start', 'virt_nvme.o', None),
        ('denali_composite_guid', 'fixture.o', 16), ('denali_composite_entries', 'fixture.o', 256),
        ('denali_composite_nxsb', 'fixture.o', 4096),
    ):
        rows = re.findall(r'^0x[0-9a-fA-F]+\s+0x([0-9a-fA-F]+)\s+\[\s*(\d+)\]\s+_'+symbol+r'$', text, re.M)
        require(len(rows) == 1 and rows[0][1] == owners[member] and
                (size is None or int(rows[0][0], 16) == size), 'wrong linked definition: '+symbol)


def build_publisher(out, src, dest, cwd, rehome):
    root = out/'virt-root'
    src_cpp = ROOT/'probe/virt_composite_disk.cpp'
    command = json.loads(rehome((root/'virt_root.argv.json').read_text()))
    for old, new in ((ROOT/'probe/virt_root.cpp', src_cpp), (root/'virt_root.o', dest/'virt_composite_disk.o'),
                     (root/'virt_root.d', dest/'virt_composite_disk.d')):
        require(command.count(str(old)) == 1, 'publisher compile recipe')
        command[command.index(str(old))] = str(new)
    with (dest/'publisher.log').open('xb') as log:
        subprocess.run(command, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=90)
    subprocess.run([shutil.which('llvm-objcopy') or 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
                    '--globalize-symbol=__GLOBAL__sub_I_virt_composite_disk.cpp', dest/'virt_composite_disk.o',
                    dest/'virt_composite_disk.late.o'], check=True, timeout=30)
    base = 'IOBlockStorageDevice.late.o'
    obj = subprocess.check_output(['/usr/bin/xcrun', 'ar', 'p', root/'libDenaliVirtRoot.a', base], timeout=15)
    require(hashlib.sha256(obj).hexdigest() == 'f82488c81b4c9461f50e73335ca92336c81a7ea16d107ee1a265753d4298b5f3',
            'IOBlockStorage source ABI object changed')
    (dest/base).write_bytes(obj)
    # The loaded IOStorageFamily owns the driver, IOMedia and BSD client.
    command = json.loads(rehome((src/'bsd_init.o.argv.json').read_text()))
    require(command.count('-Dsheng_pmgr_run=denali_ro_start') == 1 and command.count('XNU_SHENG_PMGR=1') == 1,
            'publisher BSD compile recipe')
    p = command.index('-o')
    command[p+1] = str(dest/'bsd_init.o')
    original = next(Path(s) for s in command if s.endswith('/bsd_init.c'))
    site = '\tnative_apfs_load_probe();\n'
    body = original.read_text()
    require(body.count(site) == 1 and body.index('\tvfsinit();') < body.index(site) < body.index('bsd_autoconf();'),
            'need post-APFS-probe hook')
    patched = dest/'bsd_init.c'
    patched.write_text(body.replace(site, site+'\textern void denali_ro_start(void);\n\tdenali_ro_start();\n'))
    command[command.index(str(original))] = str(patched)
    command.remove('-Dsheng_pmgr_run=denali_ro_start')
    command[command.index('XNU_SHENG_PMGR=1')] = 'XNU_SHENG_PMGR=0'
    command += ['-iquote', str(original.parent)]
    with (dest/'publisher-bsd.log').open('xb') as log:
        subprocess.run(command, cwd=cwd.parents[1]/'bsd/DEVELOPMENT', stdout=log, stderr=subprocess.STDOUT,
                       check=True, timeout=90)
    return (base, 'virt_composite_disk.late.o')


def build_mount_object(out, dest, rehome, source, transform):
    stem = Path(source).stem
    base = out/'tree'/bootstrap.OBJ/'bsd/DEVELOPMENT'/(stem+'.o')
    recipe = json.loads(rehome(base.with_suffix('.o.json').read_text().strip().rstrip(',')))
    command = [rehome(a) for a in recipe['arguments']]
    original = Path(rehome(recipe['file']))
    require(Path(rehome(recipe['directory']))/recipe['output'] == base and command.count(str(original)) == 1 and
            original.resolve() == (out/'tree/.cache/xnu-work/bsd'/source).resolve(), f'{stem} compile record')
    patched = dest/original.name
    patched.write_text(transform(original.read_text()))
    command[command.index(recipe['file'])] = str(patched)
    obj = dest/(stem+'.o')
    command[command.index('-o')+1] = str(obj)
    command += ['-iquote', str(ROOT/'probe'), '-iquote', str(original.parent)]
    with (dest/(stem+'-mount.log')).open('xb') as log:
        subprocess.run(command, cwd=recipe['directory'], stdout=log, stderr=subprocess.STDOUT, check=True, timeout=90)
    return str(obj), str(base)


def mount_caller(body):
    site = '\tuser_addr_t init_envp = USER_ADDR_NULL;\n'
    require(body.count(site) == 1 and 'void\nload_init_program(proc_t p)\n{' in body, 'mount hook site')
    return body.replace('void\nload_init_program(proc_t p)\n{',
        '#include "composite_mount.c"\nvoid\nload_init_program(proc_t p)\n{') \
        .replace(site, site+'\tdenali_composite_mount(p, (user_addr_t)scratch_addr);\n')


def mount_boundary(body):
    site = '\t\terror = VFS_MOUNT(mp, device_vnode, fsmountargs, ctx);'
    require(body.count(site) == 1, 'VFS mount dispatch site')
    missing = '\tif (vfsp == NULL) {\n\t\terror = ENODEV;\n\t\tgoto out1;\n\t}'
    require(body.count(missing) == 1, 'VFS type lookup failure site')
    body = body.replace(missing, '''	if (vfsp == NULL) {
		extern void denali_composite_media(unsigned, unsigned, unsigned);
		if ((flags & MNT_RDONLY) && !strcmp(fstypename, "apfs")) {
			denali_composite_media(42, ENODEV, 0);
		}
		error = ENODEV;
		goto out1;
	}''')
    return body.replace(site, '''		extern void denali_composite_media(unsigned, unsigned, unsigned);
		const bool observed = (flags & MNT_RDONLY) && !strcmp(mp->mnt_vtable->vfc_name, "apfs");
		if (observed) denali_composite_media(40, device_vnode != NULLVP, 0);
'''+site+'''
		if (observed) denali_composite_media(41, (unsigned)error, 0);''')


def build(workspace, window=False, publish=False, mount=False):
    require(shutil.disk_usage(ROOT).free > 23 << 29, '11.5 GiB free for one isolated XNU fileset')
    out = workspace/'out'
    src = out/PROFILE
    require(all(sha(src/k) == h for k, h in BASE.items()) and sha(ROOT/'probe/virt_nvme.cpp') == GLUE,
            'C2 probe inputs changed')
    h = json.loads((WINDOW_RECORD if window else HOST_RECORD).read_text())
    if window:
        h['arm64e_objects'] = {'nvme_ro.o': h['arm64e_probe_sha256'],
                              'fixture.o': '1e289af6bba9ec920f5f94d5d28ebbc8b5e5bb3d3447151c2cc815ebb9a4d0df'}
    inp = ROOT/h['build']
    private(inp)
    require(all(sha(inp/k) == digest for k, digest in h['arm64e_objects'].items()) and
            set(h['arm64e_objects']) == {'nvme_ro.o', 'fixture.o'}, 'unlinked probe object bytes changed')
    work = Path(tempfile.mkdtemp(prefix='nvme-composite-xnu-', dir=ROOT/'build'))
    print(work, flush=True)
    tree = out/'tree'
    (work/'tree').symlink_to(tree, target_is_directory=True)
    profile = 'virt-composite-window' if window else PROFILE
    dest = work/profile
    dest.mkdir()
    def rehome(s):
        return s.replace(OLD, str(out)+'/')
    source = (ROOT/'probe/virt_nvme.cpp').read_text()
    glue = dest/'virt_nvme.cpp'
    glue.write_text(glue_source(source, window))
    cc = json.loads(rehome((src/'virt_nvme.o.argv.json').read_text()))
    require(cc[2:4] == [str(ROOT/'probe/virt_nvme.cpp'), '-o'] and Path(cc[4]) == src/'virt_nvme.o',
            'unexpected compile recipe')
    cc[2], cc[4] = str(glue), str(dest/'virt_nvme.o')
    cc += ['-iquote', str(ROOT/'probe')]
    if publish:
        cc += ['-DDENALI_COMPOSITE_PUBLISH=1']
        if mount:
            cc += ['-DDENALI_COMPOSITE_MOUNT=1']
    (dest/'virt_nvme.argv.json').write_text(json.dumps(cc, indent=2)+'\n')
    recipe_base = tree/'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    base_recipe = json.loads(rehome(recipe_base.read_text().strip().rstrip(',')))
    cwd = Path(base_recipe['directory'])
    require(cwd.resolve().is_relative_to(tree.resolve()) and (cwd/'meta_features.h').is_file(), 'wrong compiler context')
    with (dest/'virt_nvme.log').open('xb') as log:
        rc = subprocess.run(cc, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, timeout=60)
    require(rc.returncode == 0, (dest/'virt_nvme.log').read_text()[-3000:])
    archive = dest/'libDenaliVirtRo.a'
    ar = ['/usr/bin/xcrun', 'ar']
    members = ('nvme_ro.o', 'fixture.o', 'virt_nvme.o')
    if publish:
        members += build_publisher(out, src, dest, cwd, rehome)
    for name in members[:2]:
        shutil.copyfile(inp/name, dest/name)
        require(sha(dest/name) == h['arm64e_objects'][name], 'copied probe object changed')
    subprocess.run([*ar, 'rcs', archive, *(dest/n for n in members)], check=True, timeout=20)
    require([n for n in subprocess.check_output([*ar, 't', archive], text=True, timeout=10).splitlines()
             if n.endswith('.o')] == list(members), 'archive member selection')
    for n in members:
        require(hashlib.sha256(subprocess.check_output([*ar, 'p', archive, n], timeout=15)).hexdigest() == sha(dest/n),
                'archive member readback differs')
    filelist = dest/'link.filelist'
    files = rehome((src/'link.filelist').read_text()).splitlines()
    require(files.count(str(src/'bsd_init.o')) == 1 and all(Path(p).is_file() for p in files), 'unexpected linker inputs')
    if publish:
        files[files.index(str(src/'bsd_init.o'))] = str(dest/'bsd_init.o')
    if mount:
        for path, transform in (('kern/kern_exec.c', mount_caller), ('vfs/vfs_syscalls.c', mount_boundary)):
            new, old = build_mount_object(out, dest, rehome, path, transform)
            require(files.count(old) == 1, f'{path} in filelist')
            files[files.index(old)] = new
    filelist.write_text('\n'.join(files)+'\n')
    cmd = json.loads(rehome((src/'link.argv.json').read_text()))
    cmd = [a.replace(str(src)+'/', str(dest)+'/') for a in cmd]
    require(str(filelist) in cmd and '-Wl,-force_load,'+str(archive) in cmd, 'wrong staged linker inputs')
    (dest/'link.argv.json').write_text(json.dumps(cmd, indent=2)+'\n')
    with (dest/'link.log').open('xb') as log:
        rc = subprocess.run(cmd, cwd=tree, stdout=log, stderr=subprocess.STDOUT, timeout=120)
    require(rc.returncode == 0, (dest/'link.log').read_text()[-3000:])
    validate_map((dest/'mach.development.map').read_text(errors='replace'), archive, window)
    native = dest/'mach.development.bcm2837'
    seal = tree/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'source sealer drift')
    env = dict(os.environ, UNIXNU_XNU_ARCH='arm64e', UNIXNU_IOS_VERSION='27.0', UNIXNU_XNU_TARGET='macosx')
    subprocess.run([sys.executable, '-B', seal, native], cwd=tree, env=env, check=True, timeout=90)
    collection.build(work, profile, *collection.inputs(False))
    report = {'profile': profile, 'bounded_window': window, 'publisher': publish, 'mount': mount, 'native_sha256': sha(native), 'archive_sha256': sha(archive),
              'object_sha256': {name: sha(dest/name) for name in members},
              'fileset_sha256': sha(work/(profile+'-fileset/kernel.macho')), 'field_packaging': False}
    (work/'built.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


def check_commands(cpu, begin, end, case, bounded=False, published=False):
    a, b = f' PC={begin:016x} ', f' PC={end:016x} '
    require(cpu.count(a) == cpu.count(b) == 1 and cpu.index(a) < cpu.index(b), 'probe call interval')
    before, probe = cpu.split(a)
    window, after = probe.split(b)
    require('pci_nvme_write ' not in cpu and 'pci_nvme_flush_ns ' not in cpu,
            'unexpected media writes or flushes')
    require('pci_nvme_' in before, 'missing firmware-side controller discovery')
    if published:
        # Native IOKit matching runs asynchronously. Audit every command through
        # the end of capture, not just commands before the publisher returns.
        window += after
    else:
        require('pci_nvme_' not in after, 'unexpected late commands')
    admin = [('0', i+0x4100, op) for i, op in enumerate((6, 6, 5, 1) if case == 'valid' else (6,))]
    lbas = ([(1,1), (2,8), (10,8), (18,8), (26,8), (2000409263,1)] +
            [(2000409231+i,8) for i in (0,8,16,24)] + [(2099200,8)]) if case == 'valid' else []
    if bounded and case == 'valid':
        lbas += [(2099200+8*(997365 if i == 1 else 17*i), 8) for i in range(38)]
    cmds = re.findall(r'pci_nvme_(admin|io)_cmd cid (\d+) ((?:nsid 0x1 )?sqid [01]) opc 0x([a-f0-9]+)', window)
    reads = [(int(cid), int(lba,16), int(nlb), int(size)) for cid,nlb,size,lba in re.findall(
        r'pci_nvme_read cid (\d+) nsid 1 nlb (\d+) count (\d+) lba 0x([0-9a-f]+)', window)]
    if published:
        require(len(reads) > len(lbas) and reads[:len(lbas)] == [(0x5200+i, l, n, 512*n) for i,(l,n) in enumerate(lbas)],
                'publish prefix reads changed')
        require(all(cid == 0x5200+i and n == 8 and size == 4096 and 2099200 <= l and l+8 <= 2099200+997366*8
                    for i,(cid,l,n,size) in enumerate(reads[len(lbas):], len(lbas))),
                'APFS probe read outside the bounded extent')
        require(all(tag == ('sqid 0' if q == 'admin' else 'nsid 0x1 sqid 1') for q, _, tag, _ in cmds) and
                [(tag[-1], int(cid), int(op,16)) for _, cid, tag, op in cmds] ==
                admin+[('1', 0x5200+i, 2) for i in range(len(reads))] and
                window.count('pci_nvme_') == len(reads)+len(cmds),
                'publish queue opcodes, CIDs, or transport operations changed')
        return {'admin_opcodes': [op for _,_,op in admin],
                'reads': [[l,n] for _,l,n,_ in reads], 'writes': 0, 'flushes': 0}
    queue = [('1', i+0x5200, 2) for i in range(len(lbas))]
    require(all(tag == ('sqid 0' if q == 'admin' else 'nsid 0x1 sqid 1') for q, _, tag, _ in cmds) and
            [(tag[-1], int(cid), int(op,16)) for _, cid, tag, op in cmds] == admin+queue, 'queue opcodes or CIDs changed')
    require(reads == [(0x5200+i, lba, n, 512*n) for i,(lba,n) in enumerate(lbas)] and
            window.count('pci_nvme_') == len(reads)+len(cmds), 'extra or malformed transport operation')
    return {'admin_opcodes': [op for _,_,op in admin], 'reads': lbas, 'writes': 0, 'flushes': 0}


def mount_observation(cpu, pc):
    rows = [tuple(int(v, 16) for v in m) for m in re.findall(
        rf'^ PC={pc:016x} X00=(\w+) X01=(\w+)\nX02=(\w+)', cpu, re.MULTILINE)]
    selected = [(stage, value, status) for stage, value, status in rows if stage in (40, 41, 42, 5, 6)]
    if selected == [(42, 19, 0), (5, 19, 0)]:
        return {'result': 'ENODEV', 'errno': 19, 'boundary': 'VFS type lookup, before filesystem dispatch',
                'filesystem_callback': False, 'mounted_readonly': False}
    require(len(selected) >= 3 and [stage for stage, _, _ in selected[:3]] == [40, 41, 5],
            f'missing or ambiguous mount boundary: {selected}')
    error = selected[2][1]
    require(selected[0][1] == 1 and selected[1][1] == error and
            (len(selected) == 3 if error else selected[3:] == [(6, 1, 1)]),
            f'wrong device, callback result or mount flags: {selected}')
    return {'result': 'error' if error else 'success', 'errno': error, 'boundary': 'filesystem callback',
            'filesystem_callback': True, 'mounted_readonly': not error}


def exercise(work, case):
    require(shutil.disk_usage(ROOT).free > 11 << 30, '11 GiB free for isolated TCG capture')
    private(work)
    firmware()
    built = json.loads((work/'built.json').read_text())
    window = built.get('bounded_window', False)
    profile = 'virt-composite-window' if window else PROFILE
    require(built['profile'] == profile, 'wrong composite profile')
    dest = work/profile
    image = work/(profile+'-fileset/kernel.macho')
    require(built['field_packaging'] is False and sha(image) == built['fileset_sha256'] and
            sha(dest/'mach.development.bcm2837') == built['native_sha256'] and
            sha(dest/'libDenaliVirtRo.a') == built['archive_sha256'], 'different composite probe kernel')
    extra = (('_denali_ro_start', '_denali_composite_open', '_denali_composite_publish',
              '_denali_composite_media', '_denali_ro_result', '_denali_composite_mount')
             if built.get('mount') else ('_denali_ro_start', '_denali_composite_open', '_denali_composite_publish',
              '_denali_composite_media', '_denali_ro_result') if built.get('publisher') else WINDOW_EXTRA) if window else EXTRA
    validate_map((dest/'mach.development.map').read_text(errors='replace'), dest/'libDenaliVirtRo.a', window)
    doc = json.loads((ROOT/'evidence/denali-install-nvme-group-tcg.json').read_text())
    fixture = ROOT/doc['build']/'DenaliSyntheticGroup.img'
    private(fixture.parent)
    group.stamp(fixture)
    run = Path(tempfile.mkdtemp(prefix='nvme-composite-guest-', dir=work))
    print(run, flush=True)
    composite = run/'mock.raw'
    subprocess.run(['/bin/cp', '-c', '-p', fixture, composite], check=True, timeout=20)
    require(composite.stat().st_ino != fixture.stat().st_ino and composite.stat().st_mode & 0o777 == 0o400,
            'expected private immutable COW disk')
    layout = gpt.plan(gpt.DENALI_SECTORS)
    prev = json.loads((fixture.parent/'verified.json').read_text())['readback']
    def readback():
        return group.readback(composite, layout, doc['esp_sha256'], prev['fallback_sha256'], doc['apfs_fixture_sha256'])
    before = group.stamp(composite)
    require(readback() == prev, 'wrong composite disk snapshot')
    mount = built.get('mount', False)
    staged = c2.stage(run, work, True, 'hfs' if mount else None, virt_ro=True, composite_window=window,
                      composite_publish=built.get('publisher', False))
    symbols = c2.addresses(dest/'mach.development.bcm2837', staged['text_delta'], extra)
    text, cpu = c2.trace(run, symbols, False, 'nvme-composite-'+case, 'cortex-a710', nvme=True, composite=case)
    (run/'console.log').write_text(text)
    observed = c2.verify(text, cpu, staged, symbols)
    require([name for name in observed if name in extra] == list(extra), 'missing composite probe path')
    regs = re.findall(rf'^ PC={symbols[extra[extra.index("_denali_ro_result")]]:016x} X00=(\w+) X01=(\w+)\nX02=(\w+) X03=(\w+)', cpu, re.MULTILINE)
    published = built.get('publisher', False)
    require(not published or case == 'valid', 'publisher only exercises the matching serial')
    if published:
        require(len(regs) == 1 and int(regs[0][0],16) == 0 and int(regs[0][1],16) == 2 and
                int(regs[0][2],16) >= 11 and int(regs[0][3],16) == 0,
                f'publisher stage or open result: {regs}')
    else:
        result = (0,2,49 if window else 11,1) if case == 'valid' else (7,0,0,1)
        require(len(regs) == 1 and tuple(int(v,16) for v in regs[0]) == result, 'unexpected probe result')
    checkpoints = c2.check_runtime(cpu, image, staged, symbols, observed, 'hfs' if mount else None)
    bus = check_commands(cpu, symbols[extra[0]], symbols[extra[extra.index('_denali_ro_result')]], case, window and not published, published)
    require(group.stamp(composite) == before and readback() == prev, 'composite disk changed under TCG')
    report = {'case': case, 'kernel_sha256': sha(image), 'bus': bus, 'runtime': checkpoints,
              'apfs_mount_attempted': mount, 'install_ready': False}
    if mount:
        report['mount'] = mount_observation(cpu, symbols['_denali_composite_media'])
    (run/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--build', type=Path)
    action.add_argument('--exercise', type=Path)
    parser.add_argument('--case', choices=('valid', 'foreign'))
    parser.add_argument('--window', action='store_true', help='build the bounded-window XNU diagnostic')
    parser.add_argument('--publish', action='store_true', help='build the private IOKit publisher')
    parser.add_argument('--mount', action='store_true', help='build the read-only APFS mount hook')
    args = parser.parse_args()
    require(os.geteuid() != 0 and bool(args.exercise) == bool(args.case), 'non-root; choose build or exercise with case')
    os.umask(0o077)
    if args.build:
        require(not args.publish or args.window, 'publisher requires the bounded window')
        require(not args.mount or args.publish, 'mount requires the publisher')
        build(args.build.resolve(strict=True), args.window, args.publish, args.mount)
    else:
        require(not args.window and not args.publish, 'exercise uses the mode fixed by the build')
        exercise(args.exercise.resolve(strict=True), args.case)


if __name__ == '__main__':
    main()
