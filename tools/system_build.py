"""Build the auxiliary SystemOS TCG probe; no board transport or owner root policy changes."""
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import apfs
import app
import bootstrap
import c2
import collection
import pair_build
import restore_member
import storage
import system_fixture as fixture
from apfs import hash_bytes, substitute
from r0 import require, sha, toml
from sources import ROOT
from system_fixture import PAGE, PROFILE

from probe import run

ARCHIVE = 'libDenaliVirtSystem.a'
PROBES = ('virt_system.cpp', 'system_mount.c', 'app_mount.c', 'nvme_ro.h', 'nvme_ro.c', 'nvme_window.h', 'virt_nvme.cpp')


def transport():
    probe = ROOT/'probe'
    h = substitute((probe/'nvme_window.h').read_text(), 'ROOT_PAGES 4096u', 'ROOT_PAGES 718080u')
    h = substitute(h, 'ROOT_SECTORS 131072u', 'ROOT_SECTORS 5810176u')
    src = substitute((probe/'nvme_ro.c').read_text(), 'C2Synthetic'.ljust(20), 'C2SystemOnly'.ljust(20))
    src = substitute(src, 'Exactly one 16 MiB synthetic partition', 'Exactly one 2805 MiB synthetic partition')
    src = substitute(src, '{[14] = 3, [15] = 231}', '{[14] = 5, [15] = 20}')
    src = substitute(src, "[15] = 107, [31] = 7, [33] = 0x80, [40] = 0xff, [41] = 0xff,\n"
                     "        [56] = 'C', [58] = '2', [60] = 'R', [62] = 'o', [64] = 'o', [66] = 't'",
                     "[14] = 5, [15] = 21, [30] = 5, [31] = 22, [33] = 0x80, [40] = 0xff, [41] = 0x27, [42] = 0x58,\n"
                     "        [56] = 'C', [58] = '2', [60] = 'S', [62] = 'y', [64] = 's', [66] = 't', [68] = 'e', [70] = 'm'")
    virt = (probe/'virt_nvme.cpp').read_text()
    site = 'extern "C" void denali_tcg_close(void) {'
    virt = substitute(virt, site, 'extern "C" void denali_system_event(unsigned, unsigned, unsigned, unsigned);\n'+site)
    site = '    denali_window_close(&device.window);\n    release(device, device.window.probe);'
    virt = substitute(virt, site, '    unsigned rc = '+site.lstrip()+'\n    denali_system_event(17, rc, '
                      'device.window.probe.reads, device.window.probe.quiesced);')
    return {'nvme_window.h': h, 'nvme_ro.c': src, 'virt_nvme.cpp': virt}


def binding():
    # Reuse the App test's independent secondary mount, including the wrong-UUID test, not an owner startup path.
    src = (ROOT/'probe/app_mount.c').read_text()
    start = storage.unique(src, 'extern int native_verified_block_root_authorized')
    begin, end = storage.unique(src, '    vnode_t info = NULLVP;'), storage.unique(src, '    struct unmount_args detach')
    require(start < begin < end, 'secondary mount source')
    body = src[start:begin]+'    system_samples(fs, ctx);\n'+src[end:]
    body = substitute(body, 'extern void denali_app_finish(void);\n', '')
    body = substitute(body, 'extern void denali_app_event(unsigned, unsigned, unsigned, unsigned);\n', '')
    body = substitute(body, '    // Match the read-only mount ABI of native_owner_macos_app_cryptex. No SystemOS or Preboot grafts in this test.\n', '')
    body = substitute(body, 'MNT_RDONLY | MNT_DONTBROWSE', 'MNT_RDONLY')
    return body.replace('denali_app_', 'denali_system_').replace('APP_', 'SYSTEM_').replace('app_envelope', 'systemEnvelope')


def sources(out, samples):
    tree = out/'tree/.cache/xnu-work/bsd/kern'
    bsd, kern = (tree/'bsd_init.c').read_text(), (tree/'kern_exec.c').read_text()
    require('#error Scratch Data mounting requires the authenticated original OS startup path' in kern and
            'if (autherr && !owner_authorized)' in bsd and 'const char *mountpoint = "/private/preboot";' in kern and
            bsd.index('\tvfsinit();') < bsd.index('\tnative_apfs_load_probe();') < bsd.index('bsd_autoconf();'), 'init sites')
    bsd = substitute(bsd, '\tnative_apfs_load_probe();',
                     '\tnative_apfs_load_probe();\n\textern void denali_system_start(void);\n\tdenali_system_start();')
    kern = substitute(kern, 'void\nload_init_program(proc_t p)\n{',
                      '#include "system_mount.c"\nvoid\nload_init_program(proc_t p)\n{')
    marker = '\tuser_addr_t init_envp = USER_ADDR_NULL;\n'
    kern = substitute(kern, marker, marker+'\tdenali_system_mount(p, (user_addr_t)scratch_addr);\n\tdenali_system_stop();\n')
    includes, cls = app.window_sources(out)
    site = '  completion->action (completion->target, completion->parameter, result, done);'
    cls = substitute(cls, site, '  denali_system_complete(this, static_cast<unsigned>(result), done);\n'+site)
    _, _, record = fixture.inputs()
    uuid = toml(collection.PROFILE)['root']['systemos_volume_uuid']
    def field(name, raw):
        return f'static const uint8_t {name}[{len(raw)}] = {{'+','.join(map(str, raw))+'};\n'
    root = out/PROFILE/'md0.hfs'
    header = (f'#define SYSTEM_UUID "{uuid}"\n#define SYSTEM_OTHER "{apfs.FOREIGN}"\n#ifdef __cplusplus\n'+
              field('mdHash', bytes.fromhex(sha(root)))+field('layoutHash', bytes.fromhex(hash_bytes(fixture.layout())))+
              field('fileHashes', samples)+'#else\n'+field('systemEnvelope', bytes.fromhex(record['envelope_sha384']))+'#endif\n')
    # Include the derived queue header relative to this generated file, not the older HFS+ probe's geometry.
    return {**transport(), 'system_includes.inc': includes+'#include "nvme_window.h"\n', 'system_window.inc': cls,
            'system_binding.inc': binding(), 'system_fixture.h': header, 'bsd_init.c': bsd, 'kern_exec.c': kern}


def commands(out):
    dest = out/PROFILE
    common = ['-DDENALI_TCG_SYSTEM=1', '-DDENALI_TCG_ROOT=1', '-iquote', str(dest), '-iquote', str(ROOT/'probe')]
    yield from apfs.bsd_commands(out, dest, common)
    yield from pair_build.queue_commands(out/'tree'/bootstrap.OBJ, dest, common)
    yield app.window_command(out, dest, common, 'virt_system')


def members(out):
    src = out/'storage-runtime/build/sheng-source-storage'
    return [*(src/n for n in app.REUSE), *(out/PROFILE/n for n in ('virt_system.late.o', 'nvme_ro.o', 'virt_nvme.o'))]


def build(out, samples):
    tree, dest = out/'tree', out/PROFILE
    restore_member.room(out, 512 << 20)
    require(not dest.is_symlink(), 'isolated SystemOS workspace')
    dest.mkdir(exist_ok=True)
    root = dest/'md0.hfs'
    if not root.exists():
        with tempfile.TemporaryDirectory(prefix='denali-system-root-') as work:
            tmp = Path(work).resolve()
            (tmp/'root/private/preboot').mkdir(parents=True)
            data = c2.fixture(tmp, 'hfs')
        with root.open('xb') as file:
            require(file.write(data) == len(data), 'short md0 root')
            os.fchmod(file.fileno(), 0o400)
        with (dest/'md0.sha256').open('x') as file:
            file.write(hash_bytes(data)+'\n')
    with restore_member.checked_file(root, c2.MD_SIZE) as file:
        require(hash_bytes(file.read(c2.MD_SIZE)) == (dest/'md0.sha256').read_text().strip(), 'changed md0')
    files = apfs.compile_probe(out, dest, sources(out, samples), commands(out))
    app.link_window(tree, dest, files, PROFILE, 'virt_system', members(out), dest/ARCHIVE, PROBES)
    collection.build(out, PROFILE, *collection.inputs(False))


def audit(out, samples):
    tree, dest = out/'tree', out/PROFILE
    archive, kernel = dest/ARCHIVE, dest/'mach.development.bcm2837'
    report = bootstrap.verify_kernel(kernel, PROFILE)
    report.update(archive=sha(archive), probe={name: sha(ROOT/'probe'/name) for name in PROBES})
    require(report == json.loads((dest/'verified.json').read_text()), 'SystemOS build provenance')
    generated = sources(out, samples)
    for name, text in generated.items():
        require((dest/name).read_text() == text, 'SystemOS derived source '+name)
    for cmd, _ in commands(out):
        obj = Path(cmd[cmd.index('-o')+1])
        require(json.loads((dest/(obj.name+'.argv.json')).read_text()) == cmd, 'SystemOS recipe '+obj.name)
    units = members(out)
    names = [s for s in run('xcrun', 'ar', 't', archive).splitlines() if s.endswith('.o')]
    require(names == [p.name for p in units] and all(subprocess.check_output(['xcrun', 'ar', 'p', archive, p.name],
            timeout=30) == p.read_bytes() for p in units), 'SystemOS member provenance')
    require('__GLOBAL__sub_I_virt_system.cpp' in bootstrap.defined_symbols(units[-3]) and
            '__mod_init_func' not in run('xcrun', 'otool', '-l', units[-3]), 'SystemOS late constructor')
    files = [Path(x) for x in (tree/bootstrap.OBJ/'link.filelist').read_text().splitlines()]
    require(bootstrap.link_argv(tree, files, kernel, PROFILE) == json.loads((dest/'link.argv.json').read_text()), 'SystemOS link argv')
    link_map = kernel.with_suffix('.map').read_bytes().partition(b'# Sections:')[0].decode()
    require(re.findall(r'libDenaliVirtSystem\.a\(([^)]+)\)', link_map) == names and
            all(s not in link_map for s in ('NativeUfs.late.o', 'SP11NvmeRootTransport', 'TestAnchor', 'SourceStorage.o')),
            'unexpected SystemOS transport or anchor')
    require(len(samples) == 47*32 and (out/(PROFILE+'-fileset')/'kernel.macho').read_bytes().count(samples) == 1,
            'file hash oracle missing from kernel')
    return {'kernel': report['sha256'], 'archive': report['archive'], 'members': names, 'probe': report['probe'],
            'derived': {name: sha(dest/name) for name in generated}, 'md0_sha256': sha(dest/'md0.hfs'),
            'file_hashes_sha256': hash_bytes(samples), 'layout_sha256': hash_bytes(fixture.layout()),
            'table_pages': fixture.TABLE//PAGE}
