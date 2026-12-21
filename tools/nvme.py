"""TCG-only XNU storage builds and read-only metadata probe. No physical devices or outside disk images."""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import bootstrap
import c2
import collection
from linked import verify_kernel
from objects import load_target
from r0 import CORE, require, sha
from sources import ROOT

from probe import run

EXTRA = ('_denali_ro_start', '_denali_ro_scan', '_denali_ro_result')
PROFILE = 'virt-ro'


def build(out, root_objects=None, *, data_objects=None):
    require(not (root_objects and data_objects), 'mixed storage experiments')
    profile = 'virt-data' if data_objects else 'virt-root' if root_objects else PROFILE
    hook = 'denali_data_start' if data_objects else 'denali_root_start' if root_objects else 'denali_ro_start'
    tree = out / 'tree'
    base = tree / bootstrap.OBJ
    dest = out / profile
    dest.mkdir(exist_ok=True)
    c2_kernel = out / 'c2/mach.development.bcm2837'
    verify_kernel(c2_kernel, 'c2')
    files = [Path(p) for p in (base / 'link.filelist').read_text().splitlines()]
    require(bootstrap.link_argv(tree, files, c2_kernel, 'c2') == json.loads((out / 'c2/link.argv.json').read_text()),
            'reference C2 recipe changed')
    bsd = base / 'bsd/DEVELOPMENT/bsd_init.o'
    iokit = base / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo'
    target = load_target()

    def compile_one(obj, name, source=None):
        recipe = json.loads(Path(str(obj)+'.json').read_text().strip().rstrip(','))
        cmd = recipe['arguments'].copy()
        require(Path(recipe['directory']) / recipe['output'] == obj and cmd.count(recipe['file']) == 1 and
                cmd.count('-o') == 1 and cmd[cmd.index('-o')+1] == recipe['output'] and
                not set(cmd).intersection(('-MD', '-MJ', '-MMD', '-MF')), 'compile record')
        if source:
            cmd[cmd.index(recipe['file'])] = str(ROOT / 'probe' / source)
            if root_objects:
                cmd.append('-DDENALI_TCG_ROOT=1')
        elif root_objects or data_objects:
            # Exact post-vfsinit site of sheng's storage patch; only one experimental driver per kernel.
            original = Path(recipe['file'])
            body = original.read_text()
            site = '\tvfsinit();\n'
            require(body.count(site) == 1 and body.index(site) < body.index('bsd_autoconf();') and
                    cmd.count('XNU_SHENG_PMGR=1') == 1, 'unexpected storage hook site')
            patched = dest / original.name
            patched.write_text(body.replace(site, site + f'\textern void {hook}(void);\n\t{hook}();\n'))
            cmd[cmd.index('XNU_SHENG_PMGR=1')] = 'XNU_SHENG_PMGR=0'
            cmd[cmd.index(recipe['file'])] = str(patched)
            cmd.extend(['-iquote', str(original.parent)])
        else:
            # A separate bsd_init derivative uses the exact post-bufferinit board hook slot, not PMGR.
            body = Path(recipe['file']).read_text()
            require(cmd.count('XNU_SHENG_PMGR=1') == 1 and body.count('sheng_pmgr_run') == 2 and
                    body.index('bsd_bufferinit();') < body.index('sheng_pmgr_run();') < body.index('IOKitBSDInit();'),
                    'unexpected XNU board hook site')
            cmd.append('-Dsheng_pmgr_run=denali_ro_start')
        output = dest / name
        cmd[cmd.index('-o')+1] = str(output)
        (dest / (name+'.argv.json')).write_text(json.dumps(cmd, indent=2))
        result = subprocess.run(cmd, cwd=recipe['directory'], check=False, capture_output=True, timeout=120)
        (dest / (name+'.log')).write_bytes(result.stdout+result.stderr)
        require(not result.returncode, (result.stdout+result.stderr)[-3200:].decode(errors='replace'))
        target.check_object(output.read_bytes(), name)
        return output

    alt = compile_one(bsd, 'bsd_init.o')
    imports = set(run('xcrun', 'nm', '-uj', alt).splitlines())
    require('_'+hook in imports and '_sheng_pmgr_run' not in imports, 'probe callsite')
    (dest / 'link.filelist').write_text(''.join(f'{alt if p == bsd else p}\n' for p in files))
    if data_objects:
        units = data_objects(out)
        archive = dest / 'libDenaliVirtData.a'
    else:
        core = compile_one(bsd, 'nvme_ro.o', 'nvme_ro.c')
        glue = compile_one(iokit, 'virt_nvme.o', 'virt_nvme.cpp')
        units = [core, glue]
    if root_objects:
        require(bootstrap.defined_symbols(core) == {'_denali_window_'+s for s in ('open', 'read', 'close')} and
                bootstrap.defined_symbols(glue) == {'_denali_tcg_'+s for s in ('open', 'read', 'close')}, 'window API')
        units.extend(root_objects(out))
        archive = dest / 'libDenaliVirtRoot.a'
    elif not data_objects:
        require(bootstrap.defined_symbols(core) == {'_denali_ro_scan'} and
                bootstrap.defined_symbols(glue) == {'_denali_ro_start', '_denali_ro_result'}, 'probe exported API')
        archive = dest / 'libDenaliVirtRo.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', archive, *units], timeout=60, check=True)
    require([s for s in run('xcrun', 'ar', 't', archive).splitlines() if s.endswith('.o')] == [p.name for p in units],
            'unexpected probe archive')
    kernel = dest / c2_kernel.name
    command = bootstrap.link_argv(tree, files, kernel, profile)
    (dest / 'link.argv.json').write_text(json.dumps(command, indent=2))
    with (dest / 'link.log').open('w') as log:
        result = subprocess.run(command, cwd=tree, timeout=180, check=False, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (dest / 'link.log').read_text()[-2000:])
    seal = tree / 'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(CORE / 'scripts' / seal.name), 'sealer drift')
    env = dict(os.environ, UNIXNU_XNU_ARCH='arm64e', UNIXNU_IOS_VERSION='27.0', UNIXNU_XNU_TARGET='macosx')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=tree, env=env, timeout=90, check=True)
    report = verify_kernel(kernel, profile)
    sources = ['virt_data.cpp'] if data_objects else ['nvme_ro.h', 'nvme_ro.c', 'virt_nvme.cpp']
    if root_objects:
        sources.extend(('nvme_window.h', 'virt_root.cpp'))
    report['probe_sources'] = {name: sha(ROOT / 'probe' / name) for name in sources}
    report['probe_archive'] = sha(archive)
    (dest / 'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print('linked', report['sha256'], report['linked_archives'])
    spec, kc = collection.inputs(False)
    collection.build(out, profile, spec, kc)


def disk(tmp, case):
    sys.path.insert(0, str(ROOT / 'tests'))
    from test_disk import fixture, flip, snapshot
    plan = fixture()
    g = plan.geometry
    media = snapshot(g, plan.parts)
    backup = flip(media.backup, -512+16) if case == 'bad-backup' else media.backup
    path = tmp / 'mock.raw'
    with path.open('xb') as f:
        f.truncate(g.block * g.lbas)
        f.seek(g.block)
        f.write(media.primary)
        f.seek(g.block*g.lbas - len(backup))
        f.write(backup)
    path.chmod(0o400)
    return path, sha(path)


def exercise(out, case):
    stage = out / PROFILE
    report = json.loads((stage / 'verified.json').read_text())
    require(report['probe_archive'] == sha(stage / 'libDenaliVirtRo.a') and all(
        report['probe_sources'][name] == sha(ROOT / 'probe' / name) for name in ('nvme_ro.h', 'nvme_ro.c', 'virt_nvme.cpp')),
        'rebuild the probe after source changes')
    prefix = 'nvme-' + case
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work).resolve()
        image, before = disk(tmp, case)
        staged = c2.stage(tmp, out, True, virt_ro=True)
        require(report['sha256'] == staged['native_sha256'], 'wrong probe binary')
        symbols = c2.addresses(stage / 'mach.development.bcm2837', staged['text_delta'], EXTRA)
        text, cpu = c2.trace(tmp, symbols, False, prefix, 'cortex-a710', nvme=True)
        require(sha(image) == before, 'mock bytes changed')
        observed = c2.verify(text, cpu, staged, symbols)
        result = c2.check_runtime(cpu, out / 'virt-ro-fileset/kernel.macho', staged, symbols, observed, None)
        require([x for x in observed if x in EXTRA] == list(EXTRA), 'probe did not execute')
        regs = re.findall(rf'^ PC={symbols[EXTRA[-1]]:016x} X00=(\w+) X01=(\w+)\nX02=(\w+) X03=(\w+)',
                          cpu, re.MULTILINE)
        require(len(regs) == 1, 'expected exactly one result')
        status = tuple(int(x, 16) for x in regs[0])
        print('probe result (status, parts, reads, quiesced)', status)
        require(status == ((8, 0, 6, 1) if case == 'bad-backup' else (0, 7, 10, 1)), 'metadata scan')
        transactions = verify_commands(cpu, status[2], symbols)
        return {**result, 'case': case, 'kernel_sha256': staged['sha256'], 'mock_sha256_before_and_after': before,
                'probe_result': status, 'commands': transactions, 'sources': report['probe_sources']}


def verify_commands(cpu, reads, symbols):
    # Require the entire post-EBS probe interval to match, not just a subset selected by CID.
    begin, end = (f' PC={symbols[name]:016x} ' for name in (EXTRA[0], EXTRA[2]))
    require(cpu.count(begin) == cpu.count(end) == 1 and cpu.index(begin) < cpu.index(end), 'NVMe call interval')
    window, after = cpu.split(begin)[1].split(end)
    require('pci_nvme_' not in after and reads in (6, 10), 'late command or metadata count')
    return check_bus(cpu, window, reads)


def check_bus(cpu, window, reads, pages=(), *, pair=False, system=False, triad=False):
    require('pci_nvme_write ' not in cpu and 'pci_nvme_flush_ns ' not in cpu, 'write/flush observed')
    opcodes = re.findall(r'pci_nvme_io_cmd .*?opc 0x([a-f0-9]+)', cpu)
    require(cpu.count('pci_nvme_io_cmd') == len(opcodes) and all(int(op, 16) == 2 for op in opcodes),
            'unexpected IO opcode')
    require(sum((pair, system, triad)) <= 1 and 0 <= reads <= 0xae00, 'only one NVMe geometry; CIDs cannot wrap')
    max_pages, sectors = (19200, 262144) if pair else (4096, 131072)
    if system:
        from system_fixture import SECTORS, SPAN
        max_pages, sectors = SPAN//4096, SECTORS
    if triad:
        from triad_fixture import SECTORS, SPAN
        max_pages, sectors = SPAN//4096, SECTORS
    require(all(0 <= page < max_pages for page in pages) and (reads == 10+len(pages) or not pages and reads in (0, 6)),
            'read count or window bounds')
    if reads == 0:
        require('pci_nvme_' not in window, 'command after refusal')
        return {'admin': [], 'read_lba_count': [], 'writes': 0, 'flushes': 0}
    commands = re.findall(r'pci_nvme_(admin|io)_cmd cid (\d+) ((?:nsid 0x1 )?sqid [01]) opc 0x([a-f0-9]+)', window)
    require(all(queue == ('sqid 0' if q == 'admin' else 'nsid 0x1 sqid 1') for q, _, queue, _ in commands),
            'unexpected namespace or queue')
    selected = [(q, int(cid), int(op, 16)) for q, cid, _, op in commands]
    require(selected == [('admin', 0x4100+i, op) for i, op in enumerate((6, 6, 5, 1))] +
            [('io', 0x5200+i, 2) for i in range(reads)], 'probe command sequence')
    rows = re.findall(r'pci_nvme_read cid (\d+) nsid 1 nlb (\d+) count (\d+) lba 0x([0-9a-f]+)', window)
    require(len(rows) == reads and window.count('pci_nvme_') == len(commands) + len(rows) and
            all(int(cid) == 0x5200+i and int(size) == int(nlb)*512 for i, (cid, nlb, size, _) in enumerate(rows)),
            'missing or malformed read record')
    details = [(int(lba, 16), int(nlb)) for _, nlb, _, lba in rows]
    expected = [(1, 1), (2, 8), (10, 8), (18, 8), (26, 8), (sectors-1, 1)]
    expected.extend((sectors-33+i, 8) for i in (0, 8, 16, 24))
    expected.extend((32768 + page*8, 8) for page in pages)
    require(details == expected[:reads], 'unexpected read ranges or order')
    return {'admin': ['Identify Controller', 'Identify NS 1', 'Create CQ', 'Create SQ'],
            'read_lba_count': details, 'writes': 0, 'flushes': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--case', choices=('valid', 'bad-backup'))
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    out = args.workspace.resolve() / 'out'
    if args.build:
        build(out)
    if args.case:
        require(not args.record, 'record requires both cases')
        print(exercise(out, args.case))
    elif not args.build or args.record:
        results = [exercise(out, case) for case in ('valid', 'bad-backup')]
        path = ROOT / 'evidence/nvme-tcg.json'
        data = json.dumps(results, indent=2, sort_keys=True)+'\n'
        if args.record:
            path.write_text(data)
        require(path.read_text() == data, 'probe evidence drift')
        print('PASS: TCG-only NVMe probe; no physical controller or root device tested')
