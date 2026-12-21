"""TCG-only signed HFS+ volume on a disposable read-only NVMe namespace. No external images or disks."""
import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import bootstrap
import c2
import nvme
import runtime
from objects import load_target
from r0 import require, sha
from sources import ROOT, check

from probe import run

PROFILE = 'virt-root'
UUID = '14554972-1B69-414A-9489-32686A45938F'
CASES = ('valid', 'bad-policy', 'bad-table', 'bad-data')
EXTRA = ('_denali_root_start', '_denali_root_event', '_native_source_root_policies_load', '_vr_open',
         '_vr_verify_block', '_denali_tcg_open', '_denali_tcg_read', '_denali_tcg_close', '_denali_window_open',
         '_denali_window_read', '_denali_window_close', '_vfsinit')
REUSED = ('IOBlockStorageDevice.late.o', 'SourceRootPolicies.o', 'verified_root.o', 'xnu_crypto.o')


def sign(dest):
    """Fresh disposable key. Keep the public anchor and the signed blob, never the private key."""
    kit = check('VerifiedRoot')
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory).resolve()
        _, _checks = runtime.host_provider(tmp)
        keys = tmp / 'host/keys'
        disk = dest / 'synthetic.hfs'
        disk.write_bytes(c2.fixture(tmp, 'hfs'))
        signed = tmp / 'volume'
        subprocess.run([sys.executable, '-B', kit / 'tools/manifest.py', '--image', disk, '--private-key', keys / 'owner.pem',
                        '--public-key', keys / 'owner-public.pem', '--volume-uuid', UUID, '--generation', '1',
                        '--output', signed], check=True, timeout=40, stdout=subprocess.DEVNULL)
        subprocess.run([sys.executable, '-B', kit / 'tools/verify_image.py', '--image', disk, '--library',
                        tmp / 'host/verified-root.dylib', '--trusted-key', signed / 'trusted-key.bin', '--manifest',
                        signed / 'manifest.bin', '--volume-uuid', UUID, '--minimum-generation', '1',
                        '--output', signed / 'verification.json'], check=True, timeout=45)
        record = json.loads((signed / 'verification.json').read_text())
        key = (signed / 'trusted-key.bin').read_bytes()
        manifest = (signed / 'manifest.bin').read_bytes()
        require(len(key) == 395 and len(manifest) == 544 + 32*4096 and record['blocks_verified'] == 4096 and
                record['real_c_signature_and_block_verification'] and record['image_sha256'] == sha(disk), 'TCG policy')
        (dest / 'fixture.vroot').write_bytes(struct.pack('<8s5Q', b'VROOTB01', 1, 1, len(manifest)+48, 48,
                                                        len(manifest)) + manifest)
        (dest / 'TestAnchor.c').write_text('#include <stdint.h>\nconst uint8_t verified_root_key[395] = {' +
                                           ','.join(map(str, key)) + '};\n')
        (dest / 'fixture.json').write_text(json.dumps({'volume': sha(disk), 'policy': sha(dest / 'fixture.vroot'),
            'test_anchor': sha(dest / 'TestAnchor.c')}, indent=2)+'\n')


def root_objects(out):
    work = out / 'storage-runtime'
    source = work / 'build/sheng-source-storage'
    dest = out / PROFILE
    for name in runtime.INPUTS:
        check(name)
    reference = json.loads((ROOT / 'evidence/storage-runtime.json').read_text())['archive']
    require(runtime.audit(work, reference['reference_anchor_sha256']) == reference, 'storage archive drift')
    sign(dest)
    target = load_target()
    objects = [source / name for name in REUSED]
    for name, recipe, unit, sample in [('TestAnchor', 'RootAnchor', 'osfmk/DEVELOPMENT/startup.o', dest / 'TestAnchor.c'),
                                      ('virt_root', 'SourceStorage', 'iokit/DEVELOPMENT/IOPlatformExpert.cpo',
                                       ROOT / 'probe/virt_root.cpp')]:
        record = out / 'tree' / bootstrap.OBJ / (unit + '.json')
        cwd = json.loads(record.read_text().strip().rstrip(','))['directory']
        cmd = json.loads((source / (recipe+'.command.json')).read_text())
        output = dest / (name+'.o')
        original = source / 'RootAnchor.c' if name == 'TestAnchor' else work / 'build/sp11-nvme-storage-sources/SourceStorage.cpp'
        for old, new in [(original, sample), (source / (recipe+'.o'), output),
                         (source / (recipe+'.d'), output.with_suffix('.d'))]:
            require(cmd.count(str(old)) == 1, f'{recipe} command token: {old.name}')
            cmd[cmd.index(str(old))] = str(new)
        cmd.extend(['-DDENALI_TCG_ROOT=1', '-I', str(ROOT / 'probe')])
        (dest / (name+'.argv.json')).write_text(json.dumps(cmd, indent=2))
        result = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, timeout=120)
        (dest / (name+'.log')).write_bytes(result.stdout)
        require(not result.returncode, result.stdout[-4000:].decode(errors='replace'))
        target.check_object(output.read_bytes(), name)
        if name == 'virt_root':
            late = dest / 'virt_root.late.o'
            subprocess.run([shutil.which('llvm-objcopy') or 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
                            '--globalize-symbol=__GLOBAL__sub_I_virt_root.cpp', output, late], check=True, timeout=30)
            require('__GLOBAL__sub_I_virt_root.cpp' in bootstrap.defined_symbols(late) and
                    '__mod_init_func' not in run('xcrun', 'otool', '-l', late), 'late disk metaclass')
            output = late
        objects.append(output)
    return objects


def disk(tmp, dest, case):
    sys.path.insert(0, str(ROOT / 'tests'))
    from test_ro import flip, snapshot, window
    geometry, parts = window()
    media = snapshot(geometry, parts)
    path = tmp / 'mock.raw'
    volume = (dest / 'synthetic.hfs').read_bytes()
    bundle = (dest / 'fixture.vroot').read_bytes()
    record = json.loads((dest / 'fixture.json').read_text())
    require(sha(dest / 'TestAnchor.c') == record['test_anchor'] and hashlib.sha256(volume).hexdigest() == record['volume'] and
            hashlib.sha256(bundle).hexdigest() == record['policy'] and len(volume) == c2.MD_SIZE ==
            (parts[0].last - parts[0].first + 1)*geometry.block and volume[1024:1028] == b'H+\0\4' and
            bundle[48+56:48+88].hex() == record['volume'], 'unexpected fixture inputs')
    with path.open('xb') as image:
        image.truncate(geometry.block * geometry.lbas)
        image.seek(geometry.block)
        image.write(media.primary)
        image.seek(geometry.block * parts[0].first)
        image.write(flip(volume, 256) if case == 'bad-data' else volume)
        image.seek(geometry.block * geometry.lbas - len(media.backup))
        image.write(media.backup)
    path.chmod(0o400)
    mutation = {'bad-policy': 48+160, 'bad-table': 48+544}.get(case)
    return path, flip(bundle, mutation) if mutation else bundle


def verify_reads(events, case):
    """Require *all* completed bytes to be covered by successful 4 KiB checks in request order."""
    require(events[:1] == [(1, 144, 144, 0)], 'IOStorageFamily base size or load status')
    if case in ('bad-policy', 'bad-table'):
        require(events[1:] == [(2, 0, 0, 1)], 'expected policy refusal before transport')
        return [], []
    require(events[1:3] == [(2, 1, 4096, 0), (3, 0, 0, 0)], 'policy or namespace')
    if case == 'bad-data':
        require(events[3:] == [(4, 0, 1, 5)], 'corrupted data not stopped before publication')
        return [0], []
    require(case == 'valid' and events[3:6] == [(4, 0, 1, 0), (4, 4095, 1, 0), (5, 0, 4096, 0)],
            'edge verification and service publication')
    pages, pending, done = [0, 4095], [], []
    for kind, index, amount, status in events[6:]:
        require(not status, 'read or integrity error')
        if kind == 4:
            require(index < 4096 and amount == 1, 'page bounds')
            pages.append(index)
            pending.append(index)
        else:
            begin = index*512
            end = begin + amount
            require(kind == 6 and 0 < amount <= c2.MD_SIZE and amount % 512 == 0 and end <= c2.MD_SIZE and
                    pending == list(range(begin//4096, (end+4095)//4096)), 'unverified IOStorage completion')
            done.append((index, amount))
            pending.clear()
    require(not pending and any(lba <= 2 and lba*512+length >= 1536 for lba, length in done),
            'expected HFS+ volume header read')
    return pages, done


def unique_entries(cpu):
    # TCG -d cpu can print the identical pre-TB register state twice when interrupted at entry.
    # Never coalesce across a controller event, a changed register or another checkpoint.
    blocks = re.split(r'(?=^ PC=|^(?:pci_nvme_|arm_psci_|pflash_|qemu_system_|virtio_blk_))', cpu, flags=re.MULTILINE)
    return ''.join(block for i, block in enumerate(blocks) if not (
        i and block.startswith(' PC=') and block == blocks[i-1] and 'pci_nvme_' not in block))


def verify_trace(cpu, observed, symbols, case, image, staged, anchor):
    cpu = unique_entries(cpu)

    def records(name):
        return [tuple(int(x, 16) for x in m) for m in re.findall(
            rf'^ PC={symbols[name]:016x} X00=(\w+) X01=(\w+)\nX02=(\w+) X03=(\w+)', cpu, re.MULTILINE)]

    def marker(name):
        return f' PC={symbols[name]:016x} '

    steps = c2.boot_steps()
    steps[-2:-2] = ['_vfsinit', '_denali_root_start', '_denali_root_event', '_native_source_root_policies_load', '_vr_open']
    rejected = case in ('bad-policy', 'bad-table')
    if not rejected:
        steps[-2:-2] = ['_denali_tcg_open', '_denali_window_open', '_denali_tcg_read', '_denali_window_read', '_vr_verify_block']
    if case == 'bad-data':
        steps[-2:-2] = ['_denali_tcg_close', '_denali_window_close']
    if case == 'valid':
        steps.extend(('_vfs_mountroot', '_VFS_ROOT', '_IOSecureBSDRoot', '_panic', '_panic_trap_to_debugger'))
    controlled = set(steps).union(EXTRA, ('_mdevadd', '_mdevlookup', '_mdevstrategy', '_vfs_mountroot', '_IOSecureBSDRoot',
                                        '_devfs_kernel_mount', '_bsdinit_task', '_load_init_program', '_panic',
                                        '_panic_with_options', '_panic_trap_to_debugger'))
    require([name for name in observed if name in controlled] == steps, 'unexpected BSD or storage checkpoint sequence')
    require(cpu.count(marker('_denali_root_start')) == cpu.count(marker('_native_source_root_policies_load')) == 1,
            'repeated storage initialization')
    events = records('_denali_root_event')
    pages, done = verify_reads(events, case)
    opened = records('_vr_open')
    require(len(opened) == (1 if rejected else 2) and all(row == opened[0] for row in opened) and
            opened[0][1] == 131616 and opened[0][3] == 1, 'signed policy envelope or minimum generation')
    raw = image.read_bytes()
    base = int(staged['base'], 16)
    key = opened[0][2] - base
    require(0 <= key < len(raw) and raw[key:key+395] == anchor and len(anchor) == 395, 'wrong compiled-in test anchor')
    checks = records('_vr_verify_block')
    require([row[0] for row in records('_denali_tcg_read')] == [row[1] for row in records('_denali_window_read')] ==
            [row[1] for row in checks] == pages and all(row[3] == 4096 for row in checks) and
            [row[1] for row in records('_denali_tcg_read')] == [row[2] for row in checks], 'per-page snapshot mismatch')
    window = cpu.split(marker('_denali_root_start'))[1]
    bus = nvme.check_bus(cpu, window, 0 if rejected else 10+len(pages), pages)
    if not rejected:
        require('pci_nvme_' not in window.split(marker('_denali_window_open'))[0], 'command before window open')
    if case == 'bad-data':
        require('pci_nvme_' not in window.split(marker('_denali_window_close'))[-1], 'command after media failure')
    stop = 'policy refused' if rejected else 'first block refused; window close entered'
    if case == 'valid':
        panic = records('_panic')
        text = b'rootvp not authenticated after mounting @%s:%d\0'
        require(len(panic) == len(records('_vfs_mountroot')) == len(records('_IOSecureBSDRoot')) == 1 and
                panic[0][0] >= base and raw.startswith(text, panic[0][0]-base) and
                'pci_nvme_' not in window.split(marker('_panic'))[-1], 'not the expected unsealed synthetic root stop')
        stop = text[:-1].decode()
    return {'case': case, 'stop': stop, 'hfs_mounted': case == 'valid', 'policy_opens': len(opened),
            'storage_base_bytes': events[0][1], 'block_checks': len(checks), 'completed_requests': len(done),
            'completed_bytes': sum(row[1] for row in done), 'nvme': bus}


def exercise(out, case, replay=False):
    dest = out / PROFILE
    report = json.loads((dest / 'verified.json').read_text())
    require(report['probe_archive'] == sha(dest / 'libDenaliVirtRoot.a') and
            all(sha(ROOT / 'probe' / name) == digest for name, digest in report['probe_sources'].items()),
            'rebuild after source changes')
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory).resolve()
        image, bundle = disk(tmp, dest, case)
        before = sha(image)
        staged = c2.stage(tmp, out, True, root_bundle=bundle)
        require(report['sha256'] == staged['native_sha256'] and staged['adt_keys'] == ['RootPolicies', 'TrustCache'],
                'wrong root profile')
        symbols = c2.addresses(dest / 'mach.development.bcm2837', staged['text_delta'], EXTRA)
        prefix = 'block-' + case
        artifact = ROOT / 'build' / (prefix+'.json')
        if replay:
            text, cpu = [(ROOT / 'build' / (prefix+s)).read_text() for s in ('-console.log', '-trace.log')]
        else:
            text, cpu = c2.trace(tmp, symbols, False, prefix, 'cortex-a710', nvme=True)
        inputs = {'kernel': staged['sha256'], 'efi': staged['efi'], 'args': staged['args'], 'disk': before,
                  'bundle': hashlib.sha256(bundle).hexdigest(), 'trace': hashlib.sha256(cpu.encode()).hexdigest(),
                  'console': hashlib.sha256(text.encode()).hexdigest()}
        if replay:
            require(json.loads(artifact.read_text()) == inputs, 'saved block inputs or trace drift')
        require(before == sha(image), 'synthetic volume changed')
        observed = c2.verify(text, cpu, staged, symbols)
        anchor = bytes(map(int, (dest / 'TestAnchor.c').read_text().split('{')[1].split('}')[0].split(',')))
        result = verify_trace(cpu, observed, symbols, case, out / 'virt-root-fileset/kernel.macho', staged, anchor)
        if not replay:
            artifact.write_text(json.dumps(inputs, indent=2)+'\n')
        print(case, result['stop'], 'checks', result['block_checks'], 'completions', result['completed_requests'])
        return dict(result, mock_sha256_before_and_after=before, policy_sha256=inputs['bundle'],
                    kernel_sha256=inputs['kernel'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--case', choices=CASES)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--replay', action='store_true', help='audit previously captured traces, without running QEMU')
    args = parser.parse_args()
    require(not (args.replay and (args.build or args.record)) and not (args.record and args.case),
            'record requires fresh full run; replay is read-only')
    out = args.workspace.resolve(strict=True) / 'out'
    if args.build:
        nvme.build(out, root_objects)
    if args.case:
        exercise(out, args.case, args.replay)
    elif not args.build or args.record:
        cases = [exercise(out, case, args.replay) for case in CASES]
        data = {'cases': cases, 'reused_members': REUSED, 'profile': PROFILE, 'root_authenticated': False,
                'scope': 'TCG signed synthetic HFS+ only; no md0, userspace, physical controller or deployment',
                'sources': json.loads((out / PROFILE / 'verified.json').read_text())['probe_sources']}
        content = json.dumps(data, indent=2, sort_keys=True)+'\n'
        path = ROOT / 'evidence/block-tcg.json'
        if args.record:
            path.write_text(content)
        require(path.read_text() == content, 'block TCG evidence drift')
        print('PASS: read-only synthetic block mount, including expected root authentication refusal')
