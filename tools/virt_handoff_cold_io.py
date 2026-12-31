"""Fresh QEMU processes on read-only clones of three fixed synthetic handoff snapshots.

No device, image, credential, command, or ledger argument. A rehearsal never launches QEMU.
The original preflight EFI gets only its initial blank claim. A separate, read-only
reader gets the exact snapshot claim and cannot issue a write ticket.
"""
import argparse
import contextlib
import io
import json
import os
import shutil
import tempfile
from pathlib import Path

import apfs
import virt_detach_mount as mount
import virt_detach_ro as ro
import virt_handoff_chain_get_evidence as paired
import virt_handoff_chain_verify as chain
import virt_handoff_xnu_evidence as cut
from r0 import require, sha
from sources import ROOT
from virt_handoff_chain_verify import ctrl, encoded
from virt_preflight_io import digest
from virt_ticket_catalog import current, view

CASES = ('cut', 'request', 'open')
ROLES = ('refuse', 'reader')
TX = {'refuse': ['df', 'restart', 'df', 'job'], 'reader': ['df', 'get', 'df', 'job', 'ticks']}
PAIR_PIN = '366a13b5ae3b39165e4eca346a1dd0269bd90705a357c94a4432da1ca4a079bc'
VARS = 'b3b855c5a80310168051164986855692d1bdb06e67619856177965cd87c6774f'
COMMAND = {'refuse': '0931f1f964e88a273fdb5b67ca41cac92ea0d645e2a216c1df2485539579413d',
           'reader': 'd17d2c62f63bbb26aff4307a6e63cfbe4003dfd4b98cce05ac5d55169b2b25da'}
READER_SITES = '21b8231bb86e77cdcc1b648901d32abad6ab518fbc1e71771664e47897f0d2c1'
ADT = 'EFI/UniXNU/Payloads/kernel.macho.adt'
WORK = ctrl.WORK
PREFIX = 'ledger-cold-handoff-'


def source(case):
    require(case in CASES and sha(paired.REPORT) == PAIR_PIN and sha(ctrl.REFERENCE) == ctrl.PIN and
            sha(ro.reader.READER_REF) == ro.reader.READER_PIN, 'different handoff or reader reference')
    if case == 'open':
        prior = json.loads(paired.REPORT.read_bytes())['control']
        last = prior['receiver']
        require(prior['second_firmware_boot'] and last['fence_w0'] == 0 and last['first_write'] is None and
                not last['normal_unmount'] and not last['controller_stopped'] and not last['successor_published'] and
                prior['medium_sha256'][0] == prior['medium_sha256'][1], 'not the live, zero-write receiver')
        d, files, output = chain.CONTROL, ctrl.FILES, prior['medium_sha256'][1]
        graph = prior['graphs']['receiver']
        efi = prior['efi']
    else:
        pair = json.loads(ctrl.REFERENCE.read_bytes())['results']
        cut.verify.compare(pair['boots'])
        prior = pair['boots'][case]
        require(prior['finish_return_w0'] == 1 and prior['successor_published'] and prior['controller_stopped'] and
                prior['psci_reset_requested'] is (case == 'request'), 'unexpected sender dispatch')
        d, files, output = cut.LEDGER/case, ctrl.prior.FILES, prior['output']
        graph, efi = prior['block0'], pair['guest_efi']
    require(ro.writer.files(d, files) == prior['logs'] and efi == ctrl.prior.expected_efi(), 'wrong source files or EFI')
    snap = ro.store.read_snapshot(d/'snapshot.zlib')
    token = json.loads((d/'run.json').read_bytes())['serial_tx'][1].removeprefix('put ')
    seed = ctrl.commit.inputs(WORK)
    image, bits = view(seed, snap)
    require(apfs.hash_bytes(snap) == output and seed == ctrl.commit.inputs(ro.ROOT) and current(image) == graph and
            graph['xid'] == 6 and graph['saved'] and not graph['temporary'] and bits.bit_count() == 31 and
            mount.preload('clean', bits) == mount.RANGES['clean'] and ro.store.file_page(token, snap) == 176 and
            ctrl.ticket.window(snap) != ctrl.ticket.window(ctrl.commit.fresh()) and ro.writer.files(d, files) == prior['logs'],
            'unrecognized synthetic snapshot, graph or challenge')
    info = {'case': case, 'source_pid': prior['qemu_pid'], 'source_cpu': prior['logs']['cpu.log'],
            'compressed_sha256': prior['logs']['snapshot.zlib'], 'medium_sha256': output,
            'window_sha256': ctrl.ticket.window(snap).hex(), 'graph': graph}
    return info, snap, token


def inputs(case):
    ctrl.old.reserve()
    ctrl.prior.trial.private(WORK)
    ctrl.xnu.span.lease.private(ro.ROOT)
    sources = ctrl.inputs()
    for module in (ro, ro.reader, ro.writer, mount, chain, paired, ctrl.guest, ctrl.c2):
        path = Path(module.__file__)
        sources['tools/'+path.name] = sha(path)
    sources['tools/'+Path(__file__).name] = sha(Path(__file__))
    for name, pin in ro.reader.PINS.items():
        p = ro.ROOT/'virt-commit'/name
        require(p.resolve() == p and sha(p) == pin, 'reader code drift')
    info, _, _ = source(case)
    return {'source': info, 'references': [ctrl.PIN, PAIR_PIN, ro.reader.READER_PIN], 'sources': sources,
            'qemu_sha256': ctrl.xnu.span.QEMU, 'initial_vars_sha256': VARS, 'commands': COMMAND}


def hashes(tmp, role):
    return ctrl.rng.hashes(tmp, ticket=True) if role == 'refuse' else ro.guest.hashes(tmp)


def validate(rec, role, info):
    require(role in ROLES and rec['role'] == role and rec['source'] == info and rec['serial_tx'] == TX[role] and
            info['case'] in CASES and rec['input'] == info['medium_sha256'], 'wrong role or source')
    report, s, pcs = rec['inputs']
    cmd, efi = rec['argv'], rec['efi']
    require(digest(cmd) == COMMAND[role] and cmd.count('-drive') == 4 and cmd.count(ro.SLOT) == 1 and
            cmd[cmd.index(ro.SLOT)-1] == '-drive' and cmd.count('-no-reboot') == 1 and '-plugin' not in cmd and
            not any('blkdebug' in item for item in cmd) and sha(Path(cmd[0])) == ctrl.xnu.span.QEMU,
            'not the fixed isolated read-only transport')
    if role == 'refuse':
        require(digest([s, pcs, rec['fields']]) == ctrl.prior.SITES and efi == ctrl.prior.expected_efi() and
                report['store_claim'] == ctrl.ticket.window(ctrl.commit.fresh()).hex() != info['window_sha256'] and
                ctrl.ticket.CREATE in report['args'] and cmd.count(ctrl.ticket.DEVICE) == 1,
                'cold process received a replacement claim or different preflight inputs')
    else:
        expected = json.loads(ro.reader.READER_REF.read_bytes())['results']['boots']['full']['efi']
        require(digest([s, pcs]) == READER_SITES and ADT in efi and efi | {ADT: expected[ADT]} == expected and
                report['store_claim'] == info['window_sha256'] and 'tcgcommit=2' in report['args'] and
                'data-reset' not in report['args'] and not any('pci-testdev' in arg for arg in cmd),
                'not the fixed read-only recovery image or claim')
    require(report['sha256'] == efi['EFI/UniXNU/Payloads/kernel.macho'], 'different kernel')


def recipe(tmp, role, info, snap, token):
    require(role in ROLES and tmp.parent.is_relative_to(WORK) and not list(tmp.iterdir()) and
            tmp.resolve() == tmp and tmp.stat().st_mode & 0o777 == 0o700, 'not a fresh private stage')
    rec = {'role': role, 'source': info, 'input': info['medium_sha256'], 'serial_tx': TX[role].copy()}
    if role == 'refuse':
        # Retain the original EFI bytes, but neither the writer's transport nor its put command.
        stage = ctrl.stage(tmp, token)
        cmd = stage['argv'].copy()
        cmd[cmd.index(ctrl.fault.DRIVE)] = ro.SLOT
        rec.update(inputs=stage['inputs'], fields=stage['fields'])
    else:
        with contextlib.redirect_stdout(io.StringIO()):
            args = ro.store.stage(tmp, ro.ROOT, 'reopen', snap, recover=True)
        cmd = ro.store.command_template(tmp, args)
        cmd[cmd.index(ro.store.DRIVE)] = ro.SLOT
        cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
        rec['inputs'] = list(args)
    rec.update(efi=hashes(tmp, role), argv=cmd)
    validate(rec, role, info)
    require(sha(tmp/'vars.fd') == VARS and token not in str(rec) and token.encode() not in ctrl.commit.inputs(ro.ROOT)
            and all(token.encode() not in (tmp/'synthetic'/k).read_bytes() for k in rec['efi']),
            'not fresh firmware variables or challenge supplied outside the disk')
    return rec


def bind(tmp, rec, medium, role, info):
    validate(rec, role, info)
    require(type(medium) is ctrl.c2.DataMedium and apfs.hash_bytes(medium.snapshot()) == info['medium_sha256'] and
            hashes(tmp, role) == rec['efi'] and sha(tmp/'vars.fd') == VARS, 'incorrect backing object or EFI')
    cmd = rec['argv'].copy()
    cmd[cmd.index(ro.SLOT)] = ro.SLOT.format(private=medium.checked_path())
    return cmd


def stage(case, role, directory=None):
    ctrl.old.reserve()
    info, snap, token = source(case)
    with tempfile.TemporaryDirectory(dir=WORK) as name, ctrl.c2.DataMedium(snap) as medium:
        tmp = Path(name)
        rec = recipe(tmp, role, info, snap, token)
        cmd = bind(tmp, rec, medium, role, info)
        if directory is None:
            return digest(rec)
        directory.mkdir(mode=0o700)
        try:
            if role == 'refuse':
                execution = ctrl.old.exchange(tmp, directory, cmd, rec)
                require(execution['sent'] == len(TX[role]), 'incomplete refusal dialogue')
            else:
                def requests():
                    for request in TX[role]:
                        require(shutil.disk_usage(ROOT).free > 12 << 30 and
                                (tmp/'cpu.log').stat().st_size < ctrl.old.LIMIT, 'reader trace or disk budget')
                        yield request
                pid = ro.guest.exchange(tmp, cmd, requests(), readback=True)
                execution = {'qemu_pid': pid, 'sent': len(TX[role]), 'host_stopped': True}
        finally:
            for key in ('cpu.log', 'serial.log'):
                if (tmp/key).exists():
                    require(not (directory/key).exists(), 'duplicate log')
                    (tmp/key).rename(directory/key)
        require(medium.snapshot() == snap and hashes(tmp, role) == rec['efi'], 'changed clone or boot files')
        run = rec | {'execution': execution, 'parent_pid': os.getpid(), 'output': apfs.hash_bytes(medium.snapshot())}
        with (directory/'run.json').open('xb') as f:
            f.write(encoded(run))
        logs = ro.writer.files(directory, ro.FILES)
        return {'recipe': digest(rec), 'logs': logs, 'pid': execution['qemu_pid']}


def run(case, *, collect=False):
    os.umask(0o077)
    baseline = inputs(case)
    dry = {role: stage(case, role) for role in ROLES}
    require(inputs(case) == baseline, 'changed rehearsal inputs')
    if not collect:
        return {'case': case, 'rehearsal': dry, 'guest_executed': False}
    d = Path(tempfile.mkdtemp(prefix=PREFIX+case+'-', dir=WORK))
    print('ledger:', d.name, flush=True)
    with (d/'rehearsal.json').open('xb') as f:
        f.write(encoded(baseline | {'rehearsal': dry}))
    captures = {}
    for role in ROLES:
        require(baseline == inputs(case), 'capture source drift')
        captures[role] = stage(case, role, d/role)
        require(captures[role]['recipe'] == dry[role], 'staged capture differs from rehearsal')
        print(case, role, 'captured:', captures[role]['pid'], flush=True)
    require(baseline == inputs(case), 'source changed during collection')
    record = {'rehearsal': sha(d/'rehearsal.json'), 'captures': captures, 'qualified': False}
    with (d/'capture.json').open('xb') as f:
        f.write(encoded(record))
    return {'ledger': d.name, 'capture_sha256': sha(d/'capture.json'), 'qualified': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('case', choices=CASES)
    parser.add_argument('--collect', action='store_true', help='run two new guests on independent read-only clones')
    options = parser.parse_args()
    print(json.dumps(run(options.case, collect=options.collect), indent=2))
