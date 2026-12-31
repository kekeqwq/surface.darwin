"""Qualify the six pinned cold guests without running QEMU. Default: read-only archive replay."""
import argparse
import json
import os
import sys
from pathlib import Path

import virt_handoff_cold_io as capture
import virt_handoff_cold_trace as trace
from r0 import require, sha
from sources import ROOT
from virt_handoff_cold_io import CASES, PREFIX, ROLES, WORK, ctrl, digest, encoded, ro

REPORT = ROOT/'evidence/darwin-handoff-cold-tcg.json'
CAPTURES = {
    'cut': ('nzy06qih', 'ca91162c951ec75245598baa854c153cfd095e001c7332d2655eddef2eae2265'),
    'request': ('9go3sv_r', '21b57fae42e8417448337d4cfa0069d315fe10e817801c3a479dc834fb1cf699'),
    'open': ('n7mnjugi', '45ff5780171da979e4cd522e96a8f0adb82a6017b5917700de79669c03227b7b'),
}


def location(case):
    require(case in CASES, 'unknown capture')
    return WORK/(PREFIX+case+'-'+CAPTURES[case][0])


def records(case):
    d = location(case)
    ctrl.xnu.span.lease.private(d)
    require({p.name for p in d.iterdir()} == {'capture.json', 'rehearsal.json', *ROLES}, 'unexpected ledger contents')
    raw = ctrl.pre.private_bytes(d/'capture.json')
    rehearsal = ctrl.pre.private_bytes(d/'rehearsal.json')
    rec, dry = json.loads(raw), json.loads(rehearsal)
    require(sha(d/'capture.json') == CAPTURES[case][1] and raw == encoded(rec) and rehearsal == encoded(dry) and
            rec == {'rehearsal': sha(d/'rehearsal.json'), 'captures': rec['captures'], 'qualified': False} and
            set(rec['captures']) == set(dry['rehearsal']) == set(ROLES) and
            dry == capture.inputs(case) | {'rehearsal': dry['rehearsal']}, 'different capture or rehearsal')
    for role in ROLES:
        entry = rec['captures'][role]
        require(entry['recipe'] == dry['rehearsal'][role] and ro.writer.files(d/role, ro.FILES) == entry['logs'],
                'changed raw logs or staged input')
    return dry, rec['captures']


def inspect(case, role, receipt, info, snap, token, rebuild):
    d = location(case)/role
    raw = (d/'run.json').read_bytes()
    run = json.loads(raw)
    pid, parent = receipt['pid'], run['parent_pid']
    expected = {'qemu_pid': pid, 'sent': len(capture.TX[role])}
    expected.update({'host_signal': 'SIGTERM', 'qemu_exit': 0} if role == 'refuse' else {'host_stopped': True})
    rec = {k: v for k, v in run.items() if k not in ('execution', 'parent_pid', 'output')}
    require(raw == encoded(run) and digest(rec) == receipt['recipe'] and run['execution'] == expected and
            type(pid) is int and type(parent) is int and pid > 0 and parent > 0 and pid != parent and
            run['output'] == rec['input'] == info['medium_sha256'] and token.encode() not in raw,
            'different guest, recipe, challenge source or output disk')
    capture.validate(rec, role, info)
    if rebuild:
        require(capture.stage(case, role) == receipt['recipe'], 'independent EFI reconstruction differs')
    report, s, _pcs = rec['inputs']
    cpu, duplicates = trace.stream((d/'cpu.log').read_bytes().decode('ascii'), s, case, role)
    log = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    require(token not in log and report['adt_normalized_sha256'] == rec['efi'][capture.ADT],
            'unexpected challenge echo or ADT')
    result = trace.refuse(log, cpu, run) if role == 'refuse' else trace.reader(d, rec, snap, token)
    require(receipt['logs'] == ro.writer.files(d, ro.FILES), 'unstable capture')
    return result | {'logs': receipt['logs'], 'recipe_sha256': receipt['recipe'], 'qemu_pid': pid,
                     'efi': rec['efi'], 'claim_sha256': report['store_claim'], 'input': rec['input'],
                     'output': run['output'], 'host_stopped': True, 'raw_duplicate_dispatches': duplicates,
                     'firmware_psci_calls': 2, 'reset_requested': False}


def compare(cases):
    require(set(cases) == set(CASES), 'incomplete cold matrix')
    pids, cpus, media = set(), set(), set()
    blank = ctrl.ticket.window(ctrl.commit.fresh()).hex()
    original = ctrl.prior.expected_efi()
    reader = json.loads(ro.reader.READER_REF.read_bytes())['results']['boots']['full']['efi']
    for case in CASES:
        entry = cases[case]
        info, refused, recovered = entry['source'], entry['refuse'], entry['reader']
        require(info['case'] == case and entry['capture_sha256'] == CAPTURES[case][1] and
                info['graph']['xid'] == 6 and info['graph']['saved'] and not info['graph']['temporary'],
                'wrong source or case')
        pids.add(info['source_pid'])
        cpus.add(info['source_cpu'])
        media.add(info['medium_sha256'])
        for role in ROLES:
            guest = entry[role]
            pids.add(guest['qemu_pid'])
            cpus.add(guest['logs']['cpu.log'])
            require(guest['input'] == guest['output'] == info['medium_sha256'] and
                    guest['writes'] == guest['flushes'] == 0 and guest['host_stopped'] is True and
                    guest['fence_called'] is guest['ticket_published'] is guest['reset_requested'] is False and
                    guest['raw_duplicate_dispatches'] == int(case == 'request' and role == 'refuse'),
                    'different disk, write authority, reset or raw capture')
        require(refused['efi'] == original and refused['claim_sha256'] == blank != info['window_sha256'] and
                refused['status'] == 15 and refused['reads'] == 292 and refused['public_status'] == 0 and
                refused['controller_stopped'] and refused['bus_master_disabled'] and refused['df_after_refusal'] and
                refused['job_exit_after_refusal'] == 23 and not refused['ticket_consumed'] and not refused['mounted'] and
                not refused['restart_allowed'] and not refused['reboot_calls'], 'wrong cold refusal')
        require(recovered['efi'] | {capture.ADT: reader[capture.ADT]} == reader and
                recovered['claim_sha256'] == info['window_sha256'] and recovered['read_only'] is True and
                recovered['reads'] == 304 and recovered['selected_xid'] == 6 and recovered['saved'] and
                recovered['bytes_verified'] == 4096 and recovered['eof'] and recovered['ram_read'] == [[1408, 8]] and
                recovered['unmount_flags'] == 0, 'wrong read-only recovery')
    require(len(pids) == len(cpus) == 9 and len(media) == 3 and
            len({entry['reader']['efi'][capture.ADT] for entry in cases.values()}) == 3,
            'reused process, trace, disk or reader claim')


def evidence(*, rebuild=False):
    require(os.geteuid() and type(rebuild) is bool, 'non-root archive replay only')
    if rebuild:
        os.umask(0o077)
    cases, sources = {}, None
    for case in CASES:
        dry, receipts = records(case)
        info, snap, token = capture.source(case)
        require(dry['source'] == info and (sources is None or sources == dry['sources']), 'changed source inputs')
        sources = dry['sources']
        entry = {'source': info, 'capture_sha256': CAPTURES[case][1]}
        for role in ROLES:
            entry[role] = inspect(case, role, receipts[role], info, snap, token, rebuild)
        require(token.encode() not in encoded(entry) and records(case) == (dry, receipts), 'sensitive or changed record')
        cases[case] = entry
    compare(cases)
    modules = (Path(__file__), Path(trace.__file__), Path(trace.bus.__file__), Path(trace.block.__file__))
    doc = {
        'scope': 'Six fresh single-core QEMU virt TCG processes, two read-only 64 MiB clones per archived source.',
        'prior_boot': {'cut': 'FINISH returned 1; stopped before HVC. No RESET.',
                       'request': 'PSCI RESET requested. No second firmware boot.',
                       'open': 'Second boot mounted rw; host stopped before unmount or STOP. Zero receiver writes.'},
        'source_references': dry['references'], 'sources': sources | {'tools/'+p.name: sha(p) for p in modules},
        'qemu_sha256': dry['qemu_sha256'], 'initial_vars_sha256': dry['initial_vars_sha256'],
        'argv_sha256': capture.COMMAND, 'serial_commands': capture.TX, 'cases': cases,
        'reader_claim': 'Host supplied a matching claim only to the separate read-only reader. EFI ADT hashes normalized.',
        'qualification': 'The preflight guest refused before ticket consumption and fence, not after a failed write.',
        'fresh_volatile_ticket_device_on_refusal': True, 'retained_ticket_tested': False,
        'readonly_backing': True, 'cold_mount_tested': True, 'writable_cold_resume': False,
        'rollback_protection_tested': False, 'firmware_variable_persistence_tested': False,
        'physical_power_loss': False, 'hardware_execution': False, 'usb_staged': False,
        'install_ready': False, 'erase_authorized': False,
    }
    raw = encoded(doc)
    require(not any(v in raw for v in (b'put ', b'serial_tx', b'random-seed', b'/Users/', b'/nix/', b'/Volumes/',
                                      b'ledger-', b'build/', b'boot.id')), 'private material in evidence')
    return doc


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--rebuild-inputs', action='store_true', help='also re-stage all six EFI recipes, never execute them')
    sys.stdout.buffer.write(encoded(evidence(rebuild=parser.parse_args().rebuild_inputs)))
