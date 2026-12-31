"""Rebuild or read the two EL1 builds and replay all 36 fixed guest logs. Does not launch QEMU."""
import argparse
import json
import os
from collections import Counter
from pathlib import Path

import virt_handoff_el1_matrix as matrix
from r0 import require, sha
from sources import ROOT
from virt_handoff_el1_matrix import build, io, pilot
from virt_handoff_el1_trace import OFF, RESET

LEDGER = ROOT/'build/handoff-el1-1h6blsb9'
VERIFIED = '30f397863ed42bbdb9abc8db5637a8a093e7777d3ebaae89ac6fb54be21f4e2d'
SET = '3090ea5732bc6be21df5e0efdf3cf839d46c91bd405439e09e136579797c4b52'
BUILD = '8b956ccb63367707861fac1262259b2ee7f25d9d4bea62de0fb92f66b7aff813'
RECEIPT = '4e7451f9cc60c3ed05382f493b43da59e01e4984a03af39527a02c2ed541148e'


def inputs(archive):
    build.private(LEDGER)
    require({p.name for p in LEDGER.iterdir()} == {*io.CASES, 'a', 'b', 'build.json', 'verified.json'}, 'wrong ledger')
    raw = io.file(LEDGER/'build.json')
    require(pilot.digest(raw) == BUILD and raw+b'\n' == io.file(pilot.PILOT/'build-2.json'), 'build receipt drift')
    record = json.loads(raw)
    matrix.validate(record)
    require(record['builder'] == sha(Path(matrix.__file__)), 'different matrix builder')
    for sub in ('a', 'b'):
        folder = LEDGER/sub
        for k, h in (record['objects'] | record['generated'] | record['power']).items():
            require(pilot.digest(io.file(folder/k)) == h, 'different build member: '+k)
        for k in (*build.FIXTURE, 'virt_ticket.h'):
            require(pilot.digest(io.file(folder/k)) == record['sources']['probe/'+k], 'different build source')
        for k, h in record['elfs'].items():
            elf = folder/f'arm-{io.index(k):02}.elf'
            require(io.layout(elf, k) == h and elf.read_bytes() == io.file(LEDGER/k/'fixture.elf'), 'wrong staged ELF')
    if not archive:
        io.reserve()
        require(matrix.build_only() == record, 'different independent rebuild')
    return record


def receipts(cases):
    raw = io.file(pilot.PILOT/'attempt-matrix.jsonl')
    require(pilot.digest(raw) == RECEIPT, 'different driver receipt')
    a, b, c, d = map(json.loads, raw.splitlines())
    require(a['phase'] == 'build-2' and c['phase'] == 'capture-1' and a['driver_pid'] == c['driver_pid'] and
            a['time'] < c['time'] and min(a['free'], c['free']) > (12 << 30)+(400 << 20), 'wrong rehearsal order')
    for start, end, path in ((a, b, 'build-2.json'), (c, d, 'capture-1.log')):
        require(start.items() <= end.items() and end['exit'] == 0 and end['seconds'] > 0 and
                end['output_sha256'] == pilot.digest(io.file(pilot.PILOT/path)) and
                not io.file(pilot.PILOT/(start['phase']+'.err')), 'incomplete matrix driver')
    lines = ['ledger: '+str(LEDGER)]
    for name in io.CASES:
        r = cases[name]
        lines.append(f"{name} {r['pid']} {r['cpu_rows']} {r['finish_w0']} {r['psci']}")
    lines.append('verified: '+VERIFIED)
    require(('\n'.join(lines)+'\n').encode() == io.file(pilot.PILOT/'capture-1.log'), 'wrong capture log')


def reconciliation(cases):
    req, reset = (io.unpack(io.file(LEDGER/name/'cpu.zlib')) for name in ('request_only', 'reset'))
    require(not any(r['duplicate_copy_offsets'] for r in cases.values()) and
            reset.startswith(req+b' PC=0000000040080000 ') and pilot.digest(req) == pilot.PILOT_PREFIX,
            'the full-matrix request trace is not a raw prefix')
    observations = Counter()
    for name, r in cases.items():
        actions = [RESET, OFF] if name == 'reset' else [RESET] if name == 'request_only' else []
        require(r['psci'] == actions and r['el1_entries'] == 1+(name == 'reset') and
                (r['signal'] is None) == bool(actions) and len(r['sample_sha256']) == 1+r['el1_entries'],
                'wrong stop or receiver')
        observations.update({'cpu_rows': r['cpu_rows'], 'config_reads': r['reads_config'],
                             'config_writes': len(r['writes_config']), 'payload_stores': r['payload_stores'],
                             'el1_entries': r['el1_entries'], 'sampled_dwords': 1024*len(r['sample_sha256'])})
    require(observations == {'cpu_rows': 76722, 'config_reads': 1693, 'config_writes': 158,
                             'payload_stores': 437, 'el1_entries': 37, 'sampled_dwords': 74752}, 'wrong matrix totals')
    return {'raw_request_is_reset_prefix': True, 'raw_request_bytes': len(req), 'raw_reset_bytes': len(reset),
            'exact_copy_duplicates': 0, 'observation_totals': dict(observations)}


def evidence(*, archive=False):
    built = inputs(archive)
    cases, summary = pilot.cohort(LEDGER, io.CASES)
    matrix.check_matrix(cases, summary)
    receipts(cases)
    report = pilot.scope() | {'pilot': False, 'complete_cut_matrix': True, 'guest_build': built,
                              'cases': cases, 'summary': summary, 'file_set_sha256': pilot.root_hash(cases)}
    raw = io.file(LEDGER/'verified.json')
    require(report['file_set_sha256'] == SET and pilot.digest(raw) == VERIFIED and
            raw == (json.dumps(report, sort_keys=True, indent=2)+'\n').encode(), 'not the recorded observations')
    fields = ('pid', 'last_edge', 'payload_stores', 'last_sender_sample_at_edge', 'sender_valid_page_observed',
              'sender_command', 'publication_event', 'finish_called', 'finish_w0', 'psci', 'el1_entries',
              'receiver_validated_page', 'signal')
    return pilot.scope() | reconciliation(cases) | {
        'pilot': False, 'complete_cut_matrix': True, 'cut_count': 32, 'control_count': 4, 'qemu_processes': 36,
        'pilot_reference_sha256': matrix.PIN, 'verified_sha256': VERIFIED, 'file_set_sha256': SET,
        'build_sha256': BUILD, 'driver_receipt_sha256': RECEIPT, 'summary': summary,
        'columns': list(fields), 'cases': {k: [c[f] for f in fields] for k, c in cases.items()},
        'sources': built['sources'] | {'tools/'+k: v for k, v in matrix.reference()['observers'].items()} |
                   {'tools/virt_handoff_el1_matrix.py': built['builder'], 'tools/'+Path(__file__).name: sha(Path(__file__))},
        'power_sources': built['power'], 'independent_builds_per_rehearsal': 2, 'distinct_elf_selectors': 35,
        'finish_w0_meaning': 'At the immediate caller continuation: null = not observed, 0 = failure, 1 = success.',
        'psci_ids': {'reset': RESET, 'off': OFF}, 'verified_disk_qualification': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', action='store_true', help='check original two builds without recompiling')
    args = parser.parse_args()
    os.umask(0o077)
    print(json.dumps(evidence(archive=args.archive), indent=2, sort_keys=True))
