"""Compare two separately linked host receivers on three fixed publication reconstructions.

No QEMU launch, device paths, guest staging, saved commands or disk files. Only
compressed, pinned synthetic snapshots go to the mock, via stdin. Do not use
this host-only experiment to authorize a cold writer.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import virt_handoff_retained as inputs
from r0 import require, sha
from sources import ROOT
from virt_handoff_retained import CASES, PROBE, cold, ctrl, hash_bytes, host

REPORT = ROOT/'evidence/darwin-handoff-retained-host.json'
FLAGS = ['-UNDEBUG', '-Wall', '-Wextra', '-Werror']
LINK = ['-Wl,-dead_strip', '-lz']
ROLES = ('warm', 'reader')
FAULTS = ('Published', 'Empty', 'Busy', 'BusyMse', 'ValidMse', 'BadTail', 'Torn', 'PastLimit', 'Blank',
          'WrongLine', 'Seeded', 'OtherSlot', 'BadBackup', 'WindowTail', 'LastEio', 'BothSlots', 'LateTail', 'LateEio')
FIELDS = ('generation', 'efi', 'bar_reads', 'inspect', 'qualification_reads', 'submitted', 'reads', 'errors',
          'mode', 'consumed', 'fence_calls', 'allow_write', 'preloaded_pages', 'mode_before_exit_or_stop',
          'stopped', 'failed', 'writes', 'flushes')
CORE = {name: pin for name, pin in host.SOURCES.items() if 'power' not in name}
MUTATORS = {'_sp11_nvme_arm_write_fence', '_sp11_nvme_write', '_sp11_nvme_flush', '_denali_ticket_finish'}


def plan():
    for case in CASES:
        for fault in FAULTS:
            if fault != 'Published' and case != ('open' if fault in ('Busy', 'BusyMse') else 'cut'):
                continue
            for role in ROLES:
                if role == 'warm' and fault in ('BothSlots', 'LateTail', 'LateEio'):
                    continue
                yield case, fault, role


def header(rows):
    def matrix(name, values, width, kind='unsigned'):
        entries = ',\n'.join('{'+','.join(map(str, row))+'}' for row in values)
        return f'static const {kind} {name}[][{width}] = {{\n{entries}\n}};\n'

    text = 'enum Fault { '+', '.join(FAULTS)+', FaultCount };\n'
    for var, key in [('page', 'reconstructed_page_sha256'), ('packed', 'compressed_sha256'), ('medium', 'medium_sha256')]:
        text += matrix(var+'_hash', [bytes.fromhex(rows[c][key]) for c in CASES], 32, 'uint8_t')
    reference = inputs.references()['cases']
    for var, role in [('warm', 'refuse'), ('reader', 'reader')]:
        lines = set()
        for case in CASES:
            p = cold.location(case)/role/'run.json'
            raw = ctrl.pre.private_bytes(p)
            require(hash_bytes(raw) == reference[case][role]['logs']['run.json'], 'different boot line')
            lines.add(json.loads(raw)['inputs'][0]['args'])
        line, = lines
        text += f'static const char {var}_line[] = {json.dumps(line)};\n'
    prefix = [(lba, n) for op, lba, n in ctrl.commit.prefix_ops() if op == 2]
    ranges = cold.capture.mount.RANGES['clean']
    reads = [(ctrl.commit.FIRST+p*8, count*8) for p, count in ranges]
    require(len(prefix) == 292 and len(reads) == 8 and sum(n for p, n in ranges) == 33, 'unexpected read plan')
    text += matrix('requests', prefix+prefix[:2]+reads+prefix[:2], 2)
    return text+'#if RETAINED_READER\n'+matrix('ranges', ranges, 2)+'#endif\n'


def sources():
    prior = json.loads(inputs.HOST.read_bytes())
    require(prior['sp11_sources'] == host.SOURCES, 'not the pinned queue core')
    files = ('probe/test_handoff_retained.cpp', 'probe/virt_retained_efi.inc', 'probe/virt_retained_pages.inc',
             'tools/virt_handoff_retained.py', 'tools/virt_handoff_retained_host.py', 'tools/virt_recover.py',
             'tools/virt_handoff_cold_io.py', 'tools/virt_handoff_cold_evidence.py', 'tools/virt_handoff_chain_verify.py',
             'tools/virt_handoff_xnu_verify.py', 'tools/virt_detach_mount.py')
    return prior['sources'] | {p: sha(ROOT/p) for p in files}


def build(work, generated, pins, spec):
    cc, cxx, opts = spec
    for name, pin in CORE.items():
        data = (host.CORE/name).read_bytes()
        require(hash_bytes(data) == pin, 'different SP11 core')
        (work/Path(name).name).write_bytes(data)
    for name in ('test_handoff_retained.cpp', 'virt_retained_efi.inc', 'virt_retained_pages.inc',
                 'virt_ticket.h', 'virt_ticket_kernel.inc'):
        data = (PROBE/name).read_bytes()
        require(hash_bytes(data) == pins['probe/'+name], 'changed host probe')
        (work/name).write_bytes(data)
    for name, source in generated.items():
        (work/name).write_text(source)
    flags = [*opts, *FLAGS]
    prefix = ['xcrun'] if cc == 'clang' else []

    def run(*cmd):
        subprocess.run([*prefix, *cmd], cwd=work, check=True, timeout=45, stdin=subprocess.DEVNULL)

    run(cc, '-std=c11', *flags, '-c', 'sp11_nvme_core.c')
    # The reduced SDK in the Nix GCC wrapper omits zlib; use the local macOS SDK for it.
    sdk = subprocess.check_output(['xcrun', '--sdk', 'macosx', '--show-sdk-path'], text=True, timeout=15).strip()
    zlib = ['-idirafter', sdk+'/usr/include', '-L'+sdk+'/usr/lib'] if not prefix else []
    for role in ROLES:
        run(cxx, '-std=c++17', *flags, *zlib, '-DRETAINED_READER='+str(ROLES.index(role)), 'test_handoff_retained.cpp',
            'sp11_nvme_core.o', *LINK, '-o', role)
        symbols = subprocess.check_output(['xcrun', 'nm', '-j', work/role], timeout=15).decode().splitlines()
        require('_sp11_nvme_read' in symbols and '_sp11_nvme_parse_gpt' in symbols and
                '_sp11_nvme_probe_ecam' not in symbols, 'missing reader or physical discovery in mock')
        if role == 'reader':
            require(not MUTATORS.intersection(symbols), 'writer symbol linked into retained reader')
        else:
            require('_sp11_nvme_arm_write_fence' in symbols, 'warm control lost original fence')


def execute(work, samples):
    raw = bytearray()
    for case, fault, role in plan():
        payload = bytes((CASES.index(case), FAULTS.index(fault))) + b''.join(samples[case])
        line = subprocess.check_output([work/role], input=payload, cwd=work, timeout=20)
        require(line.count(b'\n') == 1 and line.endswith(b'\n'), 'missing host result')
        raw.extend(line)
    return bytes(raw)


def decode(raw):
    result = {case: {} for case in CASES}
    for line, (case, fault, role) in zip(raw.splitlines(keepends=True), plan(), strict=True):
        data = [int(v) for v in line.split()]
        require(data[:3] == [CASES.index(case), FAULTS.index(fault), ROLES.index(role)] and
                line == (' '.join(map(str, data))+'\n').encode(), 'altered or reordered host observation')
        result[case].setdefault(fault, {})[role] = dict(zip(FIELDS, data[3:], strict=True))
    return result


def validate(results):
    require(set(results) == set(CASES) and {(c, f, r) for c in results for f in results[c] for r in results[c][f]} ==
            set(plan()) and all(v for cases in results.values() for v in cases.values()), 'wrong retained matrix')
    for case, fault, role in plan():
        row = results[case][fault][role]
        require(set(row) == set(FIELDS) and all(type(v) is int for v in row.values()), 'wrong field types')
        reader = role == 'reader'
        invalid = fault in ('Busy', 'BusyMse', 'Torn', 'PastLimit', 'BadTail')
        generation = -1 if invalid else 0 if fault == 'Empty' else 1
        mse = fault in ('BusyMse', 'ValidMse')
        early = fault in ('WrongLine', 'Seeded')
        reject = invalid or early or fault == 'Blank' or (reader and fault == 'Empty')
        efi = 1 if mse else 3 if reject else 0
        rc = -1 if efi or fault in ('OtherSlot', 'BothSlots') else {
            'Empty': 15, 'BadBackup': 9, 'WindowTail': 15, 'LastEio': 11}.get(fault, 0)
        eligible = rc == 0
        warm_fence = int(not reader and eligible)
        late = fault in ('LateTail', 'LateEio')
        errors = int(fault in ('LastEio', 'LateEio'))
        initial = {-1: 0, 9: 2, 11: 291}.get(rc, 292)
        submissions = 302 if late else 304 if reader and eligible else initial + errors
        mode = (1 if reader else 2) if eligible else 0
        copied = 22 if late else 33 if reader and eligible else 0
        want = (generation, efi, int(not mse and not early), rc, initial, submissions, submissions-errors, errors,
                mode, warm_fence, warm_fence, warm_fence, copied, 0 if late else mode, int(reader and rc >= 0),
                int(late), 0, 0)
        require(tuple(row[k] for k in FIELDS) == want, f'unexpected result: {case}/{fault}/{role}')
    return {'observations_per_build': len(list(plan())),
            'warm_mock_fences': sum(r['fence_calls'] for c in results.values() for f in c.values()
                                    for name, r in f.items() if name == 'warm'),
            'reader_mock_fences': sum(f['reader']['fence_calls'] for c in results.values() for f in c.values()),
            'read_only_preloads_completed': sum(f['reader']['preloaded_pages'] == 33 for c in results.values()
                                               for f in c.values())}


def evidence():
    require(sys.platform == 'darwin' and os.geteuid() != 0, 'non-root macOS host mock only')
    rows, samples = inputs.archives()
    pins = sources()
    fragments, cold_hash = inputs.fragments()
    generated = fragments | {'archive.h': header(rows)}
    outputs = []
    for spec in host.BUILDS:
        with tempfile.TemporaryDirectory() as name:
            work = Path(name)
            build(work, generated, pins, spec)
            raw = execute(work, samples)
            validate(decode(raw))
            outputs.append(raw)
    require(len(outputs) == 3 and len(set(outputs)) == 1 and sources() == pins and
            inputs.fragments() == (fragments, cold_hash) and header(rows) == generated['archive.h'],
            'unstable inputs or divergent host replay')
    observations = decode(outputs[0])
    document = {
        'scope': 'Offline C/C++ receiver comparison on synthetic media; each row a separate host process.',
        'publication': 'Reconstructed generation 1 page from original ticket_out registers, not a captured RAM page.',
        'open': 'Published replays the consumed page; BusyMse and Busy model BUSY with Command 2 and 0 respectively.',
        'warm': 'Original warm control only. Observe mode and fence in memory, exit before open. Not a cold policy.',
        'reader': 'Separately linked read-only mock. No writer property, consumption, fence, write or Flush.',
        'reader_slot': inputs.SLOT, 'writer_slot': inputs.STORE,
        'preload_ranges': cold.capture.mount.RANGES['clean'],
        'qualification': 'Both profiles compare the GPT copies and 8194-page window; no new APFS or file lookup.',
        'io': 'Mock DMA and CQEs starting at CID 5. Original SP11 queue and GPT code. Damage only in returned bytes.',
        'late': 'Last preload request: 11 pages withheld on changed final byte or CQE error; retry also refused.',
        'references': {'xnu': ctrl.PIN, 'chain': cold.capture.PAIR_PIN, 'cold': inputs.COLD_PIN, 'host': inputs.HOST_PIN},
        'inputs': rows, 'sources': pins, 'sp11_sources': CORE, 'builds': [list(spec) for spec in host.BUILDS],
        'flags': FLAGS, 'link': LINK,
        'generated': {k: hash_bytes(v.encode()) for k, v in generated.items()},
        'retained_controller_sha256': cold_hash, 'reader_excluded_symbols': sorted(MUTATORS),
        'stdout_sha256': hash_bytes(outputs[0]), 'efi_status': host.RESULTS, 'inspect_not_called': -1,
        'modes': ['unavailable', 'read-only', 'writable mock control'], 'cases': observations,
        'summary': validate(observations), 'guest_executed': False, 'apfs_mounted': False,
        'captured_ticket_ram': False, 'real_reset_observed_in_mock': False, 'physical_power_loss': False,
        'retained_page_guest_boot': False, 'test_ram_persistence_proven': False,
        'rollback_protection': False, 'firmware_variable_persistence': False, 'writable_cold_resume': False,
        'hardware_execution': False, 'usb_staged': False, 'install_ready': False, 'erase_authorized': False,
    }
    require(not any(word in cold.encoded(document) for word in (b'/Users/', b'/nix/', b'build/', b'ledger-',
                b'put ', b'serial_tx', b'boot.id', b'random-seed')), 'private material in report')
    return document


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed archives only; no options')
    os.umask(0o077)
    sys.stdout.buffer.write(cold.encoded(evidence()))
