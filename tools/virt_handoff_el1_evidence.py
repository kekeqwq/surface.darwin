"""Read and reconcile the independent diskless PCI/PSCI witnesses. Never run an archived command."""
import hashlib
import json
import os
import sys
from pathlib import Path

import virt_handoff_el1 as build
import virt_handoff_el1_io as io
from r0 import require, sha
from sources import ROOT
from virt_handoff_el1_trace import CLOSED, NEXT, OFF, OPEN, RESET, Audit, fingerprint

PILOT = ROOT/'build/handoff-el1-pilot-hi5vayek'
ARMS = ('payload_19', 'valid_stored', 'command_written', 'finish_returned', 'request_only', 'reset',
        'busy_tail', 'late_not_ready')
FILES = ('fixture.elf', 'run.json', 'cpu.zlib', 'uart.log', 'stderr.log')
PIN = 'b672ef03e08508669c549c68a16aa7e9394669eb1280a48f24d35baaea1af64c'
PILOT_PREFIX = '1ef217355e4cb4fd74634e60cf8e4cb6a807892334c545af1e741adbb51bed31'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def root_hash(cases):
    hashes = {name: record['files'] for name, record in cases.items()}
    return digest(json.dumps(hashes, sort_keys=True, separators=(',', ':')).encode())


def observe(d, case):
    io.private(d)
    require(d.name == case and {p.name for p in d.iterdir()} == set(FILES), 'unexpected guest files')
    raw = {name: io.file(d/name) for name in FILES}
    elf = io.layout(d/'fixture.elf', case)
    cpu = io.unpack(raw['cpu.zlib'])
    rec = json.loads(raw['run.json'])
    pid, parent = rec['qemu_pid'], rec['parent_pid']
    halted = io.index(case) != 32
    expect = {'argv': io.command(case), 'qemu_pid': pid, 'parent_pid': parent, 'exit': 0,
              'signal': 'SIGTERM' if halted else None, 'elf': elf, 'trace': digest(cpu)}
    require(type(pid) is type(parent) is int and min(pid, parent) > 0 and pid != parent and
            raw['run.json'] == json.dumps(expect, indent=2, sort_keys=True).encode(), 'different transport or trace')
    signal = f'qemu-system-aarch64: terminating on signal 15 from pid {parent} (<unknown process>)\n'.encode()
    require(raw['stderr.log'] == (signal if halted else b''), 'unexpected diagnostics or sender')
    result = Audit(cpu).inspect(case, raw['uart.log'])
    return result | {'pid': pid, 'parent': parent, 'signal': expect['signal'], 'cpu_sha256': digest(cpu),
                     'files': {k: digest(v) for k, v in raw.items()}}, cpu, raw['uart.log']


def normalized(raw, result):
    # Only after the full audit: match the exact duplicate offsets and retain all other bytes.
    parts = raw.split(b' PC=')
    kept, offsets = [], []
    for k, part in enumerate(parts):
        if k and part == parts[k-1]:
            require(part.startswith(f'{io.BASE+io.PC["loaded"]:016x} '.encode()) and part.count(b'\n') == 12,
                    'duplicate contains an event or is not a local copy')
            offsets.append(int(part.split(b'X08=')[1][:16], 16))
        else:
            kept.append(part)
    require(offsets == result['duplicate_copy_offsets'] and len(kept) == result['cpu_rows']+1,
            'copy projection discrepancy')
    return b' PC='.join(kept)


def compare(cases, pairs):
    req, reset = cases['request_only'], cases['reset']
    cpu, uart = pairs['request_only']
    longer, receiver = pairs['reset']
    require(io.command('request_only') == [*io.command('reset'), '-no-reboot'] and
            req['files']['fixture.elf'] == reset['files']['fixture.elf'] and req['psci'] == [RESET] and
            reset['psci'] == [RESET, OFF] and req['el1_entries'] == 1 and reset['el1_entries'] == 2 and
            not req['receiver_validated_page'] and reset['receiver_validated_page'] and
            len(cpu) < len(longer) and longer.startswith(cpu+b' PC=0000000040080000 ') and
            receiver.startswith(uart+b'B00000020') and receiver.endswith(b'O\n'), 'not a matched reset pair')
    require(len({c['parent'] for c in cases.values()}) == 1 and len({c['pid'] for c in cases.values()}) == len(cases),
            'not a single independent cohort')
    valid = []
    closed = []
    returned = []
    for name, c in cases.items():
        if name in ('request_only', 'reset'):
            continue
        require(c['signal'] == 'SIGTERM' and not c['psci'] and c['el1_entries'] == 1 and
                not c['receiver_validated_page'], 'not a stopped guest')
        if c['sender_valid_page_observed']:
            valid.append(name)
            require(c['sample_sha256'][1] == reset['sample_sha256'][1] == fingerprint(NEXT), 'different valid page')
            if c['sender_command'] == 0:
                closed.append(name)
            if c['finish_w0'] == 1:
                returned.append(name)
    return {'reset_cpu_prefix_sha256': digest(cpu), 'reset_uart_prefix_sha256': digest(uart),
            'identical_to_reset_through_psci_request_after_exact_copy_dedup': True,
            'valid_page_without_psci': valid, 'valid_sample_then_closed_without_psci': closed,
            'finish_success_without_psci': returned, 'sampled_page_bytes': 4096,
            'open_config_sha256': fingerprint(OPEN), 'closed_config_sha256': fingerprint(CLOSED)}


def cohort(root, names):
    cases, pairs = {}, {}
    for name in names:
        case, cpu, uart = observe(root/name, name)
        if io.index(name) == 32:
            pairs[name] = normalized(cpu, case), uart
        cases[name] = case
    return cases, compare(cases, pairs)


def scope():
    return {'scope': 'Diskless EL1 QEMU virt ELF. Synthetic FINISH inputs; real pci-testdev and PSCI, not XNU or UEFI.',
            'snapshot_timing': 'For cuts after 24 the page was sampled at 24 while MSE was on; not read after close.',
            'interrupt': 'Selected guest boundary parks in WFI; host SIGTERM of that child. Not power loss or a torn store.',
            'guest_executed': True, 'synthetic_predecessor': True, 'pcie_ram_bytes': 4096, 'qemu_sha256': io.QEMU_SHA,
            'elf_text_sha256': io.TEXT, 'elf_with_zero_selector_sha256': io.NEUTRAL,
            'host_reference_sha256': build.REF_SHA, 'next_elf_entry_after_reset': True,
            **dict.fromkeys(('next_uefi_boot', 'xnu_executed', 'nvme_attached', 'media_checked', 'write_fence_opened',
                             'media_takeover', 'writable_cold_resume', 'physical_power_loss', 'hardware_execution',
                             'usb_staged', 'install_ready', 'erase_authorized'), False)}


def evidence():
    build.private(PILOT)
    inputs, generated = build.fragments()
    folder = PILOT/'one'
    for k in (*build.FIXTURE, 'virt_ticket.h'):
        require(io.file(folder/k) == (build.PROBE/k).read_bytes(), 'pilot input changed')
        inputs['probe/'+k] = sha(folder/k)
    for name, text in generated.items():
        require(io.file(folder/name) == text.encode(), 'pilot generated code changed')
    power = {k: build.SOURCES['drivers/power/'+k] for k in build.POWER}
    require(all(digest(io.file(folder/k)) == h for k, h in power.items()), 'pilot SP11 source drift')
    cases, summary = cohort(PILOT, ARMS)
    require(root_hash(cases) == PIN and summary['reset_cpu_prefix_sha256'] == PILOT_PREFIX and
            summary['valid_page_without_psci'] == list(ARMS[1:4]) and
            summary['valid_sample_then_closed_without_psci'] == list(ARMS[2:4]) and
            summary['finish_success_without_psci'] == ['finish_returned'], 'wrong pilot or handoff distinction')
    observers = {p.name: sha(p) for p in (Path(m.__file__) for m in (build, io, sys.modules[Audit.__module__]))}
    observers[Path(__file__).name] = sha(Path(__file__))
    return scope() | {'pilot': True, 'complete_cut_matrix': False, 'cases': cases, 'summary': summary,
                      'guest_sources': inputs, 'power': power, 'observers': observers, 'file_set_sha256': PIN,
                      'observer_scope': 'Replay tools. Original eight diskless runs precede the full-matrix space guard.',
                      'verified_disk_qualification': False,
                      'generated': {k: digest(v.encode()) for k, v in generated.items()}}


if __name__ == '__main__':
    require(len(sys.argv) == 1 and os.geteuid() != 0, 'read-only fixed pilot, non-root')
    print(json.dumps(evidence(), sort_keys=True, indent=2))
