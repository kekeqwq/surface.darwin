"""Replay four local C2 captures. Never open hardware or modify the kernel, guest or USB."""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

import denali_armcpu_gic_layout as layout
import denali_armcpu_gic_tcg as run
from denali_armcpu_gic_tcg import (
    CASES,
    DIST,
    EXTRA,
    IO_DESC,
    MAP_GIC,
    WORK,
    base,
    cal,
    method,
    trace,
)
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

IO = WORK/'ledger-armcpu-io-ebfeotgp'
MAP = WORK/'ledger-armcpu-map-latjnw6p'
PINS = {
    IO: ('6b4808322ceb5f54a8b688a6c739c6bda7b6744390becbc4e7f83cf34c07bfa3',
         '202748c5f04b3836d3609b5ee8a4a3d9e45d38d09e2c104720268798c0c76cd8'),
    MAP: ('5d277d8248391b16c945ed8e27c5c7817ff787f4b1cef59c79115e680bdbccca',
          'f5f69fa273dcee6ab0d1c89e951d1a6531ef307da5ab443e6f1f339370d35247')}
EVIDENCE = ROOT/'evidence/denali-armcpu-gic-tcg.json'
DEVICE_PIN = 'fa16df4a739df71fed6e80e91b4c53f7ab23938f9bca5ef71fa0034d4e13e421'
VIRTUAL = (0x8000000, 0x10000, 0x80a0000, 0xf60000, 0x20000)
TYPER = 0x037a0008
NEXT = ['version.load', 'version.value', 'version.v3', 'map.return', DIST, 'ctl.load', 'ctl.value',
        'ctl.first', 'ctl.after_first', 'ctl.second', 'ctl.after_second', 'typer.load', 'typer.value',
        *(['spi.write']*8), 'dist.return', base.WAKE, 'wake.return', base.CPU, base.BSD]


def split_log(raw, symbols):
    """Associate every event after the physical entry with the preceding sampled PC."""
    prefix, *blocks = raw.split(' PC=')
    firmware = Counter(line.partition(' ')[0] for line in prefix.splitlines())
    pairs = firmware['gicv3_icc_iar1_read']
    require(pairs in (924, 925) and firmware == {
        'arm_psci_call': 2, 'gicv3_dist_read': 261, 'gicv3_dist_write': 1035, 'gicv3_redist_read': 132,
        'gicv3_redist_write': 101, 'gicv3_icc_iar1_read': pairs, 'gicv3_icc_eoir_write': pairs}, 'pre-entry log')
    events, registers, cpu = [], [], []
    for i, block in enumerate(blocks):
        lines = block.splitlines(keepends=True)
        require(len(lines) >= 12 and lines[11].startswith('PSTATE=') and block.endswith('\n') and
                all(re.fullmatch(r'gicv3_(?:dist|redist)_(?:read|write) [^\n]+\n', l) for l in lines[12:]),
                'bad, unclassified or partial post-entry event')
        cpu.append(''.join(lines[:12]))
        events += [(i, line[:-1]) for line in lines[12:]]
        registers.append(tuple(int(v, 16) for v in re.findall(r'\bX\d\d=([0-9a-f]{16})\b', cpu[-1])))
    rows, irq = base.records(' PC='+' PC='.join(cpu), symbols)
    require(len(rows) == len(registers) and not irq and raw.count('PC=') == len(rows) and
            raw.count('PSTATE=') == len(rows), 'unpaired PC or IRQ')
    return rows, registers, events, dict(firmware)


def device_events(v):
    """Exact virtual transfers. A store is counted even when the CTLR readback is unchanged."""
    def line(action, offset, value, *, redist=False, size=4):
        kind, device = ('redist', 'redistributor 0x0') if redist else ('dist', 'distributor')
        return (f'gicv3_{kind}_{action} GICv3 {device} {action}: offset {offset:#x} data {value:#x} '
                f'size {size} secure 0')

    dist = [(0, 'read', 0xffe8, 0x3b), (5, 'read', 0, 0x50), (7, 'write', 0, 0x50),
            (8, 'read', 0, 0x50), (9, 'write', 0, 0x50), (10, 'read', 0, 0x50), (11, 'read', 4, TYPER)]
    dist += [(13+j, 'write', off, 0xffffffff) for j, off in enumerate(layout.disable_words(TYPER))]
    wake = [('read', 8, 0x1000011), ('read', 0x14, 6), ('write', 0x14, 4), ('read', 0x14, 0),
            ('write', 0x10180, 0xffffffff), ('write', 0x10080, 0xffffffff), ('write', 0x10d00, 0),
            ('write', 0x10280, 0xffffffff)]
    wake += [('write', off, 0x60808080 if off == 0x10418 else 0x80808080) for off in range(0x10400, 0x10420, 4)]
    wake.append(('read', 0, 2))
    return ([(v+j, line(op, off, val)) for j, op, off, val in dist] +
            [(v+22, line(op, off, val, redist=True, size=8 if off == 8 else 4)) for op, off, val in wake])


def check_io(rows, regs, events, symbols, geometry):
    names = [r.name for r in rows]
    require(geometry == VIRTUAL and len(rows) == len(regs) and names.count(MAP_GIC) == 1, 'geometry or map entry')
    a = names.index(MAP_GIC)
    desc = [IO_DESC] if IO_DESC in symbols else []
    head = [MAP_GIC, *desc, 'dist.object', *desc, 'redist.object']
    v = a+len(head)
    require(not (set(names[:a]) & (EXTRA | {IO_DESC})) and names[a:] == head+NEXT and
            all(r.psr == 0x204 for r in rows[a:]) and all(len(r) == 31 for r in regs[a:]), 'other CPU window')
    arm = rows[a].args[0]
    objects = [rows[names.index(k)].args[0] for k in ('dist.object', 'redist.object')]
    require(all(objects) and arm and len({arm, *objects}) == 3 and
            len({r.frame for r in rows[a+1:v+3]}) == 1 and rows[a].frame != rows[v].frame and
            all(r.frame == rows[a].frame for r in rows[v+3:-1]) and
            [rows[v+j].w0 for j in (3, 21, 23)] == [1, 1, 1], 'objects, frames or return status')
    requests = []
    if desc:
        for j, k in enumerate(('dist.object', 'redist.object')):
            obj = names.index(k)
            request = rows[obj-1]
            require(request.lr == symbols[k] and request.args[:3] == (*geometry[2*j:2*j+2], 3),
                    'wrong physical range, direction or return site')
            requests.append([hex(x) for x in request.args[:3]])
    va = rows[v].args[0]
    x = regs[v:]
    require(va and not va % 4096 and all(rows[v+j].args[0] == va and x[j][23] == arm for j in range(3)) and
            [x[j][8] for j in range(3)] == [va+0xffe8, 0x3b, 0x30] and x[1][8] & 0xf0 == x[2][8],
            'wrong version address, raw value, mask or object')
    require(all(rows[v+j].args[0] == arm for j in range(4, 21)) and
            [x[j][8] for j in range(5, 13)] == [va, *([0x50]*5), va+4, TYPER] and
            x[7][9] == x[9][9] == va, 'CTL or TYPER address or data')
    for j, off in enumerate(layout.disable_words(x[12][8])):
        require(x[13+j][8:13] == (32*j, 256, off, 0xffffffff, va+off), 'SPI loop, data or address')
    require(events == device_events(v) and layout.digest('\n'.join(line for _, line in events).encode()) == DEVICE_PIN,
            'missing, unexpected or reordered GIC transfer')
    return {'map_pc_row': a, 'descriptor_requests_base_size_direction': requests,
            'version_load_row': v, 'v3_path_row': v+2, 'map_return_row': v+3, 'first_store_row': v+7,
            'first_disable_row': v+13, 'wake_row': v+22, 'io_cpu_start_row': v+24,
            'bsd_entry_row': v+25, 'events': len(events)}


def inspect(ledger, case, baseline):
    d = ledger/case
    paths = ('run.json', *run.LOGS)
    require(cal.private(ledger) and cal.private(d) and {p.name for p in d.iterdir()} == set(paths) and all(
        p.is_file() and not p.is_symlink() and p.stat().st_uid == os.geteuid() and p.stat().st_mode & 0o777 == 0o600
        and 0 < p.stat().st_size < 12 << 20 for p in d.iterdir()), 'unsafe capture')
    files = {n: (d/n).read_bytes() for n in paths}
    hashes = {n: layout.digest(b) for n, b in files.items()}
    require(layout.digest(''.join(hashes.values()).encode()) == PINS[ledger][CASES.index(case)], 'capture drift')
    rec = json.loads(files['run.json'])
    pid = rec.pop('qemu_pid')
    with contextlib.redirect_stdout(io.StringIO()), tempfile.TemporaryDirectory(dir=WORK) as tmp:
        p = Path(tmp)
        require(run.stage(p, case, baseline, descriptors=ledger == MAP) == rec and type(pid) is int and pid > 0,
                'recipe drift')
        geometry = run.input_tree((p/'synthetic'/method.TREE).read_bytes())
    serial = files['serial.log'].decode('ascii').replace('\r', '')
    require(all(serial.count(k) == 1 for k in ('UEFI firmware (version ', 'UNIXNU: UniXNU ', cal.screen.VIDEO,
            'Darwin Kernel Version 25.5.0:', 'Security policy loaded: AppleImage4 hooks',
            'Security policy loaded: Apple Mobile File Integrity (AMFI)')) and
            [line for line in serial.splitlines() if 'external trust cache module' in line] ==
            ['attempting to load 3 external trust cache modules', *(f'loaded external trust cache module: {j}'
             for j in range(3)), 'completed loading external trust cache modules'] and
            not any(k in serial for k in ('panic(cpu ', 'boot refused:', 'load_init_program:')) and
            re.fullmatch(rb'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         files['qemu.log']), 'serial or host termination drift')
    cpu, syms = files['cpu.log'].decode('ascii'), rec['symbols']
    rows, registers, events, firmware = split_log(cpu, syms)
    obs = check_io(rows, registers, events, syms, geometry)
    inherited = {name: value for name, value in syms.items() if name not in EXTRA and name != IO_DESC}
    reduced = [r for r in rows if r.name in inherited or r.name == 'entry']
    with contextlib.redirect_stdout(io.StringIO()):
        order = base.c2.verify(serial, cpu, rec['report'], inherited)
    forbidden = {method.PUT, method.TRAP, '_arm_init_cpu', '__ZN6ArmCpu8startCPUEmm', '__ZN6ArmCpu14startSecondaryEv',
                 '_mdevadd', '_vfs_mountroot', '_load_init_program', '_devfs_kernel_mount', '__ZN6ArmCpu10prepareGicEv',
                 *base.ACTIVATE[4:13], base.CONTROLLER, '_ml_install_interrupt_handler', base.ROOT_SEARCH}
    require([k for k in order if k in base.c2.boot_steps()] == base.c2.boot_steps()[:16] and
            order[-1] == base.BSD and not set(order).intersection(forbidden), 'unexpected boot, IRQ or disk path')
    with base.IMAGE.open('rb') as f:
        trace.check_rows('after-nop', [(r.name, r.args, r.psr) for r in reduced], inherited, f, None)
    matching = base.matching(reduced, inherited)
    require(matching['bsd_entry'] == matching['io_cpu_start']+1 and matching['arm_start']+1 == obs['map_pc_row'] and
            obs['bsd_entry_row'] == len(rows)-1, 'not the short observation')
    return pid, rec['efi_normalized'], {
        'files': hashes, 'pre_entry_excluded': firmware, 'rows': len(rows), 'original_filters': len(reduced),
        'original_filter_indices': matching, 'expanded_filter_indices': obs}


def verify():
    baseline = base.qualify()
    results = {(job, case): inspect(job, case, baseline) for job in (IO, MAP) for case in CASES}
    old = json.loads((run.PRIOR/'verified.json').read_bytes())
    processes = {row[0] for row in results.values()}
    a, b = (results[IO, key][1] for key in CASES)
    require(len(processes) == 4 and not processes.intersection(old[k]['pid'] for k in CASES) and
            all(row[1] == old[k]['efi_normalized'] for (_, k), row in results.items()) and
            a != b and a | {method.TREE: b[method.TREE]} == b, 'process reuse or differences outside ADT')
    details = {('with_descriptors' if job == MAP else 'mmio'): {k: results[job, k][2] for k in CASES}
               for job in (IO, MAP)}
    names = ('armcpu_gic_tcg', 'armcpu_gic_layout', 'armcpu_gic_verify', 'matching_tcg', 'method_tcg')
    return {'scope': 'Four diskless single-vCPU C2 guests. Field candidates compared only as static files.',
            'physical_execution': False, 'irq_delivery_tested': False, 'secondary_cpu_tested': False,
            'inputs': {'tools/denali_'+n+'.py': sha(ROOT/'tools'/('denali_'+n+'.py')) for n in names},
            'matching_control': run.PIN, 'guest_image': base.IMAGE_PIN, 'guest_inputs_unchanged': True,
            'separate_processes': True, 'virtual_dist_redist_and_stride': [hex(i) for i in VIRTUAL],
            'identical_post_entry_device_log': DEVICE_PIN,
            'per_guest': {'dist_reads': 5, 'dist_writes': 10, 'redist_reads': 4, 'redist_writes': 13,
                          'version_offset': '0xffe8', 'version_value': '0x3b', 'masked': '0x30',
                          'ctl_original': '0x50', 'ctl_writes': ['0x50', '0x50'], 'typer': hex(TYPER),
                          'disable_offsets': [hex(n) for n in layout.disable_words(TYPER)],
                          'post_entry_icc_or_psci_events_in_filters': 0, 'last_sample': base.BSD},
            'pc_filter_limit': 'Only sampled PCs are counted. Unobserved interior PCs do not imply skipped instructions.',
            'static': layout.verify(), 'runs': details}


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'pinned local replay only')
    record(EVIDENCE, verify())

