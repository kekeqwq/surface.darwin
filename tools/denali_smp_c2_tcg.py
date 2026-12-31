"""Run an isolated same-cluster XNU trace and a single-vCPU negative control."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import c2
from denali_smp_virt import QEMU_SHA
from r0 import require, sha
from sources import ROOT

START = '__ZN6ArmCpu5startEP9IOService'
SECONDARY = ('__ZN6ArmCpu15finishSecondaryEv', '_processor_dostartup', '_cpu_start',
             '_PE_cpu_start_internal', '__ZN6ArmCpu8startCPUEmm', '_arm_init_cpu')
EXTRA = (*SECONDARY, '_ml_processor_register')
IRQ_SYMBOLS = ('_processor_up',)
SGI = re.compile(r'GICv3 CPU i/f 0x([\da-f]+) generating SGI (\d+) IRM (\d+) '
                 r'target affinity 0x([\da-f]+)xx targetlist 0x([\da-f]+)')
IRQ = re.compile(r'ICC_(IAR1 read|EOIR1 write) cpu 0x([\da-f]+) value 0x([\da-f]+)')
IRQ_TRACES = ('gicv3_icc_generate_sgi', 'gicv3_icc_iar1_read', 'gicv3_icc_eoir_write')
SINGLE_PATH = (START, '_ml_processor_register', '_cpu_start')
DUAL_PATH = (*SINGLE_PATH, START, SECONDARY[0], '_ml_processor_register',
             *SECONDARY[1:-1], 'CPU_ON(1)', SECONDARY[-1])
PSCI = re.compile(r'PSCI Call x0=0x([0-9a-f]+) x1=0x([0-9a-f]+) x2=0x([0-9a-f]+) '
                  r'x3=0x([0-9a-f]+) cpuid=0x([0-9a-f]+)')


def observe(cpu, symbols, pa, owned):
    checkpoints = {value: key for key, value in symbols.items() if key in (*EXTRA, START, '_panic')}
    events = []
    for line in cpu.splitlines():
        if line.startswith(' PC='):
            name = checkpoints.get(int(line.split()[0][3:], 16))
            if name:
                events.append(name)
        elif 'PSCI Call' in line:
            match = PSCI.search(line)
            require(match, 'malformed PSCI trace event')
            function, target, entry, context, caller = (int(field, 16) for field in match.groups())
            if function in (0x84000003, 0xc4000003) and events:
                require(function == 0xc4000003 and (target, context, caller) == (1, 0, 0) and
                        pa <= entry < pa + owned and entry % 4096 == 0,
                        'wrong XNU CPU_ON function, target, context, caller or entry')
                events.append('CPU_ON(1)')
    return events


def verify_secondary(events):
    # ArmCpu::start calls for the two providers can interleave before the
    # primary registration. The secondary chain itself must remain ordered.
    remaining = tuple(event for event in events if event != START)
    require(events and events[0] == START and events.count(START) == 2 and
            remaining == tuple(event for event in DUAL_PATH if event != START) and
            events[:events.index(SECONDARY[0])].count(START) == 2,
            'incomplete or ambiguous secondary path')


def verify_pair(report):
    single, dual = report['single'], report['dual']
    require(single['fileset_sha256'] == dual['fileset_sha256'], 'different C2 inputs')
    require(tuple(single['events']) == SINGLE_PATH, 'bad single-CPU control')
    verify_secondary(dual['events'])


def observe_irq(cpu, symbols, dual):
    scope = '_arm_init_cpu' if dual else START
    token = f' PC={symbols[scope]:016x} '
    require(cpu.count(token) == 1, 'missing or ambiguous IRQ observation start')
    _, after = cpu.split(token)
    pending, active = {}, {}
    receipts = Counter()
    for line in after.splitlines():
        if line.startswith('gicv3_icc_generate_sgi '):
            match = SGI.search(line)
            require(match, 'malformed GIC SGI generation event')
            sender, intid, irm, affinity, targets = (int(s, b) for s, b in
                                                      zip(match.groups(), (16, 10, 10, 16, 16)))
            if intid == 0:
                require(irm == affinity == 0 and targets in (1, 2) and sender in (0, 1), 'unexpected SGI0 route')
                dest = targets.bit_length() - 1
                pending.setdefault(dest, set()).add(sender)
        elif line.startswith(('gicv3_icc_iar1_read ', 'gicv3_icc_eoir_write ')):
            match = IRQ.search(line)
            if not match:  # Other groups are outside this GICv3 Group 1 contract.
                continue
            event, dest, intid = match[1], int(match[2], 16), int(match[3], 16)
            if intid not in (0, 27):
                continue
            key = (dest, intid)
            if event == 'IAR1 read':
                require(key not in active, 'duplicate acknowledge before EOI')
                active[key] = pending.pop(dest, set()) if intid == 0 else set()
            elif key in active:
                senders = active.pop(key)
                if intid == 27:
                    receipts[f'ppi27_cpu{dest}'] += 1
                elif len(senders) == 1:
                    receipts[f'sgi0_cpu{next(iter(senders))}_to_cpu{dest}'] += 1
                else:
                    receipts[f'sgi0_unattributed_cpu{dest}'] += 1

    # The processor object passed to the secondary startup must be the same
    # object later passed to processor_up, not merely a second call on CPU0.
    def args(name, log):
        return re.findall(rf'^ PC={symbols[name]:016x} X00=([\da-f]+)', log, re.MULTILINE)

    started = args('_processor_dostartup', cpu)
    up = args('_processor_up', after)
    return {'receipts': dict(sorted(receipts.items())),
            'secondary_processor_up': len(started) == 1 and int(started[0], 16) != 0 and up.count(started[0]) == 1}


def verify_irq(report):
    single, dual = (report[case]['irq'] for case in ('single', 'dual'))
    require(not single['secondary_processor_up'] and
            all('cpu1' not in key for key in single['receipts']), 'single-CPU IRQ control failed')
    require(dual['secondary_processor_up'], 'secondary processor_up not observed')
    expected = ('ppi27_cpu1', 'sgi0_cpu1_to_cpu1', 'sgi0_cpu0_to_cpu1', 'sgi0_cpu1_to_cpu0')
    require(all(dual['receipts'].get(key, 0) > 0 for key in expected), 'missing secondary GIC receipts')


def capture(tmp, out, dual, irq=False, xcall=None):
    tmp.mkdir()
    staged = c2.stage(tmp, out, True, virt_smp=dual, virt_xcall=xcall)
    extra = EXTRA + (IRQ_SYMBOLS if irq else ()) + (('_denali_c2_xcall_event',) if xcall else ())
    symbols = c2.addresses(out/'c2/mach.development.bcm2837', staged['text_delta'], extra)
    cmd = c2.tcg_args(tmp, False, 1024)
    require(sha(Path(cmd[0])) == QEMU_SHA, 'pinned QEMU required')
    if dual:
        cmd[cmd.index('-smp')+1] = '2,sockets=1,clusters=1,cores=2,threads=1'
    cmd[cmd.index('-cpu')+1] = 'cortex-a710,cntfrq=19200000'
    candidates = [base + symbols['__start'] - 0xfffffff007000000
                  for base in range(0x40000000, 0x60000000, 0x200000)]
    filters = ','.join(f'{pc:#x}+4' for pc in (*candidates, *symbols.values()))
    cmd += ['-d', 'cpu', '-dfilter', filters, '-D', 'cpu.log', '-trace', 'enable=arm_psci_call']
    if irq:
        for event in IRQ_TRACES:
            cmd.extend(['-trace', f'enable={event}'])
    try:
        proc = subprocess.run(cmd, cwd=tmp, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=55)
        raw = proc.stdout
    except subprocess.TimeoutExpired as exc:
        raw = exc.stdout or b''
    console = re.sub(rb'\x1b\[[0-9;?]*[ -/]*[@-~]', b'', raw).decode('ascii', 'replace').replace('\r', '')
    (tmp/'console.log').write_text(console)
    cpu = (tmp/'cpu.log').read_text()
    print(tmp, flush=True)
    c2.verify(console, cpu, staged, symbols)
    match = re.search(r'DARWINBOOT: ARM64 va=0x\w+ pa=(0x\w+).*? owned=(0x\w+)', console)
    pa, owned = (int(field, 16) for field in match.groups())
    events = observe(cpu, symbols, pa, owned)
    print(events, flush=True)
    result = {'fileset_sha256': staged['sha256'], 'args': staged['args'], 'events': events}
    if irq:
        result['irq'] = observe_irq(cpu, symbols, dual)
    if xcall:
        pc = symbols['_denali_c2_xcall_event']
        rows = list(re.finditer(rf'^ PC={pc:016x} X00=([\da-f]+) X01=([\da-f]+)\nX02=([\da-f]+)',
                                cpu, re.MULTILINE))
        secondary_entry = f' PC={symbols["_arm_init_cpu"]:016x} '
        require(cpu.count(secondary_entry) == 1 and all(m.start() > cpu.index(secondary_entry) for m in rows),
                'xcall outside secondary entry interval')
        result['xcall'] = [tuple(int(v, 16) for v in row.groups()) for row in rows]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--irq', action='store_true', help='trace GIC SGI generation and per-CPU acknowledge/EOI')
    args = parser.parse_args()
    require(os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 11 << 30, 'non-root and 11 GiB free required')
    out = args.workspace.resolve(strict=True)/'out'
    os.umask(0o077)
    build = Path(tempfile.mkdtemp(prefix='smp-c2-tcg-', dir=ROOT/'build'))
    print(build, flush=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        single = pool.submit(capture, build/'single', out, False, args.irq)
        dual = pool.submit(capture, build/'dual', out, True, args.irq)
        report = {'single': single.result(), 'dual': dual.result()}
    (build/'observed.json').write_text(json.dumps(report, indent=2)+'\n')
    verify_pair(report)
    if args.irq:
        verify_irq(report)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
