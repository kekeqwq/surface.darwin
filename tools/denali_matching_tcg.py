"""Trace the matching boundary in two existing diskless C2 recipes, never the field image."""
import argparse
import contextlib
import json
import os
import re
import select
import shutil
import struct
import subprocess
import tempfile
import time
from itertools import pairwise
from pathlib import Path
from typing import NamedTuple

import denali_method_tcg as method
from denali_method_tcg import WORK, c2, cal, trace
from r0 import require, sha

PRIOR = WORK/'ledger-method-iqer6my5'
PRIOR_PIN = 'f7a23a780d75bf3113c08336195a8c3b389b334ed940f3bfaa5d21c6971b4c65'
NATIVE = WORK/'c2/mach.development.bcm2837'
MAP = WORK/'c2/mach.development.map'
IMAGE = WORK/'c2-fileset/kernel.macho'
MAP_PIN = '8e12c4c44acdd7979b924eb8dc8d2c630f0e65d34e48844635a7bdebe2e146ab'
NATIVE_PIN = '70be1ec46b4373626c23e26ef065f1ac28efcfc425c645d0642d8ed883eb6547'
IMAGE_PIN = '25ca73e917431c6999a4c743210934c868884ccb570cc3a5ea0d24d826a3c1df'
CASES = ('profile', 'appended')
LOGS = ('serial.log', 'cpu.log', 'qemu.log')
LOCK, PE, START = '_machine_lockdown', '_PE_lockdown_iokit', '_StartIOKitMatching'
BOOT, ROOT_NUB = '_kernel_bootstrap_thread', '__ZN22IOPlatformExpertDevice22startIOServiceMatchingEv'
CANDIDATE = '__ZN9IOService14startCandidateEPS_'
ARM, PROBE = '__ZN6ArmCpu5startEP9IOService', '__ZN6ArmCpu5probeEP9IOServicePi'
MAP_GIC, DIST, WAKE = '__ZN6ArmCpu6mapGicEv', '__ZN6ArmCpu15initDistributorEv', '__ZN6ArmCpu17wakeRedistributorEb'
INIT, ENABLE = '__ZN6ArmCpu7initCPUEb', '__ZN6ArmCpu9enableGicEv'
ML, VM, BSD = '_ml_processor_register', '_vm_set_restrictions', '_bsd_init'
REGISTER, MATCH = '__ZN9IOService15registerServiceEj', '__ZN9IOService13startMatchingEj'
JOB, WORKER, DO_MATCH = '__ZN13_IOServiceJob8startJobEP9IOServiceij', '__ZN15_IOConfigThread4mainEPvi', '__ZN9IOService14doServiceMatchEj'
CONTROLLER = '__ZN24IOCPUInterruptController30registerCPUInterruptControllerEv'
HANDLER = '__ZN24IOCPUInterruptController17registerInterruptEP9IOServiceiPvPFvS2_S2_S2_iES2_'
CPU = '__ZN5IOCPU5startEP9IOService'
ZALLOC = '_zalloc_iokit_lockdown'
POST, LIST = '_kernel_do_post', '_kernel_list_tests'
CPP = '_OSRuntimeInitializeCPP'
EXTRA = (LIST, POST, ZALLOC, ROOT_NUB, REGISTER, MATCH, JOB, WORKER, DO_MATCH, CANDIDATE, PROBE,
         '__ZN6ArmCpu10prepareGicEv', MAP_GIC, DIST, WAKE, CPU, CONTROLLER, HANDLER, ML, INIT, ENABLE,
         '_processor_boot', '_cpu_start', '_ml_install_interrupt_handler', '_processor_up', '_arm_init_cpu',
         '__ZN6ArmCpu14startSecondaryEv', '__ZN6ArmCpu8startCPUEmm', VM, '_kperf_init_early')
# Each return PC is relative to its own method-C2 symbol, not an offset borrowed from S049.
RETURNS = {
    'post.return': (BOOT, 0x37c, POST), 'pe.return': (BOOT, 0x3d4, PE), 'vm.return': (BOOT, 0x3e4, VM),
    'root.return': (START, 0x38, ROOT_NUB), 'root.registered': (ROOT_NUB, 0x50, None),
    'candidate.return': (CANDIDATE, 0x244, None), 'map.return': (ARM, 0x418, MAP_GIC),
    'dist.return': (ARM, 0x424, DIST), 'wake.return': (ARM, 0x438, WAKE), 'ml.return': (ARM, 0x660, ML),
    'enable.a': (INIT, 0x8c, ENABLE), 'enable.b': (INIT, 0x1b4, ENABLE), 'enable.c': (INIT, 0x260, ENABLE),
}


def qualify():
    cal.check_build(WORK, phase=True)
    require(cal.private(PRIOR) and sha(PRIOR/'verified.json') == PRIOR_PIN and sha(NATIVE) == NATIVE_PIN and
            sha(MAP) == MAP_PIN and sha(IMAGE) == IMAGE_PIN, 'not the original method C2 experiment')
    baseline = json.loads((PRIOR/'verified.json').read_bytes())
    method.compare(baseline)
    return baseline


ROOT_SEARCH = '_IOFindBSDRoot'
FOLLOW = {'cpu.return': (0x2ec, 0xd73f0911), 'controller.return': (0x5d8, 0xd73f0931),
          'handler.return': (0x638, 0xd73f0931), 'cpu.service.return': (0x6c8, 0xd73f0910)}


def sites(syms, *, follow=False):
    expected = set(c2.STAGES).union(trace.POINTS, (trace.PHASE, method.PUT, method.TRAP), EXTRA)
    require(set(syms) == expected and len(set(syms.values())) == len(syms), 'wrong matching filters')
    mapping = {}
    for addr, n, key in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *\d+\] (\S+)$',
                                   MAP.read_text(errors='replace'), re.MULTILINE):
        if key in expected:
            require(key not in mapping, 'duplicate map symbol')
            mapping[key] = (int(addr, 16)+0x4648000, int(n, 16))
    require(all(mapping[k][0] == syms[k] for k in {*EXTRA, BOOT, START, PE, ARM, LOCK, BSD}), 'map/symbol disagreement')
    with IMAGE.open('rb') as f:
        def word(addr):
            off = addr-trace.BASE
            require(0 <= off <= trace.SIZE-4 and not off % 4, 'PC outside C2')
            f.seek(off)
            return struct.unpack('<I', f.read(4))[0]

        def branch(addr, target, opcode):
            insn = word(addr)
            delta = (((insn & 0x3ffffff) ^ 0x2000000)-0x2000000)*4
            require(insn >> 26 == opcode and addr+delta == syms[target], 'wrong branch to '+target)

        branch(syms[PE]+0xc, ZALLOC, 37)
        branch(syms[PE]+0x24, START, 5)
        branch(syms[BOOT]+0x370, LOCK, 37)
        branch(syms[BOOT]+0x3e8, BSD, 37)
        branch(syms[REGISTER]+0x130, MATCH, 37)
        branch(syms[MATCH]+0x230, JOB, 5)
        branch(syms[WORKER]+0x27c, DO_MATCH, 37)
        branch(syms[ML]+0x1e0, '_processor_boot', 37)
        require(word(syms[ARM]+0x594) == 0xd73f0910, 'changed controller registration call')
        points = {}
        for name, (owner, after, target) in RETURNS.items():
            pc = syms[owner]+after
            require(4 <= after < mapping[owner][1], 'call outside owner')
            if target:
                branch(pc-4, target, 37)
            else:
                require(word(pc-4) == 0xd73f0910, 'wrong indirect call')
            points[name] = pc
        for name, (offset, insn) in FOLLOW.items():
            require(offset < mapping[ARM][1] and word(syms[ARM]+offset-4) == insn, 'changed CPU call')
            if follow:
                points[name] = syms[ARM]+offset
    require(len(set(points.values()).union(syms.values())) == len(points)+len(syms), 'aliased PC')
    return points


def stage(d, case, baseline, *, follow=False):
    require(type(follow) is bool and case in CASES and cal.private(d), 'unexpected case or staging area')
    rec = method.stage(d, case)
    old = PRIOR/case/'run.json'
    require(sha(old) == baseline[case]['capture']['run.json'] and
            rec | {'qemu_pid': baseline[case]['qemu_pid']} == json.loads(old.read_bytes()) and
            rec['report']['text_delta'] == 0x4648000 and rec['report']['sha256'] == IMAGE_PIN and
            cal.hashes(d, phase=True) == baseline[case]['files_normalized'], 'changed method inputs')
    prior = rec['symbols']
    syms = c2.addresses(NATIVE, rec['report']['text_delta'], (*prior, *EXTRA))
    require(all(syms[k] == v for k, v in prior.items()), 'old PCs moved')
    added = {k: v for k, v in syms.items() if k not in prior} | sites(syms, follow=follow)
    argv = rec['argv']
    require(argv.count('-dfilter') == 1 and 'file:serial.log' in argv, 'wrong old CPU trace')
    i = argv.index('-dfilter')+1
    require(argv[i] == ','.join(f'{pc:#x}+4' for pc in (0x4cb97488, *prior.values())), 'wrong original PC list')
    argv[i] += ''.join(f',{pc:#x}+4' for pc in added.values())
    return rec | {'symbols': prior | added, 'efi_normalized': baseline[case]['files_normalized']}


def root_capture(p, rec):
    # A separate process. Do not treat BSD entry as the CPU driver's return.
    stops = [f' PC={rec["symbols"][k]:016x} '.encode() for k in (ROOT_SEARCH, '_panic', '_panic_with_options')]
    with (contextlib.closing(select.kqueue()) as kq, (p/'cpu.log').open('xb') as cpu, (p/'qemu.log').open('xb') as log):
        event = select.kevent(cpu.fileno(), filter=select.KQ_FILTER_VNODE, flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                              fflags=select.KQ_NOTE_WRITE)
        kq.control([event], 0)
        with subprocess.Popen(rec['argv'], cwd=p, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as vm:
            try:
                deadline = time.monotonic()+180
                tail = b''
                with (p/'cpu.log').open('rb') as stream:
                    while time.monotonic() < deadline:
                        require(vm.poll() is None and os.fstat(cpu.fileno()).st_size < 12 << 20 and
                                shutil.disk_usage(p).free > 11 << 30, 'guest stopped or trace budget')
                        if kq.control(None, 1, 3):
                            block = tail+stream.read()
                            if any(token in block for token in stops):
                                return vm.pid
                            tail = block[1-len(stops[0]):]
                raise TimeoutError('no root search or panic')
            finally:
                if vm.poll() is None:
                    vm.terminate()
                try:
                    vm.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait()


def create(*, follow=False):
    require(type(follow) is bool and os.geteuid() and shutil.disk_usage(WORK).free > 12 << 30,
            'non-root and 12 GiB free required')
    baseline = qualify()
    ledger = Path(tempfile.mkdtemp(prefix='ledger-cpu-root-' if follow else 'ledger-matching-', dir=WORK))
    print('ledger:', ledger, flush=True)
    for case in CASES:
        d = ledger/case
        d.mkdir()
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            p = Path(tmp)
            rec = stage(p, case, baseline, follow=follow)
            rec['qemu_pid'] = root_capture(p, rec) if follow else method.capture(p, rec)
            require(cal.hashes(p, phase=True) == rec['efi_normalized'], 'guest inputs changed')
            for name in LOGS:
                (p/name).rename(d/name)
        with (d/'run.json').open('x') as out:
            json.dump(rec, out, indent=2)
            out.write('\n')
        print(case, rec['qemu_pid'], flush=True)
    return ledger


class Row(NamedTuple):
    name: str
    args: tuple
    fp: int
    lr: int
    sp: int
    psr: int

    @property
    def frame(self):
        return self.fp, self.sp

    @property
    def w0(self):
        return self.args[0] & 0xffffffff


IRQ = ('gicv3_icc_iar1_read GICv3 ICC_IAR1 read cpu 0x0 value 0x1b',
       'gicv3_icc_eoir_write GICv3 ICC_EOIR1 write cpu 0x0 value 0x1b',
       'gicv3_icc_iar1_read GICv3 ICC_IAR1 read cpu 0x0 value 0x3ff')


def records(cpu, symbols):
    lookup = {v: k for k, v in symbols.items()}
    require(len(lookup) == len(symbols) and 0x4cb97488 not in lookup, 'aliased checkpoint')
    lookup[0x4cb97488] = 'entry'
    rows, irq = [], []
    # Only events after the physical kernel entry belong to this measurement, not DXE events.
    for block in cpu.split(' PC=')[1:]:
        i = len(rows)
        key = lookup.get(int(block[:16], 16))
        state = re.findall(r'^PSTATE=([0-9a-f]{16}) .*? (EL\d[th]) ', block, re.MULTILINE)
        regs = re.findall(r'\b(X\d\d|SP)=([a-f0-9]{16})\b', block)
        require(key and (key == 'entry') == (i == 0) and len(state) == 1 and state[0][1] == ('EL1t' if i else 'EL1h')
                and [k for k, _ in regs] == [*(f'X{j:02}' for j in range(31)), 'SP'], 'unknown or partial CPU row')
        vals = tuple(int(v, 16) for _, v in regs)
        rows.append(Row(key, vals[:4], *vals[29:], int(state[0][0], 16) & 0x3df))
        for line in block.splitlines():
            if 'gicv3_' in line or 'arm_psci_' in line or 'GICv3 ICC_' in line or 'PSCI Call' in line:
                require(line in IRQ, 'other CPU, IRQ, SGI or PSCI event')
                irq.append((i, IRQ.index(line)))
    require(rows and len(rows) == cpu.count(' PC=') == cpu.count('PC=') == cpu.count('PSTATE='), 'partial log')
    return rows, irq


PREFIX = [LOCK, LIST, POST, 'post.return', PE, ZALLOC, START, ROOT_NUB, REGISTER, MATCH, JOB,
          'root.registered', 'root.return', 'pe.return', VM, 'vm.return', '_kperf_init_early']
GIC = [ARM, MAP_GIC, 'map.return', DIST, 'dist.return', WAKE, 'wake.return', CPU]
# The PC labelled controller.return is after enableCPUInterrupt (the *next* controller call),
# not a status from registerCPUInterruptController. Both methods are void.
ACTIVATE = [CONTROLLER, REGISTER, '_ml_install_interrupt_handler', 'controller.return', HANDLER, 'handler.return',
            ML, '_processor_boot', '_cpu_start', INIT, ENABLE, 'enable.b', 'ml.return', REGISTER, MATCH, JOB,
            'cpu.service.return', 'candidate.return']


def irqs(events, first, after, returned, end):
    require(events and len(events) % 3 == 0 and events[:3] == [(first, i) for i in range(3)] and after == first+1,
            'no complete PPI27 before enableGic returned')
    require(all(returned <= j < end for j, _ in events[3:]) and len(events) > 3 and
            all(a <= b for (a, _), (b, _) in pairwise(events)) and
            all(kind == i % 3 for i, (_, kind) in enumerate(events)), 'other or out-of-order interrupt traffic')
    return len(events)//3


def matching(rows, s):
    names = [row.name for row in rows]
    require(all(names.count(k) == 1 for k in (LOCK, PE, START, ROOT_NUB, VM, ARM, MAP_GIC, DIST, WAKE, CPU, BSD)),
            'no unique matching path')
    a, arm, bsd = (names.index(k) for k in (LOCK, ARM, BSD))
    require(names[a-2:a] == ['_load_static_trust_cache', '_OSKextRemoveKextBootstrap'] and
            [k for k in names[:a] if k in EXTRA or k in RETURNS or k in FOLLOW] == ['_processor_up']+[REGISTER, MATCH, JOB]*3
            and names[a:a+len(PREFIX)] == PREFIX and arm > a+len(PREFIX) and arm+7 < bsd,
            'wrong POST, pre-matching registrations or matching order')
    p = rows[a:a+len(PREFIX)]
    require(p[3].w0 == 0 and p[12].w0 == p[14].w0 == 1 and
            all(p[i].frame == p[0].frame for i in (1, 2, 3, 4, 6, 13, 14, 15, 16)) and
            p[0].lr == s[BOOT]+0x374 and p[4].lr == p[6].lr == s['pe.return'] and p[5].lr == s[PE]+0x10 and
            p[7].lr == s['root.return'] and p[8].lr == s['root.registered'] and p[9].lr == p[10].lr == s[REGISTER]+0x134
            and p[14].lr == s['vm.return'] and p[7].frame == p[12].frame and
            rows[bsd].lr == s[BOOT]+0x3ec and rows[bsd].frame == p[0].frame, 'mixed bootstrap frame or call sites')
    root = p[7].args[0]
    require(root and all(x.args[0] == root for x in p[8:11]) and p[8].args[1] == p[9].args[1] == 0 and
            p[10].args[1:3] == (10, 0), 'root registration or kMatchNubJob changed')
    matches = [i for i, r in enumerate(rows) if r.name == DO_MATCH and r.args[0] == root]
    require(len(matches) == 1, 'no unique root matching job')
    i = matches[0]
    require(a+len(PREFIX) < i < arm and names[i-1] == WORKER and rows[i].lr == s[WORKER]+0x280 and
            rows[i].sp >> 14 == rows[i-1].sp >> 14 != p[0].sp >> 14, 'root job not on the observed worker path')
    between = rows[a:arm]
    cpp = [x.args[0] for x in between if x.name == CPP]
    require([x.name for x in between if x.name in (trace.SYNC, trace.OBSERVE, CPP)] ==
            ([trace.SYNC, trace.OBSERVE]*5+[CPP])*25 and len(set(cpp)) == 25 and all(cpp) and
            all(x.args[1] == 0x9600004f for x in between if x.name == trace.SYNC), 'different filtered C++ interval')
    require(all(r.psr == (0x3c4 if r.name in (trace.SYNC, trace.OBSERVE) else 0x204) for r in rows[a:]), 'EL or DAIF')
    g = rows[arm:arm+8]
    obj, provider = g[0].args[:2]
    require(names[arm-2:arm+8] == [PROBE, CANDIDATE]+GIC and obj and provider and obj != provider and
            rows[arm-2].args[:2] == (obj, provider) and rows[arm-1].args[:2] == (provider, obj) and
            g[0].lr == s['candidate.return'] and g[0].sp >> 14 != p[0].sp >> 14 and
            all(g[j].args[0] == obj for j in (1, 3, 5, 7)) and g[5].args[1] & 255 == 1 and g[7].args[1] == provider and
            [g[j].lr-s[ARM] for j in (1, 3, 5, 7)] == [0x418, 0x424, 0x438, 0x2ec] and
            len({x.frame for x in g[1:]}) == 1 and [g[j].w0 for j in (2, 4, 6)] == [1, 1, 1],
            'wrong CPU object, provider, mapped GIC, distributor or wake')
    return {'lockdown': a, 'root_job': a+10, 'pe_return': a+13, 'max_cpus': p[14].w0, 'root_worker_match': i,
            'cpp_calls': len(cpp), 'paired_sync': 5*len(cpp), 'arm_start': arm, 'gic_returns': [g[j].w0 for j in (2, 4, 6)],
            'io_cpu_start': arm+7, 'bsd_entry': bsd}


def activation(rows, events, s, summary):
    names = [r.name for r in rows]
    arm, bsd = summary['arm_start'], summary['bsd_entry']
    require(all(names.count(k) == 1 for k in (CONTROLLER, HANDLER, '_ml_install_interrupt_handler', ML,
            '_processor_boot', '_cpu_start', INIT, ENABLE, 'enable.b', 'ml.return', 'cpu.service.return',
            '_bsd_bufferinit', '_IOKitBSDInit', ROOT_SEARCH)), 'missing or repeated CPU / BSD checkpoint')
    c, final = names.index(CONTROLLER), names.index('_IOKitBSDInit')
    ret = c+len(ACTIVATE)-1
    require(names[arm+8:bsd+2] == ['cpu.return', BSD, '_bsd_bufferinit'] and bsd+1 < c < ret < final and
            names[c:ret+1] == ACTIVATE and names[-1] == ROOT_SEARCH and 'enable.a' not in names and 'enable.c' not in names,
            'processor, CPU callback or root search chronology')
    g, q = rows[arm], rows[c:ret+1]
    obj, provider = g.args[:2]
    ctl = q[0].args[0]
    require(ctl and ctl != obj and q[1].args[0] == ctl and q[2].args[:3] == (obj, 0, ctl) and
            q[4].args == (ctl, provider, 0, obj) and q[9].args[0] == q[10].args[0] == obj and q[9].args[1] & 255 == 1 and
            all(x.args[0] == obj for x in q[13:16]), 'mismatched CPU, provider or interrupt handler')
    require(all(q[j].frame == rows[arm+1].frame for j in (0, 3, 4, 5, 6, 12, 13, 16)) and
            [q[j].lr-s[ARM] for j in (0, 4, 6, 13)] == [0x598, 0x638, 0x660, 0x6c8] and
            q[7].lr == s[ML]+0x1e4 and q[10].lr == s['enable.b'] and q[10].frame == q[11].frame and
            rows[arm+8].frame == rows[arm+1].frame and rows[arm+8].w0 == 1 and q[5].w0 == q[12].w0 == 0 and
            [(j, x.w0) for j, x in enumerate(rows[arm:], arm) if x.name == 'candidate.return' and x.frame == g.frame] ==
            [(ret, 1)], 'registration status or ArmCpu::start return is not established')
    ppi = irqs(events, c+10, c+11, ret, len(rows)-1)
    return {'io_cpu_return': rows[arm+8].w0, 'controller_entry': c, 'interrupt_action_rc': q[5].w0,
            'ml_entry': c+6, 'init_cpu_boot': True, 'enable_entry': c+10, 'enable_return': c+11,
            'ml_return': c+12, 'ml_rc': q[12].w0, 'driver_return': ret, 'driver_result': q[-1].w0,
            'iokit_bsd_entry': final, 'root_search_entry': len(rows)-1, 'ppi27_pairs': ppi,
            'pairs_inside_enable': 1, 'pairs_at_or_after_driver_return': ppi-1}


def inspect(d, case, baseline, *, follow):
    paths = ('run.json', *LOGS)
    require(cal.private(d) and {f.name for f in d.iterdir()} == set(paths) and
            all((d/k).is_file() and not (d/k).is_symlink() and (d/k).stat().st_size < 12 << 20 for k in paths),
            'unsafe or incomplete capture')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        require(stage(Path(tmp), case, baseline, follow=follow) == rec and type(pid) is int and pid > 0, 'recipe drift')
    serial = (d/'serial.log').read_bytes().decode('ascii').replace('\r', '')
    require(all(serial.count(k) == 1 for k in ('UEFI firmware (version ', 'UNIXNU: UniXNU ', cal.screen.VIDEO,
            'Darwin Kernel Version 25.5.0:', 'Security policy loaded: AppleImage4 hooks',
            'Security policy loaded: Apple Mobile File Integrity (AMFI)')) and
            [line for line in serial.splitlines() if 'external trust cache module' in line] ==
            ['attempting to load 3 external trust cache modules', *(f'loaded external trust cache module: {j}'
             for j in range(3)), 'completed loading external trust cache modules'] and
            not any(k in serial for k in ('panic(cpu ', 'boot refused:', 'load_init_program:')) and
            re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'serial or host termination drift')
    cpu = (d/'cpu.log').read_text()
    syms = rec['symbols']
    order = c2.verify(serial, cpu, rec['report'], syms)
    rows, irq = records(cpu, syms)
    require([k for k in order if k in c2.boot_steps()] == c2.boot_steps()[:19 if follow else 16] and
            not set(order).intersection({method.PUT, method.TRAP, '_arm_init_cpu', '__ZN6ArmCpu8startCPUEmm',
                '__ZN6ArmCpu14startSecondaryEv', '_mdevadd', '_vfs_mountroot', '_load_init_program', '_devfs_kernel_mount',
                '__ZN6ArmCpu10prepareGicEv'}), 'other boot path, disk or secondary CPU')
    with IMAGE.open('rb') as f:
        trace.check_rows('after-nop', [(r.name, r.args, r.psr) for r in rows], syms, f, None)
    summary = matching(rows, syms)
    if follow:
        activation_record = activation(rows, irq, syms, summary)
    else:
        require(order[-1] == rows[-1].name == BSD and not irq and summary['bsd_entry'] == summary['io_cpu_start']+1 and
                not set(order).intersection(ACTIVATE[4:13]+[CONTROLLER, '_ml_install_interrupt_handler', ROOT_SEARCH]),
                'not the short observation')
        activation_record = None
    return {'pid': pid, 'filtered_cpu_rows': len(rows), 'matching': summary, 'activation': activation_record,
            'capture': {k: sha(d/k) for k in paths}, 'efi_normalized': rec['efi_normalized']}


def verify(ledger, *, follow, replay):
    prefix = 'ledger-cpu-root-' if follow else 'ledger-matching-'
    require(type(replay) is bool and type(follow) is bool and ledger.parent == WORK and
            re.fullmatch(prefix+r'[a-z0-9_]{8}', ledger.name) and cal.private(ledger), 'ledger')
    baseline = qualify()
    results = {k: inspect(ledger/k, k, baseline, follow=follow) for k in CASES}
    a, b = (v['efi_normalized'] for v in results.values())
    require(len({r['pid'] for r in results.values()}) == 2 and a != b and a | {method.TREE: b[method.TREE]} == b,
            'repeated PID or different EFI inputs')
    data = json.dumps(results, indent=2, sort_keys=True)+'\n'
    path = ledger/'verified.json'
    if replay:
        require(not path.is_symlink() and path.read_text() == data, 'replay mismatch')
    else:
        with path.open('x') as out:
            out.write(data)
    print('verified:', sha(path))
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--capture', action='store_true')
    action.add_argument('--replay', type=Path)
    parser.add_argument('--root-search', action='store_true', help='later fixed stop in a separate guest')
    args = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid() and shutil.disk_usage(WORK).free > 12 << 30, 'non-root and free space')
    verify(create(follow=args.root_search) if args.capture else args.replay.absolute(),
           follow=args.root_search, replay=not args.capture)
