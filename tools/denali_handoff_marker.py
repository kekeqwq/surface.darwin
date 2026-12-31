"""Build an unbundled Denali post-handoff OLED marker; never writes media or boots it."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import denali_shadow_stage as stage
import efi
from r0 import require
from sources import ROOT


def wrap(code):
    require(type(code) is bytes and 0 < len(code) <= 4096-stage.ENTRY_OFFSET and len(code) % 4 == 0 and
            any(code[:4]), 'unexpected marker code size or entry')
    blank = stage.inert_macho()
    return blank[:stage.ENTRY_OFFSET]+code.ljust(4096-stage.ENTRY_OFFSET, b'\0')


def check_vectors(code):
    offset = 2048-stage.ENTRY_OFFSET
    require(len(code) == offset + 2048 and (stage.BASE_VA + stage.ENTRY_OFFSET + offset) % 2048 == 0,
            'vector table does not exactly fill the end of the marker page')
    targets = []
    for index in range(16):
        pc = offset + index * 128
        word, = struct.unpack_from('<I', code, pc)
        require(word >> 26 == 5, 'vector must branch directly')
        delta = word & 0x3ffffff
        if delta & (1 << 25):
            delta -= 1 << 26
        target = pc + 4 * delta
        require(0 <= target < offset, 'vector branch outside marker code')
        targets.append(target)
    require(targets[0] != targets[1] and targets[0] == targets[4] and
            all(target == targets[1] for index, target in enumerate(targets) if index not in (0, 4)),
            'wrong synchronous vector or terminal fallback')


def assemble(work, *, simd=False, gic=False, timer=False, probe=False, wake=False, clear=False,
             clear_active=False, snapshot=False, mask=False, dwell=False, route=False, icc=False,
             syndrome=False, bpr=False, echo=False, iidr=False, pair=False, tcg=False, fault=None):
    require(sum((simd, gic, timer, probe, pair)) <= 1 and (not wake or probe) and
            (not clear or wake) and (not clear_active or clear) and (not snapshot or (wake and not clear)) and
            (not mask or snapshot) and (not dwell or mask) and (not route or (snapshot and not mask)) and
            sum((icc, iidr)) <= int(route) and (not syndrome or icc) and sum((bpr, echo)) <= int(syndrome) and
            (gic or timer or probe or pair or not tcg) and
            (fault is None or (tcg and (gic and fault in ('undefined', 'data') or
                                       mask and fault in ('pre', 'post', 'cleanup') or
                                       dwell and fault in ('partial', 'budget') or
                                       route and not iidr and fault == 'group' or
                                       icc and fault in ('no-gic', 'no-sre', 'icc') or
                                       timer and fault in ('pre', 'post', 'cleanup', 'disarmed')))),
            'invalid marker variant')
    obj, blob = work/'marker.o', work/'marker.text'
    flags = [f'-D{name}=1' for name, use in (('DENALI_SIMD_MARKER', simd), ('DENALI_GIC_MARKER', gic),
                                            ('DENALI_GIC_TC', tcg), ('DENALI_GIC_FAULT', fault == 'undefined'),
                                            ('DENALI_GIC_DATA_ABORT', fault == 'data'),
                                            ('DENALI_TIMER_MARKER', timer), ('DENALI_TIMER_PROBE_MARKER', probe),
                                            ('DENALI_TIMER_WAKE', wake), ('DENALI_TIMER_CLEAR', clear),
                                            ('DENALI_TIMER_CLEAR_ACTIVE', clear_active),
                                            ('DENALI_TIMER_SNAPSHOT', snapshot), ('DENALI_TIMER_MASK', mask),
                                            ('DENALI_TIMER_ROUTE', route), ('DENALI_TIMER_PAIR', pair),
                                            ('DENALI_TIMER_ROUTE_ABORT', fault == 'group'), ('DENALI_TIMER_IIDR', iidr),
                                            ('DENALI_TIMER_ICC', icc), ('DENALI_TIMER_SYNDROME', syndrome),
                                            ('DENALI_TIMER_BPR', bpr or echo), ('DENALI_TIMER_ECHO', echo),
                                            ('DENALI_ICC_ABORT', fault == 'icc'),
                                            ('DENALI_ICC_NO_GIC', fault == 'no-gic'),
                                            ('DENALI_ICC_NO_SRE', fault == 'no-sre'),
                                            ('DENALI_TIMER_DWELL', dwell),
                                            ('DENALI_TIMER_DWELL_ABORT', fault == 'partial'),
                                            ('DENALI_TIMER_DWELL_STALL', fault == 'budget'),
                                            ('DENALI_TIMER_SKIP_ARM', fault == 'disarmed'),
                                            ('DENALI_TIMER_FAULT_PRE', fault == 'pre'),
                                            ('DENALI_TIMER_FAULT_POST', fault == 'post'),
                                            ('DENALI_TIMER_FAULT_CLEANUP', fault == 'cleanup')) if use]
    subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf', '-c',
                    *flags, ROOT/'probe/denali_handoff_marker.S',
                    '-o', obj], check=True, timeout=20)
    relocs = subprocess.check_output([efi.LLVM/'llvm-readobj', '--relocations', obj], text=True, timeout=10)
    require(re.search(r'Relocations \[\s*\]', relocs) is not None, 'marker must be position independent')
    asm = subprocess.check_output([efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', obj], text=True, timeout=10)
    ops = re.findall(r'^\s*[0-9a-f]+:[ \t]+([a-z]+)\b([^\n]*)', asm, re.M)
    stores = ['str', 'str'] if simd else ['str']
    reads = ['x9, currentel', 'x9, sctlr_el1']
    writes = []
    if simd:
        reads += ['x21, vbar_el1', 'x22, cpacr_el1', 'x23, esr_el1', 'x23, elr_el1']
        writes = ['daifset, #0xf', 'vbar_el1, x23', 'cpacr_el1, x23', 'cpacr_el1, x22', 'vbar_el1, x21']
        require([arg.strip() for op, arg in ops if op in ('mov', 'umov') and 'v0.d[' in arg] ==
                ['x1, v0.d[0]', 'x2, v0.d[1]'] and [op for op, _ in ops].count('movi') == 2,
                'missing SIMD known-answer calculation')
    if gic:
        stores += ['str'] * 16
        reads += ['x28, mpidr_el1', 'x21, vbar_el1', 'x28, esr_el1']
        writes = ['daifset, #0xf', 'vbar_el1, x28', 'vbar_el1, x21']
        require([arg.strip() for op, arg in ops if op.startswith('st')] ==
                ['w16, [x15], #0x4'] + ['w28, [x27], #0x4'] * 16 and
                [(op, arg.strip()) for op, arg in ops if op in ('ldr', 'ldur') and '[x28' in arg] ==
                [('ldr', 'w24, [x28]'), ('ldur', 'x24, [x28, #0x1]') if fault == 'data' else ('ldr', 'x24, [x28]'),
                 ('ldr', 'x24, [x28]')], 'GIC marker touch set changed')
    flow = [arg.strip() for op, arg in ops if op in ('bl', 'blr', 'br', 'ret', 'eret', 'svc', 'smc', 'hvc')]
    if pair:
        reads.append('x1, daif')
        stores += ['str', 'str']
        require([a.strip() for op, a in ops if op.startswith('st')] ==
                ['w16, [x15], #0x4', 'w27, [x25], #0x4', 'w22, [x25], #0x4'] and
                [a.strip() for op, a in ops if op.startswith('ld') and '[x3' in a] ==
                ['x4, x5, [x3]', 'x6, x7, [x3, #0x10]', 'x8, x9, [x3, #0x20]', 'x10, x11, [x3, #0x30]'] and
                [a.split('//')[0].strip() for op, a in ops if op == 'sub' and a.strip().startswith('x3,')] ==
                ['x3, x0, #0x1, lsl #12'], 'unexpected PAIR record or framebuffer access')
    if probe:
        targets = ['w16, [x15], #0x4']
        if snapshot:
            targets.append('w27, [x25], #0x4')
            offsets = [0xc04, 0x100, 0x200, 0x300]
            if route:
                if iidr:
                    require([a.strip() for op, a in ops if op == 'ldr' and '[x0' in a][-4:] ==
                            ['x2, [x0, #0x8]', 'w2, [x0, #0x14]', 'w2, [x0, #0x14]', 'w4, [x0, #0x4]'],
                            'wrong IIDR redistributor access')
                else:
                    offsets.append(0x80)
                if icc:
                    offsets.append(0x418)
                    require([a.strip() for op, a in ops if op == 'ldr' and '[x0' in a][-4:] ==
                            ['x2, [x0, #0x8]', 'w2, [x0, #0x14]', 'w2, [x0, #0x14]', 'w2, [x0]'],
                            'wrong ICC redistributor access')
                base = 0x08000000 if tcg else 0x17000000
                require([a.strip().split('//')[0].strip() for op, a in ops
                         if op == 'mov' and a.strip().startswith('x3,')] == [f'x3, #{base:#x}'] and
                        [a.strip() for op, a in ops if op == 'ldr' and '[x3' in a] ==
                        (['w5, [x3, #0x8]'] if iidr else []) + ['w2, [x3]', 'w2, [x3, #0x4]'],
                        'wrong route distributor read')
            if mask:
                offsets += [0x200, 0xc04, 0x100, 0x300, 0x200]
            require([arg.strip() for op, arg in ops if op == 'ldr' and '[x1,' in arg] ==
                    [f'w2, [x1, #{offset:#x}]' for offset in offsets], 'unexpected snapshot SGI/PPI access')
        if clear_active:
            targets += ['w27, [x25, #0x50]', 'w28, [x25, #0xa0]']
        targets.append('w22, [x25], #0x4')
        if wake:
            targets.append('w2, [x0, #0x14]')
        if clear:
            targets.append('w2, [x1, #0x280]')
        if clear_active:
            targets.append('w2, [x1, #0x380]')
        stores = ['str'] * len(targets)
        reads += ['x21, vbar_el1', 'x23, elr_el1', 'x2, daif', 'x2, currentel', 'x2, mpidr_el1',
                  'x2, cntfrq_el0'] + ['x2, cntv_ctl_el0'] * (2 if clear else 1)
        writes = ['daifset, #0xf', 'vbar_el1, x22', 'vbar_el1, x21']
        if icc:
            reads += ['x2, id_aa64pfr0_el1', 'x2, icc_sre_el1', 'x2, icc_pmr_el1', 'x2, icc_rpr_el1',
                      'x2, icc_igrpen1_el1', 'x2, icc_ctlr_el1',
                      'x3, icc_ctlr_el1' if echo else 'x3, icc_bpr1_el1' if bpr else 'x2, icc_hppir1_el1']
        if syndrome:
            reads += ['x23, elr_el1', 'x5, esr_el1']
        calls = ['bl'] + (['eret'] if mask else []) + ['ret'] * (3 if snapshot else 8)
        if mask:
            if dwell:
                reads += ['x5, cntvct_el0', 'x6, cntvct_el0']
            reads += ['x10, cntv_cval_el0', 'x9, cntv_ctl_el0', 'x12, cntv_ctl_el0']
            if dwell:
                reads += ['x5, cntvct_el0', 'x5, cntvct_el0', 'x16, cntvct_el0',
                          'x12, cntv_ctl_el0', 'x12, cntv_cval_el0']
            reads += ['x12, cntv_ctl_el0', 'x12, cntv_cval_el0']
            if dwell:
                reads += ['x5, cntvct_el0', 'x6, cntvct_el0']
            writes = ['daifset, #0xf', 'vbar_el1, x22', 'elr_el1, x24', 'vbar_el1, x21',
                      'cntv_ctl_el0, x11', 'cntv_ctl_el0, x9']
        require([arg.strip() for op, arg in ops if op.startswith('st')] == targets and
                len(flow) == len(calls) and flow[0].endswith('<timer_preflight_check>') and
                [op for op, _ in ops if op in ('bl', 'ret', 'eret')] == calls and
                [arg.strip() for op, arg in ops if op == 'ldur'] ==
                (['x17, [x1, #0x1]'] if fault in ('pre', 'post', 'cleanup', 'partial', 'group', 'icc') else []), 'probe marker audit')
        for i, (op, arg) in enumerate(ops):
            if op == 'str' and arg.strip().startswith('w2, [x1,'):
                require(ops[i-1][0] == 'mov' and ops[i-1][1].split('//')[0].strip() == 'w2, #0x8000000'
                        and ops[i+1][0] == 'dsb' and ops[i+1][1].strip() == 'sy',
                        'GICR clear must be single-bit PPI27 W1C followed by DSB SY')
    if timer:
        stores += ['str']
        reads += ['x21, vbar_el1', 'x2, daif', 'x2, currentel', 'x2, mpidr_el1', 'x9, cntv_ctl_el0',
                  'x10, cntv_cval_el0', 'x11, cntfrq_el0', 'x12, cntvct_el0', 'x14, cntv_ctl_el0',
                  'x14, cntvct_el0', 'x12, cntvct_el0', 'x14, cntvct_el0', 'x14, cntv_cval_el0',
                  'x14, cntv_ctl_el0', 'x23, esr_el1', 'x23, elr_el1']
        writes = ['daifset, #0xf', 'vbar_el1, x22', 'cntv_cval_el0, x13', 'cntv_ctl_el0, x14',
                  'cntv_ctl_el0, xzr', 'cntv_cval_el0, x10', 'cntv_ctl_el0, x9', 'elr_el1, x24', 'vbar_el1, x21']
        if fault == 'disarmed':
            writes.remove('cntv_ctl_el0, x14')
        require([arg.strip() for op, arg in ops if op.startswith('st')] == ['w16, [x15], #0x4', 'w22, [x25], #0x4'] and
                flow == ['0x148 <timer_line_check>', '', '', '', '', ''] and
                [op for op, _ in ops if op in ('bl', 'ret', 'eret')] == ['bl', 'ret', 'ret', 'ret', 'ret', 'eret'] and
                [arg.strip() for op, arg in ops if op == 'ldur'] ==
                (['x17, [x1, #0x1]'] if fault in ('pre', 'post', 'cleanup') else []), 'timer marker audit')
    require([op for op, _ in ops if op.startswith('st')] == stores and (timer or probe or not flow) and
            [arg.strip().lower() for op, arg in ops if op == 'mrs'] == reads and
            [arg.strip().lower() for op, arg in ops if op == 'msr'] == writes and
            any(op == 'wfe' for op, _ in ops), 'unexpected marker side effect, call or entry guard')
    subprocess.run([efi.LLVM/'llvm-objcopy', '-O', 'binary', '--only-section=.text', obj, blob], check=True, timeout=10)
    code = blob.read_bytes()
    if simd or gic or timer or probe:
        check_vectors(code)
    if probe:
        addr = 0x080a0000 if tcg else 0x17080000
        require([args.strip().split('//')[0].strip() for op, args in ops if op == 'mov' and args.strip().startswith('x0,')] ==
                [f'x0, #{addr:#x}'], 'wrong probe redistributor address')
    if timer:
        addr = 0x080a0000 if tcg else 0x17080000
        require([args.strip().split('//')[0].strip() for op, args in ops if op == 'mov' and args.strip().startswith('x0,')] ==
                [f'x0, #{addr:#x}'], 'wrong timer redistributor address')
    if gic:
        addresses = (0x08000004, 0x080a0008, 0x080c0008) if tcg else (0x17000004, 0x17080008, 0x170c0008)
        require(all(code.count(struct.pack('<Q', addr)) == 1 for addr in addresses), 'wrong GIC read addresses')
    return wrap(code)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--simd', action='store_true', help='build separate post-EBS SIMD diagnostic')
    parser.add_argument('--gic', action='store_true', help='build separate post-EBS GIC type survey')
    parser.add_argument('--timer', action='store_true', help='build separate post-EBS timer-line marker')
    parser.add_argument('--probe', action='store_true', help='build separate read-only PPI27 precondition probe')
    args = parser.parse_args()
    require(os.geteuid() != 0, 'non-root local build only')
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as other:
        work = Path(tempfile.mkdtemp(prefix='denali-handoff-marker-', dir=ROOT/'build'))
        flags = {'simd': args.simd, 'gic': args.gic, 'timer': args.timer, 'probe': args.probe}
        payload = assemble(work, **flags)
        require(assemble(Path(other), **flags) == payload, 'marker rebuild differs')
        out = work/('simd-marker.macho' if args.simd else 'gic-marker.macho' if args.gic else
                    'timer-marker.macho' if args.timer else 'timer-probe.macho' if args.probe else 'marker.macho')
        with out.open('xb') as f:
            f.write(payload)
            os.fchmod(f.fileno(), 0o400)
        print(f'{hashlib.sha256(payload).hexdigest()}  {out}')
    print('Unbundled synthetic marker only; no EFI driver, boot media or firmware execution')


if __name__ == '__main__':
    main()
