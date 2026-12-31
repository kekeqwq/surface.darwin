"""Exercise a bounded CPU0 CNTV-to-PPI27 line check on diskless QEMU virt."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from denali_smp_virt import QEMU_SHA
import efi
from lease import firmware
from r0 import require, sha
from sources import ROOT

LINE = re.compile(rb'GICv3 redistributor 0x([0-9a-f]+) interrupt 27 level changed to ([01])')
CASES = {
    'normal': (None, b'TIMER LINE PASS PPI27 PENDING THEN CLEAR; CNTV RESTORED\n'),
    'disarmed': ('DENALI_TIMER_SKIP_ARM', b'TIMER LINE TIMEOUT; CNTV RESTORED\n'),
    'ppi-enabled': ('DENALI_TIMER_PPI_BUSY', b'TIMER LINE REFUSE BUSY\n'),
    'timer-enabled': ('DENALI_TIMER_SOURCE_BUSY', b'TIMER LINE REFUSE BUSY\n'),
    'fault-before-arm': ('DENALI_TIMER_FAULT_PRE', b'TIMER LINE PRE-ARM FAULT; CNTV UNTOUCHED\n'),
    'fault-after-pending': ('DENALI_TIMER_FAULT_POST', b'TIMER LINE ARMED FAULT; CNTV RESTORED\n'),
    'fault-during-cleanup': ('DENALI_TIMER_FAULT_CLEANUP', b'TIMER LINE CLEANUP FAULT; RESTORE UNCONFIRMED\n'),
}


def observe(case, uart, trace):
    require(uart == CASES[case][1], f'{case}: wrong terminal receipt: {uart!r}')
    levels = [(int(cpu, 16), int(level)) for cpu, level in LINE.findall(trace)]
    fired = case in ('normal', 'fault-after-pending', 'fault-during-cleanup')
    require(levels == ([(0, 1), (0, 0)] if fired else []),
            f'{case}: wrong CPU0 PPI27 line: {levels}')
    require(not any(marker in trace for marker in (b'ICC_IAR', b'ICC_EOIR', b'generating SGI')),
            'unexpected acknowledge, EOI or SGI in the masked line control')
    return levels


def audit(obj, case):
    syms = subprocess.check_output([efi.LLVM/'llvm-nm', '--print-size', '--defined-only', obj], text=True, timeout=10)
    symbol, = re.findall(r'^([\da-f]+) ([\da-f]+) t timer_line_check$', syms, re.M)
    start, size = (int(v, 16) for v in symbol)
    text = subprocess.check_output([efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn',
                                    f'--start-address={start}', f'--stop-address={start+size}', obj], text=True, timeout=10)
    ops = [(op, args.strip().lower()) for op, args in re.findall(r'^\s*[\da-f]+:[ \t]+(\w+)[ \t]*([^\n]*)', text, re.M)]
    require(len(ops) > 70 and not any(op.startswith('st') or op in ('bl', 'blr', 'br', 'eret', 'hvc', 'smc', 'svc')
                                   for op, _ in ops), 'probe is not a no-store leaf')
    writes = ['cntv_cval_el0, x13', 'cntv_ctl_el0, x14', 'cntv_ctl_el0, xzr', 'cntv_cval_el0, x10', 'cntv_ctl_el0, x9']
    if case == 'disarmed':
        writes.remove('cntv_ctl_el0, x14')
    require([args for op, args in ops if op == 'msr'] == writes, 'unapproved system-register write')


def capture(qemu, run, case):
    run.mkdir()
    flag, _ = CASES[case]
    obj, image = run/'timer.o', run/'timer.elf'
    subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf', '-c', *([f'-D{flag}=1'] if flag else []),
                    ROOT/'probe/virt_timer_line.S', '-o', obj], check=True, timeout=20)
    audit(obj, case)
    subprocess.run([efi.LLD/'ld.lld', '-m', 'aarch64elf', '-Ttext=0x40080000', '-e', '_start', obj, '-o', image],
                   check=True, timeout=10)
    result = subprocess.run([qemu, '-machine', 'virt,gic-version=3', '-accel', 'tcg', '-cpu', 'cortex-a710,cntfrq=19200000',
                             '-smp', '1', '-m', '128', '-nodefaults', '-nic', 'none', '-display', 'none',
                             '-serial', 'stdio', '-monitor', 'none', '-kernel', image,
                             *[v for event in ('gicv3_redist_set_irq', 'gicv3_icc_iar0_read', 'gicv3_icc_iar1_read',
                                               'gicv3_icc_eoir_write', 'gicv3_icc_generate_sgi')
                               for v in ('-trace', f'enable={event}')]], stdin=subprocess.DEVNULL,
                            capture_output=True, check=True, timeout=12)
    (run/'uart.log').write_bytes(result.stdout)
    (run/'gic.log').write_bytes(result.stderr)
    return {'elf_sha256': sha(image), 'uart': result.stdout.decode().strip(), 'ppi27_levels': observe(case, result.stdout, result.stderr)}


def main():
    qemu, _ = firmware()
    require(os.geteuid() != 0 and sha(qemu) == QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    root = Path(tempfile.mkdtemp(prefix='timer-line-tcg-', dir=ROOT/'build'))
    print(root, flush=True)
    report = {case: capture(qemu, root/case, case) for case in CASES}
    for case in ('normal', 'fault-before-arm', 'fault-after-pending', 'fault-during-cleanup'):
        require(capture(qemu, root/f'repeat-{case}', case) == report[case], f'non-reproducible {case} witness')
    (root/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
