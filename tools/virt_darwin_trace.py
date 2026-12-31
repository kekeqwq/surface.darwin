"""Correlate TCG CPU checkpoints with an independent PL011 transcript. No device operations."""
import re
import struct

import apfs
import block
import c2
import data
import denali_smp_c2_tcg as smp
from r0 import require

PROMPT = 'denali> '
READY = 'supervisor ready; type help. Not macOS launchd.'
BANNER = '\nDenali / Darwin   |   TCG guest, volatile RAM root\n'
LOAD = ('_exec_activate_image', '_exec_mach_imgact', '_load_machfile', '_load_unixthread', '_load_code_signature')


def commands(nonce):
    require(re.fullmatch('[0-9a-f]{8}', nonce), 'serial challenge must be eight hex digits')
    return ('help', 'ticks', 'uname', 'id', 'ls', 'job', 'df', 'ram', 'data', 'data', 'echo '+nonce, 'ticks')


def dialogue(log, nonce, ncpu, mounted):
    require(log.count(BANNER) == 1 and 'panic(cpu' not in log, 'missing or repeated userspace banner or panic')
    banner = (BANNER+'Darwin 25.5.0  arm64   PID 1 running\nservice: fork + exec + pipe + wait4 OK\n'
              f'CPUs: {ncpu}   page bytes: 4096   memory MiB: 512\n'+READY+'\n')
    head, *replies = log.split(PROMPT)
    cmds = commands(nonce)
    require(head.endswith(banner) and len(replies) == len(cmds)+1 and not replies[-1], 'incomplete console session')
    version = re.findall(r'^Darwin Kernel Version 25\.5\.0: .+$', head, re.MULTILINE)
    require(len(version) == 1, 'missing kernel version')
    directory = 'apfs  /dev/disk1s1  rw' if mounted else 'hfs  root_device  ro'
    result = ('APFS: created, fsynced, read back 16 bytes via Data, unlinked (volatile)' if mounted
              else 'no APFS Data; no write attempted')
    expected = ('help  uname  id  ls  df  ticks  job  ram  data  echo TEXT', None, version[0],
                'pid=1 ppid=0 uid=0 gid=0', 'bin  boot.id  dev  mnt  private  System  usr  ',
                'child exited 23; boot ID verified', '/  hfs  root_device  ro\n/System/Volumes/Data  '+directory,
                'md0 is read-only', result, result, nonce, None)
    ticks = []
    for cmd, reply, answer in zip(cmds, replies[:-1], expected, strict=True):
        if cmd == 'ticks':
            match = re.fullmatch('ticks\ncompleted sleeps: ([1-9][0-9]*)\n', reply)
            require(match, 'invalid timer response')
            ticks.append(int(match[1]))
        else:
            require(reply == cmd+'\n'+answer+'\n', 'unexpected response to '+cmd+': '+repr(reply[:250]))
    require(ticks[1] >= ticks[0]+len(cmds)-2, 'timer failed to progress across console requests')
    return ticks


def user_rows(cpu, pcs):
    """Read exactly x0..x7 and the execution level at each traced user PC."""
    names = {pc: name for name, pc in pcs.items()}
    require(set(names.values()) == {'init_start', 'job_start', 'init_receipt', 'job_receipt'}, 'ambiguous EL0 PCs')
    rows = []
    for block_text in cpu.split(' PC=')[1:]:
        pc = int(block_text[:16], 16)
        if pc not in names:
            require(' EL0t ' not in block_text, 'unattributed EL0 checkpoint')
            continue
        regs = re.findall(r'\bX(0[0-7])=([0-9a-f]{16})\b', block_text)
        require([int(k) for k, _ in regs] == list(range(8)) and
                re.search(r'^PSTATE=[0-9a-f]{16} [^\n]* EL0t ', block_text, re.MULTILINE), 'receipt missing EL0 state')
        rows.append((names[pc], tuple(int(v, 16) for _, v in regs)))
    return rows


def bootstrap_receipts(boot_id, ncpu):
    require(len(boot_id) == 16 and boot_id != bytes(16), 'fixture ID')
    lo, hi = struct.unpack('<QQ', boot_id)
    rows = []

    def add(*words, origin='init_receipt'):
        rows.append((origin, words+(0,)*(8-len(words))))

    def child(pid):
        add(origin='job_start')
        add(0x20, pid, 1, lo, hi, origin='job_receipt')
        add(0x30, pid, 23 << 8, 16, 1)
        add(0x31, lo, hi, pid, 1)

    add(origin='init_start')
    add(1, 1, 0)
    add(2, 0, len(BANNER))
    add(3, int.from_bytes(b'Darwin', 'little'), int.from_bytes(b'25.5.0', 'little'), 0, 4096, ncpu, 512 << 20, 1)
    add(4, 1, lo, hi)
    child(2)
    child(3)
    return rows


def expected_receipts(boot_id, ncpu, mounted):
    rows = bootstrap_receipts(boot_id, ncpu)
    lo, hi = struct.unpack('<QQ', boot_id)

    def add(*words):
        rows.append(('init_receipt', words+(0,)*(8-len(words))))

    add(0x50, 30)
    for _ in range(2):
        if mounted:
            add(0x51, 1, lo, hi)
            add(0x52, 1, lo, hi, 16)
        else:
            add(0x51, 0)
    return rows


def verify_receipts(rows, boot_id, ncpu, mounted, ticks):
    reference = expected_receipts(boot_id, ncpu, mounted)
    lo, hi = struct.unpack('<QQ', boot_id)
    step = beats = 0
    for name, regs in rows:
        if name == 'init_receipt' and regs[0] == 0x40:
            beats += 1
            require(step >= 9 and regs == (0x40, beats, 1, lo, hi, 0, 0, 0), 'invalid or skipped wait')
        else:
            require(step < len(reference) and (name, regs) == reference[step], f'wrong EL0 checkpoint {step}: {name} {regs}')
            if step == 9:
                require(beats > ticks[0], 'second job before console request')
            step += 1
    require(step == len(reference) and beats >= ticks[1], 'incomplete EL0 ledger')
    return beats


def call_path(cpu, symbols, pcs, mounted, beats):
    names = {pc: key for key, pc in (symbols | pcs).items()}
    calls = [names.get(int(x, 16)) for x in re.findall('^ PC=([0-9a-f]{16}) ', cpu, re.MULTILINE)]
    steps = [*LOAD, 'init_start'] + ['_pipe', '_fork', '_execve', *LOAD, 'job_start', 'job_receipt', '_exit']*2
    require([k for k in calls if k in set(steps)] == steps, 'wrong loader, fork or exec call order')
    require(not set(calls).intersection(('_load_dylinker', '_cs_invalid_page', '_panic', '_panic_with_options',
                                        '_panic_trap_to_debugger')), 'unexpected dyld, signing failure or panic')
    after = calls[calls.index('init_start'):]
    require(after.count('_cnopen') == after.count('_getdirentries64') == 1 and after.count('_sysctl') == 6 and
            after.count('_getppid') == 4 and after.count('_statfs64') == 7 and after.count('_cnread') >= beats-1 and
            after.count('_select') >= beats and after.count('_cnwrite') > 30, 'missing user syscalls')
    # wait4 can start on either side of child exit, but must precede the parent's receipt.
    def receipt(n):
        return f' PC={pcs["init_receipt"]:016x} X00={n:016x} '

    def sequence(text, keys):
        return [key for x in re.findall('^ PC=([0-9a-f]{16}) ', text, re.MULTILINE) if (key := names.get(int(x, 16))) in keys]

    user = cpu.split(f' PC={pcs["init_start"]:016x} ', 1)[1]
    jobs = user.split(receipt(0x30))
    require(len(jobs) == 3 and after.count('_wait4') == 2, 'child boundary count')
    for interval in jobs[:2]:
        require(sorted(sequence(interval, ('_wait4', '_exit'))) == ['_exit', '_wait4'], 'job not reaped')
    intervals = user.split(receipt(0x51))[1:]
    require(len(intervals) == 2 and after.count('_fsync') == after.count('_unlink') == 2*mounted,
            'APFS userspace call counts')
    ios = []
    if mounted:
        op = ['_open', '_write', '_fsync', '_open', '_read', '_read', '_unlink', '_open']
        for part in intervals:
            interval, end, _ = part.partition(receipt(0x52))
            require(end and sequence(interval, op) == op and '_VNOP_FSYNC' in sequence(interval, ('_VNOP_FSYNC',)),
                    'file lifecycle or VFS fsync missing')
            ios.append(len(data.records(interval, symbols, data.REQUEST)))
        require(sum(ios) > 0, 'no RamBlock traffic during user file operations')
    else:
        require(not data.records(user, symbols, data.REQUEST), 'unexpected post-exec foreign-volume traffic')
    return ios


def verify_startup(log, cpu, report, symbols, init, mounted, *, stock=False):
    observed = c2.verify(log, cpu, report, symbols)
    required = c2.boot_steps()+['_mdevadd', '_mdevlookup', '_vfs_mountroot', '_mdevstrategy', '_IOSecureBSDRoot',
                                '_devfs_kernel_mount', '_serial_keyboard_init', '_bsdinit_task', '_load_init_program',
                                '_load_init_program_at_path', *LOAD]
    require([name for name in observed if name in required] == required and '_pl011_uart_init' in observed,
            'unexpected XNU startup order')
    mapping, = data.records(cpu, symbols, '_mdevadd')
    base = int(report['base'], 16)
    require(mapping[0] == 0xffffffff and mapping[2:] == (c2.MD_SIZE >> 12, 0) and
            base+report['bytes'] <= mapping[1] << 12 <= base+(512 << 20)-c2.MD_SIZE and
            data.records(cpu, symbols, '_mdevlookup')[0][0] == 0, 'wrong md0 mapping')
    require('BSD root: md0, major 3, minor 0' in log and 'hfs: mounted C2Scratch on device b(3, 0)' in log and
            re.findall(r'load_init_program: attempting to load ([^\n]+)', log) == [init] and
            re.findall(r'loaded external trust cache module: (\d+)', log) == list('012' if stock else '0123') and
            'completed loading external trust cache modules' in log and
            ('disk1s1 mount-complete volume TCGData' in log) == mounted, 'serial root, module or exec mismatch')
    return observed


def inspect(log, raw, report, symbols, pcs, boot_id, case, nonce, init):
    cpu = block.unique_entries(raw)
    stock, dual, mounted = case == 'stock', case == 'dual', case != 'foreign'
    observed = verify_startup(log, cpu, report, symbols, init, mounted, stock=stock)
    volume = apfs.verify_trace('match' if mounted else 'foreign', cpu, observed, symbols, userspace=not stock)
    pa, owned = re.search(r'DARWINBOOT: ARM64 va=0x\w+ pa=(0x\w+).*? owned=(0x\w+)', log).groups()
    path = smp.observe(cpu, symbols, int(pa, 16), int(owned, 16))
    irq = smp.observe_irq(cpu, symbols, dual)
    require(irq['secondary_processor_up'] == dual and irq['receipts'].get('ppi27_cpu0', 0) > 0,
            'wrong online CPUs or no timer')
    if dual:
        smp.verify_secondary(path)
    else:
        require(path == list(smp.SINGLE_PATH)+['_panic']*stock and not any('cpu1' in x for x in irq['receipts']),
                'unexpected single-CPU trace')
    rows = user_rows(cpu, pcs)
    result = {'case': case, 'fileset_sha256': report['sha256'], 'events': path, 'irq': irq, 'apfs': volume,
              'el0': len(rows)}
    if stock:
        require(not rows and PROMPT not in log and BANNER not in log and 'AMFI: code signature validation failed.' in log
                and 'The system only allows platform binaries' in log and 'check_signature[pid: 1]: error = 1' in log
                and '_psignal_with_reason' in observed and '_panic_trap_to_debugger' in observed,
                'stock fixture must reject the development program before EL0')
        return result | {'status': 'expected AMFI refusal'}
    ticks = dialogue(log, nonce, 1+dual, mounted)
    beats = verify_receipts(rows, boot_id, 1+dual, mounted, ticks)
    io = call_path(cpu, symbols, pcs, mounted, beats)
    return result | {'status': 'interactive Darwin', 'ticks': ticks, 'beats': beats, 'child_pids': [2, 3],
                     'ramblock_requests_in_user_windows': io, 'commands': list(commands(nonce))}
