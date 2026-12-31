"""TCG-only shutdown and same-process RESET. One reboot must lead to a second complete guest."""
import re

import data
from r0 import require

CASES = ('create', 'drop', 'empty')
OFF, RESET = 0x84000008, 0x84000009
TRACE = ('qemu_system_shutdown_request', 'qemu_system_powerdown_request', 'virtio_blk_handle_write')
PSCI = re.compile(r'^arm_psci_call PSCI Call x0=0x([0-9a-f]{16}) x1=0x([0-9a-f]{16}) '
                  r'x2=0x0{16} x3=0x0{16} cpuid=0x0$', re.MULTILINE)
PATH = ('_reboot', '_mac_system_check_reboot', '_reboot_kernel', '_IOSystemShutdownNotification', '_proc_shutdown',
        '_sync', '_IOSystemShutdownNotification', '_vfs_unmountall', '_IOSystemShutdownNotification', '_proc_shutdown',
        '_vfs_unmountall', '_dounmount', '_VFS_UNMOUNT', '_dounmount', '_VFS_UNMOUNT', '_count_busy_buffers',
        '_if_down_all', '_host_reboot', '_halt_all_cpus', '_PEHaltRestart', '_PEHaltRestartInternal',
        '_cycle_action', '_sp11_power_dispatch', '_cycle_invoke', '_cycle_hvc')


ROLL = ('create', 'reopen', 'drop', 'empty')


def command(case, *, rolling=False):
    require(type(rolling) is bool, 'unknown reset mode')
    if rolling:
        require(case in ROLL, 'invalid rolling boot')
        return 'off' if case == 'empty' else 'restart'
    require(case in (*CASES, 'bad-claim'), 'unknown cycle step')
    return 'restart' if case == 'empty' else 'off'


def split_reset(log, cpu, *, rolling=False):
    # A reset request by itself is not a reboot. Split at two independent
    # boundaries, then require a complete firmware-to-PID-1 proof per boot.
    require(type(rolling) is bool, 'unknown reset mode')
    count = len(ROLL) if rolling else 2
    banner = 'UEFI firmware (version edk2-'
    require(log.count(banner) == count and log.count('UNIXNU: UniXNU 0.1.0 starting') == count,
            'firmware did not restart')
    calls = list(PSCI.finditer(cpu))
    require(len(calls) == 6*count, 'incomplete PSCI sequences')
    start = left = 0
    boots = []
    for offset in range(6, len(calls), 6):
        prev, new = calls[offset-1:offset+1]
        require(int(prev[1], 16) == RESET and int(new[1], 16) == 0x80000000 and
                cpu[prev.end():new.start()] == '\n', 'missing reset or next firmware PSCI sequence')
        split = log.index(banner, log.index(banner, start)+len(banner))
        boots.append((log[start:split], cpu[left:new.start()]))
        start, left = split, new.start()
    return (*boots, (log[start:], cpu[left:]))


def check_serial(log, case, *, rolling=False):
    reset = command(case, rolling=rolling) == 'restart'
    require(log.count('TCG: PSCI power via HVC ready\n') == 1 and
            not any(x in log for x in ('panic(cpu', 'Quick reboot...', 'giving up', 'Halt/Restart Timed Out')),
            'not a normal PSCI boot')
    marker = 'denali> '+command(case, rolling=rolling)+'\n'
    require(log.count(marker) == 1, 'missing or duplicated guest power command')
    start, ending = log.split(marker)
    require(ending.startswith('power: normal '+('restart' if reset else 'halt')+'\n') and
            'denali>' not in ending and 'DARWINBOOT:' not in ending, 'unexpected power reply')
    # In this fixture only the volatile root and devfs remain at global shutdown.
    for line in ('syncing disks... Killing all processes ', 'vfs_unmountall(nonsystem) start',
                 'vfs_unmountall(nonsystem) end', 'Killing all processes ', 'continuing',
                 'vfs_unmountall(system) start', 'unmount(0) /dev', 'unmount(0) /',
                 'hfs: unmount initiated on C2Scratch on device b(3, 0)', 'vfs_unmountall(system) end', 'done',
                 'MACH Reboot' if reset else 'CPU halted'):
        _, sep, ending = ending.partition(line+'\n')
        require(sep, 'missing shutdown stage: '+line)
    require('No _nvramController' in ending and '[Event: sync] completed with ret=e00002d8' in ending,
            'unexpected NVRAM path; no controller expected')
    return start+'denali> '


def check_psci(cpu, reset):
    calls = [(int(a, 16), int(b, 16)) for a, b in PSCI.findall(cpu)]
    expected = [(0x80000000, 0), (0x84000050, 0), (0x84000000, 0), (0x8400000a, OFF), (0x8400000a, RESET),
                (RESET if reset else OFF, 0)]
    require(calls == expected and cpu.count('arm_psci_call') == len(calls), 'PSCI probe or final call drift')
    outcome = 'qemu_system_shutdown_request reason=6'
    require([line for line in cpu.splitlines() if 'qemu_system_' in line] == ([] if reset else [outcome]) and
            (reset or cpu.rfind(outcome) > cpu.rfind('arm_psci_call')) and 'virtio_blk_handle_write' not in cpu,
            'unexpected VM stop, host powerdown or FAT mutation')
    return calls[2:]


def verify(cpu, s, pcs, case, rows, *, rolling=False):
    reset = command(case, rolling=rolling) == 'restart'
    how = 0 if reset else 8
    action = int(reset)
    require(rows and rows[-1] == ('init_receipt', (0x65, how, 1, 0, 0, 0, 0, 0)), 'no EL0 power receipt')
    head, tail = cpu.split(f' PC={pcs["init_receipt"]:016x} X00=0000000000000065 ')
    forbidden = ('_sp11_power_install_platform', '_sp11_psci_invoke', '_IOSetRecoveryBoot')
    require(not any(data.records(cpu, s, key) for key in forbidden) and
            not any(data.records(head, s, key) for key in ('_reboot', '_reboot_kernel', '_cycle_action', '_host_reboot')),
            'board wrapper, recovery, or early shutdown')
    watched = {s[name]: name for name in PATH}
    sequence = tuple(watched[n] for raw in re.findall(r'^ PC=([0-9a-f]+)', tail, re.MULTILINE)
                     if (n := int(raw, 16)) in watched)
    require(sequence == PATH, 'shutdown order: '+str(sequence))

    def records(name):
        return data.records(tail, s, name)

    require(records('_mac_system_check_reboot')[0][1] == how and records('_reboot_kernel')[0][:2] == (how, 0) and
            [r[:2] for r in records('_IOSystemShutdownNotification')] == [(how, i) for i in range(3)] and
            all([r[0] for r in records(k)] == [1, 0] for k in ('_proc_shutdown', '_vfs_unmountall')) and
            records('_sync')[0][:3] == (0, 0, 0), 'quick, nosync, or missing shutdown stage')
    mounts = [r[:2] for r in records('_dounmount')]
    scratch = data.records(head, s, '_safedounmount')
    require(len(scratch) == int(case != 'bad-claim') and all(r[0] and not r[1] for r in scratch) and
            len({*(r[0] for r in scratch), *(mp for mp, _ in mounts)}) == len(scratch)+2 and
            mounts == [r[:2] for r in records('_VFS_UNMOUNT')] and all(mp and flags == 0x80000 for mp, flags in mounts),
            'global MNT_FORCE must never target the earlier normally detached APFS scratch')
    states = data.records(cpu, s, '_cycle_observe')
    require(states == data.records(head, s, '_cycle_observe') == data.records(head, s, '_denali_commit_event') and
            [r[0] for r in states] == [1, 2, 3] and states[-1][-1] == 1,
            'no controller stop receipt before power request')
    require(records('_host_reboot')[0][1] == how and all(records(k)[0][0] == action for k in (
            '_halt_all_cpus', '_PEHaltRestart', '_PEHaltRestartInternal', '_cycle_action')) and
            records('_sp11_power_dispatch')[0][:3] == (action, 1, 1) and
            records('_cycle_invoke')[0][0] == (RESET if reset else OFF), 'wrong power dispatch')
    calls = check_psci(cpu, reset)
    # Bind each XNU-side call to its own QEMU trace event, not just the total count.
    windows = cpu.split(f' PC={s["_cycle_hvc"]:016x} ')
    require(len(windows) == 5 and windows[0].count('arm_psci_call') == 2 and
            all(w.count('arm_psci_call') == 1 for w in windows[1:]) and
            [r[:2] for r in data.records(cpu, s, '_cycle_hvc')] == calls and
            len(data.records(head, s, '_cycle_install')) == 1 and tail.count('arm_psci_call') == 1,
            'wrong HVC call or installer')
    return {'how': how, 'action': action, 'psci': hex(calls[-1][0]), 'normal_sync': True,
            'scratch_flags': 0 if scratch else None, 'global_flags': [flags for _, flags in mounts],
            'nvram_sync': 'kIOReturnNotReady', 'guest_exit': 'warm reset' if reset else 'powered off'}
