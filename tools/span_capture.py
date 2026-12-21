"""Observe C2 in TCG up to first BSD root search or the invalid ADT's return to UniXNU."""
import contextlib
import os
import select
import shutil
import signal
import subprocess
import time

import lease
import lease_trace
import span_image as image
from r0 import require

import probe

LIMIT, SERIAL = 4 << 20, 64 << 10


def command(tmp, case):
    lease.private(tmp)
    require(case in image.CASES and not os.path.lexists(tmp/'vars.fd'), 'fixed span case and fresh variables required')
    graphics = image.CASES[case][0]
    qemu, share = lease.firmware()
    require(lease.digest(qemu) == image.QEMU, 'wrong QEMU build')
    cmd = probe.tcg_args(tmp, graphics, 1024)
    require(cmd == [qemu, '-machine', 'virt,accel=tcg,gic-version=3', '-cpu', 'cortex-a76', '-smp', '1', '-m', '1024',
                    '-nodefaults', '-no-reboot', '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-nic', 'none',
                    '-drive', f'if=pflash,unit=0,format=raw,readonly=on,file={share}/edk2-aarch64-code.fd',
                    '-drive', 'if=pflash,unit=1,format=raw,file=vars.fd',
                    '-drive', 'if=none,id=esp,format=raw,readonly=on,file=fat:synthetic',
                    '-device', 'virtio-blk-pci,drive=esp', *(['-device', 'ramfb'] if graphics else [])] and
            lease.digest(tmp/'vars.fd') == lease.FIRMWARE['edk2-arm-vars.fd'], 'unapproved span machine, firmware or media')
    cmd[cmd.index('-cpu')+1] = 'cortex-a710,cntfrq=19200000'
    cmd.extend(['-D', 'events.log', '-d', 'plugin,nochain', '-plugin', './span.bundle'])
    for event in lease_trace.EVENTS:
        cmd.extend(['-trace', 'enable='+event])
    lease.store(tmp/'argv.sha256', image.digest(b'\0'.join(map(os.fsencode, cmd))).encode())
    return cmd


def capture(tmp, case, files, binary):
    require(files == image.expected_files(case), 'wrong ESP for C2 span case')
    cmd = command(tmp, case)
    tree = image.check_tree(tmp, files)
    plugin = tmp/'span.bundle'
    require(plugin.resolve(strict=True) == plugin and plugin.is_file() and plugin.stat().st_nlink == 1 and
            plugin.stat().st_uid == os.getuid() and lease.digest(plugin) == binary and shutil.disk_usage(tmp).free > 11 << 30,
            'observer or free space')
    start = time.monotonic()
    reason = 'deadline'
    with (tmp/'events.log').open('x+b', buffering=0) as trace, (tmp/'console.log').open('xb') as console, \
            contextlib.closing(select.kqueue()) as queue:
        queue.control([select.kevent(trace.fileno(), filter=select.KQ_FILTER_VNODE, flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                                     fflags=select.KQ_NOTE_WRITE | select.KQ_NOTE_EXTEND)], 0)
        with subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.DEVNULL, stdout=console, stderr=subprocess.STDOUT) as proc:
            try:
                queue.control([select.kevent(proc.pid, filter=select.KQ_FILTER_PROC, flags=select.KQ_EV_ADD,
                                             fflags=select.KQ_NOTE_EXIT)], 0)
                tail = b''
                while (left := start+120-time.monotonic()) > 0:
                    if (shutil.disk_usage(tmp).free <= 10 << 30 or os.fstat(trace.fileno()).st_size > LIMIT or
                            os.fstat(console.fileno()).st_size > SERIAL):
                        reason = 'limit'
                        break
                    events = queue.control([], 2, min(1, left))
                    if any(e.filter != select.KQ_FILTER_VNODE or e.flags & select.KQ_EV_ERROR for e in events):
                        reason = 'unexpected exit or trace error'
                        break
                    if events:
                        data = tail+trace.read(LIMIT)
                        if any(word in data for word in (b'@error ', b'@_panic ', b'@_IOSetRecoveryBoot ', b'@_PEHaltRestart ')):
                            reason = 'failure'
                            break
                        if b'@back\n' in data or b'@end\n' in data:
                            reason = 'refused' if b'@back\n' in data else 'search'
                            break
                        tail = data[-32:]
            finally:
                proc.kill()
                proc.wait(timeout=10)
    print(case, 'TCG stopped:', reason, 'elapsed:', round(time.monotonic()-start, 2))
    require((tmp/'events.log').stat().st_size <= LIMIT and (tmp/'console.log').stat().st_size <= SERIAL, 'capture too large')
    ok = (reason == ('refused' if case == 'dirty-slot' else 'search') and
          proc.returncode == -signal.SIGKILL and lease.digest(tmp/'span.bundle') == binary and
          image.check_tree(tmp, files) == tree)
    return (tmp/'events.log').read_bytes(), (tmp/'console.log').read_bytes(), ok
