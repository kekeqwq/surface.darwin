"""Terminate a diskless TCG run on observed test completion, before unrelated missing-root recovery."""
import contextlib
import re
import select
import subprocess
import time

from hid_fixture import CASES
from r0 import require


# A stopping condition, not a success oracle. The final, uncut log must independently pass hid.validate.
class Boundary:
    def __init__(self, symbols, prefix):
        cases = {'hid-'+single+case: case for single in ('', 'single-') for case in CASES}
        require(prefix in cases, 'unknown HID monitor mode')
        self.disabled = cases[prefix] == 'disabled'
        self.names = {symbols[k]: k for k in ('_IOFindBSDRoot', '_sp11_sam_hid_device_probe', '_denali_hid_event',
                                               '__ZN9IOService6detachEPS_', '_panic', '_panic_with_options',
                                               '_panic_trap_to_debugger', '_IOSetRecoveryBoot', '_PEHaltRestart')}
        self.probed = self.root = self.closed = self.detached = self.fatal = False
        self.client = None
        self.tail = b''

    def feed(self, data):
        lines = (self.tail+data).split(b'\n')
        self.tail = lines.pop()
        for line in lines:
            hit = re.fullmatch(rb' PC=([a-f0-9]{16}) X00=([a-f0-9]{16}) X01=([a-f0-9]{16})', line)
            if not hit:
                continue
            pc, a, b = (int(s, 16) for s in hit.groups())
            name = self.names.get(pc)
            if name == '_sp11_sam_hid_device_probe':
                self.probed = True
            elif name == '_IOFindBSDRoot':
                self.root = True
            elif name == '_denali_hid_event':
                if a == 9:
                    self.client = b
                if a == 10:
                    self.closed = True
            elif name == '__ZN9IOService6detachEPS_':
                if self.closed and self.client == a and b:
                    self.detached = True
            elif name:
                self.fatal = True
        return self.probed and self.root and (self.disabled or self.detached)


def capture(cmd, tmp, symbols, prefix):
    """macOS kqueue watches the actual TCG log. No polling, guest edits, trace truncation or monitor input from callers."""
    state = Boundary(symbols, prefix)
    require(cmd[cmd.index('-D')+1] == 'cpu.log' and cmd[cmd.index('-monitor')+1] == 'none' and
            cmd[cmd.index('-serial')+1] == 'stdio' and cmd[cmd.index('-smp')+1] == '1', 'HID monitor command')
    cmd[cmd.index('-monitor')+1] = 'stdio'
    cmd[cmd.index('-serial')+1] = 'file:serial.log'
    with (tmp/'cpu.log').open('x+b', buffering=0) as trace, (tmp/'monitor.log').open('xb') as log, \
            contextlib.closing(select.kqueue()) as queue:
        queue.control([select.kevent(trace.fileno(), filter=select.KQ_FILTER_VNODE, flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                                     fflags=select.KQ_NOTE_WRITE | select.KQ_NOTE_EXTEND)], 0)
        with subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT) as proc:
            try:
                queue.control([select.kevent(proc.pid, filter=select.KQ_FILTER_PROC, flags=select.KQ_EV_ADD,
                                             fflags=select.KQ_NOTE_EXIT)], 0)
                deadline, finish = time.monotonic()+120, None
                while (remaining := (finish or deadline)-time.monotonic()) > 0:
                    events = queue.control([], 2, remaining)
                    if not events:
                        break
                    require(all(e.filter == select.KQ_FILTER_VNODE and not e.flags & select.KQ_EV_ERROR for e in events),
                            'unexpected QEMU exit or trace monitor failure')
                    done = state.feed(trace.read())
                    if state.fatal:
                        break
                    if done and not finish:
                        finish = time.monotonic()+3  # retain a tail for late reports or a failing teardown
                proc.communicate(b'stop\nquit\n', timeout=10)
                require(proc.returncode == 0, 'HID monitor termination failed')
                print('HID observation:', 'fatal' if state.fatal else 'complete' if finish else 'deadline')
            finally:
                if proc.returncode is None:
                    proc.kill()
                    proc.wait(timeout=10)
    return (tmp/'serial.log').read_bytes(), bool(finish and not state.fatal)
