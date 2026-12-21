"""Observe the isolated triad's parked CPU. A deadline, command count or panic alone is not a terminal result."""
import contextlib
import os
import select
import shutil
import signal
import subprocess
import time

import app
import c2
import guard
import pair
import restore_member
from r0 import require
from triad_fixture import MIB, SERIAL

EVENT, READ, STOP, LIMIT = ('_denali_triad_'+s for s in ('event', 'read', 'stop', 'limit'))
POINTS = (*(x for x in pair.POINTS if x not in (pair.EVENT, pair.READ)), EVENT, READ, STOP, LIMIT, app.CACHED,
          app.DIGEST, app.SELECT, *guard.Monitor.points(True))
REQUIRED = set(c2.STAGES).union(POINTS, ('init_set_result',))


def capture(cmd, tmp, symbols):
    require(set(symbols) == REQUIRED and cmd[cmd.index('-D')+1] == 'cpu.log' and cmd[cmd.index('-monitor')+1] == 'none' and
            cmd[cmd.index('-serial')+1] == 'stdio' and cmd[cmd.index('-smp')+1] == '1' and
            cmd[cmd.index('-d')+1] == 'cpu,nochain' and 'if=none,id=scratch,format=vmdk,readonly=on,file=mock.vmdk' in cmd and
            f'nvme,addr=0x3,serial={SERIAL},drive=scratch' in cmd, 'triad monitor and media contract')
    restore_member.room(tmp, 768*MIB)
    parked = f' PC={symbols[guard.SPIN]:016x} X00='.encode('ascii')
    started = time.monotonic()
    reason = 'deadline'
    with (tmp/'cpu.log').open('x+b', buffering=0) as trace, (tmp/'serial.log').open('xb') as serial, \
            contextlib.closing(select.kqueue()) as queue:
        queue.control([select.kevent(trace.fileno(), filter=select.KQ_FILTER_VNODE, flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                                     fflags=select.KQ_NOTE_WRITE | select.KQ_NOTE_EXTEND)], 0)
        with subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.DEVNULL, stdout=serial, stderr=subprocess.STDOUT) as proc:
            try:
                queue.control([select.kevent(proc.pid, filter=select.KQ_FILTER_PROC, flags=select.KQ_EV_ADD,
                                             fflags=select.KQ_NOTE_EXIT)], 0)
                deadline, finish, tail = started+300, None, b''
                while True:
                    now = time.monotonic()
                    if shutil.disk_usage(tmp).free <= restore_member.RESERVE+384*MIB or os.fstat(trace.fileno()).st_size > 96*MIB:
                        reason = 'space or trace limit'
                        break
                    if now >= (finish or deadline):
                        if finish:
                            reason = 'parked'
                        break
                    events = queue.control([], 2, min(1, (finish or deadline)-now))
                    if any(e.filter != select.KQ_FILTER_VNODE or e.flags & select.KQ_EV_ERROR for e in events):
                        reason = 'unexpected QEMU exit or trace error'
                        break
                    if events:
                        data = tail+trace.read()
                        if not finish and parked in data:
                            finish = time.monotonic()+3
                        tail = data[-len(parked):]
            finally:
                # As in the guard's timeout, do not inject a shutdown, reset or firmware event into the trace.
                if proc.returncode is None:
                    proc.kill()
                    proc.wait(timeout=10)
    print('TCG triad capture:', reason, 'elapsed seconds:', round(time.monotonic()-started, 1))
    return (tmp/'serial.log').read_bytes(), reason == 'parked' and proc.returncode == -signal.SIGKILL
