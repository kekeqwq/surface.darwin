"""Exercise the original ticket PID 1 restart request on three fresh synthetic media.

Keep -no-reboot: observe the normal reset request or the original XNU halt loop,
not a second firmware launch. The FIFO bounds output even on the self-branch.
"""
import json
import os
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import zlib
from pathlib import Path

import apfs
import virt_detach as detach
import virt_detach_io as base
import virt_late_io as last
from r0 import require, sha
from sources import ROOT
from virt_detach_io import (
    BASE,
    FILES,
    LIMIT,
    WORK,
    c2,
    commit,
    fault,
    guest,
    rng,
    store,
)

PREFIX = 'ledger-restart-gate-'
CASES = ('eio', 'late', 'clean')
CONFIG = base.RULE | {'late': last.RULE}
REFERENCE = ROOT/'evidence/darwin-last-read-tcg.json'
PIN = '3527e3bbfa58015ffc76173a0b28438a0c08dca7e1202956ed60fac761209e37'
ACTION, HALT, INVOKE = 0x4eeb53c, 0x4b9804c, 0x4eeb5ac
POINTS = {'gate.type': ACTION+0xc, 'gate.ram': ACTION+0x18, 'gate.ready': ACTION+0x30,
          'gate.other': ACTION+0x40, 'gate.deny': ACTION+0x28, 'gate.allow': ACTION+0x4c,
          'halt.spin': HALT+0x38, 'final.read': 0x5258a9c, 'final.flush': 0x5258c54}


def sites(s, img):
    for name, offset, size, pin in (
            ('_cycle_action', ACTION, 112, '80ecb5b24c553fec39559565c498c3b3c074c72f52a4a95906ccb329156239d9'),
            ('_halt_all_cpus', HALT, 60, 'edd0ce68a5cb6ca99c05a2213e8d2cb3bd173db37a63b8ba33db7dcce5160d04'),
            ('_cycle_invoke', INVOKE, 100, '9a92109de3b1b578d517f962700e069d75f0c380d510363a376ed94e82306bf8')):
        require(s[name] == BASE+offset and apfs.hash_bytes(img[offset:offset+size]) == pin, 'wrong power gate: '+name)
    base.branch(img, HALT+0x34, s['_PEHaltRestart']-BASE)
    base.branch(img, HALT+0x38, HALT+0x38, 5)
    base.branch(img, ACTION+0x6c, s['_sp11_power_dispatch']-BASE, 5)
    base.branch(img, INVOKE+0x3c, s[base.loss.t.FINISH]-BASE)
    base.branch(img, INVOKE+0x4c, s['_cycle_hvc']-BASE)
    base.branch(img, POINTS['final.read']-4, s[last.READ]-BASE)
    base.branch(img, POINTS['final.flush']-4, s[last.FLUSH]-BASE)
    require(img[ACTION+0x28:ACTION+0x30].hex() == '00008012c0035fd6' and
            not set(POINTS).intersection(s) and not set(s.values()).intersection(BASE+x for x in POINTS.values()),
            'deny is not mov w0,#-1; ret or symbol overlap')
    return {name: BASE+offset for name, offset in POINTS.items()}


def recipe(tmp, case, token):
    require(case in CASES and sha(REFERENCE) == PIN and sha(WORK/'virt-commit/virt_power.inc') ==
            '3acec8e694bc72e75ae0127acdd6dbef1c96df02c8159d08aead9effa2bbdc04', 'unknown reset gate inputs')
    rec = base.recipe(tmp, 'eio' if case == 'eio' else 'clean', token)
    _, s, pcs = rec['inputs']
    cmd = rec['argv']
    pos = cmd.index('-dfilter')+1
    # detach appends its 23 continuations/symbols after the original EL0 PCs.
    extra = len(base.EXTRA)+len(base.CALLS)+1
    addresses = list(s.values())
    ordered = (0x4cb97488, *addresses[:-extra], *pcs.values(), *addresses[-extra:])
    require(extra == 23 and cmd[pos] == ','.join(f'{v:#x}+4' for v in ordered) and
            rec['serial_tx'] == store.requests('create', token) and rec['efi'] == last.base.reference()['efi'] and
            last.RULE == json.loads(REFERENCE.read_bytes())['injection'], 'different launch, command or rule')
    added = sites(s, (WORK/'virt-commit-fileset/kernel.macho').read_bytes())
    s.update(added)
    cmd[pos] += ''.join(f',{v:#x}+4' for v in added.values())
    rec['serial_tx'].append('restart')
    if case == 'late':
        require((tmp/'checkpoint.conf').read_bytes() == b'', 'not empty')
        with (tmp/'checkpoint.conf').open('ab') as fp:
            fp.write(last.RULE.encode())
    return rec


def bind(tmp, rec, case, medium):
    require(case in CASES and type(medium) is c2.DataMedium and medium.snapshot() == commit.fresh() and
            (tmp/'checkpoint.conf').read_bytes() == CONFIG[case].encode() and rng.hashes(tmp, ticket=True) == rec['efi'],
            'not a fresh independent disk or inconsistent inputs')
    cmd = rec['argv'].copy()
    require(cmd.count(fault.DRIVE) == cmd.count('-no-reboot') == cmd.count(base.loss.t.DEVICE) == 1 and
            cmd[cmd.index(fault.DRIVE)-1] == '-drive' and cmd.count('-drive') == 4 and cmd[cmd.index('-D')+1] == 'cpu.log'
            and cmd[cmd.index('-monitor')+1] == cmd[cmd.index('-nic')+1] == 'none', 'wrong guest transport')
    path = medium.checked_path()
    require(':' not in str(path), 'invalid private path')
    cmd[cmd.index(fault.DRIVE)] = fault.DRIVE.format(private=path)
    return cmd


def dialogue(tmp, d, cmd, rec, fd):
    tx = rec['serial_tx']
    spin = f' PC={rec["inputs"][1]["halt.spin"]:016x} X00=00000000ffffffff '.encode()
    prompt = guest.trace.PROMPT.encode()
    sent = 0
    pending = tail = b''
    signalled = False
    with (selectors.DefaultSelector() as sel, (d/'serial.log').open('xb') as serial, (d/'cpu.log').open('xb') as cpu,
          subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as vm):
        sel.register(fd, selectors.EVENT_READ)
        sel.register(vm.stdout, selectors.EVENT_READ)
        end = time.monotonic()+480
        try:
            while time.monotonic() < end:
                require(shutil.disk_usage(ROOT).free > 12 << 30, 'insufficient trace reserve')
                exited = vm.poll() is not None
                events = sel.select(0 if exited else 0.25)
                if exited and not events:
                    break
                for key, _ in events:
                    chunk = os.read(key.fd, 65536)
                    if key.fd == fd:
                        require(chunk and cpu.tell()+len(chunk) < LIMIT, 'empty or oversized CPU trace')
                        cpu.write(chunk)
                        if sent == 6 and not signalled:
                            tail = (tail+chunk)[-131072:]
                            if tail.count(spin) >= 3:
                                vm.send_signal(signal.SIGTERM)
                                signalled = True
                                end = min(end, time.monotonic()+10)
                        continue
                    if not chunk:
                        sel.unregister(vm.stdout)
                        continue
                    serial.write(chunk)
                    pending += chunk
                    require(serial.tell() < 1 << 20 and b'panic(cpu' not in pending and b'boot refused' not in pending,
                            'failed boot, panic or serial overflow')
                    if prompt in pending:
                        require(pending.count(prompt) == 1 and sent < len(tx), 'extra prompt or reboot command returned')
                        vm.stdin.write(tx[sent].encode('ascii')+b'\r')
                        vm.stdin.flush()
                        sent += 1
                        pending = b''
            else:
                raise TimeoutError('neither verified refusal loop nor reset exit')
            require(vm.returncode == 0 and sent == len(tx) == 6, 'incomplete restart dialogue')
            return {'qemu_pid': vm.pid, 'sent': sent, 'host_signal': 'SIGTERM' if signalled else None, 'qemu_exit': 0}
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=10)


def capture(tmp, d, rec, cmd):
    path = tmp/'cpu.log'
    os.mkfifo(path, 0o600)
    fd = os.open(path, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        require(stat.S_ISFIFO(st.st_mode) and os.path.samestat(st, path.lstat()) and st.st_nlink == 1 and
                st.st_uid == os.getuid() and st.st_mode & 0o777 == 0o600, 'invalid private trace sink')
        return dialogue(tmp, d, cmd, rec, fd)
    finally:
        os.close(fd)
        path.unlink()


def collect():
    base.reserve()
    os.umask(0o077)
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=WORK))
    base.loss.t.private(WORK, ledger)
    print('ledger:', ledger, flush=True)
    token = os.urandom(8).hex()
    common = None
    for case in CASES:
        base.reserve()
        d = ledger/case
        d.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=d) as stage, c2.DataMedium(commit.fresh()) as medium:
            tmp = Path(stage)
            rec = recipe(tmp, case, token)
            require(common is None or rec == common, 'mismatched guests')
            common = rec
            cmd = bind(tmp, rec, case, medium)
            with (d/'checkpoint.conf').open('xb') as fp:
                fp.write((tmp/'checkpoint.conf').read_bytes())
            try:
                result = capture(tmp, d, rec, cmd)
            finally:
                after = medium.snapshot()
                with (d/'snapshot.zlib').open('xb') as fp:
                    fp.write(zlib.compress(after, 1))
            require(after == medium.snapshot() and rec['efi'] == rng.hashes(tmp, ticket=True) and
                    (tmp/'checkpoint.conf').read_bytes() == CONFIG[case].encode(), 'unstable capture')
            with (d/'run.json').open('x') as fp:
                json.dump(rec | {'execution': result}, fp, indent=2)
        require(len(detach.files(d, FILES)) == 5, 'missing receipt')
        print(case, 'captured only', result, apfs.hash_bytes(after), flush=True)
    return ledger
