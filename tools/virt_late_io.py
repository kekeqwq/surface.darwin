"""Only after the first write, fail the final 8 KiB read of the synthetic store once."""
import json
import os
import shutil
import subprocess
import tempfile
import zlib
from pathlib import Path

import apfs
import virt_detach as detach
import virt_feedback_io as base
from r0 import require, sha
from sources import ROOT
from virt_feedback_io import BASE, FILES, WORK, c2, commit, fault, old, rng

PREFIX = 'ledger-last-read-'
CASES = ('late', 'control')
REF = ROOT/'evidence/darwin-feedback-tcg.json'
PIN = 'c10585aa39beabc90ee6d984c320433bc9bfae0594b0491f0ccfd87ac537452c'
QIO = '4b7c38831e4ed85027737aad5d69559e36ce5af3b4c97ef491b07a013bdaba3c'
RULE = '''[set-state]
event = "write_aio"
state = "1"
new_state = "2"
[inject-error]
event = "read_aio"
state = "2"
iotype = "read"
sector = "98304"
errno = "5"
once = "on"
'''
CONFIG = {'late': RULE, 'control': ''}
READ = '_sp11_nvme_read'
FLUSH = '_sp11_nvme_flush'
RETURNS = {'gpt.first': (0x525831c, READ), 'gpt.last': (0x52583a4, READ), 'gpt.scan': (0x5256c94, READ),
           'initial.read': (0x5257d44, READ), 'store.read': (0x52585ac, READ), 'final.read': (0x5258c9c, READ),
           'setup.flush': (0x5258a4c, FLUSH), 'final.flush': (0x5258e54, FLUSH)}


def control():
    """Read-only host control: prove the state gate, sector and once semantics without guest writes."""
    old.reserve()
    qio = Path(shutil.which('qemu-io'))
    require(sha(qio) == QIO and commit.END == 98320*512, 'wrong fixture or qemu-io')
    before = commit.fresh()
    results = {}
    for name, arm in [('unarmed', RULE), ('second', RULE.replace('write_aio', 'read_aio'))]:
        with tempfile.TemporaryDirectory(dir=WORK) as tmp, c2.DataMedium(before) as medium:
            with (Path(tmp)/'checkpoint.conf').open('x') as fp:
                fp.write(arm)
            path = str(medium.checked_path())
            require(':' not in path, 'unexpected temporary filename')
            cmd = [qio, '-r', '-f', 'raw', *(['-c', 'read -P 0 50331648 8192']*3), 'blkdebug:checkpoint.conf:'+path]
            p = subprocess.run(cmd, cwd=tmp, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
                               text=True, check=False)
            lines = [s for s in p.stdout.splitlines() if s.startswith('read')]
            good = 'read 8192/8192 bytes at offset 50331648'
            require(lines == [good, good if name == 'unarmed' else 'read failed: Input/output error', good] and
                    p.returncode == int(name == 'second') and not p.stderr and medium.snapshot() == before,
                    'read-only rule control failed')
            results[name] = lines
    return results


def recipe(tmp, case, token):
    require(case in CASES and sha(REF) == PIN, 'not the pinned feedback build')
    rec = base.recipe(tmp, 'clean', token)
    require(rec['efi'] == json.loads(REF.read_bytes())['writer']['results']['efi'] and
            (tmp/'checkpoint.conf').read_bytes() == b'', 'not the clean feedback profile')
    _, s, pcs = rec['inputs']
    img = (WORK/'virt-commit-fileset/kernel.macho').read_bytes()
    cmd = rec['argv']
    index = cmd.index('-dfilter')+1
    require(cmd[index] == ','.join(f'{v:#x}+4' for v in (0x4cb97488, *s.values(), *pcs.values())), 'trace drift')
    for name, (pc, target) in RETURNS.items():
        old.branch(img, pc-4, s[target]-BASE)
        require(BASE+pc not in s.values() and name not in s, 'aliased continuation')
        s[name] = BASE+pc
        cmd[index] += f',{BASE+pc:#x}+4'
    with (tmp/'checkpoint.conf').open('ab') as fp:
        fp.write(CONFIG[case].encode())
    return rec


def bind(tmp, rec, case, medium):
    require(case in CASES and type(medium) is c2.DataMedium and medium.snapshot() == commit.fresh() and
            (tmp/'checkpoint.conf').read_bytes() == CONFIG[case].encode() and
            rng.hashes(tmp, ticket=True) == rec['efi'], 'not a fresh guest or wrong fault rule')
    cmd = rec['argv'].copy()
    require(cmd.count(fault.DRIVE) == cmd.count('-no-reboot') == 1 and cmd[cmd.index(fault.DRIVE)-1] == '-drive'
            and cmd.count('-drive') == 4 and cmd.count(base.ticket.DEVICE) == 1, 'wrong controller')
    path = medium.checked_path()
    require(':' not in str(path), 'not a private blkdebug path')
    cmd[cmd.index(fault.DRIVE)] = fault.DRIVE.format(private=path)
    return cmd


def private(ledger):
    base.feedback.private(WORK)
    require(ledger.parent == WORK and ledger.resolve() == ledger and ledger.name.startswith(PREFIX) and
            ledger.is_dir() and ledger.stat().st_uid == os.geteuid() and ledger.stat().st_mode & 0o777 == 0o700,
            'private last-read capture only')


def collect():
    old.reserve()
    os.umask(0o077)
    control()
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=WORK))
    private(ledger)
    print('ledger:', ledger, flush=True)
    token = os.urandom(8).hex()
    common = None
    for case in CASES:
        old.reserve()
        d = ledger/case
        d.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=d) as stage, c2.DataMedium(commit.fresh()) as medium:
            tmp = Path(stage)
            rec = recipe(tmp, case, token)
            require(common is None or rec == common, 'not matched guests')
            common = rec
            cmd = bind(tmp, rec, case, medium)
            with (d/'checkpoint.conf').open('xb') as fp:
                fp.write((tmp/'checkpoint.conf').read_bytes())
            try:
                result = old.exchange(tmp, d, cmd, rec)
            finally:
                if (tmp/'cpu.log').exists():
                    (tmp/'cpu.log').rename(d/'cpu.log')
                after = medium.snapshot()
                with (d/'snapshot.zlib').open('xb') as fp:
                    fp.write(zlib.compress(after, 1))
            require(after == medium.snapshot() and rng.hashes(tmp, ticket=True) == rec['efi'] and
                    (tmp/'checkpoint.conf').read_bytes() == CONFIG[case].encode(), 'unstable capture')
            with (d/'run.json').open('x') as fp:
                json.dump(rec | {'execution': result}, fp, indent=2)
        require(result['sent'] == 5 and len(detach.files(d, FILES)) == 5, 'incomplete dialogue')
        print(case, 'captured only', result, apfs.hash_bytes(after), flush=True)
    return ledger
