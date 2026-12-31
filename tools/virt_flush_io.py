"""Isolate the third explicit Flush on the fixed PID 1 feedback guest, never on a real disk."""
import json
import os
import shutil
import subprocess
import tempfile
import zlib
from pathlib import Path

import apfs
import virt_late_io as last
from r0 import require, sha
from sources import ROOT
from virt_late_io import FILES, WORK, c2, commit, detach, fault, old, rng

CASES = ('flush', 'control')
PREFIX = 'ledger-last-flush-'
REFERENCE = ROOT/'evidence/darwin-last-read-tcg.json'
PIN = '3527e3bbfa58015ffc76173a0b28438a0c08dca7e1202956ed60fac761209e37'
RULE = '''[set-state]
event = "flush_to_disk"
state = "1"
new_state = "2"
[set-state]
event = "flush_to_disk"
state = "2"
new_state = "3"
[inject-error]
event = "flush_to_disk"
state = "3"
iotype = "flush"
errno = "5"
once = "on"
'''
CONFIG = {'flush': RULE, 'control': ''}
# No command below accepts a path or arbitrary content. Keep host controls
# at the blank bitmap page and require byte-for-byte equality of all 64 MiB.
PREFIXES = ('wf', 'wfwf', 'wfwf'+'w'*32, 'wfwf'+'w'*32+'f')


def controls():
    old.reserve()
    qio = Path(shutil.which('qemu-io'))
    seed = commit.fresh()
    require(sha(qio) == last.QIO and commit.START+commit.PAGE == 16781312 and commit.PAGE == 4096 and
            apfs.hash_bytes(seed) == '6ace667147e1669a6040b1ca01e48a312fcfcb5b57785d59fad652f8ff949c28' and
            not any(seed[16781312:16785408]), 'wrong scratch or qemu-io')
    results = {}
    for case in CASES:
        results[case] = []
        for prefix in PREFIXES:
            old.reserve()
            with c2.DataMedium(seed) as medium, tempfile.TemporaryDirectory(dir=WORK) as tmp:
                with (Path(tmp)/'checkpoint.conf').open('x') as fp:
                    fp.write(CONFIG[case])
                path = str(medium.checked_path())
                require(type(medium) is c2.DataMedium and ':' not in path and medium.snapshot() == seed,
                        'only the exclusive blank synthetic medium')
                read = 'read -P 0 16781312 4096'
                cmds = [read]+[{'w': 'write -f -P 0 16781312 4096', 'f': 'flush'}[k] for k in prefix]+[read]
                cmd = [qio, '-t', 'writethrough', '-f', 'raw', *[v for c in cmds for v in ('-c', c)],
                       'blkdebug:checkpoint.conf:'+path]
                p = subprocess.run(cmd, cwd=tmp, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
                                   text=True, check=False)
                lines = [v for v in p.stdout.splitlines() if ' ops;' not in v]
                checked = ['read 4096/4096 bytes at offset 16781312']
                require(not p.stderr and p.returncode == int(case == 'flush' and prefix.count('f') == 3) and
                        lines == checked+['wrote 4096/4096 bytes at offset 16781312']*prefix.count('w')+checked and
                        str(medium.checked_path()) == path and medium.snapshot() == seed, 'unexpected Flush control')
                results[case].append(p.returncode)
    return results


def recipe(tmp, case, token):
    require(case in CASES and sha(REFERENCE) == PIN, 'unexpected Flush profile')
    rec = last.recipe(tmp, 'control', token)
    require(rec['efi'] == json.loads(REFERENCE.read_bytes())['writer']['results']['efi'] and
            (tmp/'checkpoint.conf').read_bytes() == b'', 'not the unmodified feedback guest')
    with (tmp/'checkpoint.conf').open('ab') as fp:
        fp.write(CONFIG[case].encode())
    return rec


def private(ledger):
    last.base.feedback.private(WORK)
    require(ledger.parent == WORK and ledger.resolve() == ledger and ledger.name.startswith(PREFIX) and
            ledger.is_dir() and ledger.stat().st_uid == os.geteuid() and ledger.stat().st_mode & 0o777 == 0o700,
            'private Flush ledger only')


def bind(tmp, rec, case, medium):
    require(case in CASES and type(medium) is c2.DataMedium and medium.snapshot() == commit.fresh() and
            (tmp/'checkpoint.conf').read_bytes() == CONFIG[case].encode() and rng.hashes(tmp, ticket=True) == rec['efi'],
            'wrong private store or rule')
    cmd = rec['argv'].copy()
    require(cmd.count(fault.DRIVE) == cmd.count('-no-reboot') == cmd.count(last.base.ticket.DEVICE) == 1 and
            cmd[cmd.index(fault.DRIVE)-1] == '-drive' and cmd.count('-drive') == 4 and
            fault.DRIVE.endswith(',cache=writethrough'), 'wrong storage path')
    path = medium.checked_path()
    require(':' not in str(path), 'invalid private medium')
    cmd[cmd.index(fault.DRIVE)] = fault.DRIVE.format(private=path)
    return cmd


def collect():
    old.reserve()
    os.umask(0o077)
    results = controls()
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=WORK))
    private(ledger)
    with (ledger/'controls.json').open('x') as fp:
        json.dump(results, fp, sort_keys=True, indent=2)
    print('ledger:', ledger, results, flush=True)
    token = os.urandom(8).hex()
    common = None
    for case in CASES:
        old.reserve()
        d = ledger/case
        d.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=d) as stage, c2.DataMedium(commit.fresh()) as medium:
            tmp = Path(stage)
            rec = recipe(tmp, case, token)
            require(common is None or rec == common, 'different guest inputs')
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
            require(after == medium.snapshot() and rec['efi'] == rng.hashes(tmp, ticket=True) and
                    (tmp/'checkpoint.conf').read_bytes() == CONFIG[case].encode(), 'capture drift')
            with (d/'run.json').open('x') as fp:
                json.dump(rec | {'execution': result}, fp, indent=2)
        require(result['sent'] == 5 and len(detach.files(d, FILES)) == 5, 'incomplete supervisor dialogue')
        print(case, 'captured only', result, apfs.hash_bytes(after), flush=True)
    return ledger
