"""Two fresh original ticket guests: third explicit Flush EIO vs empty rule, followed by restart.

No feedback kernel, EFI changes, custom commands, external disks or second firmware boot.
The prior Flush report pins the rule; the prior restart report pins the ticket guest.
"""
import json
import os
import tempfile
import zlib
from pathlib import Path

import apfs
import virt_flush_io as flush
import virt_reset_io as reset
from r0 import require, sha
from sources import ROOT
from virt_detach_io import BASE, FILES, WORK, branch, c2, commit, fault, reserve, rng
from virt_late_io import FLUSH, READ

PREFIX = 'ledger-flush-restart-'
CASES = ('flush', 'clean')
CONFIG = {'flush': flush.RULE, 'clean': ''}
REFERENCES = {'last-flush': 'afa280a2e16f73d1f3156d7d99b13bedcbd22584484148f76f0d72ba629a27e3',
              'restart-gate': '30be8f127c4cb5c60ff140c9a3dd72efc707a83a1bb68cac86889a72b2a2b2a6'}
# Offsets in the ticket collection, NOT in the feedback collection.
EXTRA = {'gpt.first': (0x525811c, READ), 'gpt.last': (0x52581a4, READ), 'gpt.scan': (0x5256a94, READ),
         'initial.read': (0x5257b44, READ), 'store.read': (0x52583ac, READ), 'setup.flush': (0x525884c, FLUSH)}


def references():
    docs = {}
    for name, pin in REFERENCES.items():
        p = ROOT/f'evidence/darwin-{name}-tcg.json'
        require(sha(p) == pin, 'different reference: '+name)
        docs[name] = json.loads(p.read_bytes())
        require(all(sha(ROOT/k) == h for k, h in docs[name]['sources'].items()), 'reference input drift')
    rule, gate = docs['last-flush'], docs['restart-gate']
    require(rule['injection'] == CONFIG['flush'] and rule['reset_after_error_tested'] is False and
            gate['flush_failure_injected'] is gate['feedback_profile'] is False and gate['no_reboot'] is True and
            gate['kernel_inputs'] == reset.base.PINS and gate['rules']['clean'] == CONFIG['clean'] == '' and
            rule['writer']['results']['efi'] != gate['results']['efi'], 'mixed guest or fault rule')
    return docs


def sites(s, image):
    require(len(s) == 193 and s['_sp11_nvme_parse_gpt'] == BASE+0x5256770 and
            image[0x5256834:0x5256838].hex() == '41008052' and
            all(s[k] == BASE+v for k, v in reset.POINTS.items()), 'not the original ticket layout')
    branch(image, 0x5256844, 0x5256160)  # parse_gpt directly calls nvme_rw_chunk for the CID 7 header
    extra = {}
    for name, (pc, key) in EXTRA.items():
        branch(image, pc-4, s[key]-BASE)
        require(name not in s and BASE+pc not in s.values(), 'return PC alias')
        extra[name] = BASE+pc
    require(len(set(extra.values())) == len(extra), 'duplicate trace point')
    return extra


def recipe(tmp, case, token):
    require(case in CASES, 'unknown flush restart case')
    gate = references()['restart-gate']
    rec = reset.recipe(tmp, 'clean', token)
    _, s, pcs = rec['inputs']
    cmd = rec['argv']
    config = tmp/'checkpoint.conf'
    require(config.read_bytes() == b'' and gate['results']['efi'] == rec['efi'] and len(rec['efi']) == 7 and
            rec['serial_tx'] == reset.store.requests('create', token)+['restart'] and len(pcs) == 4 and
            len(cmd) == 91 and cmd.count('-dfilter') == 1, 'not the original ticket restart profile')
    extra = sites(s, (WORK/'virt-commit-fileset/kernel.macho').read_bytes())
    index = cmd.index('-dfilter')+1
    cmd[index] += ''.join(f',{v:#x}+4' for v in extra.values())
    s.update(extra)
    require(len(cmd[index].split(',')) == 204 and not set(s.values()).intersection(pcs.values()), 'trace overlap')
    with config.open('ab') as fp:
        fp.write(CONFIG[case].encode())
    return rec


def bind(tmp, rec, case, medium):
    require(case in CASES and (tmp/'checkpoint.conf').read_bytes() == CONFIG[case].encode(), 'wrong rule')
    # Reuse only the transport guard: both profiles have the same ticket PCI device and disposable c2 medium.
    cmd = flush.bind(tmp, rec, 'flush' if case == 'flush' else 'control', medium)
    require(cmd[cmd.index('-D')+1] == 'cpu.log' and cmd[cmd.index('-monitor')+1] == cmd[cmd.index('-nic')+1] == 'none'
            and fault.DRIVE == 'if=none,id=scratch,format=raw,file=blkdebug:checkpoint.conf:{private},cache=writethrough',
            'unexpected transport')
    return cmd


def collect():
    reserve()
    os.umask(0o077)
    prior = references()['last-flush']
    controls = flush.controls()
    require(controls == prior['host_command_exit_codes'], 'different host Flush prefixes')
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=WORK))
    reset.base.loss.t.private(WORK, ledger)
    print('ledger:', ledger, flush=True)
    with (ledger/'controls.json').open('x') as fp:
        json.dump(controls, fp, sort_keys=True, indent=2)
    require(sha(ledger/'controls.json') == prior['writer']['results']['controls_sha256'], 'wrong controls')
    token = os.urandom(8).hex()
    common = None
    for case in CASES:
        reserve()
        d = ledger/case
        d.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=d) as stage, c2.DataMedium(commit.fresh()) as medium:
            tmp = Path(stage)
            rec = recipe(tmp, case, token)
            require(common is None or common == rec, 'unmatched restart guests')
            common = rec
            cmd = bind(tmp, rec, case, medium)
            with (d/'checkpoint.conf').open('xb') as fp:
                fp.write((tmp/'checkpoint.conf').read_bytes())
            try:
                result = reset.capture(tmp, d, rec, cmd)
            finally:
                after = medium.snapshot()
                with (d/'snapshot.zlib').open('xb') as fp:
                    fp.write(zlib.compress(after, 1))
            require(after == medium.snapshot() and rec['efi'] == rng.hashes(tmp, ticket=True) and
                    (tmp/'checkpoint.conf').read_bytes() == CONFIG[case].encode(), 'unstable restart trace')
            with (d/'run.json').open('x') as fp:
                json.dump(rec | {'execution': result}, fp, indent=2)
        require(len(reset.detach.files(d, FILES)) == 5 and result['sent'] == 6, 'incomplete restart capture')
        print(case, 'captured only', result, apfs.hash_bytes(after), flush=True)
    return ledger
