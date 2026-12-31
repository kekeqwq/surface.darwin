"""Fixed feedback guest and one checkpoint fault, both on newly-created private DataMedia."""
import json
import os
import shutil
import tempfile
import zlib
from pathlib import Path

import apfs
import virt_detach_io as old
import virt_feedback as feedback
from r0 import require, sha
from sources import ROOT
from virt_detach_io import BASE, CASES, FILES, RULE, c2, commit, fault, rng, store
from virt_ticket import power

WORK = ROOT/'build/darwin-feedback-vpixnmjb'
PIN = '388d2487567fc5377fa2acc79c38fb9aa53b216b6994802e6f1a8ae904e8151b'
REFERENCE = ROOT/'evidence/darwin-detach-tcg.json'
REF_PIN = '008540bd38f5c4ba3aea991fe9b4bd3bfd1fbb2261a91ea765db0e0b55e9abe0'
PREFIX = 'ledger-feedback-'
ticket = feedback.ticket
NOTIFY = '_denali_feedback_event'
COPY = '_denali_feedback_copy'
HANDLER = '_sysctl_denali_store_receipt'
QUERY = '_sys_sysctlbyname'
MAC = '_mac_system_check_sysctlbyname'
SETUP = {'zero.ret': 0x5253a08, 'header.ret': 0x5253b8c}
SYSCALL = 0x5071ba0


def reference():
    require(sha(REFERENCE) == REF_PIN, 'unrecognized detach comparison')
    return json.loads(REFERENCE.read_bytes())['writer']['results']


def inputs():
    p = WORK/'feedback.json'
    require(p.resolve() == p and sha(p) == PIN, 'feedback build not pinned')
    manifest = feedback.qualify(WORK)
    require(manifest == json.loads(p.read_bytes()) and commit.inputs(WORK) == commit.inputs(old.WORK),
            'unexpected derivative build or APFS seed')
    return manifest


def sites(report, original):
    require(int(report['base'], 16) == BASE and report['text_delta'] == 0x4644000 and
            int(report['entry'], 16) == BASE+0x4b93488, 'wrong bootstrap layout')
    names = (*original, *old.EXTRA, ticket.IN, ticket.OUT, ticket.EVENT, ticket.FINISH, NOTIFY, COPY, HANDLER, QUERY, MAC)
    s = c2.addresses(WORK/'virt-commit/mach.development.bcm2837', report['text_delta'], names)
    require(all(s[k] == v for k, v in original.items()) and len(names) == len(set(names)), 'ambiguous checkpoints')
    img = (WORK/'virt-commit-fileset/kernel.macho').read_bytes()
    # This build leaves the VFS call sites in place. The linked storage units
    # move by 512 B; the BSD syscall dispatcher moves by 520 B. Check every BL.
    for key, (ret, target) in old.CALLS.items():
        if key in ('write.ret', 'direct.ret', 'bits.ret', 'run.ret', 'commit.a', 'commit.b'):
            ret += 0x200
        old.branch(img, ret-4, s[target]-BASE)
        s[key] = BASE+ret
    for name, ret in SETUP.items():
        old.branch(img, ret-4, s['_native_ufs_store_write']-BASE)
        s[name] = BASE+ret
    old.branch(img, 0x4c1d0cc, s['_dounmount']-BASE, 5)
    old.branch(img, 0x4ee7e28, s[COPY]-BASE)
    for pc in (0x4ee8034, 0x4ee805c):
        old.branch(img, pc, s[NOTIFY]-BASE, 5)
    require(s[HANDLER] == BASE+0x4ee7d4c and s['_cycle_observe'] == BASE+0x4ee7e4c and
            s['_unix_syscall']+0x320 == BASE+SYSCALL and img[SYSCALL-4:SYSCALL+4].hex() == '11093fd7fa0300aa',
            'unexpected feedback or syscall site')
    s['syscall.ret'] = BASE+SYSCALL
    s['copy.ret'] = BASE+0x4ee7e2c
    require(len(set(s.values())) == len(s), 'aliased trace points')
    return s


def recipe(tmp, case, token):
    require(case in CASES and RULE == {'clean': '', 'eio': '[inject-error]\nevent = "write_aio"\niotype = "write"\n'
            'sector = "32800"\nerrno = "5"\nonce = "on"\n'}, 'only the two fixed feedback arms')
    manifest = inputs()
    before = commit.fresh()
    report, original, pcs = store.stage(tmp, WORK, 'create', before, cycle=True, rng=True, feedback=True)
    require(report['sha256'] == manifest['pins']['virt-commit-fileset/kernel.macho'] and pcs == manifest['pcs'] and
            report['args'].count(ticket.CREATE) == 1 and report['store_claim'] == ticket.window(before).hex() and
            report['adt_normalized_sha256'] == 'a02aea82b92e83f6a53e215eb37bb7f1c6d9f49d6b209db5ee1ea9975c31d3b2',
            'wrong fresh boot input')
    rng.hashes(tmp)
    shutil.copyfile(WORK/'ticket/BootRng.efi', tmp/'synthetic'/rng.LOADER)
    report['tcg_rng_loader'] = ticket.DRIVER['BootRng.efi']
    efi = rng.hashes(tmp, ticket=True)
    prev = reference()['efi']
    require(set(efi) == set(prev) and {p for p in efi if efi[p] != prev[p]} ==
            {'EFI/UniXNU/Payloads/'+p for p in ('kernel.macho', 'kernel.macho.trustcache', 'scratch.bin')},
            'unexpected EFI, ADT or argument change')
    s = sites(report, original)
    args = [report, s, pcs]
    cmd = store.command_template(tmp, args)
    require(cmd.count(store.DRIVE) == cmd.count('-no-reboot') == cmd.count('-dfilter') == 1 and
            cmd.count('-drive') == 4 and cmd[cmd.index('-D')+1] == 'cpu.log', 'unexpected transport')
    for event in (*power.TRACE, 'pci_cfg_write'):
        cmd.extend(['-trace', 'enable='+event])
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    rng.argv(cmd)
    cmd.extend(['-device', ticket.DEVICE])
    cmd[cmd.index(store.DRIVE)] = fault.DRIVE
    for event in (*fault.EXTRA, 'mmio_start_success', 'mmio_stopped'):
        cmd.extend(['-trace', 'enable=pci_nvme_'+event])
    tx = store.requests('create', token)
    require(token not in str(cmd) and token.encode() not in before and token.encode() not in commit.inputs(WORK) and
            all(token.encode() not in (tmp/'synthetic'/p).read_bytes() for p in efi), 'non-serial challenge')
    with (tmp/'checkpoint.conf').open('x') as fp:
        fp.write(RULE[case])
    return {'inputs': args, 'efi': efi, 'argv': cmd, 'serial_tx': tx, 'manifest': PIN}


def private(ledger):
    feedback.private(WORK)
    require(ledger.parent == WORK and ledger.resolve() == ledger and ledger.name.startswith(PREFIX) and
            ledger.is_dir() and ledger.stat().st_uid == os.geteuid() and ledger.stat().st_mode & 0o777 == 0o700,
            'private feedback ledger only')


def collect():
    old.reserve()
    os.umask(0o077)
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=WORK))
    private(ledger)
    print('ledger:', ledger, flush=True)
    token = os.urandom(8).hex()
    common = None
    for case in CASES:
        old.reserve()
        before = commit.fresh()
        d = ledger/case
        d.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=d) as stage, c2.DataMedium(before) as medium:
            tmp = Path(stage)
            rec = recipe(tmp, case, token)
            require(common is None or rec == common, 'not a single-variable pair')
            common = rec
            cmd = old.bind(tmp, rec, case, medium, before)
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
            require(rng.hashes(tmp, ticket=True) == rec['efi'] and medium.snapshot() == after and
                    (tmp/'checkpoint.conf').read_bytes() == RULE[case].encode(), 'unstable guest inputs or output')
            with (d/'run.json').open('x') as fp:
                json.dump(rec | {'execution': result}, fp, indent=2)
        print(case, 'captured only', result, apfs.hash_bytes(after), flush=True)
        require(result['sent'] == 5 and {p.name for p in d.iterdir()} == set(FILES), 'incomplete dialogue')
    return ledger
