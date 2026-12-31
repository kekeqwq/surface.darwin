"""Two fresh, fixed synthetic guests: refuse before shutdown, or issue a normal RESET request."""
import json
import os
import shutil
import struct
import tempfile
import uuid
import zlib
from pathlib import Path

import apfs
import virt_flush_restart_io as original
import virt_preflight as trial
import virt_preflight_layout as layout
import virt_preflight_trace as audit
from r0 import require, sha
from sources import ROOT
from virt_feedback_io import FILES, c2, commit, fault, old, power, rng, store, ticket
from virt_preflight import guest
from virt_preflight_layout import MANIFEST, WORK
from virt_preflight_trace import CASES

PREFIX = 'ledger-preflight-'
REFERENCE = ROOT/'evidence/darwin-flush-restart-tcg.json'
PIN = 'a7af7cd4315825bed47af708f602921ba2608aa4f336d4c9ae93f7529ebf1a8d'
CONFIG = original.CONFIG
# Fixed source and outgoing identities; neither the challenge nor a recorded argv is used to derive them.
BUNDLE = 'c85f9d34d43f36962c5d1632c1fb78ac8f381f1ee2765ed42d40c56b766c6dd4'
ENVELOPE = '2d5a0e467364809c1ccac8afa38dc0195bb6d1082b24908d116e79c49fef1049'
ARGS = '86f5828b306f9d013e2977f371e776a93f451ad48da8d0b053eaabdbc8a8307c'
SITES = '24c049ec4bd4ac25701896d56bce2de5cd984a3e34a6139319525f8b7f8d2cbd'
TRANSPORT = 'b92731374bcc150b9309d97e27a3eaa187020c574d3d5b6f6de2c1ad99e1dccd'
COMMAND = '9fb81ae15a0e8345fe83ceb744fd4f6c4bf20f0bcf1b7bdc04bdc5a7193c4fbd'


def references():
    require(sha(REFERENCE) == PIN, 'unexpected restart baseline')
    prior = json.loads(REFERENCE.read_bytes())
    require(all(sha(ROOT/k) == h for k, h in prior['sources'].items()) and prior['rules'] == CONFIG and
            prior['no_reboot'] is True and prior['pid1_received_storage_status'] is False and
            prior['results']['boots']['flush']['ticket_mse_cleared_at_dispatch'] is False, 'different restart baseline')
    return original.references()['last-flush']


def bundle(stock):
    """The same three unmodified stock modules plus two fixed, separately built TCG programs."""
    require(apfs.hash_bytes(stock) == guest.STOCK, 'wrong trust inputs')
    body = b''.join(sorted(bytes.fromhex(pin[1])+bytes([2, 0, 0, 0]) for pin in (trial.INIT, guest.PROGRAMS['job'])))
    ident = uuid.uuid5(uuid.NAMESPACE_URL, 'org.denali.tcg:'+body.hex())
    module = struct.pack('<I16sI', 2, ident.bytes, 2)+body
    offsets = struct.unpack_from('<3I', stock, 4)
    result = struct.pack('<5I', 4, *(i+4 for i in offsets), len(stock)+4)+stock[16:]+module
    require(result[20:-72] == stock[16:] and len(result) == 451340 and len(module) == 72 and body[:24] != body[24:]
            and apfs.hash_bytes(result) == BUNDLE, 'changed TCG module or program identity')
    return result


def expected_efi():
    previous = references()['writer']['results']['efi']
    changed = {'EFI/UniXNU/Payloads/'+k: pin for k, pin in (
        ('kernel.macho', layout.FILESET), ('kernel.macho.trustcache', BUNDLE), ('scratch.bin', ENVELOPE))}
    require(len(previous) == 7 and all(previous[k] != h for k, h in changed.items()), 'changed reference EFI')
    return previous | changed


def digest(obj):
    return apfs.hash_bytes(json.dumps(obj, separators=(',', ':'), sort_keys=True).encode())


def transport(cmd, s, pcs, fields):
    """Compare the actual generated template, including every trace range, before binding a disk."""
    require(len(s) == 208 and len(pcs) == 4 and digest([s, pcs, fields]) == SITES and
            len(cmd) == 91 and cmd.count('-dfilter') == cmd.count('-no-reboot') == cmd.count(fault.DRIVE) == 1,
            'different preflight sites or devices')
    index = cmd.index('-dfilter')+1
    require(index < len(cmd) and cmd[index] == ','.join(f'{v:#x}+4' for v in (0x4cb97488, *s.values(), *pcs.values()))
            and digest(cmd[:index]+['<trace>']+cmd[index+1:]) == TRANSPORT and digest(cmd) == COMMAND,
            'unexpected QEMU transport or trace order')


def private(ledger):
    trial.private(WORK)
    require(ledger.resolve() == ledger and ledger.parent == WORK and ledger.name.startswith(PREFIX) and
            ledger.is_dir() and ledger.stat().st_mode & 0o777 == 0o700 and ledger.stat().st_uid == os.geteuid(),
            'unexpected preflight ledger')


def recipe(tmp, case, token):
    tx = audit.requests(case, token)
    old.reserve()
    require(tmp.resolve() == tmp and tmp.is_relative_to(WORK) and tmp != WORK and tmp.is_dir() and not list(tmp.iterdir())
            and tmp.stat().st_mode & 0o777 == 0o700 and tmp.stat().st_uid == os.geteuid(), 'not an empty private stage')
    expected = expected_efi()
    s, pcs, fields = layout.sites()
    before = commit.fresh()
    claim = ticket.window(before)
    report = c2.stage(tmp, WORK, True, commit=('create', claim))
    require(report['profile'] == store.PROFILE and report['adt_keys'] == ['RAMDisk', 'TrustCache'] and
            report['branches'] == 0 and report['sha256'] == layout.FILESET and report['store_claim'] == claim.hex(),
            'not the preflight fileset or initial claim')
    guest.attach_console(tmp, report, stock=True, store=True, cycle=True)
    trust = tmp/guest.PAYLOAD/'kernel.macho.trustcache'
    require(report['guest_trust_sha256'] == guest.STOCK and report['args'].count(ticket.CREATE) == 1 and
            report['adt_normalized_sha256'] == 'a02aea82b92e83f6a53e215eb37bb7f1c6d9f49d6b209db5ee1ea9975c31d3b2',
            'wrong boot arguments, profile or ADT')
    trust.write_bytes(bundle(trust.read_bytes()))
    report['guest_trust_sha256'] = sha(trust)
    rng.stage(WORK, tmp, report)
    rng.hashes(tmp)
    shutil.copyfile(WORK/'ticket/BootRng.efi', tmp/'synthetic'/rng.LOADER)
    report['tcg_rng_loader'] = ticket.DRIVER['BootRng.efi']
    efi = rng.hashes(tmp, ticket=True)
    require(efi == expected and report['envelope_sha256'] == ENVELOPE and report['guest_trust_sha256'] == BUNDLE
            and apfs.hash_bytes(report['args'].encode()) == ARGS, 'different boot arguments or EFI bytes')
    inputs = [report, s, pcs]
    cmd = store.command_template(tmp, inputs)
    for event in (*power.TRACE, 'pci_cfg_write'):
        cmd.extend(['-trace', 'enable='+event])
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    rng.argv(cmd)
    cmd.extend(['-device', ticket.DEVICE])
    cmd[cmd.index(store.DRIVE)] = fault.DRIVE
    for event in (*fault.EXTRA, 'mmio_start_success', 'mmio_stopped'):
        cmd.extend(['-trace', 'enable=pci_nvme_'+event])
    transport(cmd, s, pcs, fields)
    require(token not in str(cmd) and token.encode() not in before and token.encode() not in commit.inputs(WORK) and
            all(token.encode() not in (tmp/'synthetic'/p).read_bytes() for p in efi), 'wrong trace or non-serial input')
    with (tmp/'checkpoint.conf').open('x') as fp:
        fp.write(CONFIG[case])
    return {'inputs': inputs, 'efi': efi, 'argv': cmd, 'manifest': MANIFEST, 'serial_tx': tx, 'fields': fields}


def common(rec, case, token):
    require(rec['serial_tx'] == audit.requests(case, token) and rec['manifest'] == MANIFEST, 'different dialogue')
    return rec | {'serial_tx': rec['serial_tx'][:6]}


def rehearse():
    """Actually stage and bind both private arms, but never start QEMU or retain the challenge."""
    old.reserve()
    os.umask(0o077)
    token = os.urandom(8).hex()
    shared = None
    for case in CASES:
        old.reserve()
        with tempfile.TemporaryDirectory(dir=WORK) as name:
            tmp = Path(name)
            rec = recipe(tmp, case, token)
            first = common(rec, case, token)
            require(shared is None or first == shared, 'different preflight recipes')
            shared = first
            with c2.DataMedium(commit.fresh()) as medium:
                cmd = original.bind(tmp, rec, case, medium)
                pos = rec['argv'].index(fault.DRIVE)
                require(cmd[pos] == fault.DRIVE.format(private=medium.checked_path()) and
                        cmd[:pos]+[fault.DRIVE]+cmd[pos+1:] == rec['argv'] and medium.snapshot() == commit.fresh() and
                        rng.hashes(tmp, ticket=True) == rec['efi'], 'transport or EFI changed during rehearsal')
    return {'manifest': MANIFEST, 'efi': shared['efi'], 'argv_sha256': digest(shared['argv']),
            'commands': {k: len(audit.requests(k, token)) for k in CASES}, 'guest_executed': False}


def collect():
    old.reserve()
    os.umask(0o077)
    reference = references()
    controls = original.flush.controls()
    require(controls == reference['host_command_exit_codes'], 'changed Flush prefixes')
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=WORK))
    private(ledger)
    print('ledger:', ledger, flush=True)
    with (ledger/'controls.json').open('x') as fp:
        json.dump(controls, fp, indent=2, sort_keys=True)
    require(sha(ledger/'controls.json') == reference['writer']['results']['controls_sha256'], 'control drift')
    token = os.urandom(8).hex()
    shared = None
    for case in CASES:
        old.reserve()
        d = ledger/case
        d.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=d) as name:
            tmp = Path(name)
            rec = recipe(tmp, case, token)
            first = common(rec, case, token)
            require(shared is None or first == shared, 'different launch or first six requests')
            shared = first
            with c2.DataMedium(commit.fresh()) as medium:
                cmd = original.bind(tmp, rec, case, medium)
                with (d/'checkpoint.conf').open('xb') as fp:
                    fp.write((tmp/'checkpoint.conf').read_bytes())
                try:
                    if case == 'clean':
                        result = original.reset.capture(tmp, d, rec, cmd)
                    else:
                        result = old.exchange(tmp, d, cmd, rec)
                finally:
                    if case == 'flush' and (tmp/'cpu.log').exists():
                        (tmp/'cpu.log').rename(d/'cpu.log')
                    after = medium.snapshot()
                    with (d/'snapshot.zlib').open('xb') as fp:
                        fp.write(zlib.compress(after, 1))
                require(after == medium.snapshot() and rng.hashes(tmp, ticket=True) == rec['efi'] and
                        (tmp/'checkpoint.conf').read_bytes() == CONFIG[case].encode(), 'unstable inputs or snapshot')
                with (d/'run.json').open('x') as fp:
                    json.dump(rec | {'execution': result}, fp, indent=2)
        require(len(original.reset.detach.files(d, FILES)) == 5 and result['sent'] == len(rec['serial_tx']),
                'incomplete preflight capture')
        print(case, 'captured only', result, apfs.hash_bytes(after), flush=True)
    return ledger
