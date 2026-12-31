"""Private TCG-only RNG plumbing. No device path, board image, or production loader changes."""
import json
import os
import re
import selectors
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import apfs
import data
import denali_gic_field_bundle as pe
import denali_shadow as shadow
import virt_console
from adt import decode, normalized_adt
from r0 import require, sha
from sources import ROOT

GENFW = 'e7be589f85db32ec1e12219eed2cac302aa89abc5eeabc99d4fc44e72e642b5a'
ENTRY = '75b59a2a47bbf0576f1390bf2657367cd6473551ad1ed638f227b5006145604d'
RNG = ('-object', 'rng-builtin,id=bootrng', '-device', 'virtio-rng-pci,addr=0x4,rng=bootrng')
REQUESTS = ('virtio_rng_request', 'virtio_rng_popped', 'virtio_rng_pushed')


def overlay(src):
    """Carry a single validated placeholder through DarwinBoot's original recursive ADT parser."""
    replace = shadow.replace
    src = replace(src, '#include "LoaderInputs.h"', '#include "LoaderInputs.h"\n#include "virt_rng.inc"')
    src = replace(src, 'UINTN *InputsOffset)\n{\n  UINT32 Properties;',
                  'UINTN *InputsOffset, UINTN *SeedOffset)\n{\n  UINT32 Properties;\n  UINTN  Seed = MAX_UINTN;')
    test = '    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "name") == 0) {'
    src = replace(src, test, '''    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "random-seed") == 0) {
      if ((Seed != MAX_UINTN) || (Length != TCG_SEED_BYTES) || !IsZeroBuffer (Data + *Offset, Length)) { return FALSE; }
      Seed = *Offset;
    }
'''+test)
    src = replace(src, '  if (MemoryCandidate != MAX_UINTN) {', '''  if (Seed != MAX_UINTN) {
    if ((Path != 1) || (*SeedOffset != MAX_UINTN)) { return FALSE; }
    *SeedOffset = Seed;
  }
  if (MemoryCandidate != MAX_UINTN) {''')
    src = replace(src, 'ExcludedCapacity, InputsOffset)) { return FALSE; }',
                  'ExcludedCapacity, InputsOffset, SeedOffset)) { return FALSE; }')
    src = replace(src, '  UINTN                           InputsOffset;', '''  UINTN                           InputsOffset;
  UINTN                           SeedOffset = MAX_UINTN;
  UINT8                           *SeedSlot = NULL;''')
    src = replace(src, '&InputsOffset) || (Offset != TreeSize))',
                  '&InputsOffset, &SeedOffset) || (Offset != TreeSize) || (SeedOffset == MAX_UINTN))')
    site = '  Root->Close (Root); Root = NULL;'
    src = replace(src, site, site+'''
  if ((Address != 0x48004000) || (Kernel.Base != 0xfffffff007004000ULL) || (WindowSize != SIZE_512MB) ||
      (Video[0] != 0x7c7a0000) || (Video[2] != 3200) || (Video[3] != 800) || (Video[4] != 600) ||
      (TreeSize < TCG_SEED_BYTES) || (SeedOffset > TreeSize - TCG_SEED_BYTES)) {
    Status = EFI_UNSUPPORTED; goto Fail;
  }
  SeedSlot = (UINT8 *)(UINTN)(TreeAddress + SeedOffset);
  Status = TcgFillSeed (SeedSlot);
  if (EFI_ERROR (Status)) { goto Fail; }''')
    return replace(src, '\nFail:\n  if (Root != NULL)',
                   '\nFail:\n  if (SeedSlot != NULL) { ZeroMem (SeedSlot, TCG_SEED_BYTES); }\n  if (Root != NULL)')


def build_driver(d, *, ticket=False):
    require(type(ticket) is bool, 'invalid firmware variant')
    genfw = ROOT/'build/GenFw-local'
    require(os.geteuid() != 0 and sha(genfw) == GENFW and
            shadow.BASE == Path.home()/'.cache/surface.darwin/work/denali-efi-q4of67g5', 'pinned local TCG inputs only')
    pinned, make, flags, includes = shadow.build_inputs()
    original = (pinned/'DarwinBoot.c').read_text()
    source = d/'DarwinBoot.c'
    derived = overlay(original)
    macros = ['-DDENALI_TCG_RNG=1']
    if ticket:
        import virt_ticket
        derived = virt_ticket.efi_source(derived)
        macros.append('-DDENALI_TCG_TICKET=1')
    end = '  for (Attempt = 0; Attempt < 3; Attempt++) {\n    MapSize = Capacity;'
    require(derived.count(end) == 1 and derived.split(end)[1].split('\nFail:')[0] ==
            original.split(end)[1].split('\nFail:')[0], 'final map, EBS or transfer drift')
    source.write_text(derived)
    raw, final = d/'BootRng.dll', d/'BootRng.efi'
    entry = shadow.MODULE/'OUTPUT/Entry.obj'
    require(sha(entry) == ENTRY, 'entry drift')
    _, layout, _ = shadow.link_driver(raw, source, make, flags, includes, macros, [], [entry])
    require('DarwinEnter' in layout and 'denali_boot_window_publish' not in layout, 'not the virt path')
    pe.convert(genfw, raw, final)
    return {p.name: sha(p) for p in (raw, final, source, ROOT/'probe/virt_rng.inc')}


# The empty property is an input contract only for this specific loader.
DRIVER = {
    'BootRng.dll': 'dcb82943c37c153e408ebfb9829567282eb83d57c83b59a6885f17cc12d1df01',
    'BootRng.efi': 'c9b32c09b83590f413f6c57dbeefcbdd2da95c8597e911176d4381641c7636a0',
    'DarwinBoot.c': '5ca36f75a68e4f0ee84eb3695baa49e216449af7cbe3e5b9dcacd08f30c6b131',
    'virt_rng.inc': 'f8d6991fd68a068e37aeb67be114047fb8726271e2b69b6cbaa9fdad6c1d8566',
}
GET = '_PE_get_random_seed'
REPORT = '_denali_seed_report'
EVENT = '_denali_seed_event'
ADT = 'EFI/UniXNU/Payloads/kernel.macho.adt'
LOADER = 'EFI/UniXNU/Payloads/DarwinBoot.efi'
SEED_SOURCE = '647f11b0602e2bbce2bddf0f5e9249a9530d245833ab0a59884afbb1723efc89'
SEED_RECIPE = 'f60c9fc281532c3f013797bc350aa43722adfdac1192fa72b18fbe8f7a048926'
CONSUMER = 'cc677a1bd2effd70dd55af8d907bfbd37594f0a9a1679e4a55875fec705d9a5f'


def instrument(text):
    replace = shadow.replace
    name = '__mockable uint32_t\nPE_get_random_seed('
    text = replace(text, name, '#include "virt_rng_consume.inc"\n\n'+name)
    text = replace(text, '\tsrc_random_seed = (unsigned char *)random_seed;', '''\tsrc_random_seed = (unsigned char *)random_seed;
\tunsigned tcg_original = size;
\tunsigned tcg_mismatch = 0, tcg_residue = 0;''')
    text = replace(text, '\t\t*dst_random_seed = *src_random_seed;', '''\t\t*dst_random_seed = *src_random_seed;
\t\ttcg_mismatch |= *(volatile unsigned char *)dst_random_seed ^ *(volatile unsigned char *)src_random_seed;''')
    text = replace(text, '\t\t*src_random_seed = (unsigned char)0;', '''\t\t*src_random_seed = (unsigned char)0;
\t\ttcg_residue |= *(volatile unsigned char *)src_random_seed;''')
    return replace(text, '\treturn size;\n}\n\nunsigned char appleClut8', '''\ttcg_seed_status.calls++;
\ttcg_seed_status.requested = request_size;
\ttcg_seed_status.returned = size;
\ttcg_seed_status.flags = ((tcg_original == request_size) ? 1U : 0U) |
\t    (!tcg_mismatch ? 2U : 0U) | (!tcg_residue ? 4U : 0U) |
\t    (size && i == size && null_count < size ? 8U : 0U);
\treturn size;
}

unsigned char appleClut8''')


def prepare(out, work, dest, kern):
    d = work/'firmware'
    d.mkdir()
    # No staged or downloaded driver input. Both fresh links are pinned.
    with tempfile.TemporaryDirectory(dir=work) as other:
        require(build_driver(d) == build_driver(Path(other)) == DRIVER, 'review EFI links')
    tree = out/'tree'
    src = tree/'.cache/xnu-work/pexpert/gen/pe_gen.c'
    old = tree/virt_console.OBJ/'pexpert/DEVELOPMENT/pe_gen.o'
    recipe = old.with_suffix('.o.json')
    require(sha(src) == SEED_SOURCE and sha(recipe) == SEED_RECIPE and
            sha(tree/'.cache/xnu-work/osfmk/prng/prng_random.c') == CONSUMER, 'review original XNU seed call chain')
    cfg = json.loads(recipe.read_text().strip().rstrip(',').replace('/private/tmp/denali-xsn4s0os/out/', str(out)+'/'))
    args = cfg['arguments']
    require(args[2:5] == [str(src), '-o', old.name] and Path(cfg['directory']) == old.parent and
            not any(s.startswith('-M') for s in args), 'wrong seed recipe')
    derived = dest/src.name
    obj = dest/old.name
    derived.write_text(instrument(src.read_text()))
    args[2:5] = [str(derived), '-o', str(obj)]
    args.extend(['-iquote', str(ROOT/'probe'), '-DDENALI_TCG_RNG=1'])
    (dest/'pe_gen.argv.json').write_text(json.dumps(args, indent=2))
    virt_console.checked_run(args, old.parent, dest/'pe_gen.log', 90)
    enter = 'load_init_program(proc_t p)\n{\n\tboot_progress_stage("load_init_program enter");'
    return shadow.replace(kern, enter, enter+'\n\textern void denali_seed_report(void);\n\tdenali_seed_report();'), (old, obj)


def check_driver(work):
    d = work/'firmware'
    for name, digest in DRIVER.items():
        p = ROOT/'probe'/name if name.endswith('.inc') else d/name
        require(p.resolve() == p and sha(p) == digest, 'changed EFI derivative: '+name)
    return d/'BootRng.efi'


def stage(work, d, report):
    path = d/'synthetic'/ADT
    seedless = normalized_adt(path.read_bytes())
    target = d/'synthetic'/LOADER
    require(sha(target) == shadow.EFI_SHA and report['profile'] == 'virt-commit' and
            apfs.hash_bytes(seedless) == report['adt_normalized_sha256'], 'not the stock cycle loader and ADT')
    shutil.copyfile(check_driver(work), target)
    path.write_bytes(seedless)
    report['tcg_rng_loader'] = sha(target)
    require(report['tcg_rng_loader'] == DRIVER['BootRng.efi'] and
            decode(path.read_bytes())['/chosen']['random-seed'] == bytes(256), 'EFI placeholder contract')


def argv(cmd, *, source=True):
    require(type(source) is bool and '-object' not in cmd and not any('rng' in str(v) for v in cmd) and
            cmd[cmd.index('-smp')+1] == '1' and cmd[cmd.index('-nic')+1] == cmd[cmd.index('-monitor')+1] == 'none',
            'unexpected emulated RNG guest')
    if source:
        cmd.extend(RNG)
    for event in REQUESTS:
        cmd.extend(['-trace', 'enable='+event])


def hashes(d, *, ticket=False):
    """No masking on this path: every EFI byte must be identical on replay."""
    fat = d/'synthetic'
    require(not fat.is_symlink() and not any(p.is_symlink() for p in fat.rglob('*')), 'linked staging')
    files = {str(p.relative_to(fat)): sha(p) for p in fat.rglob('*') if p.is_file()}
    expected = {'EFI/BOOT/BOOTAA64.EFI', 'EFI/UniXNU/unixnu.toml', ADT, LOADER,
                'EFI/UniXNU/Payloads/kernel.macho', 'EFI/UniXNU/Payloads/kernel.macho.trustcache',
                'EFI/UniXNU/Payloads/scratch.bin'}
    require(set(files) == expected and files[LOADER] == loader_pin(ticket) and
            decode((fat/ADT).read_bytes())['/chosen']['random-seed'] == bytes(256), 'not an empty slot in RNG fixture')
    return files


def transfers(cpu, *, filled):
    """Tie each positive QEMU request to an adjacent pop and push on the same backend."""
    require(type(filled) is bool, 'unknown RNG outcome')
    rows = [line for line in cpu.splitlines() if 'virtio_rng_' in line]
    requests = []
    device = None
    i = 0
    while i < len(rows):
        request = re.fullmatch(r'virtio_rng_request rng (0x[0-9a-f]+): (\d+) bytes requested, \d+ bytes quota left', rows[i])
        require(request, 'malformed or unmatched entropy event')
        device = device or request[1]
        count = int(request[2])
        require(device == request[1] and count in (0, 4, 256), 'different RNG device or size')
        i += 1
        if not count:
            continue
        require(rows[i:i+2] == [f'virtio_rng_popped rng {device}: elem popped',
                               f'virtio_rng_pushed rng {device}: {count} bytes pushed'], 'no matching RNG completion')
        requests.append(count)
        i += 2
    require(requests == [4]*4+[256]*filled, 'unexpected firmware RNG transfers: '+str(requests))
    return requests


def loader_pin(ticket):
    require(type(ticket) is bool, 'not a known loader variant')
    if ticket:
        import virt_ticket
        return virt_ticket.DRIVER['BootRng.efi']
    return DRIVER['BootRng.efi']


def check_boot(log, cpu, report, symbols, *, ticket=False):
    require(report['tcg_rng_loader'] == loader_pin(ticket) and log.count('TCG-RNG:') == 1 and
            log.count('TCG-RNG: in-memory seed 256\n') == 1 and
            log.index('UNIXNU: xnu: handing off') < log.index('TCG-RNG:') < log.index('DARWINBOOT: ARM64 va=') <
            log.index('inputs validated; exiting boot services') < log.index('Darwin Kernel Version 25.5.0:'),
            'EFI did not supply in-memory entropy before the final map')
    entry = 0x48004000+symbols['__start']-int(report['base'], 16)
    before, after = cpu.split(f' PC={entry:016x} ')
    require('virtio_rng_' not in after, 'late RNG event')
    counts = transfers(before, filled=True)
    seed, = data.records(cpu, symbols, GET)
    event, = data.records(cpu, symbols, EVENT)
    require(seed[0] and seed[1] == 256 and event == (1, 256, 256, 15), 'seed size, copy or clear failure')
    order = ('_arm_init', '_arm_vm_init', GET, '_pmap_bootstrap', '_load_init_program', REPORT, EVENT, '_denali_commit_begin',
             '_load_init_program_at_path')
    indices = []
    for name in order:
        pc = f' PC={symbols[name]:016x} '
        require(after.count(pc) == 1, 'seed checkpoint count: '+name)
        indices.append(after.index(pc))
    require(indices == sorted(indices), 'wrong seed acceptance/report order')
    return {'virtio_pushed_bytes': counts, 'pe_receipt': list(event), 'adt_cleared': True, 'verified_copy': True}


REFUSALS = ('absent', 'prefilled', 'short', 'missing')


def bad_tree(case, blob):
    """Only malformed copies of the zero slot. Never stage a replacement seed."""
    require(case in REFUSALS and decode(blob)['/chosen']['random-seed'] == bytes(256), 'wrong negative')
    slot = struct.pack('<32sI', b'random-seed', 256)+bytes(256)
    require(blob.count(slot) == 1, 'not a unique placeholder')
    modified = {
        'absent': slot,  # unmodified tree, no RNG PCI function
        'prefilled': slot[:-1]+b'\1',
        'short': struct.pack('<32sI', b'random-seed', 255)+bytes(256),  # including one pad byte
        'missing': struct.pack('<32sI', b'no-tcg-seed', 256)+bytes(256)}[case]
    return blob.replace(slot, modified)


def refused_guest(d, cmd):
    """Stop only after the loader refusal and actual return to the second menu. No serial input."""
    with (subprocess.Popen(cmd, cwd=d, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as vm,
          selectors.DefaultSelector() as sel, (d/'serial.log').open('xb') as fp):
        sel.register(vm.stdout, selectors.EVENT_READ)
        raw = b''
        end = time.monotonic()+65
        try:
            while len(raw) < 65536 and time.monotonic() < end:
                if not sel.select(2):
                    continue
                chunk = os.read(vm.stdout.fileno(), 8192)
                require(chunk, 'unexpected firmware exit')
                raw += chunk
                fp.write(chunk)
                require(b'exiting boot services' not in raw, 'unexpected handoff in refusal control')
                if raw.count(b'UNIXNU: menu: shown ') == 2 and raw.endswith(b'\n'):
                    return vm.pid
            raise TimeoutError('missing return to firmware menu')
        finally:
            if vm.poll() is None:
                vm.terminate()
            try:
                vm.wait(timeout=5)
            except subprocess.TimeoutExpired:
                vm.kill()
                vm.wait()


def refusal_recipe(work, d, case):
    import commit
    import virt_darwin as guest
    import virt_darwin_store as store
    inputs = store.stage(d, work, 'create', commit.fresh(), cycle=True, rng=True)
    hashes(d)
    adt = d/'synthetic'/ADT
    adt.write_bytes(bad_tree(case, adt.read_bytes()))
    # Intentionally no NVMe or scratch drive: this path must never reach XNU.
    cmd = guest.command(d, *inputs, False, trace=True)
    argv(cmd, source=case != 'absent')
    cmd.extend(['-trace', 'enable=virtio_blk_handle_write'])
    require(cmd.count('-drive') == 3 and all('nvme,' not in str(k) for k in cmd), 'not diskless')
    return {'inputs': list(inputs), 'argv': list(map(str, cmd)),
            'efi': {str(p.relative_to(d/'synthetic')): sha(p) for p in (d/'synthetic').rglob('*') if p.is_file()}}


def refusal(case, log, cpu):
    require(case in REFUSALS, 'not a refusal')
    absent = case == 'absent'
    status = 'Unsupported' if absent else 'Compromised Data'
    detail = 'TCG-RNG: unavailable Not Found\n' if absent else ''
    outcome = ('UNIXNU: xnu: handing off 0 staged kext(s) to loader\n'+detail+
               f'DARWINBOOT: boot refused: {status}; firmware retained\nUNIXNU: menu: entry 0 returned {status}\n'+
               "UNIXNU: menu: shown 1 entries, default 0 'c2', timeout -1 ms, input yes, rotate 0 ms\n")
    require(log.count('UEFI firmware (version ') == log.count('UNIXNU: UniXNU ') ==
            log.count('UNIXNU: menu: timeout, booting default 0') == log.count('DARWINBOOT: boot refused:') ==
            log.count('DARWINBOOT: loader v2 installed EL1') == 1 and log.count('UNIXNU: menu: shown ') == 2 and
            log.endswith(outcome) and log.count('TCG-RNG:') == int(absent) and
            not any(k in log for k in ('DARWINBOOT: ARM64', 'exiting boot services', 'Darwin Kernel', 'denali> ')) and
            cpu.count('arm_psci_call') == 2 and not any(k in cpu for k in (' PC=', 'virtio_blk_handle_write', 'pci_nvme_')),
            'did not stop before XNU and return to the untimed menu')
    if absent:
        require('virtio_rng_' not in cpu, 'unexpected RNG in absent control')
    return {'refused': status, 'returned_to_menu': True, 'virtio_pushed_bytes': [] if absent else transfers(cpu, filled=False)}


def negative(work, ledger, case, *, replay):
    d = ledger/case
    if not replay:
        d.mkdir(mode=0o700)
        rec = refusal_recipe(work, d, case)
        pid = refused_guest(d, rec['argv'])
        with (d/'run.json').open('x') as f:
            f.write(json.dumps(rec | {'qemu_pid': pid}, indent=2)+'\n')
    rec = json.loads((d/'run.json').read_text())
    pid = rec.pop('qemu_pid')
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        require(rec == refusal_recipe(work, Path(tmp), case) and type(pid) is int and pid > 0,
                'wrong refusal input')
    fat = d/'synthetic'
    require(not fat.is_symlink() and not any(p.is_symlink() for p in fat.rglob('*')) and
            rec['efi'] == {str(p.relative_to(fat)): sha(p) for p in fat.rglob('*') if p.is_file()},
            'refusal EFI changed')
    log = (d/'serial.log').read_bytes().decode('ascii', 'strict').replace('\r', '')
    result = refusal(case, log, (d/'cpu.log').read_text())
    print(case, result)
    return result | {'qemu_pid': pid, 'efi': rec['efi'], 'logs': {p: sha(d/p) for p in ('run.json', 'serial.log', 'cpu.log')}}


def compare(boots, controls):
    import virt_darwin_store as store
    store.compare(boots, cycle=True, rng=True)
    require(set(controls) == set(REFUSALS) and
            len({row['qemu_pid'] for row in (*boots.values(), *controls.values())}) == 7, 'missing separate process')
    for case, row in controls.items():
        absent = case == 'absent'
        require(row['returned_to_menu'] is True and
                row['refused'] == ('Unsupported' if absent else 'Compromised Data') and
                row['virtio_pushed_bytes'] == ([] if absent else [4]*4), 'wrong refusal result')
    first = boots['create']['guest']
    require(all(v['efi'] | {ADT: first[ADT]} == first for v in controls.values()) and
            controls['absent']['efi'] == first and len({r['efi'][ADT] for r in controls.values()}) == 4,
            'not the same boot inputs for refusal controls')


def cycle(work, ledger, *, replay):
    import contextlib

    import c2
    import commit
    import virt_darwin_power as power
    import virt_darwin_store as store

    require(work.parent == ROOT/'build' and work.name.startswith('darwin-rng-') and ledger.parent == work
            and ledger.name.startswith('ledger-') and all(p.resolve() == p and p.stat().st_uid == os.geteuid()
            and p.stat().st_mode & 0o777 == 0o700 for p in (work, ledger)), 'not a private RNG cycle')
    check_driver(work)
    require(sha(ROOT/'probe/virt_rng_consume.inc') == 'eb9cf42b7bb700e6939b98489c7931f598ccbbf4263f0cb965331776d142adc3'
            and sha(work/'virt-commit/pe_gen.c') == '6cb6ad5bcfc48bcc6b98759c27cdbd42993fcfa8de62dc9423a5685d9a05b993'
            and sha(work/'virt-commit/kern_exec.c') == '3632d327bdf7851aba121b68e5c8d28bc85f28b92d430c3ea287776106da99a5',
            'RNG observation units changed')
    controls = {case: negative(work, ledger, case, replay=replay) for case in REFUSALS}
    token = (json.loads((ledger/'create/run.json').read_text())['serial_tx'][1].removeprefix('put ')
             if replay else os.urandom(8).hex())
    before = commit.fresh()
    results, prior = {}, (None, None)
    with contextlib.nullcontext() if replay else c2.DataMedium(before) as medium:
        for case in power.CASES:
            results[case], before, prior = store.action(work, ledger, case, token, medium, before, prior,
                                                       cycle=True, rng=True)
    compare(results, controls)
    content = json.dumps({'boots': results, 'refusals': controls}, indent=2, sort_keys=True)+'\n'
    path = ledger/'verified.json'
    if replay:
        require(not path.is_symlink() and path.read_text() == content, 'RNG replay drift')
    else:
        with path.open('x') as f:
            f.write(content)
    print('verified:', sha(path))


def run(workspace, replay):
    if replay:
        ledger = replay.resolve(strict=True)
        cycle(ledger.parent, ledger, replay=True)
        return
    import virt_darwin_store as store
    work = Path(tempfile.mkdtemp(prefix='darwin-rng-', dir=ROOT/'build'))
    print('work:', work)
    store.build(workspace.resolve(strict=True)/'out', work, cycle=True, rng=True)
    ledger = Path(tempfile.mkdtemp(prefix='ledger-', dir=work))
    print('ledger:', ledger)
    cycle(work, ledger, replay=False)
