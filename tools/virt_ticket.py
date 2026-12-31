"""Private volatile QEMU PCI test RAM for one four-boot store transaction."""
import itertools
import json
import os
import shutil
import struct
import tempfile
import zlib
from pathlib import Path

import block
import c2
import commit
import data
import virt_darwin as guest
import virt_darwin_power as power
import virt_darwin_roll as roll
import virt_darwin_store as store
import virt_rng as rng
from denali_shadow import replace
from r0 import require, sha
from sources import ROOT

DEVICE = 'pci-testdev,addr=0x5,membar=4096,membar-backed=on'


def efi_source(src):
    src = replace(src, '#include "virt_rng.inc"', '#include "virt_rng.inc"\n#include "virt_ticket_efi.inc"')
    src = replace(src, 'UINTN *SeedOffset)', 'UINTN *SeedOffset, UINTN *ClaimOffset)')
    src = replace(src, '  UINTN  Seed = MAX_UINTN;', '  UINTN  Seed = MAX_UINTN, Claim = MAX_UINTN;')
    test = '    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "random-seed") == 0) {'
    src = replace(src, test, '''    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "denali-store-sha256") == 0) {
      if ((Claim != MAX_UINTN) || (Length != 32)) { return FALSE; }
      Claim = *Offset;
    }
'''+test)
    src = replace(src, '  if (Seed != MAX_UINTN) {', '''  if ((Seed == MAX_UINTN) != (Claim == MAX_UINTN)) { return FALSE; }
  if (Seed != MAX_UINTN) {
    *ClaimOffset = Claim;''')
    src = replace(src, 'InputsOffset, SeedOffset))', 'InputsOffset, SeedOffset, ClaimOffset))')
    src = replace(src, 'SeedOffset = MAX_UINTN;', 'SeedOffset = MAX_UINTN, ClaimOffset = MAX_UINTN;')
    src = replace(src, '&InputsOffset, &SeedOffset)', '&InputsOffset, &SeedOffset, &ClaimOffset)')
    return replace(src, '  Status = TcgFillSeed (SeedSlot);', '''  if (ClaimOffset > TreeSize - 32) { Status = EFI_COMPROMISED_DATA; goto Fail; }
  Status = TcgWarm ((UINT8 *)(UINTN)(TreeAddress + ClaimOffset), CommandLine);
  if (EFI_ERROR (Status)) { goto Fail; }
  CopyMem (Args->CommandLine, CommandLine, sizeof (CommandLine));
  Status = TcgFillSeed (SeedSlot);''')


DRIVER = {
    'BootRng.dll': '5f14271220f08b7584427741b22189df8a80aedbc624208f92f4b20ef796245f',
    'BootRng.efi': '07bf39638a6346670a9eb0ed568a32789a958d4a097882f68c78744f4535fc16',
    'DarwinBoot.c': '49928a62efa133ea9aea85b062eebe3a7b5c4e2e2261c3030087bcbec241ed4f',
    'virt_rng.inc': rng.DRIVER['virt_rng.inc'],
}
PROBES = {
    'virt_ticket.h': '690f47f6d6fbaadc6874de44be43a4a1de3066cf1e4b488c7cf5c91c4ddd0020',
    'virt_ticket_efi.inc': '3b5105ec21d663b2646f8c6c4e0422826422dceb6713e4c8de03c3bd7e64afff',
    'virt_ticket_kernel.inc': '1b7fd674731ad26d3bfd946f80543b95cf37e3701da8ff3eddc30769fab97522',
    'virt_power.inc': '3872f7d0beb83207f39452c835e3f8e45e85bba1e6525e3ab4c8f843f81eee6a',
}
IN, OUT, EVENT, FINISH = ('_denali_ticket_'+k for k in ('in', 'out', 'event', 'finish'))


def controller(src):
    point = 'unsigned inspect(const uint8_t expected[32]) {'
    src = replace(src, point, '#include "virt_ticket_kernel.inc"\n'+point)
    point = '        SHA256_Update(&hash, scratch, n * 512);'
    src = replace(src, point, '        ticketRemember(offset/8, n/8, scratch);\n'+point)
    point = '    if (sp11_nvme_arm_write_fence('
    src = replace(src, point, '    if (!ticketConsume(expected)) return 17;\n'+point)
    point = '    writtenPages += n;'
    src = replace(src, point, '    ticketRemember(unsigned(block), n, static_cast<const uint8_t *>(src));\n'+point)
    point = '    denali_commit_event(2, native_data_persist_state, failed, writtenPages);'
    return replace(src, point, '    if (qualified && !failed && !ticketReadback()) failed = true;\n'+point)


def dispatch():
    point = '    (void)cycle_hvc(fid, 0);'
    return replace((ROOT/'probe/virt_power.inc').read_text(), point,
                   '    extern int denali_ticket_finish(unsigned);\n'
                   '    if (!denali_ticket_finish(fid == SP11_PSCI_SYSTEM_RESET)) return -1;\n'+point)


def prepare(work, dest):
    require(all(sha(ROOT/'probe'/p) == h for p, h in PROBES.items()), 'ticket source drift')
    d = work/'ticket'
    d.mkdir()
    with tempfile.TemporaryDirectory(dir=work) as other:
        require(rng.build_driver(d, ticket=True) == rng.build_driver(Path(other), ticket=True) == DRIVER,
                'ticket firmware not reproducible')
    (dest/'virt_power.inc').write_text(dispatch())


CREATE = 'tcgcommit=1 data-reset=1'
RESUME = 'tcgcommit=2'
GENERATED = {
    'virt_commit.cpp': '2a4fadfa5e184fa91e5bc03922c1cedb0efcb91a067441573547ae7eb7530d2f',
    'virt_power.inc': '3acec8e694bc72e75ae0127acdd6dbef1c96df02c8159d08aead9effa2bbdc04',
    'kern_exec.c': '3632d327bdf7851aba121b68e5c8d28bc85f28b92d430c3ea287776106da99a5',
    'pe_gen.c': '6cb6ad5bcfc48bcc6b98759c27cdbd42993fcfa8de62dc9423a5685d9a05b993',
    'apfs_mount.c': '1aac1d6b214be19860b71f5d27e518493861d0199576f2f132fbcff8ba4d9148',
    'commit_bus.inc': 'fc63592edd7e333502aaea9465d4071262de62046d87fff2b01c0aef598c9b37',
    'commit_fixture.h': 'dcfb53a4d34eb8efea28e6189514bbe4eaa16904a90009f600fbedeaa662d501',
}


def private(work, d):
    require(os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30 and work.parent == ROOT/'build'
            and work.name.startswith('darwin-ticket-') and d.parent == work and d.name.startswith('ledger-')
            and all(p.resolve() == p and p.stat().st_uid == os.geteuid() and p.stat().st_mode & 0o777 == 0o700
                    for p in (work, d)), 'private local ticket run only')


def recipe(work, d, *, barrier=False):
    for root, pins in ((ROOT/'probe', PROBES), (work/'virt-commit', GENERATED), (work/'ticket', DRIVER)):
        for name, digest in pins.items():
            p = ROOT/'probe'/name if name == 'virt_rng.inc' else root/name
            require(p.resolve() == p and sha(p) == digest, 'ticket input changed: '+name)
    report, original, pcs = store.stage(d, work, 'create', commit.fresh(), cycle=True, rng=True, barrier=barrier)
    require(report['args'].count(CREATE) == 1 and report['store_claim'] == data.digest(bytes(commit.WINDOW)).hex()
            and report['adt_normalized_sha256'] == 'a02aea82b92e83f6a53e215eb37bb7f1c6d9f49d6b209db5ee1ea9975c31d3b2',
            'initial menu or ADT')
    rng.hashes(d)
    shutil.copyfile(work/'ticket/BootRng.efi', d/'synthetic'/rng.LOADER)
    report['tcg_rng_loader'] = DRIVER['BootRng.efi']
    extra = (IN, OUT, EVENT, FINISH)
    if barrier:
        extra += ('_sys_fcntl', '_sys_fcntl_nocancel', '_VNOP_IOCTL', '_sync_callback', '_VFS_SYNC', '_fsync_common')
    native = work/'virt-commit/mach.development.bcm2837'
    symbols = c2.addresses(native, report['text_delta'], (*original, *extra))
    inputs = report, symbols, pcs
    cmd = store.command_template(d, inputs)
    require(cmd.count('-no-reboot') == 1 and cmd.count('-drive') == 4, 'unexpected storage hardware')
    cmd.remove('-no-reboot')
    for event in (*power.TRACE, 'pci_cfg_write'):
        cmd.extend(['-trace', 'enable='+event])
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    rng.argv(cmd)
    cmd.extend(['-device', DEVICE])
    return {'inputs': list(inputs), 'argv': cmd, 'efi': rng.hashes(d, ticket=True)}


def window(snapshot):
    require(len(snapshot) == 64 << 20, 'wrong medium size')
    return data.digest(snapshot[commit.START:commit.END])


def arguments(inputs, case, before):
    report, s, pcs = inputs
    line = report['args']
    if case != 'create':
        line = replace(line, CREATE, RESUME)
    return report | {'args': line, 'store_claim': window(before).hex()}, s, pcs


def transfer(cpu, symbols, before, after, generation, *, terminal):
    def digest(name):
        word, = data.records(cpu, symbols, name)
        return struct.pack('<4Q', *word)
    a, b = window(before), window(after)
    require(a != b and digest(IN) == a and digest(OUT) == b, 'guest claim not equal to full window digest')
    def pc(k):
        return f' PC={symbols[k]:016x} '
    head, tail = cpu.split(pc(commit.BEGIN))
    nvme, stopped = tail.split(pc(OUT))
    initial, body = nvme.split(pc(IN))
    reads = nvme.count('pci_nvme_read ')
    require(initial.count('pci_nvme_read ') == 292 and pc(commit.FENCE) in body and
            body.index(pc(EVENT)) < body.index(pc(commit.FENCE)) and
            body.rsplit('pci_nvme_flush_ns', 1)[-1].count('pci_nvme_read ') == 259 and
            'pci_nvme_' not in stopped and pc(commit.STOP) in body, 'wrong requalification or readback position')
    writes = 'pci_cfg_write pci-testdev 00:05.0 @0x4 <- '
    def mse(chunk):
        return [line[len(writes):] for line in chunk.splitlines() if line.startswith(writes)]
    require(mse(head)[-2:] == ['0x2', '0x0'] and mse(initial) == ['0x2'] and not mse(body) and
            mse(stopped) == (['0x0'] if terminal else []), 'test RAM decode lifecycle')
    events = [(1, generation, 2 if generation else 1, 292), (2, generation, commit.BLOCKS, reads)]
    if terminal:
        reset = int(generation < 3)
        events.append((3, generation, reset, (generation+1)*reset))
        final, = data.records(stopped, symbols, FINISH)
        require(final[0] == reset and stopped.index(pc('_cycle_invoke')) < stopped.index(pc(FINISH)) <
                stopped.rindex(pc(EVENT)) < stopped.rindex(pc('_cycle_hvc')), 'ticket outside final reset path')
    else:
        require(pc(FINISH) not in cpu, 'premature publication')
    require(data.records(cpu, symbols, EVENT) == events, 'wrong ticket events')
    return {'claim': a.hex(), 'next': b.hex(), 'reads': reads, 'events': [list(v) for v in events]}


def capture(work, d):
    private(work, d)
    rec = recipe(work, d)
    token = os.urandom(8).hex()
    rec.update(serial_tx=[], qemu_exit=0)
    before = commit.fresh()
    seed = commit.inputs(work)
    require(token.encode() not in before and token.encode() not in seed and
            all(token.encode() not in (d/'synthetic'/p).read_bytes() for p in rec['efi']), 'challenge in inputs')
    with c2.DataMedium(before) as medium:
        def requests():
            state, prior = before, (None, None)
            for i, case in enumerate(power.ROLL):
                inputs = arguments(rec['inputs'], case, state)
                for line in store.requests(case, token):
                    rec['serial_tx'].append(line)
                    yield line
                after, prior = roll.preflight(d, medium, inputs, case, token, seed, state, prior, ticket=True)
                cpu = block.unique_entries((d/'cpu.log').read_text())
                offset = [m.start() for m in power.PSCI.finditer(cpu) if int(m[1], 16) == 0x80000000][-1]
                transfer(cpu[offset:], inputs[1], state, after, i, terminal=False)
                require(rng.hashes(d, ticket=True) == rec['efi'] and medium.snapshot() == after, 'staging or media drift')
                with (d/(case+'.zlib')).open('xb') as fp:
                    fp.write(zlib.compress(after, 1))
                state = after
                print('stopped:', case, flush=True)
                cmd = power.command(case, rolling=True)
                rec['serial_tx'].append(cmd)
                yield cmd
        cmd = store.bind_medium(rec['argv'], medium, before)
        pid = guest.exchange(d, cmd, requests(), shutdown=True, readback=True)
        require(medium.snapshot() == store.read_snapshot(d/'empty.zlib'), 'late changes to synthetic medium')
    with (d/'run.json').open('x') as fp:
        fp.write(json.dumps(rec | {'qemu_pid': pid}, indent=2)+'\n')


def compare(results):
    boots = results['boots']
    order = [boots[k] for k in power.ROLL]
    require(set(boots) == set(power.ROLL) and type(results['qemu_pid']) is int and results['qemu_pid'] > 0 and
            type(results['qemu_exit']) is int and results['qemu_exit'] == 0, 'not one completed process')
    require(len({order[0]['claim'], *(b['next'] for b in order)}) == 5 and
            len({order[0]['input'], *(b['output'] for b in order)}) == 5 and
            all((a['next'], a['output']) == (b['claim'], b['input']) for a, b in itertools.pairwise(order)),
            'broken generation chain')
    require(order[0]['input'] == '6ace667147e1669a6040b1ca01e48a312fcfcb5b57785d59fad652f8ff949c28' and
            order[0]['claim'] == '914581202a0c931348b4232922e677f4c25ec305bc46d85075bf94d30f462f1c' and
            results['original_file_page'] == 176 and
            results['kernel_marker_pages'] == [165] and results['efi'][rng.LOADER] == DRIVER['BootRng.efi'],
            'incorrect fixture')
    for i, b in enumerate(order):
        reboot = int(i < 3)
        p = b['power']
        require(b['controller_stopped'] and b['writes'] > 0 and b['flushes'] == (1 if i else 3) and
                b['reads'] >= 292+259 and b['events'] == [[1, i, 2 if i else 1, 292], [2, i, 8194, b['reads']],
                                                        [3, i, reboot, (i+1)*reboot]] and
                p['how'] == (0 if reboot else 8) and p['psci'] == hex(power.RESET if reboot else power.OFF) and
                p['normal_sync'] and p['scratch_flags'] == 0 and
                b['rng'] == {'virtio_pushed_bytes': [4, 4, 4, 4, 256], 'pe_receipt': [1, 256, 256, 15],
                             'adt_cleared': True, 'verified_copy': True}, 'incomplete generation')


def inspect(work, d):
    private(work, d)
    logs = ['run.json', 'serial.log', 'cpu.log', *(k+'.zlib' for k in power.ROLL)]
    require(all((d/k).is_file() and not (d/k).is_symlink() and (d/k).stat().st_nlink == 1 for k in logs),
            'not private records')
    saved = json.loads((d/'run.json').read_text())
    token = saved['serial_tx'][1].removeprefix('put ')
    tx = [line for k in power.ROLL for line in (*store.requests(k, token), power.command(k, rolling=True))]
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        rec = recipe(work, Path(tmp))
    pid = saved['qemu_pid']
    require(saved == rec | {'serial_tx': tx, 'qemu_pid': pid, 'qemu_exit': 0} and
            rng.hashes(d, ticket=True) == rec['efi'], 'cold input, guest hardware, serial or EFI drift')
    serial = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    cpu = block.unique_entries((d/'cpu.log').read_text())
    boots = power.split_reset(serial, cpu, rolling=True)
    before, page, marker = commit.fresh(), None, None
    require(token.encode() not in before and token.encode() not in commit.inputs(work) and
            all(token.encode() not in (d/'synthetic'/p).read_bytes() for p in rec['efi']), 'challenge in guest inputs')
    results = {}
    for i, (case, (log, trace)) in enumerate(zip(power.ROLL, boots, strict=True)):
        inputs = arguments(rec['inputs'], case, before)
        report, s, pcs = inputs
        after = store.read_snapshot(d/(case+'.zlib'))
        require(log.count('TCG-TICKET:') == 1 and f'TCG-TICKET: generation {i}\nTCG-RNG: in-memory seed 256\n' in log and
                log.count('DARWINBOOT: command line: ') == 1, 'EFI did not select the expected generation')
        receipt = rng.check_boot(log, trace, report, s, ticket=True)
        ticket = transfer(trace, s, before, after, i, terminal=True)
        row, marker = store.verify_boot(case, log, trace, work, before, after, inputs, token, marker,
                                        cycle=True, rolling=True, ticket=True)
        if i == 0:
            page = store.file_page(token, after)
        if case in ('reopen', 'drop'):
            require(page == store.file_page(token, before), 'different saved user page')
        require(page not in marker and page == store.file_page(token, after), 'unexpected user or marker page')
        store.user_io(trace, s, pcs, case, page)
        results[case] = row | ticket | {'rng': receipt}
        before = after
    output = {'qemu_pid': pid, 'qemu_exit': saved['qemu_exit'], 'efi': rec['efi'], 'boots': results,
              'original_file_page': page, 'kernel_marker_pages': sorted(marker), 'logs': {k: sha(d/k) for k in logs}}
    compare(output)
    return output


def verify(work, d, *, replay):
    result = inspect(work, d)
    content = json.dumps(result, indent=2, sort_keys=True)+'\n'
    path = d/'verified.json'
    if replay:
        require(not path.is_symlink() and path.read_text() == content, 'ticket evidence drift')
    else:
        with path.open('x') as fp:
            fp.write(content)
    print('verified:', sha(path))


def run(workspace, replay):
    if replay:
        d = replay.resolve(strict=True)
        verify(d.parent, d, replay=True)
        return
    work = Path(tempfile.mkdtemp(prefix='darwin-ticket-', dir=ROOT/'build'))
    print('work:', work, flush=True)
    store.build(workspace.resolve(strict=True)/'out', work, cycle=True, rng=True, ticket=True)
    d = Path(tempfile.mkdtemp(prefix='ledger-', dir=work))
    print('ledger:', d, flush=True)
    capture(work, d)
    verify(work, d, replay=False)
