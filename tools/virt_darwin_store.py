"""TCG-only EL0 persistence control. One new 64 MiB DataMedium, no disk or executable argument."""
import argparse
import contextlib
import json
import os
import re
import shutil
import struct
import tempfile
import zlib
from pathlib import Path

import apfs
import block
import c2
import commit
import data
import virt_darwin as guest
import virt_darwin_power as power
from denali_smp_xcall_tcg import checked_run
from r0 import require, sha
from sources import ROOT

PROFILE = commit.PROFILE
SYMBOLS = (*guest.SYMBOLS, *commit.POINTS, '_sys_close', '_rename', '_safedounmount', '_mac_mount_check_umount',
           '_dounmount', '_VFS_UNMOUNT')
DRIVE = 'if=none,id=scratch,format=raw,file={private},cache=writethrough'
PINS = {
    'link.filelist': 'b70ce56064531b29f01a4abca8a820acb854097cfb2f2c5a371b52f54df2badf',
    'link.argv.json': '691e6d0b6c6b1514fd8c555dd6f66c5f222aa2f6a2186c9170380398fe789202',
    'virt_apfs.o.argv.json': 'b34ea34f5183311a0a5ec569f5ce6386dbb3ba930340bc1215a18a187832b1ac',
    'kern_exec.o.argv.json': '02b7fa5fbc3628d42a3bf3b2dde0b9c5104569ad9a5f3aca9a583dd869197828',
    'verified.json': 'd9925552616bea1924af43ada899104a1d4d8c751491bae6afb8cf356535c853',
    'bsd_init.o': 'ef4576c0e7213535dd32e88968b5f8afd30be74ce4394fe5916dad5406320fc3',
    'virt_commit.o': 'b1dff71b76b97dab635d0420338d23b0a94ca945939cebea7d18594b0cd46759',
}
VFS = '611c791a79152582812da21380c9b885d4a94f33fd4ecf4ab789b2284f14b21b'
RECIPE = '8691cefa3ef7e22269702b7a90fa9d8a6740b6ff96b3489e85eeeb2a1a6faf71'


def defer_detach(kern, mount, vfs):
    """One synthetic mount. Let PID 1 request normal unmount; never alter VFS permission checks or status."""
    site = '    // Only detach the identified scratch volume.'
    start = mount.index(site)
    require(mount[start:].count('unmount(p, &detach, &status)') == 1 and mount.endswith('#endif\n}\n'),
            'unexpected commit mount epilogue')
    # Single process, before launching the only test PID 1. Never dereference
    # the saved identity after the normal VFS path consumes its mount ref.
    mount = ('mount_t denali_el0_scratch;\n'+mount[:start]+'''    if (same && apfs && writable && !error && marker_verified)
        denali_el0_scratch = fs;
#endif
}
''')
    mount = apfs.substitute(mount, '    bool update = true;', '    bool marker_verified = false;\n    bool update = true;')
    mount = apfs.substitute(mount, '            if (!error) error = vnode_setasfirmlink(source, NULLVP);',
                            '            marker_verified = readback == 0;\n'
                            '            if (!error) error = vnode_setasfirmlink(source, NULLVP);')
    kern = apfs.substitute(kern, '\tdenali_commit_stop();', '\tif (!denali_el0_scratch) denali_commit_stop();')
    before = '\treturn safedounmount(mp, flags, ctx);\n}\n\nint\nfunmount('
    after = '''\textern mount_t denali_el0_scratch;
\textern void denali_commit_stop(void);
\textern void denali_apfs_event(unsigned, unsigned, unsigned, unsigned);
\textern volatile uint64_t native_ram_block_failures;
\tbool target = (flags == 0 && mp != NULL && mp == denali_el0_scratch);
\terror = safedounmount(mp, flags, ctx);
\tif (target && error == 0) {
\t\tdenali_el0_scratch = NULL;
\t\tdenali_apfs_event(12, 0, 0, (unsigned)native_ram_block_failures);
\t\tdenali_commit_stop();
\t}
\treturn error;
}

int
funmount('''
    return kern, mount, apfs.substitute(vfs, before, after)


def observe_controller(src, dest, cmd, cwd, *, ticket=False, recover=False):
    # Add a passive receiver to the existing event function. Keep the GPT,
    # digest, write-fence and hardware stop implementation byte-for-byte.
    orig = ROOT/'probe/virt_commit.cpp'
    point = '__attribute__((noinline,used)) void denali_commit_event(unsigned kind, unsigned a, unsigned b, unsigned c) {'
    hook = ('void cycle_observe(unsigned, unsigned, unsigned, unsigned);\n'+point+
            '\n    cycle_observe(kind, a, b, c);')
    mod = dest/orig.name
    if recover:
        import virt_recover
        source = virt_recover.controller(orig.read_text())
    else:
        source = apfs.substitute(orig.read_text(), point, hook)
    if ticket:
        import virt_ticket
        source = virt_ticket.controller(source)
        cmd.extend(['-iquote', str(ROOT/'probe'), '-DDENALI_TCG_TICKET=1'])
    mod.write_text(source)
    target = cmd.index('-xc++')
    require(sha(src/'virt_commit.o.argv.json') == '0313bc26d7816c6e4217fee82e60e37d97aabc378c82ed84e5a8b5a2712067bc'
            and cmd[target:target+4] == ['-xc++', str(orig), '-o', str(dest/'virt_commit.o')] and
            cmd[cmd.index('-MF')+1] == str(dest/'virt_commit.d'), 'controller recipe drift')
    cmd[target+1] = str(mod)
    for name in ('commit_fixture.h', 'commit_bus.inc'):
        shutil.copyfile(src/name, dest/name)
    checked_run(cmd, cwd, dest/'commit.log', 90)


def build(out, work, *, cycle=False, rng=False, ticket=False, barrier=False, recover=False, feedback=False):
    require(type(feedback) is bool and (not feedback or (ticket is True and not barrier and not recover)),
            'feedback requires the standalone ticket fixture')
    if feedback:
        import virt_feedback
        virt_feedback.private(work)
        require(out == virt_feedback.OUT, 'unexpected feedback workspace')
    require(type(recover) is bool and (not recover or cycle is False), 'independent read-only reader only')
    require(type(barrier) is bool and (not barrier or ticket is True), 'barrier requires ticket')
    require(type(ticket) is bool and (not ticket or (cycle is True and rng is True)), 'ticket needs RNG cycle')
    require(type(rng) is bool and (not rng or cycle is True), 'firmware RNG independent cycle only')
    src, dest, tree = out/PROFILE, work/PROFILE, out/'tree'
    for name, digest in PINS.items():
        require(sha(src/name) == digest, 'store input drift: '+name)
    require(sha(out/apfs.PROFILE/'fixture.json') == guest.PINS['fixture.json'] and
            json.loads((src/'verified.json').read_text())['probe'] == {p: sha(ROOT/'probe'/p) for p in commit.PROBES},
            'unexpected store probes')
    units = commit.members(out)
    require(tuple(sha(p) for p in units[:2]) == guest.LATE, 'RamBlock inputs changed')
    for name, text in (commit.generated(out) | apfs.sources(out, commit=True)).items():
        require((src/name).read_text() == text, 'store setup drift: '+name)
    bsd = tree/guest.virt_console.OBJ/'bsd/DEVELOPMENT'
    vfs = tree/'.cache/xnu-work/bsd/vfs/vfs_syscalls.c'
    recipe = bsd/'vfs_syscalls.o.json'
    require(sha(vfs) == VFS and sha(recipe) == RECIPE, 'VFS input drift')
    if feedback:
        virt_feedback.programs(work)
    else:
        guest.programs(work, store=True, cycle=cycle, barrier=barrier, recover=recover)
    dest.mkdir()
    (work/'tree').symlink_to(tree, target_is_directory=True)
    fixture = work/apfs.PROFILE
    fixture.mkdir()
    guest.root_image(work, out/apfs.PROFILE, fixture)
    shutil.copyfile(fixture/'apfs_fixture.h', dest/'apfs_fixture.h')
    if not cycle and not recover:
        shutil.copyfile(src/'virt_commit.o', dest/'virt_commit.o')
    for name in ('start_data_disk.inc', 'bsd_init.o'):
        shutil.copyfile(src/name, dest/name)
    generated = defer_detach((src/'kern_exec.c').read_text(), (ROOT/'probe/apfs_mount.c').read_text(), vfs.read_text())
    if recover:
        import virt_recover
        kern, mount, fs = generated
        generated = kern, virt_recover.mount_source(mount), fs
    replacements = [(bsd/'vfs_syscalls.o', dest/'vfs_syscalls.o')]
    if cycle:
        power = guest.check('sp11')/'unixnu/sp11/drivers/power/sp11_power_core.h'
        archive = tree/'build/sp11-stage1-stubs/libSP11Stage1Stubs.a'
        require(sha(power) == 'b1869c76674e570eb80899f669817fafc5735d86763de9a6fc5cb748d656cee4' and
                sha(archive) == '198de5034dee2a117057542b87551b2947931f69b84611432d4e75709c5e233c',
                'power dispatch provenance')
        shutil.copyfile(power, dest/power.name)
        kern, mount, fs = generated
        kern = apfs.substitute(kern, '#include "apfs_mount.c"',
                               '#include "apfs_mount.c"\n#define DENALI_TCG_CYCLE 1\n#include "virt_power.inc"')
        kern = apfs.substitute(kern, '\tif (!denali_el0_scratch) denali_commit_stop();',
                               '\tif (!denali_el0_scratch) denali_commit_stop();\n\tcycle_install();')
        if rng:
            import virt_rng
            kern, replacement = virt_rng.prepare(out, work, dest, kern)
            replacements.append(replacement)
        if ticket:
            import virt_ticket
            virt_ticket.prepare(work, dest)
            if feedback:
                virt_feedback.install_observer(dest)
        generated = kern, mount, fs
    for name, text in zip(('kern_exec.c', 'apfs_mount.c', 'vfs_syscalls.c'), generated, strict=True):
        (dest/name).write_text(text)

    def rehome(p):
        return p.read_text().replace('/private/tmp/denali-xsn4s0os/out/', str(out)+'/').replace(str(src), str(dest))

    if cycle or recover:
        observe_controller(src, dest, json.loads(rehome(src/'virt_commit.o.argv.json')),
                           bsd.parent.parent/'iokit/DEVELOPMENT', ticket=ticket, recover=recover)
    kernel = json.loads(rehome(src/'kern_exec.o.argv.json'))
    require(kernel[2:5] == [str(dest/'kern_exec.c'), '-o', str(dest/'kern_exec.o')] and
            '-DDENALI_TCG_COMMIT=1' in kernel, 'commit exec recipe')
    checked_run(kernel, bsd, dest/'exec.log', 90)
    args = json.loads(rehome(recipe).strip().rstrip(','))['arguments']
    require(args[2:5] == [str(vfs), '-o', 'vfs_syscalls.o'] and not any(s.startswith('-M') for s in args), 'VFS recipe')
    args[2:5] = [str(dest/vfs.name), '-o', str(dest/'vfs_syscalls.o')]
    checked_run([*args, '-iquote', str(vfs.parent)], bsd, dest/'vfs.log', 90)
    members = [*units[:2], dest/'virt_apfs.o', units[3], dest/'virt_commit.o']
    guest.link_variant(out, work, PROFILE, 'libDenaliVirtCommit.a', members, replacements=replacements)


def stage(tmp, work, case, before, *, cycle=False, rng=False, barrier=False, recover=False, feedback=False):
    require(type(feedback) is bool and (not feedback or (rng is True and not barrier and not recover and
            case == 'create' and before == commit.fresh())), 'feedback only on initial fresh medium')
    require(type(recover) is bool and (not recover or (cycle is False and case == 'reopen')), 'read-only fixture')
    require(type(barrier) is bool and (not barrier or (rng is True and case == 'create')), 'barrier creation only')
    require(type(rng) is bool and (not rng or cycle is True), 'firmware RNG cycle only')
    require(case in commit.CASES and len(before) == commit.SECTORS*512, 'unexpected synthetic input')
    if feedback:
        import virt_feedback
        pcs = virt_feedback.check_programs(work)
    else:
        pcs = guest.check_programs(work, store=True, cycle=cycle, barrier=barrier, recover=recover)
    digest = data.digest(before[commit.START:commit.END])
    claim = bytes([digest[0]^1])+digest[1:] if case == 'bad-claim' else digest
    report = c2.stage(tmp, work, True, commit=(case, claim))
    require(report['profile'] == PROFILE and report['adt_keys'] == ['RAMDisk', 'TrustCache'] and
            report['branches'] == 0 and report['store_claim'] == claim.hex(), 'wrong synthetic store')
    if feedback:
        virt_feedback.attach(tmp, report)
    else:
        guest.attach_console(tmp, report, store=True, cycle=cycle, barrier=barrier, recover=recover)
    keys = SYMBOLS
    if cycle:
        require(case != 'bad-claim', 'power tests are for qualified mounts only')
        keys += ('_cycle_observe', '_cycle_hvc', '_cycle_install', '_cycle_invoke', '_cycle_action', '_sp11_power_dispatch',
                 '_sp11_power_install_platform', '_sp11_psci_invoke', '_reboot', '_mac_system_check_reboot',
                 '_reboot_kernel', '_IOSystemShutdownNotification', '_proc_shutdown', '_sync', '_vfs_unmountall',
                 '_count_busy_buffers', '_if_down_all', '_host_reboot', '_halt_all_cpus', '_PEHaltRestart',
                 '_PEHaltRestartInternal', '_IOSetRecoveryBoot')
    if rng:
        import virt_rng
        virt_rng.stage(work, tmp, report)
        keys += (virt_rng.GET, virt_rng.REPORT, virt_rng.EVENT)
    symbols = c2.addresses(work/PROFILE/'mach.development.bcm2837', report['text_delta'], keys)
    return report, symbols, pcs


def command_template(tmp, inputs):
    """Reproducible argv, never populated from an external path or the saved capture."""
    cmd = guest.command(tmp, *inputs, False, trace=True)
    cmd[cmd.index('-machine')+1] += ',highmem=off'
    cmd += ['-drive', DRIVE, '-device', 'nvme,addr=0x3,serial=C2ApfsOnly,drive=scratch']
    for event in ('io_cmd', 'admin_cmd', 'read', 'write', 'flush_ns'):
        cmd.extend(['-trace', 'enable=pci_nvme_'+event])
    return list(map(str, cmd))


def bind_medium(template, medium, before):
    require(type(medium) is c2.DataMedium and medium.snapshot() == before, 'only the private DataMedium')
    require(template.count(DRIVE) == 1 and template[template.index(DRIVE)-1] == '-drive', 'scratch drive slot')
    cmd = template.copy()
    cmd[cmd.index(DRIVE)] = DRIVE.format(private=medium.checked_path())
    return cmd


def requests(case, token):
    require(case in (*commit.CASES, 'drop', 'empty') and re.fullmatch('[a-f0-9]{16}', token), 'store challenge')
    request = 'put '+token if case == 'create' else case if case in ('drop', 'empty') else 'get'
    return ['df', request, 'df', 'job', 'ticks']


def file_page(token, snapshot):
    require(re.fullmatch('[a-f0-9]{16}', token) and len(snapshot) == commit.SECTORS*512, 'invalid challenge or snapshot')
    content = token.encode()*256
    index = snapshot.find(content)
    require(index >= commit.START+2*commit.PAGE and index+commit.PAGE <= commit.END and not index % commit.PAGE and
            snapshot.find(content, index+1) < 0, 'missing, repeated or misplaced user file page')
    page = (index-commit.START)//commit.PAGE-2
    bits = snapshot[commit.START+commit.PAGE:commit.START+2*commit.PAGE]
    require(bits[page//8] & (1 << (page % 8)), 'user page not committed in bitmap')
    return page


def console(log, case, token):
    parts = log.split(guest.trace.PROMPT)
    require(len(parts) == 7 and not parts[-1] and parts[0].endswith(guest.trace.READY+'\n') and
            'Darwin 25.5.0  arm64   PID 1 running' in parts[0] and 'CPUs: 1   page bytes: 4096   memory MiB: 512' in parts[0]
            and 'panic(cpu' not in log, 'wrong guest console')
    expected = requests(case, token)
    require([r.partition('\n')[0] for r in parts[1:-1]] == expected, 'unexpected serial requests')
    df = 'df\n/  hfs  root_device  ro\n/System/Volumes/Data  '
    bare = df+'hfs  root_device  ro\n'
    require(parts[1] == (bare if case == 'bad-claim' else df+'apfs  /dev/disk1s1  rw\n') and parts[3] == bare
            and parts[4] == 'job\nchild exited 23; boot ID verified\n', 'unexpected mount or post-stop job result')
    if case == 'bad-claim':
        require(parts[2] == 'get\nisolated: store absent\n' and token not in log, 'invalid claim not isolated')
    else:
        message = {'create': 'saved: 4096 bytes, fsync and rename OK',
                   'reopen': 'restored: 4096 bytes, EOF, token='+token,
                   'drop': 'restored: 4096 bytes, EOF, token='+token+'\nunlinked: saved name absent',
                   'empty': 'both names absent on APFS'}[case]
        require(parts[2].startswith(expected[1]+'\n'+message+'\n') and
                'unmounting volume TCGData, requested by: launchd.denali (pid 1)' in parts[2] and
                'numMountedAPFSVolumes 0' in parts[2] and parts[2].endswith('scratch unmounted; md0 visible\n') and
                log.count(token) == int(case != 'empty'), 'missing EL0 persistence or detach response')
    ticks = re.fullmatch(r'ticks\ncompleted sleeps: (\d+)\n', parts[5])
    require(ticks and int(ticks[1]) >= 5, 'no progress after store close')
    return int(ticks[1])


def receipts(rows, case, token, boot_id, ticks):
    base = guest.trace.bootstrap_receipts(boot_id, 1)
    create = int(case == 'create')
    mounted = int(case != 'bad-claim')
    events = [(0x60, create, mounted, 1, 0)]
    if mounted:
        if case == 'empty':
            events.append((0x64, 2, 2, 1, 0))
        else:
            events.append((0x61, create, *struct.unpack('<QQ', token.encode()), 4096))
            if case == 'drop':
                events.append((0x63, 0, 2, 1, 0))
        events.append((0x62, create, 0, 1, 0))
    expected = base[:-4]+[('init_receipt', event+(0, 0, 0)) for event in events]+base[-4:]
    beats = 0
    pos = 0
    for name, regs in rows:
        if name == 'init_receipt' and regs[0] == 0x40:
            beats += 1
            require(pos >= 9 and regs == (0x40, beats, 1, *struct.unpack('<QQ', boot_id), 0, 0, 0),
                    'unexpected sleep record')
        else:
            require(pos < len(expected) and (name, regs) == expected[pos], 'wrong user program event')
            pos += 1
    require(pos == len(expected) and beats >= ticks, 'incomplete EL0 persistence trace')


def user_io(cpu, s, pcs, case, page):
    user = cpu.split(f' PC={pcs["init_start"]:016x} ', 1)[1]
    names = {pc: k for k, pc in (s | pcs).items()}

    def ordered(text, wanted):
        found = [key for pc in re.findall(r'^ PC=([0-9a-f]+)', text, re.MULTILINE)
                 if (key := names.get(int(pc, 16))) in wanted]
        require(found == wanted, 'unexpected call order: '+repr(found))

    ordered(user, ['_pipe', '_fork', '_execve', *guest.trace.LOAD, 'job_start', 'job_receipt', '_exit']*2)
    require(len(data.records(user, s, '_wait4')) == 2 and len(data.records(user, s, '_cnread')) >= 5,
            'missing wait4 or PL011 input')
    if case == 'bad-claim':
        require('pci_nvme_' not in user and not any(data.records(user, s, key) for key in
                ('_unmount', '_safedounmount', '_fsync', '_rename', '_unlink', data.REQUEST)), 'I/O after claim rejection')
        return

    def edge(step):
        return f' PC={pcs["init_receipt"]:016x} X00={step:016x} '

    _, window = user.split(edge(0x60))
    window, tail = window.split(edge(0x64 if case == 'empty' else 0x61))
    require(len(data.records(user, s, '_unlink')) == int(case == 'drop') and
            len(data.records(user, s, '_rename')) == len(data.records(user, s, '_fsync')) == int(case == 'create'),
            'unexpected unlink, rename, or fsync count')
    if case == 'drop':
        delete, tail = tail.split(edge(0x63))
        ordered(delete, ['_unlink', '_open'])
    detach, late = tail.split(edge(0x62))
    ordered(detach, ['_unmount', '_mac_mount_check_umount', '_safedounmount', '_dounmount', '_VFS_UNMOUNT',
                     apfs.EVENT, commit.STOP, '_sp11_nvme_flush', commit.EVENT, commit.EVENT, '_statfs64'])
    safe, = data.records(detach, s, '_safedounmount')
    unmount, = data.records(detach, s, '_dounmount')
    vfs, = data.records(detach, s, '_VFS_UNMOUNT')
    require(safe[0] and safe[1] == 0 and safe[:2] == unmount[:2] == vfs[:2], 'unmount target or flags')
    require(not data.records(late, s, data.REQUEST), 'RamBlock requests after detach')
    require('pci_nvme_' not in late and 'job_receipt' in [names.get(int(pc, 16)) for pc in
            re.findall(r'^ PC=([0-9a-f]+)', late, re.MULTILINE)], 'no post-stop liveness or late command')
    create = case == 'create'
    if create:
        ordered(window, ['_open', '_open', '_open', '_write', '_fsync', '_sys_close', '_rename', '_open',
                         '_write', '_cnwrite'])
        io = window.split(f' PC={s["_fsync"]:016x} ')[1].split(f' PC={s["_sys_close"]:016x} ')[0]
        require(data.records(io, s, '_VNOP_FSYNC'), 'missing VFS fsync')
    elif case == 'empty':
        ordered(window, ['_open', '_open'])
        require(not any(data.records(window, s, k) for k in ('_read', '_write', '_rename', '_fsync')) and
                'pci_nvme_write' not in cpu.split(f' PC={s["_unmount"]:016x} ')[0], 'unexpected absent-file I/O')
        return
    else:
        ordered(window, ['_open', '_open', '_read', '_read', '_sys_close'])
        _, io, _ = window.split(f' PC={s["_read"]:016x} ')
        first_mutation = '_unlink' if case == 'drop' else '_unmount'
        require('pci_nvme_write' not in cpu.split(f' PC={s[first_mutation]:016x} ')[0], 'early rewrite on reopen')
    # The identity scan touches the same LBAs. Require the actual data transfer
    # during fsync (create) or the first user read (reopen), not during setup.
    require(any(start <= page*8 and (page+1)*8 <= start+n for _, _, start, n in data.records(io, s, data.REQUEST)),
            'missing user page in the RamBlock request')
    commit.marker_transfer(io, {page}, create)


def read_snapshot(path):
    raw = zlib.decompressobj()
    snapshot = raw.decompress(path.read_bytes(), (64 << 20)+1)
    require(raw.eof and not raw.unused_data and len(snapshot) == 64 << 20, 'unexpected guest snapshot')
    return snapshot


def verify_boot(case, log, cpu, work, before, after, inputs, token, marker, *, cycle, rolling=False, ticket=False,
                cold_loss=False, before_reset=False):
    require(type(before_reset) is bool and (not before_reset or
            (ticket is True and cycle is False and rolling is False and case == 'create' and not cold_loss)),
            'invalid pre-reset control')
    require(not ticket or before_reset or (cycle is True and rolling is True), 'ticket requires rolling power checks')
    report, symbols, pcs = inputs
    bad = case == 'bad-claim'
    observed = guest.trace.verify_startup(log, cpu, report, symbols, guest.INIT, not bad)
    require(not set(observed).intersection(('_panic', '_panic_with_options', '_panic_trap_to_debugger',
                                            '_load_dylinker', '_cs_invalid_page')), 'unexpected panic or exec failure')
    seed = commit.inputs(work)
    mode = 'reopen' if case in ('drop', 'empty') else case
    marker = commit.verify(mode, cpu, symbols, observed, before, after, seed, marker, el0=True, ticket=ticket, cold_loss=cold_loss)
    rows = guest.trace.user_rows(cpu, pcs)
    if cycle:
        shutdown = power.verify(cpu, symbols, pcs, case, rows, rolling=rolling)
        log = power.check_serial(log, case, rolling=rolling)
    ticks = console(log, case, token)
    receipts(rows[:-1] if cycle else rows, case, token, (work/'md0/root/boot.id').read_bytes(), ticks)
    state = data.records(cpu, symbols, commit.EVENT)
    execution = {'el0': len(rows), 'ticks': ticks, 'writes': state[-1][1], 'flushes': state[-1][2],
                 'controller_stopped': state[-1][3] == 1, 'input': apfs.hash_bytes(before), 'output': apfs.hash_bytes(after)}
    if cycle:
        execution['power'] = shutdown
    return execution, marker


def verify(d, work, before, after, inputs, token, prior, *, cycle=False, rng=False):
    require(type(rng) is bool and (not rng or cycle is True), 'firmware RNG cycle only')
    report, symbols, pcs = inputs
    case = d.name
    create = case == 'create'
    log = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    cpu = block.unique_entries((d/'cpu.log').read_text())
    marker, previous = prior
    warm = cycle and case == 'empty'
    if warm:
        (log, cpu), (again, second) = power.split_reset(log, cpu)
        boundary = read_snapshot(d/'pre-reset.zlib')
        require(boundary == after and data.digest(boundary[commit.START:commit.END]).hex() != report['store_claim'],
                'warm boot requires a stale claim and no mutation after the snapshot')
    execution, marker = verify_boot(case, log, cpu, work, before, after, inputs, token, marker, cycle=cycle)
    require(token.encode() not in commit.inputs(work) and all(token.encode() not in p.read_bytes()
            for p in (d/'synthetic').rglob('*') if p.is_file()), 'challenge leaked through boot inputs')
    if case in ('drop', 'empty'):
        # Unlink is a namespace change, not secure erasure. Do not infer
        # existence or absence by searching freed pages for stale payloads.
        page = previous
        require(case == 'empty' or file_page(token, before) == page, 'missing input to delete')
    else:
        page = file_page(token, after)
        require(token.encode() not in before if create else page == previous == file_page(token, before),
                'unexpected user page baseline')
    require(page not in marker, 'user page aliases kernel marker')
    user_io(cpu, symbols, pcs, case, page)
    if warm:
        execution['warm_boot'], _ = verify_boot('bad-claim', again, second, work, boundary, after, inputs,
                                                token, marker, cycle=True)
        user_io(second, symbols, pcs, 'bad-claim', page)
    adt = (d/guest.PAYLOAD/'kernel.macho.adt').read_bytes()
    chosen = guest.decode(adt)['/chosen']
    claim = chosen['denali-store-sha256']
    if rng:
        import virt_rng
        require(chosen['random-seed'] == bytes(256) and sha(d/guest.PAYLOAD/'DarwinBoot.efi') == report['tcg_rng_loader'],
                'expected an empty on-disk placeholder')
        normalized = adt
        execution['rng'] = virt_rng.check_boot(log, cpu, report, symbols)
        if warm:
            execution['warm_boot']['rng'] = virt_rng.check_boot(again, second, report, symbols)
    else:
        normalized = guest.normalized_adt(adt)
    require(normalized.count(claim) == 1 and claim.hex() == report['store_claim'] and
            apfs.hash_bytes(normalized) == report['adt_normalized_sha256'], 'wrong ADT claim or seed')
    status = {'create': 'created', 'bad-claim': 'invalid claim isolated', 'reopen': 'restored',
              'drop': 'restored and removed', 'empty': 'absence verified'}
    result = {**execution, 'case': case, 'status': status[case], 'file_page': page, 'file_lba': commit.FIRST+(page+2)*8,
              'kernel_marker_pages': sorted(marker),
              'adt': apfs.hash_bytes(adt), 'adt_without_seed_claim': apfs.hash_bytes(normalized.replace(claim, bytes(32))),
              'guest': virt_rng.hashes(d) if rng else guest.hashes(d),
              'logs': {f: sha(d/f) for f in ('cpu.log', 'serial.log', 'snapshot.zlib', 'run.json')}}
    if rng:
        result['empty_seed_slot'] = True
    else:
        result['seed'] = apfs.hash_bytes(chosen['random-seed'])
    if warm:
        result['logs']['pre-reset.zlib'] = sha(d/'pre-reset.zlib')
    if cycle:
        result['original_file_page'] = result.pop('file_page')
        result['original_file_lba'] = result.pop('file_lba')
    print(case, result['status'], 'user page', page, 'kernel marker', sorted(marker), flush=True)
    return result, (marker, page)


def serial_steps(d, medium, commands):
    for cmd in commands:
        # Called only at a fresh prompt. This one follows clean unmount,
        # STOP, df, job and ticks, but precedes the reboot syscall.
        if cmd == 'restart':
            with (d/'pre-reset.zlib').open('xb') as f:
                f.write(zlib.compress(medium.snapshot(), 1))
        yield cmd


def action(work, run, case, token, medium, before, prior, *, cycle=False, rng=False):
    d = run/case
    replay = medium is None
    if not replay:
        d.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=work) as w:
        fresh = Path(w) if replay else d
        mode = 'reopen' if case in ('drop', 'empty') else case
        inputs = stage(fresh, work, mode, before, cycle=cycle, rng=rng)
        record = {'inputs': list(inputs), 'serial_tx': requests(case, token), 'argv': command_template(fresh, inputs)}
        if cycle:
            record['serial_tx'].append(power.command(case))
            record['qemu_exit'] = 0  # required by exchange(shutdown=True) before writing the record
            if case == 'empty':
                require(record['argv'].count('-no-reboot') == 1, 'expected no-reboot default')
                record['argv'].remove('-no-reboot')
                record['serial_tx'].extend([*requests('bad-claim', token), power.command('bad-claim')])
            for event in power.TRACE:
                record['argv'].extend(['-trace', 'enable='+event])
        if rng:
            import virt_rng
            record['argv'].extend(['-icount', 'shift=3,align=off,sleep=on'])
            virt_rng.argv(record['argv'])
            hash_tree = virt_rng.hashes
            initial = hash_tree(fresh)
        else:
            hash_tree = guest.hashes
        if replay:
            saved = json.loads((d/'run.json').read_text())
            pid = saved.get('qemu_pid')
            require(type(pid) is int and pid > 0, 'missing saved QEMU pid')
            require({k: v for k, v in saved.items() if k != 'qemu_pid'} == record and
                    hash_tree(fresh) == hash_tree(d), 'guest input drift')
            after = read_snapshot(d/'snapshot.zlib')
        else:
            cmd = bind_medium(record['argv'], medium, before)
            pid = guest.exchange(d, cmd, serial_steps(d, medium, record['serial_tx']), shutdown=cycle)
            (d/'run.json').write_text(json.dumps(record | {'qemu_pid': pid}, indent=2)+'\n')
            after = medium.snapshot()
            (d/'snapshot.zlib').write_bytes(zlib.compress(after, 1))
        if rng:
            require(hash_tree(d) == initial, 'EFI changed during RNG cycle')
    result, prior = verify(d, work, before, after, inputs, token, prior, cycle=cycle, rng=rng)
    require(type(pid) is int and pid > 0, 'invalid QEMU pid')
    return result | {'qemu_pid': pid}, after, prior


def compare(results, *, cycle=False, rng=False):
    require(type(rng) is bool and (not rng or cycle is True), 'firmware RNG cycle only')
    order = power.CASES if cycle else commit.CASES
    require(set(results) == set(order), 'missing persistence arm')
    a, b, c = (results[k] for k in order)
    require(a['output'] == b['input'] and b['output'] == c['input'], 'intervening writes')
    if cycle:
        warm = c['warm_boot']
        require(all(v['input'] != v['output'] for v in (a, b, c)) and
                c['output'] == warm['input'] == warm['output'] and warm['writes'] == warm['flushes'] == 0 and
                all(v['controller_stopped'] for v in (a, b, c, warm)) and
                [v['power']['how'] for v in (a, b, c, warm)] == [8, 8, 0, 8], 'incomplete storage cycle')
    else:
        require(b['input'] == b['output'], 'write on wrong claim')
    if rng:
        require(all('seed' not in v and v['empty_seed_slot'] is True for v in results.values()) and
                all(v['rng'] == {'virtio_pushed_bytes': [4, 4, 4, 4, 256], 'pe_receipt': [1, 256, 256, 15],
                                'adt_cleared': True, 'verified_copy': True} for v in (a, b, c, c['warm_boot'])),
                'missing firmware seed on cold or warm guest')
    keys = ('qemu_pid', 'adt') if rng else ('qemu_pid', 'seed')
    require(all(len({v[key] for v in results.values()}) == 3 for key in keys) and
            len({v['adt_without_seed_claim'] for v in results.values()}) == 1, 'boot isolation or ADT drift')
    files = [v['guest'] for v in results.values()]
    require(all(set(f) == set(files[0]) for f in files) and
            {k for k in files[0] if len({f[k] for f in files}) > 1} ==
            {'EFI/UniXNU/unixnu.toml', 'EFI/UniXNU/Payloads/kernel.macho.adt'}, 'unexpected boot input differences')
    require(b['guest']['EFI/UniXNU/unixnu.toml'] == c['guest']['EFI/UniXNU/unixnu.toml'], 'different reopen menus')


def exercise(work, *, replay=None, cycle=False):
    run = replay or Path(tempfile.mkdtemp(prefix='ledger-', dir=work))
    print('ledger:', run, flush=True)
    before = commit.fresh()
    prior = (None, None)
    results = {}
    token = (json.loads((run/'create/run.json').read_text())['serial_tx'][1].removeprefix('put ')
             if replay else os.urandom(8).hex())
    with contextlib.nullcontext() if replay else c2.DataMedium(before) as medium:
        for case in power.CASES if cycle else commit.CASES:
            results[case], before, prior = action(work, run, case, token, medium, before, prior, cycle=cycle)
    compare(results, cycle=cycle)
    content = json.dumps(results, indent=2, sort_keys=True)+'\n'
    if replay:
        require((run/'verified.json').read_text() == content, 'store replay mismatch')
    else:
        with (run/'verified.json').open('x') as f:
            f.write(content)
    print('verified:', sha(run/'verified.json'))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--build', type=Path, metavar='WORKSPACE')
    mode.add_argument('--replay', type=Path, metavar='LEDGER')
    mode.add_argument('--cycle', type=Path, metavar='WORKSPACE', help='build, commit, power off, delete, verify absence')
    mode.add_argument('--cycle-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--barrier', type=Path, metavar='WORKSPACE', help='post-rename fsync/barrier comparison')
    mode.add_argument('--barrier-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--recover-ro', type=Path, metavar='WORKSPACE', help='read-only remount of pinned barrier clones')
    mode.add_argument('--recover-ro-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--detach-io', action='store_true', help='regular unmount: clean vs single synthetic checkpoint EIO')
    mode.add_argument('--detach-io-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--detach-ro', action='store_true', help='cold read-only mounts of the two pinned detach snapshots')
    mode.add_argument('--detach-ro-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--feedback-build', action='store_true', help='build a separate TCG-only PID 1 status fixture')
    mode.add_argument('--feedback-io', action='store_true', help='query PID 1 storage feedback: EIO and clean')
    mode.add_argument('--feedback-io-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--feedback-ro', action='store_true', help='cold read-only mounts of the pinned feedback pair')
    mode.add_argument('--feedback-ro-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--last-read', action='store_true', help='one verification-read error vs a fresh control')
    mode.add_argument('--last-read-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--last-read-ro', action='store_true', help='cold read-only mounts of both fixed last-read outputs')
    mode.add_argument('--last-read-ro-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--last-flush', action='store_true', help='third explicit NVMe Flush error vs an empty rule')
    mode.add_argument('--last-flush-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--last-flush-ro', action='store_true', help='cold read-only mounts of both fixed Flush snapshots')
    mode.add_argument('--last-flush-ro-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--flush-restart', action='store_true', help='ticket restart after third Flush EIO vs clean')
    mode.add_argument('--flush-restart-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--preflight', action='store_true', help='TCG PID 1: refuse restart twice after Flush EIO vs clean')
    mode.add_argument('--preflight-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--restart-gate', action='store_true', help='request restart after two faults and a clean detach')
    mode.add_argument('--restart-gate-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--checkpoint-io', action='store_true', help='one synthetic NVMe checkpoint write error')
    mode.add_argument('--checkpoint-io-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--checkpoint-ro', action='store_true', help='read-only remount of fixed checkpoint EIO clones')
    mode.add_argument('--checkpoint-ro-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--ticket-cut', action='store_true', help='interrupt a private QEMU after rename, before detach')
    mode.add_argument('--ticket-cut-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--ticket-loss', action='store_true', help='lose test RAM after detach; expect cold refusal')
    mode.add_argument('--ticket-loss-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--ticket', type=Path, metavar='WORKSPACE', help='four boots with a volatile test RAM claim')
    mode.add_argument('--ticket-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--rng', type=Path, metavar='WORKSPACE', help='UEFI RNG and XNU consumption through reset')
    mode.add_argument('--rng-replay', type=Path, metavar='LEDGER')
    mode.add_argument('--roll', action='store_true', help='four boots, one guest; host refreshes the TCG declaration')
    mode.add_argument('--roll-replay', type=Path, metavar='LEDGER')
    args = parser.parse_args()
    require(os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and 12 GiB free required')
    os.umask(0o077)
    if args.last_flush or args.last_flush_replay:
        import virt_flush_verify
        virt_flush_verify.run(args.last_flush_replay)
        return
    if args.last_flush_ro or args.last_flush_ro_replay:
        import virt_flush_ro
        virt_flush_ro.run(args.last_flush_ro_replay)
        return
    if args.flush_restart or args.flush_restart_replay:
        import virt_flush_restart_verify
        virt_flush_restart_verify.run(args.flush_restart_replay)
        return
    if args.preflight or args.preflight_replay:
        import virt_preflight_verify
        virt_preflight_verify.run(args.preflight_replay)
        return
    if args.restart_gate or args.restart_gate_replay:
        import virt_reset_verify
        virt_reset_verify.run(args.restart_gate_replay)
        return
    if args.last_read or args.last_read_replay:
        import virt_late_verify
        virt_late_verify.run(args.last_read_replay)
        return
    if args.last_read_ro or args.last_read_ro_replay:
        import virt_late_ro
        virt_late_ro.run(args.last_read_ro_replay)
        return
    if args.feedback_build:
        import virt_feedback
        virt_feedback.build()
        return
    if args.feedback_io or args.feedback_io_replay:
        import virt_feedback_verify
        virt_feedback_verify.run(args.feedback_io_replay)
        return
    if args.feedback_ro or args.feedback_ro_replay:
        import virt_feedback_ro
        virt_feedback_ro.run(args.feedback_ro_replay)
        return
    if args.detach_io or args.detach_io_replay:
        import virt_detach
        virt_detach.run(args.detach_io_replay)
        return
    if args.detach_ro or args.detach_ro_replay:
        import virt_detach_mount
        virt_detach_mount.run(args.detach_ro_replay)
        return
    if args.checkpoint_io or args.checkpoint_io_replay:
        import virt_checkpoint_io
        virt_checkpoint_io.run(args.checkpoint_io_replay)
        return
    if args.checkpoint_ro or args.checkpoint_ro_replay:
        import virt_recover
        virt_recover.run_fault(args.checkpoint_ro_replay)
        return
    if args.recover_ro or args.recover_ro_replay:
        import virt_recover
        virt_recover.run(args.recover_ro, args.recover_ro_replay)
        return
    if args.barrier or args.barrier_replay:
        import virt_barrier
        virt_barrier.run(args.barrier, args.barrier_replay)
        return
    if args.ticket_cut or args.ticket_cut_replay:
        import virt_ticket_loss
        virt_ticket_loss.run(args.ticket_cut_replay, cut=True)
        return
    if args.ticket_loss or args.ticket_loss_replay:
        import virt_ticket_loss
        virt_ticket_loss.run(args.ticket_loss_replay)
        return
    if args.ticket or args.ticket_replay:
        import virt_ticket
        virt_ticket.run(args.ticket, args.ticket_replay)
        return
    if args.rng or args.rng_replay:
        import virt_rng
        virt_rng.run(args.rng, args.rng_replay)
        return
    if args.roll or args.roll_replay:
        import virt_darwin_roll
        virt_darwin_roll.run(args.roll_replay)
        return
    cycle = bool(args.cycle or args.cycle_replay)
    prefix = 'darwin-cycle-' if cycle else 'darwin-persist-'
    if args.build or args.cycle:
        work = Path(tempfile.mkdtemp(prefix=prefix, dir=ROOT/'build'))
        print(work, flush=True)
        build((args.build or args.cycle).resolve(strict=True)/'out', work, cycle=cycle)
        exercise(work, cycle=cycle)
    else:
        run = (args.replay or args.cycle_replay).resolve(strict=True)
        work = run.parent
        require(run.name.startswith('ledger-') and work.parent == ROOT/'build' and work.name.startswith(prefix)
                and work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700, 'not a private store ledger')
        exercise(work, replay=run, cycle=cycle)


if __name__ == '__main__':
    main()
