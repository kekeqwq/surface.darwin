"""XNU exception-observer calibration. Local TCG only; no board payload, no external user programs."""
import contextlib
import json
import os
import select
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import apfs
import c2
import denali_ec0_trace as trace
import denali_smp_xcall_tcg as link
import virt_console
import virt_darwin as guest
import virt_darwin_screen as screen
from denali_ec0_trace import BASE, CASES, POINTS, SIZE
from r0 import require, sha
from sources import ROOT

UNITS = {
    'startup': ('kern', 'c4f226c70e0ae819609e56837298f071c979a22fe8d71986c4c06f8de11bdcc2',
                '1a2de5a46c18779967d57d42d74e2e69a3b890c22dad728003568ebc9a171350'),
    'sleh': ('arm64', 'a523b28f7ddaa0ecd3a2cb5a701af15b1d866afb7317b0ccc83a52f4cdf9c521',
             '102761444a8a790a2d659467c72bda9698941e4edd3196f40764883e81f8133e')}


def instrument(name, text):
    require(name in UNITS, 'unknown calibration unit')
    if name == 'startup':
        site = '\tinitialize_screen(NULL, kPEAcquireScreen);'
        return apfs.substitute(text, site, site+'\n\textern void denali_ec0_trial(void);\n\tdenali_ec0_trial();')
    site = 'void\nsleh_synchronous(arm_context_t *context, uint64_t esr, vm_offset_t far, __unused bool did_initiate_panic_lockdown)\n{'
    text = apfs.substitute(text, site, '#include "denali_ec0_tcg.inc"\n\n'+site)
    line = '\tarm_saved_state_t    * state   = &context->ss;'
    text = apfs.substitute(text, line, line+'\n\tdenali_ec0_observe(state, esr);')
    # Only observe the result of XNU's existing COPYIN; do not add a second
    # read of the faulting PC, change the exception decision or skip a panic.
    first = 'static void\nhandle_uncategorized(arm_saved_state_t *state)\n{'
    require(text.count(first) == 1, 'unexpected EC0 routine')
    start = text.index(first)
    end = text.index('\n}', start)
    read = 'COPYIN(get_saved_state_pc(state), (char *)&instr, sizeof(instr));'
    body = apfs.substitute(text[start:end], read, 'int denali_status = '+read+
                           '\n\tdenali_ec0_copied(state, instr, denali_status);')
    return text[:start]+body+text[end:]


PHASE_UNIT = ('c++', 'f9b7b4c488e5399e7e6cf076855f214faeba81891e1eac9a1f25bd67a0c9a371',
              '6bf2e72c199a8fdde9c48b6988c31e9ce9551fc83195063ff16763c15880f36e')


def bracket(text):
    """The same startfunc line, same success guard and corecrypto else, unchanged result."""
    entry = 'OSReturn\nOSKext::start(bool startDependenciesFlag)\n{'
    call = '\t\tresult = startfunc(kmod_info, kmodStartData);'
    start = '\tresult = OSRuntimeInitializeCPP(this);\n\tif (result == KERN_SUCCESS) {'
    require(text.count(start) == 1 and text.index(entry) < text.index(start) < text.index(call) and
            text.count(call) == 1 and text.split(call)[0].endswith('} else\n#endif\n'), 'unexpected dispatch guard')
    text = apfs.substitute(text, entry, '#include "denali_ec0_phase.inc"\n\n'+entry)
    return apfs.substitute(text, call, '''\t\t{
            unsigned placement = 0;
            const bool watch = strcmp(getIdentifierCString(), "com.apple.security.AppleImage4") == 0 &&
                PE_parse_boot_argn("tcgphase", &placement, sizeof(placement)) && (placement == 1 || placement == 2);
            if (watch) {
                denali_phase_point(0, placement, result, denali_phase_fpen());
                if (placement == 1) denali_ec0_trial();
                denali_phase_point(1, placement, result, denali_phase_fpen());
            }
'''+call+'''
            if (watch) {
                denali_phase_point(2, placement, result, denali_phase_fpen());
                if (placement == 2) denali_ec0_trial();
                denali_phase_point(3, placement, result, denali_phase_fpen());
            }
        }''')


def build(out, work, *, phase=False):
    require(type(phase) is bool, 'invalid phase option')
    units = {'OSKext': PHASE_UNIT, 'sleh': UNITS['sleh']} if phase else UNITS
    dest, tree = work/'c2', out/'tree'
    dest.mkdir()
    (work/'tree').symlink_to(tree, target_is_directory=True)
    replacements = [virt_console.compile_uart(out, dest)]
    for name, (folder, src_hash, recipe_hash) in units.items():
        cpp = name == 'OSKext'
        lib = 'libkern' if cpp else 'osfmk'
        old = tree/virt_console.OBJ/lib/'DEVELOPMENT'/(name+('.cpo' if cpp else '.o'))
        src = tree/'.cache/xnu-work'/lib/folder/(name+('.cpp' if cpp else '.c'))
        recipe = old.with_suffix(old.suffix+'.json')
        require(sha(src) == src_hash and sha(recipe) == recipe_hash, 'review XNU inputs for '+name)
        cfg = json.loads(recipe.read_text().strip().rstrip(',').replace('/private/tmp/denali-xsn4s0os/out/', str(out)+'/'))
        args = cfg['arguments']
        require(args[2:5] == [str(src), '-o', old.name] and Path(cfg['directory']) == old.parent, 'wrong recipe')
        derived, obj = dest/src.name, dest/old.name
        derived.write_text(bracket(src.read_text()) if cpp else instrument(name, src.read_text()))
        cmd = [*args[:2], str(derived), '-o', str(obj), *args[5:], '-iquote', str(ROOT/'probe'), '-DDENALI_TCG_EC0=1',
               f'-ffile-prefix-map={work}/=/denali-tcg/']
        if cpp:
            cmd.append('-DDENALI_TCG_PHASE=1')
        (dest/(name+'.argv.json')).write_text(json.dumps(cmd, indent=2))
        link.checked_run(cmd, old.parent, dest/(name+'.log'), 90)
        replacements.append((old, obj))
    for _, obj in replacements:
        # ld records N_OSO mtimes. Normalize only these three fresh private objects.
        require(obj.parent == dest and not obj.is_symlink() and obj.stat().st_nlink == 1, 'not a private TU')
        os.utime(obj, (1577836800, 1577836800))
    link.relink(out, work, replacements)


def stage(tmp, work, case):
    require(case in CASES+trace.PHASES, 'unknown diagnostic case')
    phase = case in trace.PHASES
    outputs = PHASE_OUTPUTS if phase else OUTPUTS
    report = c2.stage(tmp, work, True)
    require(report['profile'] == 'c2' and report['trust_sha256'] == guest.STOCK and report['adt_keys'] == ['TrustCache']
            and report['args'] == c2.ARGS and int(report['base'], 16) == BASE and report['bytes'] == SIZE
            and report['members'] == 80 and report['branches'] == report['missing'] == report['stubbed'] == 0
            and report['sha256'] == outputs['c2-fileset/kernel.macho'],
            'only the pinned diskless C2 layout and original trust inputs')
    payload = tmp/guest.PAYLOAD
    tree = payload/'kernel.macho.adt'
    tree.write_bytes(virt_console.add_uart(tree.read_bytes()))
    menu = payload.parent/'unixnu.toml'
    require(menu.read_text() == c2.CONFIG.format(args=c2.ARGS), 'unexpected boot recipe')
    mode = case.split('-')[-1]
    report['args'] = c2.ARGS.replace('serial=0', 'serial=3 serial-device-name=uart')+f' tcgec={1+CASES.index(mode)}'
    if phase:
        report['args'] += ' tcgphase='+('1' if case.startswith('before-') else '2')
    menu.write_text(c2.CONFIG.format(args=report['args']))
    labels = POINTS+(trace.PHASE,) if phase else POINTS
    s = c2.addresses(work/'c2/mach.development.bcm2837', report['text_delta'], labels)
    cmd = guest.command(tmp, report, s, {}, False, trace=True)
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    cmd[cmd.index('stdio')] = 'file:serial.log'
    return {'report': report, 'symbols': s, 'argv': list(map(str, screen.capture_args(cmd)))}


def capture(d, rec):
    """Wait for actual XNU checkpoints. Observe only the eight screen lines reserved by the trial."""
    path = d/'anon.ram'
    s = rec['symbols']
    with (contextlib.ExitStack() as cleanup, contextlib.closing(select.kqueue()) as kq,
          (d/'cpu.log').open('xb') as cpu, (d/'qemu.log').open('xb') as log, path.open('x+b') as mem):
        cleanup.callback(path.unlink, missing_ok=True)
        os.fchmod(mem.fileno(), 0o600)
        mem.truncate(screen.RAM)
        registration = select.kevent(cpu.fileno(), filter=select.KQ_FILTER_VNODE,
                                     flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR, fflags=select.KQ_NOTE_WRITE)
        kq.control([registration], 0)
        with subprocess.Popen(rec['argv'], cwd=d, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as vm:
            try:
                deadline = time.monotonic()+175
                terminal = [f' PC={s[k]:016x} '.encode() for k in ('_panic', '_panic_with_options', '_bsd_init')]
                with (d/'cpu.log').open('rb') as trace:
                    prior = b''
                    while time.monotonic() < deadline:
                        require(vm.poll() is None and os.fstat(cpu.fileno()).st_size < 12 << 20 and
                                shutil.disk_usage(d).free > 11 << 30, 'guest stopped or trace budget')
                        if not kq.control(None, 1, 3):
                            continue
                        block = prior+trace.read()
                        if b' PC=' in block and path.exists():
                            ino = os.fstat(mem.fileno())
                            require(os.path.samestat(ino, path.lstat()) and ino.st_nlink == 1 and ino.st_size == screen.RAM,
                                    'changed RAM file')
                            path.unlink()
                        if any(pc in block for pc in terminal):
                            pixels = os.pread(mem.fileno(), 3200*8, screen.FB-screen.BASE+3200*592)
                            require(len(pixels) == 3200*8, 'short GOP read')
                            (d/'strip.bin').write_bytes(pixels)
                            return vm.pid
                        prior = block[-48:]
                raise TimeoutError('missing original panic or BSD handoff')
            finally:
                if vm.poll() is None:
                    vm.terminate()
                try:
                    vm.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait()


# The two independent normalized builds must match these bytes before we
# run anything. A change to any diagnostic or generated unit needs review.
OUTPUTS = {
    'c2/startup.c': '9ec42358918d9eb3b936b99bbeddd475227a55813fca334ff616f6eea6069c7c',
    'c2/sleh.c': 'fea501a6058dc734f4ea8b1461dea3b04c7438a77aacf374cd14497feea1ab92',
    'c2/startup.o': '709627709b7da778b6c7307d4f9b58466839b40facb0bb9e54ac81d9a0002086',
    'c2/sleh.o': '4b73044566ccf391f6e2f087d9beeb6412fbd7709987bbd184cddc8e7ac41b43',
    'c2/pe_serial.o': '569217596fc163b7710848ec88ea47e486bed1d792d589a37e9e27e1ba1e4734',
    'c2/mach.development.bcm2837': '1413995c844e5053f96b3d0b524dddf6ad1e42c775ebe448072670fda13129e5',
    'c2-fileset/kernel.macho': '147078483bd15c240f844b6e7e5e7de74231cf066e9126297812230f567c99ac',
    'c2-fileset/kernel.macho.trustcache': guest.STOCK,
}
HEADERS = {
    'denali_ec0_packet.h': 'd5b0f60dadba9a99192bd070af4bf3d91c6043d9fce771307c011636d34d5379',
    'denali_ec0_tcg.inc': '6d0746a76faf60e0f13b392bdffab5380e224608c3400628883dd989d453a900',
    'denali_dispatch_fault.h': '4038cdcd87d89a167311e136613404e601aeccf9fbc1daa42ffce650b031c3e3',
}


PHASE_OUTPUTS = {k: v for k, v in OUTPUTS.items() if not k.startswith('c2/startup.')} | {
    'c2/OSKext.cpp': '5943e6cb5de2eec397030e07c40ac726c6635b7f85095bc471af4d711fb0cb9a',
    'c2/OSKext.cpo': '42b4339c7403c0c07f1db27cc591127bda45547882c11c6a589b33f343339bd9',
    'c2/mach.development.bcm2837': '70be1ec46b4373626c23e26ef065f1ac28efcfc425c645d0642d8ed883eb6547',
    'c2-fileset/kernel.macho': '25ca73e917431c6999a4c743210934c868884ccb570cc3a5ea0d24d826a3c1df',
}
PHASE_HEADERS = HEADERS | {'denali_ec0_phase.inc': 'a7cb89e079e3083c3cd70130e92427099f8d93413260a353ac696f53b2f8627a'}


def check_build(work, *, phase=False):
    prefix = 'denali-phase-sim-' if phase else 'denali-ec0-sim-'
    require(type(phase) is bool and work.parent == ROOT/'build' and work.name.startswith(prefix) and private(work),
            'not a private local TCG calibration')
    for path, digest in (PHASE_OUTPUTS if phase else OUTPUTS).items():
        p = work/path
        require(p.resolve() == p and p.is_file() and sha(p) == digest, 'review output: '+path)
    headers = PHASE_HEADERS if phase else HEADERS
    require(all(sha(ROOT/'probe'/p) == digest for p, digest in headers.items()), 'review observer inputs')


def private(path):
    return (path.resolve(strict=True) == path and path.is_dir() and path.stat().st_uid == os.geteuid() and
            path.stat().st_mode & 0o777 == 0o700)


def hashes(d, *, phase=False):
    require(type(phase) is bool, 'invalid phase option')
    outputs = PHASE_OUTPUTS if phase else OUTPUTS
    fat = d/'synthetic'
    require(not fat.is_symlink() and not any(q.is_symlink() for q in fat.rglob('*')), 'linked EFI input')
    files = {str(p.relative_to(fat)): sha(p) for p in fat.rglob('*') if p.is_file()}
    tree = 'EFI/UniXNU/Payloads/kernel.macho.adt'
    require(len(files) == 6 and tree in files and files['EFI/UniXNU/Payloads/kernel.macho.trustcache'] == guest.STOCK
            and files['EFI/UniXNU/Payloads/kernel.macho'] == outputs['c2-fileset/kernel.macho'], 'EFI file set')
    blob = (fat/tree).read_bytes()
    files[tree] = apfs.hash_bytes(guest.normalized_adt(blob))
    return files


def inspect(work, d):
    require(private(d) and not (d/'anon.ram').is_symlink(), 'not a private capture')
    paths = ('run.json', 'serial.log', 'qemu.log', 'cpu.log', 'strip.bin')
    require(all(not (d/f).is_symlink() and (d/f).is_file() and (d/f).stat().st_size <= 12 << 20 for f in paths),
            'unexpected trace file')
    rec = json.loads((d/'run.json').read_text())
    pid = rec.pop('qemu_pid')
    phase = d.name in trace.PHASES
    files = hashes(d, phase=phase)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        fresh = Path(tmp)
        require(type(pid) is int and pid > 0 and rec == stage(fresh, work, d.name) and
                files == hashes(fresh, phase=phase),
                'boot, argv, or fileset replay drift')
    adt = (d/guest.PAYLOAD/'kernel.macho.adt').read_bytes()
    return trace.inspect(d.name, rec, d) | {
        'qemu_pid': pid, 'efi_normalized': files, 'raw_adt_sha256': apfs.hash_bytes(adt),
        'seed_sha256': apfs.hash_bytes(guest.decode(adt)['/chosen']['random-seed']),
        'capture': {f: sha(d/f) for f in paths}}


def compare(results, *, phase=False):
    cases = trace.PHASES if phase else CASES
    require(type(phase) is bool and set(results) == set(cases), 'incomplete matrix')
    for key in ('qemu_pid', 'seed_sha256', 'raw_adt_sha256'):
        require(len({v[key] for v in results.values()}) == len(cases), 'duplicate '+key)
    reference = results[cases[0]]['efi_normalized']
    menu = 'EFI/UniXNU/unixnu.toml'
    require(len({v['efi_normalized'][menu] for v in results.values()}) == len(cases) and
            all(reference == v['efi_normalized'] | {menu: reference[menu]} for v in results.values()),
            'unexpected boot differences')
    if phase:
        for name in ('nop', 'high'):
            left, right = results['before-'+name], results['after-'+name]
            require(left['returned_before_trial'] is False and right['returned_before_trial'] is True and
                    left['img4_interface_register_count'] == int(name == 'nop') and right['img4_interface_register_count'] == 1
                    and left['capture']['strip.bin'] == right['capture']['strip.bin'] and
                    all(left[k] == right[k] for k in ('events', 'instruction', 'kc_offset', 'packet', 'endpoint')) and
                    (left['packet'] is None) == (name == 'nop'), 'not a matched before/after pair')
        require(results['before-nop']['capture']['strip.bin'] != results['before-high']['capture']['strip.bin'],
                'missing display contrast')
        return
    require(results['disarmed']['kc_offset'] == results['high']['kc_offset'] and
            len({v['kc_offset'] for v in results.values()}) == 3 and
            [name for name in CASES if results[name]['packet'] is not None] == ['zero', 'high'] and
            results['nop']['capture']['strip.bin'] == results['disarmed']['capture']['strip.bin'] and
            len({v['capture']['strip.bin'] for v in results.values()}) == 3, 'instruction or screen controls')


def verify(work, ledger, *, replay, phase=False):
    check_build(work, phase=phase)
    require(ledger.parent == work and ledger.name.startswith('ledger-') and private(ledger), 'unknown ledger')
    results = {}
    for case in trace.PHASES if phase else CASES:
        results[case] = inspect(work, ledger/case)
        arm = results[case]
        print(case, arm['endpoint'], 'packet:', arm['packet'])
    compare(results, phase=phase)
    content = json.dumps(results, indent=2, sort_keys=True)+'\n'
    path = ledger/'verified.json'
    if replay:
        require(not path.is_symlink() and path.read_text() == content, 'calibration replay changed')
    else:
        with path.open('x') as f:
            f.write(content)
    print('verified:', sha(path))


def run(workspace, replay, *, phase=False):
    if replay:
        ledger = replay.resolve(strict=True)
        verify(ledger.parent, ledger, replay=True, phase=phase)
        return
    out = workspace.resolve(strict=True)/'out'
    prefix = 'denali-phase-sim-' if phase else 'denali-ec0-sim-'
    work = Path(tempfile.mkdtemp(prefix=prefix, dir=ROOT/'build'))
    print('build:', work)
    build(out, work, phase=phase)
    check_build(work, phase=phase)
    ledger = Path(tempfile.mkdtemp(prefix='ledger-', dir=work))
    print('ledger:', ledger)
    for case in trace.PHASES if phase else CASES:
        d = ledger/case
        d.mkdir(mode=0o700)
        rec = stage(d, work, case)
        hashes(d, phase=phase)
        pid = capture(d, rec)
        with (d/'run.json').open('x') as f:
            f.write(json.dumps(rec | {'qemu_pid': pid}, indent=2)+'\n')
    verify(work, ledger, replay=False, phase=phase)
