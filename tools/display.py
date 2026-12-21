"""TCG-only firmware framebuffer and mobile display experiments, separate from the board GUI archive."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import block
import bootstrap
import c2
import collection
import gui
import runtime
from adt import normalized_adt
from objects import load_target
from r0 import CACHE, CORE, require, sha
from sources import ROOT

from probe import run

PROFILE = 'virt-gop'
DRIVER = CACHE/'GopFramebuffer'
CASES = {'headless': (False, 4), 'allocate': (True, 1), 'present': (True, 3), 'register': (True, 4)}
TRANSFER = '__ZN18NativeGOPPresenter8transferEP4taskRK10NGPPresentP11NGPTransfer'
POINTS = ['_native_mobile_graphics_probe_checkpoint', '_native_legacy_display_probe', '_native_legacy_display_late_probe',
          '_native_legacy_display_checkpoint', '_native_legacy_gop_mapping_observed', '_native_legacy_registration_observed',
          '_native_legacy_backend_guard', '_native_gop_presenter_create', '__ZN18NativeGOPPresenter5startEP9IOService',
          '_sheng_software_aes_probe', '__ZN9NativeAES5startEP9IOService', '_native_legacy_display_allocate',
          '__ZN19NativeLegacyDisplay5startEP9IOService', '_denali_gop_event', '_denali_gop_report', TRANSFER]


def replace(text, old, new):
    require(text.count(old) == 1 and old != new, 'display anchor: '+old[:80])
    return text.replace(old, new)


def absent(*names):
    # Select existing checks for absent optional providers at compile time. Do not supply pretend fence completions.
    return ''.join(f'#define {name} (*static_cast<decltype(&{name})>(nullptr))\n' for name in names)


def derived(out):
    folder = out/'gui'/gui.FOLDER
    bsd = (out/'tree/.cache/xnu-work/bsd/kern/bsd_init.c').read_text()
    site = '\tnative_legacy_display_late_probe();\n'
    bsd = replace(bsd, site, site+'\textern void denali_gop_report(void);\n\tdenali_gop_report();\n')
    trace = (DRIVER/'NativeGpuTrace.h').read_text()
    marker = 'template<typename... T> static inline void gpuTraceEvent('
    trace = replace(trace, marker, absent('native_gpu_trace_enabled', 'native_gpu_trace_record')+marker)
    legacy = (DRIVER/'NativeLegacyDisplay.cpp').read_text()
    # QEMU has neither Adreno nor the Qualcomm scanout engine. No path may start it or program the UFS IOVA bank.
    marker = 'static void noteSurface(OSObject *surface,IOMemoryDescriptor *memory)'
    legacy = replace(legacy, marker, absent(*(name[1:] for name in gui.FALLBACKS if name.startswith('_native_adreno_')))+marker)
    legacy = replace(legacy, 'startVsync();startDirect();return true;', 'startVsync();return true;')
    legacy = replace(legacy, 'const uint32_t iova=ok?native_ufs_dpu_map(unsigned(pick),directPages,count):0;',
                     'const uint32_t iova=0; // TCG: no direct scanout mappings')
    support = (folder/'SP11GuiSupport27.cpp').read_text()
    support = support[:support.index('extern "C" {\nchar boot_progress_ext')]
    probe = (folder/'LegacyDisplayProbeSP11.cpp').read_text()
    marker = 'volatile uint32_t native_legacy_prepare_calls,'
    probe = replace(probe, marker, absent('boot_progress_pulse_anchor', 'boot_progress_prepare_scanout',
                                         'boot_progress_cancel_scanout', 'boot_progress_stage')+marker)
    # Retain the original IOSurface and GOP lifecycle, but no other SP11 devices, thread diagnostics or KeyStore.
    before = probe.index('extern void native_hid_input_probe(void);')
    after = probe.index('    IOService *display=pendingLegacyDisplay;')
    require(before < probe.index('void native_legacy_display_late_probe(void) {') < after, 'late hook range')
    probe = (probe[:before] + 'extern "C" void sheng_software_aes_probe(void);\n'
             'void native_legacy_display_late_probe(void) {\n    sheng_software_aes_probe();\n' + probe[after:] +
             '\n#include "virt_gop.cpp"\n')
    return {'NativeGpuTrace.h': trace, 'NativeLegacyDisplay.cpp': legacy, 'LegacyDisplayProbeSP11.cpp': probe,
            'SP11GuiSupport27.cpp': support, 'bsd_init.c': bsd}


def compile_units(out, dest):
    work, tree = out/'gui', out/'tree'
    base = tree/bootstrap.OBJ
    folder = work/gui.FOLDER
    for name, source in derived(out).items():
        (dest/name).write_text(source)
    rows = [json.loads(s) for s in (work/'build/commands.jsonl').read_text().splitlines()]
    bsd = base/'bsd/DEVELOPMENT/bsd_init.o'
    record = json.loads(bsd.with_suffix('.o.json').read_text().strip().rstrip(','))
    compiler = record['arguments'].copy()
    for flag, value in [('XNU_SHENG_PMGR=1', 'XNU_SHENG_PMGR=0'), ('XNU_NATIVE_LEGACY_DISPLAY=0', 'XNU_NATIVE_LEGACY_DISPLAY=1')]:
        require(compiler.count(flag) == 1, 'BSD switch: '+flag)
        compiler[compiler.index(flag)] = value
    compiler[compiler.index(record['file'])] = str(dest/'bsd_init.c')
    compiler[compiler.index('-o')+1] = str(dest/'bsd_init.o')
    compiler.extend(['-iquote', str(Path(record['file']).parent)])
    cpp = [row for row in rows if row['args'][1] == '-xc++' and
           Path(row['args'][2]).name in ('LegacyDisplayProbeSP11.cpp', 'SP11GuiSupport27.cpp')]
    require(len(cpp) == 2, 'missing probe compilation records')
    original = json.loads((folder/'compile-command.json').read_text())
    cpp.append({'cwd': cpp[0]['cwd'], 'args': original})
    for row in cpp:
        args = row['args']
        args[2] = str(dest/Path(args[2]).name)
        args[4] = str(dest/Path(args[4]).name)
        args.extend(['-DDENALI_TCG_GOP=1', '-iquote', str(DRIVER), '-iquote', str(ROOT/'probe')])
    target = load_target()
    for row in [*cpp, {'args': compiler, 'cwd': record['directory']}]:
        cmd = row['args']
        obj = Path(cmd[cmd.index('-o')+1])
        require(obj.parent == dest and cmd.count('-o') == 1 and not set(cmd) & {'-MD', '-MJ', '-MMD', '-MF'}, 'output isolation')
        (dest/(obj.name+'.argv.json')).write_text(json.dumps(cmd, indent=2))
        result = subprocess.run(cmd, cwd=row['cwd'], timeout=120, capture_output=True, check=False)
        log = dest/(obj.name+'.log')
        log.write_bytes(result.stdout+result.stderr)
        require(not result.returncode, log.read_text()[-3300:])
        target.check_object(obj.read_bytes(), obj.name)
    subprocess.run(['llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
                    '--globalize-symbol=__GLOBAL__sub_I_NativeLegacyDisplay.cpp', dest/'NativeLegacyDisplay.o',
                    dest/'NativeLegacyDisplay.late.o'], check=True, timeout=60)
    refs = set(run('xcrun', 'nm', '-uj', dest/'bsd_init.o').splitlines())
    require({'_denali_gop_report', '_native_legacy_display_probe', '_native_legacy_display_late_probe'} <= refs and
            '_sheng_pmgr_run' not in refs, 'isolated display callsites')
    files = [Path(s) for s in (base/'link.filelist').read_text().splitlines()]
    (dest/'link.filelist').write_text(''.join(f'{dest/"bsd_init.o" if s == bsd else s}\n' for s in files))
    return files


def members(out):
    dest, folder = out/PROFILE, out/'gui'/gui.FOLDER
    return [dest/'NativeLegacyDisplay.late.o', dest/'LegacyDisplayProbe.o', dest/'SP11GuiSupport27.o',
            folder.parent/'native-gop-presenter/NativeGOPPresenter.late.o', folder/'software-aes/NativeAES.late.o',
            folder/'software-aes/SoftwareAesProbe.o', *(out/gui.PROFILE/f'{n}-{kind}.o' for n in ('original', 'aes')
                                                       for kind in ('bindings', 'addresses'))]


def build(out):
    tree, dest = out/'tree', out/PROFILE
    dest.mkdir(exist_ok=True)
    gui_inputs = gui.archive(out/'gui', out/gui.PROFILE, gui.inputs(), False)
    baseline = json.loads((ROOT/'evidence/gui-abi.json').read_text())
    require(all(baseline[k] == v for k, v in gui_inputs.items()), 'GUI input drift')
    files = compile_units(out, dest)
    archive = dest/'libDenaliVirtGop.a'
    archive.unlink(missing_ok=True)
    env = dict(runtime.environment(), ZERO_AR_DATE='1')
    subprocess.run(['xcrun', 'ar', 'rcs', archive, *members(out)], check=True, timeout=45, env=env)
    kernel = dest/'mach.development.bcm2837'
    cmd = bootstrap.link_argv(tree, files, kernel, PROFILE)
    (dest/'link.argv.json').write_text(json.dumps(cmd, indent=2))
    with (dest/'link.log').open('w') as log:
        result = subprocess.run(cmd, cwd=tree, env=env, timeout=180, check=False, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (dest/'link.log').read_text()[-3200:])
    seal = tree/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(CORE/'scripts'/seal.name), 'sealer drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=tree, env=env, check=True, timeout=120)
    report = bootstrap.verify_kernel(kernel, PROFILE)
    report.update(test=sha(ROOT/'probe/virt_gop.cpp'), archive=sha(archive))
    (dest/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print('linked', report['sha256'])
    collection.build(out, PROFILE, *collection.inputs(False))


def audit(out):
    dest = out/PROFILE
    kernel = dest/'mach.development.bcm2837'
    archive = dest/'libDenaliVirtGop.a'
    report = bootstrap.verify_kernel(kernel, PROFILE)
    report.update(test=sha(ROOT/'probe/virt_gop.cpp'), archive=sha(archive))
    require(json.loads((dest/'verified.json').read_text()) == report, 'display build provenance')
    for name, content in derived(out).items():
        require((dest/name).read_text() == content, 'derived display source: '+name)
    names = [s for s in run('xcrun', 'ar', 't', archive).splitlines() if s.endswith('.o')]
    require(names == [p.name for p in members(out)] and all(
        subprocess.check_output(['xcrun', 'ar', 'p', archive, p.name], timeout=30) == p.read_bytes() for p in members(out)),
        'TCG display archive membership')
    tree = out/'tree'
    files = [Path(s) for s in (tree/bootstrap.OBJ/'link.filelist').read_text().splitlines()]
    require(bootstrap.link_argv(tree, files, kernel, PROFILE) == json.loads((dest/'link.argv.json').read_text()),
            'TCG display link recipe')
    return {'kernel': report['sha256'], 'archive': report['archive'], 'test': report['test'], 'members': names,
            'derived_sources': {name: sha(dest/name) for name in derived(out)}}


def events(cpu, pc):
    return [tuple(int(n, 16) for n in match) for match in re.findall(
        rf'^ PC={pc:016x} X00=(\w+) X01=(\w+)\nX02=(\w+) X03=(\w+)', cpu, re.MULTILINE)]


def pixels(frame):
    # Independent oracle: PPM is RGB with no row padding; the presenter's input was little-endian BGRX.
    require(frame.startswith(b'P6\n800 600\n255\n') and len(frame) == 1440015, 'ramfb geometry')
    for y in range(600):
        row = bytearray(2400)
        for x in range(800):
            row[3*x] = (x+3*y) % 256
            row[3*x+1] = (5*x+y) % 256
            row[3*x+2] = (x ^ y) % 256
        require(frame[15+y*2400:15+(y+1)*2400] == row, f'ramfb pixel mismatch in row {y}')
    return hashlib.sha256(frame).hexdigest()


def validate_events(case, rows):
    graphics, phase = CASES[case]
    presenter, registered = case == 'present', case == 'register'
    surface = presenter or registered
    expected = [(1, 0, 10 if registered else 8 if graphics else 2, 0),
                (2, int(graphics), int(graphics), int(graphics and not registered)),
                (3, 0 if surface else 0xffffffff, int(surface), int(registered)),
                (4, int(registered), int(registered), int(registered)),
                (5, int(registered), int(presenter), int(presenter)),
                (6, 800, 600, 1920000) if registered else (6, 0, 0, 0),
                (7, int(graphics), int(presenter), int(registered))]
    # The asynchronous SoftwareAES probe can still be starting at the early return in the negative cases.
    require(len(rows) >= 8 and (rows[7][1] == 1 or (not surface and rows[7][1] == 0)), 'SoftwareAES state')
    expected.append((8, rows[7][1], phase, 0))
    if presenter:
        expected.extend([(9, 1, 0, 0), (10, 0, 1, 1920000), (11, 0, 1, 1920000)])
    require(rows == expected, 'GOP lifecycle, geometry or transfer mismatch: '+str(rows))
    return {'case': case, 'phase': phase, 'stage': rows[0][2], 'object_initialized': graphics,
            'surface_found': surface, 'registered': registered, 'presenter_ready': presenter,
            'matched_firmware_mapping': surface, 'software_aes_started_at_report': True if surface else 'asynchronous'}


def verify_trace(case, cpu, observed, symbols):
    cpu = block.unique_entries(cpu)
    graphics, _ = CASES[case]
    aes = '__ZN9NativeAES5startEP9IOService'
    presenter = '__ZN18NativeGOPPresenter5startEP9IOService'
    checkpoint = '_native_legacy_display_checkpoint'
    expected = ['_bsd_bufferinit', '_native_mobile_graphics_probe_checkpoint', '_native_legacy_display_probe']
    if graphics:
        expected.append('_native_legacy_display_allocate')
    if case in ('allocate', 'headless'):
        expected.append(checkpoint)
    expected += ['_IOKitBSDInit', '_native_legacy_display_late_probe', '_sheng_software_aes_probe']
    if case == 'present':
        expected.extend(['_native_gop_presenter_create', presenter])
    if case == 'register':
        expected.extend(['__ZN19NativeLegacyDisplay5startEP9IOService', '_native_legacy_gop_mapping_observed',
                         '_native_legacy_registration_observed'])
    expected += [checkpoint, '_denali_gop_report', *['_denali_gop_event']*8]
    if case == 'present':
        expected += [TRANSFER, '_denali_gop_event', TRANSFER, '_denali_gop_event', '_denali_gop_event']
    expected.append('_IOFindBSDRoot')
    watch = {symbols[k]: k for k in set(POINTS).union(expected) if k != aes}
    order = [watch[v] for raw in re.findall(r'^ PC=(\w+)', cpu, re.MULTILINE) if (v := int(raw, 16)) in watch]
    require(order[:len(expected)] == expected and not set(order[len(expected):])-{'_IOFindBSDRoot'} and
            aes in observed and observed.index(aes) > observed.index('_sheng_software_aes_probe'),
            'TCG display execution sequence: '+str(order[:25]))
    rows = events(cpu, symbols['_denali_gop_event'])
    result = validate_events(case, rows)
    if case == 'present':
        calls = events(cpu, symbols[TRANSFER])
        require(len(calls) == 2 and calls[0] == calls[1] and all(calls[0]) and
                calls[0][0] == events(cpu, symbols[presenter])[0][0], 'unexpected presenter instance')
        result.update(invalid_stride_refused=True, successful_transfers=1, bytes=rows[10][3])
    if case == 'register':
        mapping, = events(cpu, symbols['_native_legacy_gop_mapping_observed'])
        require(mapping[2:] == (800, 600) and mapping[0] == events(cpu, symbols['_native_legacy_registration_observed'])[0][0]
                == events(cpu, symbols['__ZN19NativeLegacyDisplay5startEP9IOService'])[0][0], 'legacy display instance')
    return result


def exercise(out, case, *, replay=False, single=False):
    graphics, phase = CASES[case]
    prefix = ('gop-single-' if single else 'gop-')+case
    base = ROOT/'build'
    stamp, console, trace = (base/(prefix+suffix) for suffix in ('.json', '-console.log', '-trace.log'))
    capture = base/(prefix+'.ppm')
    with tempfile.TemporaryDirectory(prefix='denali-gop-') as work:
        tmp = Path(work).resolve()
        report = c2.stage(tmp, out, True, gop_phase=phase)
        require(report['profile'] == PROFILE and report['adt_keys'] == ['TrustCache'] and report['branches'] == 222,
                'not the diskless GOP candidate')
        kernel = out/PROFILE/'mach.development.bcm2837'
        symbols = c2.addresses(kernel, report['text_delta'], POINTS)
        if replay:
            log, cpu = console.read_text(), trace.read_text()
        else:
            log, cpu = c2.trace(tmp, symbols, graphics, prefix, 'cortex-a710', screenshot=case == 'present')
            if case == 'present':
                capture.write_bytes((tmp/'frame.ppm').read_bytes())
        tree = (tmp/'synthetic/EFI/UniXNU/Payloads/kernel.macho.adt').read_bytes()
        inputs = {'staged': report, 'console': sha(console), 'trace': sha(trace),
                  'normalized_adt': hashlib.sha256(normalized_adt(tree)).hexdigest()}
        video = r'0x[1-9a-fA-F]\w* display=1 row=3200 width=800 height=600 depth=32' if graphics else (
            '0x0 display=0 row=0 width=0 height=0 depth=0')
        require(re.search('^DARWINBOOT: video base='+video+'$', log, re.MULTILINE), 'unexpected GOP mode')
        observed = c2.verify(log, cpu, report, symbols)
        c2.check_runtime(cpu, None, report, symbols, observed, None)
        result = verify_trace(case, cpu, observed, symbols)
        if case == 'present':
            result['ppm_sha256'] = inputs['frame'] = pixels(capture.read_bytes())
        if replay:
            require(json.loads(stamp.read_text()) == inputs, 'GOP trace provenance')
        else:
            stamp.write_text(json.dumps(inputs, indent=2)+'\n')
        print('verified', result)
        return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--case', choices=CASES)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    require(not (args.replay and (args.build or args.case or args.record)) and not (args.case and args.record),
            'record only a complete new execution')
    out = args.workspace.resolve(strict=True)/'out'
    if args.build:
        build(out)
    summary = audit(out)
    if args.case:
        exercise(out, args.case, single=True)
    elif not args.build or args.record:
        folder = out/(PROFILE+'-fileset')
        summary.update(profile=PROFILE, fileset=sha(folder/'kernel.macho'), branches=222,
                       cases=[exercise(out, key, replay=args.replay) for key in CASES],
                       scope='TCG ramfb, no disk service, no WindowServer, HID, GPU acceleration or physical panel')
        content = json.dumps(summary, sort_keys=True, indent=2)+'\n'
        path = ROOT/'evidence/display-tcg.json'
        if args.record:
            path.write_text(content)
        require(path.read_text() == content, 'GOP evidence drift')
        print('PASS: diskless TCG firmware display; presenter transfer and legacy registration tested separately')
