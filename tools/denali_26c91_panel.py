"""Build the Denali firmware framebuffer provider against the 26C91 display family."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import denali_26c91_gop as abi
import display
from denali_26c91_base import one
from denali_26c91_disk_kernel import field
from objects import load_target
from r0 import require, sha
from sources import ROOT

OUT = field.TREE.parent
GUI = OUT/'gui'
BASE = GUI/display.gui.FOLDER
OLDER = '/private/tmp/denali-xsn4s0os/out/'
INPUTS = {
    BASE/'LegacyDisplayProbeSP11.cpp': '06ded6c87b2e2558194827f58df96684b2e38257eb581e9c10360e1d8c68af1d',
    BASE/'SP11GuiSupport27.cpp': 'b2521f80a42413737836dfb7607521c395696c172b64897a7a145f8a23f24280',
    BASE/'compile-command.json': '6d033a758d68ac1e267c9c1fdb7c444b5c2b19fd5d986b28e69d6e24ea0d114c',
    display.DRIVER/'NativeLegacyDisplay.cpp': '59b4473102808d2ccf8e946d35e813e251f94c0de42fba6de97859c4b9641643',
    display.DRIVER/'NativeGpuTrace.h': '7636d053085adfdc8e15a69241f6f6a3399af2802c4fd93d05eb2a01275d1e65',
}


def section(src, start, stop, new=''):
    pos = src.index(start)
    return one(src, src[pos:src.index(stop, pos+len(start))], new)


def sources():
    require(all(sha(p) == h for p, h in INPUTS.items()), 'changed display source')
    # Reuse only the isolated C++ compilation units. Keep the current recovery
    # kernel and its own storage, timer, launch and root policy.
    units = display.derived(OUT)
    del units['bsd_init.c']
    legacy = units['NativeLegacyDisplay.cpp']
    # This target presents through GOP. No DPU registers or GPU service.
    legacy = section(legacy, '    void startDirect() {', '    friend void native_legacy_direct_snapshot(void);')
    require('startDirect(' not in legacy and 'IODeviceMemory::withRange(0xae01000' not in legacy and
            'native_ufs_dpu_map(unsigned(pick)' not in legacy, 'direct scanout dependency')
    units['NativeLegacyDisplay.cpp'] = legacy
    p = units['LegacyDisplayProbeSP11.cpp']
    p = one(p, '#include "virt_gop.cpp"', '')
    p = one(p, 'extern "C" void sheng_software_aes_probe(void);\n', '')
    p = one(p, '    sheng_software_aes_probe();\n', '')
    p = section(p, 'extern "C" void native_gop_presenter_static_init', 'static IOService *pendingLegacyDisplay;')
    p = section(p, 'static IOService *activeGOPPresenter,', 'extern "C" void native_gop_presenter_set_source',
                'static IOService *activeGOPNub;\n')
    p = one(p, 'extern "C" void native_gop_presenter_set_source(IOService *presenter,IOService *nub);\n', '')
    p = one(p, 'native_legacy_display_static_init();native_gop_presenter_static_init();',
            'native_legacy_display_static_init();')
    p = one(p, 'return gpuHandoffPresenter && native_gop_gpu_offer(gpuHandoffPresenter,display,memory,stride,width,height,format);',
            '(void)display;(void)memory;(void)stride;(void)width;(void)height;(void)format;return false;')
    p = section(p, '                if(phase==3) {', '                    SInt32 score=0;', '                {\n')
    p = section(p, '                        {\n                            unsigned gpu=0;', '                        finishUnitScalePolicy(true);')
    p = one(p, '(phase==2 || phase==3 || phase==4)', 'phase==4')
    p = one(p, '(phase!=4 || dtAttached)', '(phase==4 && dtAttached)')
    p = section(p, '            // macOS: the panel', '                if(OSData *pitch=',
                '            {\n                const uint32_t dotsPerInch=267;\n')
    # Require the same physical aperture and stride as the Denali GOP handoff,
    # both before constructing the class and before creating device memory.
    p = one(p, 'if(PE_current_console(&video) || !video.v_baseAddr || !video.v_width || !video.v_height || video.v_depth!=32',
            '''if(PE_current_console(&video) || video.v_baseAddr!=0xe4800000ULL || video.v_width!=2880 ||
        video.v_height!=1920 || video.v_display!=1 || video.v_rowBytes!=11520 || video.v_depth!=32''')
    p = one(p, '&& video.v_baseAddr && video.v_width && video.v_height && video.v_depth==32',
            '''&& video.v_baseAddr==0xe4800000ULL && video.v_width==2880 && video.v_height==1920
        && video.v_display==1 && video.v_rowBytes==11520 && video.v_depth==32''')
    require(all(k not in p for k in ('virt_gop.cpp', 'sheng_software_aes_probe', 'native_gop_presenter',
                                      'gpuHandoffPresenter', 'native_gop_gpu_offer')), 'extra display service')
    units['LegacyDisplayProbeSP11.cpp'] = p
    return units


def compile_objects(dest, env):
    for name, text in sources().items():
        (dest/name).write_text(text)
    commands = [json.loads(row) for row in (GUI/'build/commands.jsonl').read_text().splitlines()]
    cpp = [r for r in commands if r['args'][1] == '-xc++' and
           Path(r['args'][2]).name in ('LegacyDisplayProbeSP11.cpp', 'SP11GuiSupport27.cpp')]
    require(len(cpp) == 2, 'missing display compile records')
    cpp.append({'cwd': cpp[0]['cwd'], 'args': json.loads((BASE/'compile-command.json').read_text())})
    target = load_target()
    for row in cpp:
        cwd = Path(row['cwd'].replace(OLDER, str(OUT)+'/'))
        cmd = [arg.replace(OLDER, str(OUT)+'/') for arg in row['args']]
        require(cwd == field.OBJ/'iokit/DEVELOPMENT' and cmd[1] == '-xc++' and cmd[3] == '-o' and
                cmd.count('-o') == 1 and not set(cmd) & {'-MD','-MJ','-MMD','-MF'}, 'display command')
        obj = dest/Path(cmd[4]).name
        cmd[2] = str(dest/Path(cmd[2]).name)
        cmd[4] = str(obj)
        cmd.extend(['-iquote', str(display.DRIVER), '-ffile-prefix-map='+str(dest)+'=/denali/gop'])
        (dest/(obj.name+'.argv.json')).write_text(json.dumps(cmd, indent=2))
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=120)
        log = dest/(obj.name+'.log')
        log.write_bytes(proc.stdout+proc.stderr)
        require(not proc.returncode, log.read_text()[-2200:])
        target.check_object(obj.read_bytes(), obj.name)
    deferred = dest/'NativeLegacyDisplay.late.o'
    subprocess.run(['llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
                    '--globalize-symbol=__GLOBAL__sub_I_NativeLegacyDisplay.cpp', dest/'NativeLegacyDisplay.o',
                    deferred], env=env, check=True, timeout=60)
    require('__mod_init_func' not in subprocess.check_output(['xcrun', 'otool', '-l', deferred], text=True),
            'display constructor must wait for IOMobileGraphicsFamily')
    functions, addresses, info = abi.qualify(BASE, deferred)
    prior = json.loads(abi.REPORT.read_bytes())
    require(info.keys() == prior.keys() and all(info[k] == v for k, v in prior.items() if k != 'object_sha256'),
            'changed display ABI')
    sdk = subprocess.check_output(['xcrun','--sdk','macosx','--show-sdk-path'], text=True).strip()
    objs = [deferred, dest/'LegacyDisplayProbe.o', dest/'SP11GuiSupport27.o']
    for kind, source in [('bindings', functions), ('addresses', addresses)]:
        path = dest/('gop-'+kind+'.S')
        path.write_text(source)
        obj = path.with_suffix('.o')
        subprocess.run(['xcrun','clang','-target',target.TRIPLE,'-mkernel','-isysroot',sdk,
                        '-c',path,'-o',obj], env=env, check=True, timeout=45)
        target.check_object(obj.read_bytes(), obj.name)
        objs.append(obj)
    refs = subprocess.check_output(['xcrun','nm','-uj',*objs],text=True)
    require(not any(s in refs for s in ('_native_gop_presenter','_denali_gop_event','_native_ufs_dpu_map',
                                         '_native_adreno_', '_sheng_software_aes_probe')), 'extra display dependencies')
    (dest/'display.json').write_text(json.dumps(info, indent=2)+'\n')
    return objs


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--compile'], 'only compile the Denali display objects')
    work = Path(tempfile.mkdtemp(prefix='denali-panel-', dir=ROOT/'build'))
    print(work.name, flush=True)
    for obj in compile_objects(work, dict(field.runtime.environment(), ZERO_AR_DATE='1')):
        print(obj.name, sha(obj))
