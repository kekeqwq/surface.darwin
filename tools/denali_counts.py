"""Offline S049 builds. Sample existing XNU trust-cache counters; stop before PE_lockdown_iokit."""
import argparse
import binascii
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_return_live as live
import denali_return_tcg as sim
from denali_request_photo import row
from denali_return import PROFILE, execute, field, one
from r0 import require, sha
from sources import ROOT, check

BASE = sim.TARGET
SIM = sim.WORK/'c2'
LIVE = 'a5f025727b232a44d65eff92795709c85ab16016a6b5afd485e77d85b09e5ef6'
MEMBERS = {SIM: '1888dfefc05493d44997f8f8aceebdcb5a3ea6291645b7ca5e3d7d6c4e64297b',
           BASE: '85f881b8a39c06ad8a3f0bb30f4bd828e400264a58820e2cf69dfa111df6d322'}
RECIPES = {
    SIM/'startup': '99bb71fbdb026c6f4bd1939ba8f3564643930afcd0d6cd600299996101aa70b7',
    SIM/'link': 'd6b868edb7cffd695fec93beb4b7371ea100810afe235c6cbce424859df8b73b',
    BASE/'startup': '61f4433b8fdcba47e14045cf2a2c40aedef14b838dfc7cec9dcfe276368242ec',
    BASE/'link': '7471d25f01f9a6f7856885450d4aff7e723953c6ddaad18e2e94000dd48b1d38',
    BASE/'arm_init': 'f088f35a9d8cef8f5cab6cd8e83620ee0ebd44ce552bec60850aa932efbac85c',
    BASE/'return': 'e81c613c72d937b52fe40a98a71f3a8ae361c482bcf0c4324845494287d36224',
}


def packet(first, result, last):
    require(all(type(n) is int and 0 <= n <= 0xffffffff for n in (first, result, last)), 'not a packet')
    head = last >> 16
    phase, saved, step = (head >> 8) & 15, (first >> 16) & 15, head & 255
    require(first & 0xffc00000 == 0xd2800000 and head >> 12 == 15 and step in range(46, 50) and
            saved & 9 == 9 and saved & phase == saved and
            binascii.crc_hqx(struct.pack('<IIH', first, result, head), 65535) == last & 65535, 'invalid counts packet')
    fixed, engineering = (first >> 8) & 255, first & 255
    return {'step': step, 'phase_on_return': saved, 'phase': phase, 'result_u32': result,
            'init': bool(first & (1 << 20)), 'loaded': bool(first & (1 << 21)),
            'static': fixed if fixed < 255 else None, 'engineering': engineering if engineering < 255 else None}


def decode(sample, anchors, label):
    """One photographed bank with independently measured anchors. Never repair or promote a stale packet."""
    values = [row(sample, anchors, radius) for radius in (0, 2, 4)]
    require(values[0] == values[1] == values[2], 'inconsistent measured cells')
    words, tags = values[0]
    if words[0] >> 20 == 0xd1a:
        rec = sim.packet(*words)
        require(rec['step'] in (111, 54, 59), 'predecessor S046, not a counts packet')
        kind = 'loads'
    else:
        rec = packet(*words)
        kind = 'counts'
    require(tags == rec['phase'], 'edge tags disagree with the packet')
    return rec | {'words': words, 'kind': kind, 'label_matches': label == f'S{rec["step"]:03d}'}


def startup(src):
    # The actual stop is independent of packet validity and drawing success. A
    # wrong or missing boot argument also cannot let S049 fall through to matching.
    require('machine_lockdown();\n\tdenali_startup_mark(49);' in src and
            src.index('denali_startup_mark(49);') < src.index('\n\tPE_lockdown_iokit();'), 'late stop moved')
    src = one(src, 'if (step == 46) {', 'if (step == 49) {')
    line, = [line for line in src.splitlines() if 'if (args == NULL || args->physBase !=' in line]
    return one(src, line, one(line, ' return;', ' {\n\t\tif (step == 49) for (;;) __asm__ volatile("wfe");\n\t\treturn;\n\t}'))


def observer(src):
    src = one(src, '#include "denali_return.h"', '#include "denali_return.h"\n#include "denali_counts.h"')
    site = '    if (!out || !stored_phase'
    return one(src, site, '    if (step >= 46 && step <= 49)\n'
               '        return denali_counts_pack(out, step, phase, stored_phase, stored_result);\n'+site)


def argv(base, name):
    key = base/name
    path = key.with_suffix('.argv.json')
    require(sha(path) == RECIPES[key], 'wrong compile or link recipe')
    return json.loads(path.read_bytes())


def build(*, simulated):
    require(type(simulated) is bool and os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'private build only')
    doc = ROOT/'evidence/denali-return-code-live.json'
    require(sha(doc) == LIVE and live.verify() == json.loads(doc.read_bytes())['record'], 'unverified predecessor')
    sim.qualify()
    base = SIM if simulated else BASE
    members = (base/'link.filelist').read_text().splitlines()
    require(hashlib.sha256(b''.join(bytes.fromhex(sha(Path(p))) for p in members)).hexdigest() == MEMBERS[base],
            'changed kernel members')
    profile = 'c2' if simulated else PROFILE
    work = Path(tempfile.mkdtemp(prefix='counts-sim-' if simulated else 'counts-field-', dir=ROOT/'build'))
    print('work:', work, flush=True)
    dest = work/profile
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE, target_is_directory=True)
    env = dict(field.runtime.environment(), ZERO_AR_DATE='1')
    for item in ('denali_ec0_packet.h', 'denali_dispatch_fault.h', 'denali_ec0_field_display.h', 'denali_reason.h',
                 'denali_return.h', 'denali_counts.h'):
        if item != 'denali_counts.h':
            require(sha(BASE/item) == sha(ROOT/'probe'/item), 'header drift: '+item)
        shutil.copyfile(ROOT/'probe'/item, dest/item)
    (dest/'startup.c').write_text(startup((base/'startup.c').read_text()))
    (dest/'denali_return.inc').write_text(observer((BASE/'denali_return.inc').read_text()))
    units = [('startup', 'startup.c'), ('return', 'denali_return.inc')]
    if simulated:
        ram = (ROOT/'probe/denali_return_sim.inc').read_text()
        (dest/'denali_return_sim.inc').write_text(one(ram, 'step != 46)', '(step < 46 || step > 49))'))
    else:
        src = (BASE/'arm_init.c').read_text()
        (dest/'arm_init.c').write_text(one(src, 'requested == 59 || requested == 46)',
                                          'requested == 59 || (requested >= 46 && requested <= 49))'))
        units.append(('arm_init', 'arm_init.c'))
    for name, source in units:
        origin = BASE if name == 'return' else base
        args = argv(origin, name)
        obj = name+'.o'
        require(args[2:5] == [str(origin/source), '-o', str(origin/obj)] and not any(a.startswith('-M') for a in args)
                and args[-1].startswith('-ffile-prefix-map=') and members.count(str(base/obj)) == 1, 'wrong compile unit')
        args[2:5] = [str(dest/source), '-o', str(dest/obj)]
        args[-1] = f'-ffile-prefix-map={dest}=/denali/counts'
        execute(dest, name, args, field.OBJ/'osfmk/DEVELOPMENT', env)
        os.utime(dest/obj, (1577836800, 1577836800))
        members[members.index(str(base/obj))] = str(dest/obj)
    (dest/'link.filelist').write_text('\n'.join(members)+'\n')
    args = [v.replace(str(base.parent)+'/', str(work)+'/') for v in argv(base, 'link')]
    kernel = dest/'mach.development.bcm2837'
    require(args[args.index('-o')+1] == str(kernel) and str(dest/'link.filelist') in args and
            '-Wl,-map,'+str(dest/'mach.development.map') in args, 'private link required')
    execute(dest, 'link', args, field.TREE, env)
    seal = field.TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'sealer drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=field.TREE, env=env, check=True, timeout=120)
    field.collection.build(work, profile, *field.collection.inputs(False))
    out = work/(profile+'-fileset')
    j = json.loads((out/'verified.json').read_bytes())
    require(sha(out/'kernel.macho.trustcache') == field.vm.span.CACHE and j['bytes'] == 0x8804000 and
            j['entry'] == '0xfffffff00bb97488' and ('_denali_sim_stop' in (dest/'mach.development.map').read_text(
                errors='replace')) == simulated, 'layout, trust input or profile drift')
    for p in (out/'kernel.macho', kernel, dest/'startup.c', dest/'return.o'):
        print(p.name, sha(p))
    return work


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('profile', choices=('simulation', 'field'))
    os.umask(0o077)
    build(simulated=parser.parse_args().profile == 'simulation')
