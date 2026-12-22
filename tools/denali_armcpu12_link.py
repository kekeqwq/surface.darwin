"""Isolated XNU link rehearsal with the 12-slot ArmCpu object; no field packaging."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

import collection
import runtime
from denali_armcpu_capacity import ARRAYS
from r0 import require, sha
from sources import ROOT, check

PROFILE = 'denali-vm-split-tcg'
BASE = ROOT/'build/denali-entry-ci3j_xwh'/PROFILE
OBJECT = ROOT/'build/denali-armcpu12-7uk9sbfs/ArmCpu.o'
OBJECT_SHA = '62fc5eb83fa7e24f47a02df5454f02f24dc48c8f803db52dd208b078b5cf1c7e'
OBS_OBJECT = ROOT/'build/denali-armcpu12-w_99pab0/ArmCpu.o'
OBS_OBJECT_SHA = 'cd146e16e33148fe79f532eea7a7829fd8125d234f942a0243ecf2cee9bf1762'
SAMPLE_OBJECT = ROOT/'build/denali-armcpu12-5tgz1lf1/ArmCpu.o'
SAMPLE_OBJECT_SHA = 'fcea9f15b5342fc3084b1327c1c22ad596ac323a8838158938f9ae65fa7627a5'
REGISTERED_OBJECT = ROOT/'build/denali-armcpu12-pcyqb_rn/ArmCpu.o'
REGISTERED_OBJECT_SHA = 'fd3b9d57d1225c8025298f2850c153cec8405550c5f3d26c6fd07887cfc06e33'
ORDERED_OBJECT = ROOT/'build/denali-armcpu12-ritwrmlj/ArmCpu.o'
ORDERED_OBJECT_SHA = '68d10cd5e933f3c2dde3edfc25caa5df5ef1c8cd84068384aedd345d6fe3d789'
ARGV_SHA = 'c9ee997be224ef74efa5f9e6cd6635bc946e0ff49868fe5a8751eba059e24c9d'
FILES_SHA = '02a5877616e185c27cdde7645f7b93bc153187bab5a04912897d40be566e8014'


def verify_map(text, archive, *, observer=False, sampler=False):
    rows = re.findall(r'^\[(\d+)\] (.+)$', text, re.M)
    expected = str(archive)+'(ArmCpu.o)'
    ident, = [i for i, name in rows if name == expected]
    require([name for _, name in rows if 'libArmCpu.a(' in name] == [expected], 'old ArmCpu was also linked')
    symbols = re.findall(r'^0x[\dA-Fa-f]+\s+0x([\dA-Fa-f]+)\s+\[(\d+)\]\s+_(\w+)$', text, re.M)
    result = {}
    require(not sampler or observer, 'sampler requires observer')
    checked = (*ARRAYS, 'denali_smp_observed') if observer else ARRAYS
    if sampler:
        checked = (*checked, 'denali_smp_affinity')
        owner, = [i for _, i, name in symbols if name == 'denali_smp_read_code']
        require(owner == ident, 'sampler entry not linked from candidate archive')
    require(observer == any(name == 'denali_smp_observed' for _, _, name in symbols),
            'observer presence differs from selected link variant')
    for name in checked:
        rows = [(n, i) for n, i, k in symbols if k == name]
        require(len(rows) == 1, 'missing or duplicate map symbol: '+name)
        size, owner = rows[0]
        require(owner == ident and int(size, 16) == (240 if name == 'armcpu_smp_sys' else 48),
                'wrong object or extent for '+name)
        result[name] = int(size, 16)
    return result


def stage_archive(entry, source, digest):
    require(stat.S_ISREG(source.lstat().st_mode) and sha(source) == digest, 'pinned ArmCpu object drift')
    obj, candidate = entry/'ArmCpu.o', entry/'libArmCpu.a'
    require(not os.path.lexists(obj) and not os.path.lexists(candidate), 'archive output already exists')
    with obj.open('xb') as out, source.open('rb') as original:
        shutil.copyfileobj(original, out)
    require(sha(obj) == digest, 'candidate object copy differs')
    ar = ['/usr/bin/xcrun', 'ar']
    subprocess.run([*ar, 'rcs', str(candidate), str(obj)], env=dict(os.environ, ZERO_AR_DATE='1'),
                   check=True, timeout=20)
    members = subprocess.check_output([*ar, 't', str(candidate)], timeout=20).splitlines()
    require(members in ([b'ArmCpu.o'], [b'__.SYMDEF SORTED', b'ArmCpu.o']) and
            hashlib.sha256(subprocess.check_output([*ar, 'p', str(candidate), 'ArmCpu.o'], timeout=20)).hexdigest() == digest,
            'candidate archive has unexpected member')
    return candidate


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--observe', action='store_true', help='link the original passive observer variant')
    mode.add_argument('--sample', action='store_true', help='link the historical boot-CPU sampler')
    mode.add_argument('--registered-sample', action='store_true', help='only publish affinity after XNU registers the CPU')
    args = parser.parse_args()
    require(os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root, no disk input, 12 GiB free')
    sampler = args.sample or args.registered_sample
    source, digest = ((REGISTERED_OBJECT, REGISTERED_OBJECT_SHA) if args.registered_sample else
                      (SAMPLE_OBJECT, SAMPLE_OBJECT_SHA) if args.sample else
                      (OBS_OBJECT, OBS_OBJECT_SHA) if args.observe else (OBJECT, OBJECT_SHA))
    require(stat.S_ISREG(source.lstat().st_mode) and sha(source) == digest and
            sha(BASE/'link.argv.json') == ARGV_SHA and sha(BASE/'link.filelist') == FILES_SHA,
            'pinned link or object inputs differ')
    argv = json.loads((BASE/'link.argv.json').read_text())
    options = [a for a in argv if a.startswith('-Wl,-force_load,') and a.endswith('/armcpu/libArmCpu.a')]
    old, = options
    archive = Path(old.rsplit(',', 1)[1])
    tree = archive.parents[2]
    require(tree == (BASE.parent/'tree').resolve(strict=True), 'wrong source tree')
    work = Path(tempfile.mkdtemp(prefix='denali-armcpu12-link-', dir=ROOT/'build')).resolve()
    print(work, flush=True)
    entry = work/PROFILE
    entry.mkdir(mode=0o700)
    (work/'tree').symlink_to(tree, target_is_directory=True)
    expected = BASE/'link.filelist'
    require(argv.count(str(expected)) == 1, 'ambiguous input list')
    # Original object paths stay pinned; the local copy keeps provenance in this result.
    filelist = entry/'link.filelist'
    filelist.write_bytes(expected.read_bytes())
    candidate_archive = stage_archive(entry, source, digest)
    argv = ['-Wl,-force_load,'+str(candidate_archive) if a == old else a for a in argv]
    argv[argv.index(str(expected))] = str(filelist)
    kernel = entry/'mach.development.bcm2837'
    argv[argv.index('-o')+1] = str(kernel)
    oldmap = '-Wl,-map,'+str(BASE/'mach.development.map')
    report_map = entry/'mach.development.map'
    argv[argv.index(oldmap)] = '-Wl,-map,'+str(report_map)
    require(not any(a.startswith('-Wl,-map,') and a != '-Wl,-map,'+str(report_map) for a in argv), 'extra map output')
    env = dict(runtime.environment(), ZERO_AR_DATE='1')
    (entry/'link.argv.json').write_text(json.dumps(argv, indent=2))
    with (entry/'link.log').open('xb') as log:
        rc = subprocess.run(argv, cwd=tree, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=150)
    require(rc.returncode == 0, (entry/'link.log').read_text()[-2500:])
    sizes = verify_map(report_map.read_text(errors='replace'), candidate_archive,
                       observer=args.observe or sampler, sampler=sampler)
    seal = tree/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'source sealer drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=tree, env=env, check=True, timeout=120)
    collection.build(work, PROFILE, *collection.inputs(False))
    result = {'scope': 'host relink and fileset verification; not a hardware or SMP test',
              'armcpu_object': sha(entry/'ArmCpu.o'), 'linked_array_bytes': sizes, 'passive_observer': args.observe or sampler,
              'boot_cpu_sampler': sampler, 'publish_requires_registration': args.registered_sample,
              'fileset': sha(work/(PROFILE+'-fileset')/'kernel.macho'), 'field_packaging': False}
    (work/'verified-armcpu12.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
