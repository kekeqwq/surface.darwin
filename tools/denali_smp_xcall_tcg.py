"""Build and run a private C2 XNU request/reply test; no field payload."""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import collection
import denali_smp_c2_tcg as smp
from r0 import require, sha
from sources import ROOT, check

BASE = '58ac4698be73f0b5b51d0bc482d8afb3ca77dda6a9a9b2bf80be93896cd54384'
BSD = 'd204162174eb22df967aef18177a13d92fdd0fa1b3f9b2bc0acdb142c70cadbe'
RECIPE = '622fa82087b898b351b39d073e9671928a65cfadc285691464fb7e6aebf27358'
COOKIE = 0xc21a1101


def checked_run(cmd, cwd, log, timeout):
    with log.open('xb') as f:
        result = subprocess.run(cmd, cwd=cwd, stdout=f, stderr=subprocess.STDOUT, check=False, timeout=timeout)
    require(result.returncode == 0, log.read_text(errors='replace')[-4000:])


def build(out, work):
    tree = out/'tree'
    base = out/'c2'
    src = tree/'.cache/xnu-work/bsd/kern/bsd_init.c'
    recipe = base/'bsd_init.argv.json'
    require(sha(base/'mach.development.bcm2837') == BASE and sha(src) == BSD and sha(recipe) == RECIPE,
            'pinned C2 build inputs changed')
    (work/'tree').symlink_to(tree, target_is_directory=True)
    dest = work/'c2'
    dest.mkdir()
    def rehome(text):
        return text.replace('/private/tmp/denali-xsn4s0os/out/', f'{out}/')

    old, obj = base/'bsd_init.o', dest/'bsd_init.o'
    source = src.read_text()
    fn = 'void\nbsd_init(void)\n{'
    site = '\t/* Mount the root file system. */\n\twhile (TRUE) {'
    require(source.count(fn) == source.count(site) == 1, 'BSD startup hook anchor drift')
    derived = dest/'bsd_init.c'
    derived.write_text(source.replace(fn, '#include "c2_xcall.inc"\n\n'+fn)
                       .replace(site, '\tc2_xcall_run();\n\n'+site))
    cc = json.loads(rehome(recipe.read_text()))
    require(cc[2:5] == [str(src), '-o', str(old)], 'BSD compile recipe mismatch')
    cc[2:5] = [str(derived), '-o', str(obj)]
    cc += ['-iquote', str(ROOT/'probe')]
    cwd = tree/'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT'
    checked_run(cc, cwd, dest/'compile.log', 90)
    relink_one(out, work, old, obj)


def relink_one(out, work, old, obj):
    """Private C2 variant; replace one object without changing the base build."""
    relink(out, work, [(old, obj)])


def relink(out, work, units):
    """Only private, name-preserving C2 replacements; never modify the cached object list."""
    base, dest, tree = out/'c2', work/'c2', out/'tree'
    calibration = ({'pe_serial.o', 'startup.o', 'sleh.o'}, {'pe_serial.o', 'OSKext.cpo', 'sleh.o'})
    require(len(units) == 1 or (len(units) == 3 and {old.name for old, _ in units} in calibration),
            'unexpected C2 object set')

    def rehome(text):
        return text.replace('/private/tmp/denali-xsn4s0os/out/', f'{out}/')

    files = rehome((base/'link.filelist').read_text()).splitlines()
    require(all(Path(p).is_file() for p in files), 'link object list mismatch')
    for old, obj in units:
        require(files.count(str(old)) == 1 and obj.is_file() and obj.parent == dest and obj.name == old.name,
                'wrong C2 replacement object')
        files[files.index(str(old))] = str(obj)
    (dest/'link.filelist').write_text('\n'.join(files)+'\n')
    link = json.loads(rehome((base/'link.argv.json').read_text()))
    require(link[link.index('-o')+1] == str(base/'mach.development.bcm2837'), 'C2 link output mismatch')
    link = [v.replace(f'{base}/', f'{dest}/') for v in link]
    if len(units) == 3:
        require(',' not in str(work), 'ambiguous linker prefix')
        link.append(f'-Wl,-oso_prefix,{work}/')
    checked_run(link, tree, dest/'link.log', 120)
    native = dest/'mach.development.bcm2837'
    sealer = tree/'scripts/seal-source-crypto-kernel.py'
    require(sha(sealer) == sha(check('core')/'scripts'/sealer.name), 'source sealer drift')
    env = dict(os.environ, UNIXNU_XNU_ARCH='arm64e', UNIXNU_IOS_VERSION='27.0', UNIXNU_XNU_TARGET='macosx')
    subprocess.run([sys.executable, '-B', sealer, native], cwd=tree, env=env, check=True, timeout=90)
    collection.build(work, 'c2', *collection.inputs(False))


def check_roundtrip(positive, negative):
    require(positive['fileset_sha256'] == negative['fileset_sha256'], 'different xcall builds')
    for trial in (positive, negative):
        smp.verify_secondary(trial['events'])
    prefix = [(1, 0, COOKIE), (2, 1, COOKIE)]
    happy, suppressed = positive['xcall'], negative['xcall']
    require(happy[:3] == prefix+[(3, 0, COOKIE)] and len(happy) == 4 and
            happy[-1][0] == 4 and happy[-1][1] in (0, 1) and happy[-1][2] == COOKIE,
            f'missing or ambiguous round trip: {happy}')
    require(suppressed[:2] == prefix and len(suppressed) == 3 and suppressed[-1][0] == 6 and
            suppressed[-1][1] in (0, 1) and suppressed[-1][2] == 0, f'no-reply control: {suppressed}')


def exercise(work):
    run = Path(tempfile.mkdtemp(prefix='replay-', dir=work))
    print(run, flush=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        good = pool.submit(smp.capture, run/'roundtrip', work, True, False, 1)
        bad = pool.submit(smp.capture, run/'no-reply', work, True, False, 2)
        report = {'roundtrip': good.result(), 'no_reply': bad.result(), 'field_packaging': False}
    (run/'observed.json').write_text(json.dumps(report, indent=2)+'\n')
    check_roundtrip(report['roundtrip'], report['no_reply'])
    print(json.dumps(report, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--build', type=Path, metavar='WORKSPACE')
    action.add_argument('--exercise', type=Path, metavar='BUILD')
    args = parser.parse_args()
    require(os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and 12 GiB free required')
    os.umask(0o077)
    if args.build:
        work = Path(tempfile.mkdtemp(prefix='smp-xcall-tcg-', dir=ROOT/'build'))
        print(work, flush=True)
        build(args.build.resolve(strict=True)/'out', work)
    else:
        work = args.exercise.resolve(strict=True)
        require(work.parent == ROOT/'build' and work.name.startswith('smp-xcall-tcg-') and
                work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700,
                'exercise accepts only a private local xcall build')
    exercise(work)


if __name__ == '__main__':
    main()
