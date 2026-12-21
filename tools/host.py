"""Run the reviewed public host tests on a disposable copy, never the deployment programs."""
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from sources import PINS, ROOT, check

DEV = 'unixnu/sp11'
VERIFY = DEV + '/scripts/verify_sp11_unixnu.py'
CFLAGS = ['-std=c11', '-O1', '-g', '-Wall', '-Wextra', '-Werror', '-fno-omit-frame-pointer',
          '-fsanitize=address,undefined', '-fno-sanitize-recover=all']
# Only freestanding logic (in particular: no PSCI/TTY code, IOKit or real IO).
UNITS = {
    'hwmap': [],
    'stage2': ['nvme/sp11_nvme_core', 'sam-hid/sam-frame', 'sam-hid/sam-hid-parse', 'sam-hid/sam-mt2'],
    'stage3': ['display/sp11_display_core', 'gpu/sp11_adreno_core', 'gpu/sp11_adreno_gmu',
               'bluetooth/sp11_bt_uart14', 'wifi/sp11_wcn7850_core', 'wifi/sp11_wcn7850_mhi',
               'cpufreq/sp11_cpufreq_core', 'usb/sp11_usb_core', 'power/sp11_power_core'],
}


def c_commands(cc):
    for name, files in {**UNITS, 'denali': UNITS['stage2']}.items():
        includes = sorted({str(Path(f).parent) for f in files} | ({'nvme'} if name == 'stage3' else set()))
        yield name, [cc, *CFLAGS, '-I' + DEV + '/include', *['-I' + DEV + '/drivers/' + d for d in includes],
                     f'tools/test-sp11-unixnu-{name}.c', *[DEV + '/drivers/' + f + '.c' for f in files], '-o', name]


def run(tmp):
    src = check('sp11')
    print('sp11', PINS['sp11'][1], flush=True)
    shutil.copytree(src / DEV, tmp / DEV)
    for path in [src / 'docs/SP11-UNIXNU-PORT.md', *(src / 'tools').glob('test-sp11-unixnu-*')]:
        (tmp / path.parent.name).mkdir(exist_ok=True)
        shutil.copyfile(path, tmp / path.parent.name / path.name)
    env = {'PATH': os.environ['PATH'], 'HOME': str(tmp), 'TMPDIR': str(tmp), 'LC_ALL': 'C',
           'ASAN_OPTIONS': 'halt_on_error=1', 'UBSAN_OPTIONS': 'halt_on_error=1:print_stacktrace=1'}
    failed = []

    def call(cmd, capture=False):
        print('+', shlex.join([s.replace(str(tmp), '$TMP') for s in cmd]), flush=True)
        return subprocess.run(cmd, cwd=tmp, env=env, timeout=120, text=True,
                              stdout=subprocess.PIPE if capture else None, check=True).stdout

    python = [sys.executable, '-IB']
    cc = os.environ.get('CC', '/usr/bin/clang' if sys.platform == 'darwin' else 'clang')
    call([cc, '--version'])
    if not shutil.which('dtc'):
        raise SystemExit('dtc required; refusing silent SKIP')
    call(['dtc', '--version'])
    results = json.loads(call([*python, VERIFY, '--check-all', '--json'], True))['checks']
    for item in results:
        print(item['status'], item['name'], item['detail'])
    if len(results) != 7 or any(item['status'] != 'PASS' for item in results):
        failed.append('verify')
    if sys.platform == 'darwin':
        prereqs = json.loads(call([*python, VERIFY, '--check-host-prereqs', '--json'], True))['host_prereqs']
        print('XNU preflight (separate, not host test results):',
              [(p['name'], p['status']) for p in prereqs if p['status'] != 'PASS'])
    try:
        call([*python, 'tools/test-sp11-unixnu-port.py', '-v'])
    except subprocess.CalledProcessError:
        failed.append('port')
    shutil.copyfile(ROOT / 'tests/denali_nvme.c', tmp / 'tools/test-sp11-unixnu-denali.c')
    for name, command in c_commands(cc):
        try:
            call(command)
            if name == 'denali':
                sys.path.insert(0, str(ROOT / 'tests'))
                from test_disk import denali, snapshot
                subprocess.run(['./denali'], cwd=tmp, env=env, check=True, timeout=30,
                               input=snapshot(*denali()).primary)
            else:
                call(['./' + name])
        except subprocess.CalledProcessError:
            failed.append(name)
    if failed:
        raise SystemExit('FAIL: ' + ', '.join(failed))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as work:
        run(Path(work).resolve())
