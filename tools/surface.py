"""Explicitly opt-in: SSH to the owner's pinned 'surface' alias, unprivileged tests only.

Pass just an allowlist of host-test sources and a synthetic GPT in memory. No root,
firmware interfaces, device handles, persistent install or remote package fetch.
"""
import base64
import inspect
import json
import subprocess
import sys
import zlib

from host import CFLAGS, DEV, c_commands
from sources import ROOT, check


def remote(payload):
    import base64
    import json
    import os
    import platform
    import struct
    import subprocess
    import tempfile
    import zlib
    from pathlib import Path

    dt = Path('/sys/firmware/devicetree/base')
    if (os.geteuid() == 0 or platform.machine() != 'aarch64' or
            Path('/sys/class/dmi/id/product_name').read_text().strip() != 'Microsoft Surface Pro, 11th Edition'):
        raise SystemExit('requires an unprivileged Denali Linux session')
    gic = dt / 'soc@0/interrupt-controller@17000000'
    if b'arm,gic-v3' not in (gic / 'compatible').read_bytes().split(b'\0'):
        raise SystemExit('unexpected GIC')
    affinities = sorted(int.from_bytes(p.read_bytes(), 'big') for p in (dt / 'cpus').glob('cpu@*/reg'))
    regs = struct.unpack('>4Q', (gic / 'reg').read_bytes())
    stride = int.from_bytes((gic / 'redistributor-stride').read_bytes(), 'big')
    timer = struct.iter_unpack('>3I', (dt / 'timer/interrupts').read_bytes())
    ppis = [n + 16 for kind, n, flags in timer if kind == 1]
    print('live CPU affinities:', [hex(n) for n in affinities])
    print('GIC reg:', [hex(n) for n in regs], 'stride:', hex(stride))
    print('DT timer PPI INTIDs:', ppis)
    if (affinities != [(i // 4 << 16) | (i % 4 << 8) for i in range(12)] or
            regs != (0x17000000, 0x10000, 0x17080000, 0x300000) or stride != 0x40000 or
            ppis != [29, 30, 27, 26]):
        raise SystemExit('CPU/GIC/timer differs from the Denali sample')
    ids = set()
    for chip in Path('/sys/kernel/irq').glob('*/chip_name'):
        if chip.read_text().strip() == 'GICv3':
            ids.add(int(chip.with_name('hwirq').read_text().strip(), 0))
    print('GICv3 hwirqs:', len(ids), 'candidate hits (never proof of availability):',
          sorted(ids.intersection([*range(960, 972), *range(1004, 1020)])), flush=True)
    files, commands, sample = json.loads(zlib.decompress(base64.b64decode(payload)))
    with tempfile.TemporaryDirectory(prefix='denali-host-') as folder:
        root = Path(folder)
        for name, data in files.items():
            path = root / name
            if not path.resolve().is_relative_to(root.resolve()) or path.suffix not in ('.c', '.h'):
                raise ValueError(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(base64.b64decode(data))
        env = {'LC_ALL': 'C', 'PATH': os.environ['PATH'], 'HOME': folder, 'TMPDIR': folder,
               'ASAN_OPTIONS': 'halt_on_error=1', 'UBSAN_OPTIONS': 'halt_on_error=1:print_stacktrace=1'}
        failed = []
        for name, cmd in commands:
            try:
                subprocess.run(cmd, cwd=root, timeout=60, env=env, check=True)
                subprocess.run(['./' + name], cwd=root, timeout=30, env=env, check=True,
                               input=base64.b64decode(sample) if name == 'denali' else b'')
            except subprocess.CalledProcessError:
                failed.append(name)
    if failed:
        raise SystemExit('failed: ' + ', '.join(failed))
    print('PASS: temporary Surface AArch64 host workspace removed')


def main():
    sp = check('sp11')
    sys.path.insert(0, str(ROOT / 'tests'))
    from test_disk import denali, snapshot
    commands = list(c_commands('cc'))
    sources = {s: sp / s for _, args in commands for s in args if s.endswith('.c')}
    sources['tools/test-sp11-unixnu-denali.c'] = ROOT / 'tests/denali_nvme.c'
    for path in (sp / DEV).rglob('*.h'):
        sources[str(path.relative_to(sp))] = path
    for name in ('probe/test_map.c', 'probe/map.h'):
        sources[name] = ROOT / name
    commands.append(('map-test', ['cc', *CFLAGS, 'probe/test_map.c', '-o', 'map-test']))
    files = {name: base64.b64encode(path.read_bytes()).decode() for name, path in sources.items()}
    bundle = json.dumps([files, commands, base64.b64encode(snapshot(*denali()).primary).decode()]).encode()
    data = inspect.getsource(remote) + f'\nremote({base64.b64encode(zlib.compress(bundle))!r})\n'
    subprocess.run(['ssh', '-T', '-oBatchMode=yes', '-oConnectTimeout=8', '-oStrictHostKeyChecking=yes',
                    '-oUpdateHostKeys=no', '-oForwardAgent=no', '-oClearAllForwardings=yes', '-oControlPath=none',
                    '-oPermitLocalCommand=no', 'surface', 'python3 -IB -'], input=data.encode(), timeout=300, check=True)


if __name__ == '__main__':
    main()
