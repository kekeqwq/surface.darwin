"""Run the pinned RamBlock tests with synthetic packed seeds; no disk devices or installation inputs."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import resource
import signal
import struct
import subprocess
import tempfile
from pathlib import Path

from r0 import require, sha
from sources import PINS, ROOT, check

PAGE = 4096


def packed(pages=64):
    # Two nonzero edge pages, one explicitly zero page and a hole. No filesystem or user data.
    require(3 <= pages <= (1 << 28), 'seed geometry')
    return (struct.pack('<8sII6Q', b'DBRDISK1', 1, PAGE, pages*PAGE, 2, 0, 2*PAGE, (pages-1)*PAGE, PAGE) +
            b'\x35'*PAGE + bytes(PAGE) + b'\x6c'*PAGE)


def driver_tests(work):
    kit = check('RamBlock')
    boot = check('DarwinBoot')
    spec = importlib.util.spec_from_file_location('packed_ramdisk', boot / 'Test/packed_ramdisk.py')
    loader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loader)
    env = dict(os.environ, ASAN_OPTIONS='halt_on_error=1', UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1',
               TSAN_OPTIONS='halt_on_error=1', LC_ALL='C')
    tests = ['sparse', 'persist', 'direct', 'seeddisk', 'writeback', 'packed-hash', 'seed-identity', 'concurrent']
    require({p.stem for p in (kit/'Test').glob('*.cpp')} == set(tests), 'RamBlock test set')
    results = {}
    for name in [*tests, 'concurrent-tsan']:
        binary = work / name
        sanitizer = 'thread' if name.endswith('-tsan') else 'address,undefined'
        source = kit / 'Test' / (name.removesuffix('-tsan') + '.cpp')
        cmd = ['xcrun', '--sdk', 'macosx', 'clang++', '-std=c++17', '-O1', '-g', '-fno-omit-frame-pointer',
               '-pthread', '-UNDEBUG', '-fsanitize='+sanitizer, '-fno-sanitize-recover=all', source, '-o', binary]
        subprocess.run(cmd, check=True, env=env, cwd=work, timeout=120)
        params = []
        if name == 'sparse':
            # The old negative case is now a valid logical size. Prove the original failure first.
            def no_dump():
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

            original = subprocess.run([binary], check=False, env=env, cwd=work, capture_output=True, text=True,
                                      preexec_fn=no_dump, timeout=30)
            require(original.returncode == -signal.SIGABRT and 'file sparse.cpp, line 30' in original.stderr and
                    '!ramPackedLayout(bad.data(),bad.size(),&logical)' in original.stderr, 'sparse test baseline changed')
            print('expected: upstream sparse.cpp:30 still assumes the old 2 GiB limit')
            old = 'if(which==3)put64(bad,16,0x80001000);'
            new = ('if(which==3){put64(bad,16,0x80001000);assert(ramPackedLayout(bad.data(),bad.size(),&logical));'
                   'put64(bad,16,(1ULL<<40)+4096);}')
            require(source.read_text().count(old) == 1 and loader.MAX_LOGICAL == 1 << 40, 'packed seed bound')
            control = work / 'range.cpp'
            control.write_text(source.read_text().replace(old, new))
            cmd[cmd.index(source)] = control
            subprocess.run([*cmd, '-I', kit/'Test'], check=True, env=env, cwd=work, timeout=120)
            results['sparse-baseline'] = {'refusal': 'sparse.cpp:30 expects 2 GiB + 4096 to be invalid',
                                          'control_sha256': sha(control), 'control_limit': loader.MAX_LOGICAL}
        if name in ('packed-hash', 'seed-identity'):
            for pages in ([64] if name == 'packed-hash' else [64, 1 << 19, (1 << 19)+1, 1 << 28]):
                seed = work / f'seed-{pages}'
                seed.write_bytes(packed(pages))
                expected, first = loader.inspect(seed)
                require(expected['bytes'] == pages*PAGE and first == b'\x35'*PAGE, 'loader did not unpack first page')
                if pages == 64:
                    require(expected['sha256'] == hashlib.sha256(first+bytes(PAGE*62)+b'\x6c'*PAGE).hexdigest(),
                            'plain logical image digest')
                params.append(([seed], expected['sha256'] + (' 262144 8192' if name == 'packed-hash' else '')))
        logs = []
        for args, expected in params or [([], None)]:
            log = subprocess.check_output([binary, *args], cwd=work, env=env, text=True, timeout=150).strip()
            print(name, log, flush=True)
            if expected:
                require(log == expected, 'driver disagrees with DarwinBoot on packed seed identity')
            elif name.startswith('concurrent'):
                pattern = r'concurrent (write through|write back): 4 writers x 4000 rounds, 3 readers, ([0-9]+) crash snapshots: ok'
                rows = re.findall(pattern, log)
                require(len(rows) == 2 and {mode for mode, _ in rows} == {'write through', 'write back'} and
                        all(int(n) > 0 for _, n in rows), 'incomplete concurrency test')
                log = re.sub(r'\d+ crash snapshots', 'nonzero crash snapshots', log)
            else:
                require(log.startswith('PASS:'), f'{name} missing result')
            logs.append(log)
        results[name] = {'sanitizer': sanitizer, 'source_sha256': sha(source), 'outputs': logs}
    return {'scope': 'host-only memory stores and synthetic seeds, not a physical drive or mounted Data',
            'revisions': {name: PINS[name][1] for name in ('RamBlock', 'DarwinBoot')}, 'tests': results}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true')
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        summary = driver_tests(Path(temp).resolve())
    content = json.dumps(summary, indent=2, sort_keys=True)+'\n'
    path = ROOT / 'evidence/persist-host.json'
    if options.record:
        path.write_text(content)
    require(path.read_text() == content, 'RamBlock host evidence drift')
    print('PASS: RamBlock host checks, including separate TSan run')
