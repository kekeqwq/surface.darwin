"""Host controls for the pinned framebuffer's outdated fence test double."""
import ast
import re
import subprocess
import sys
from pathlib import Path

from r0 import SP, require, sha
from sources import ROOT


def between(text, start, stop):
    require(text.count(start) == 1, 'ambiguous GOP fixture: '+start)
    at = text.index(start)
    return text[at:text.index(stop, at+len(start))]


def fence(source, temp, env, flags):
    failure = subprocess.run([sys.executable, '-B', source], cwd=temp, env=env, timeout=90,
                             capture_output=True, text=True, check=False)
    diagnostics = ["unknown type name 'DirectSlot'", "unknown type name 'E1Snapshot'",
                   "use of undeclared identifier 'pendingE1'", "use of undeclared identifier 'disarmFenceWatch'"]
    require(failure.returncode and all('error: '+msg in failure.stderr for msg in diagnostics),
            'expected pinned GOP host failure: '+failure.stderr[-800:])
    print(source.name, 'original: compile failed (outdated mock)')
    driver = source.parents[1]/'NativeLegacyDisplay.cpp'
    text = driver.read_text()
    test = ROOT/'tests/gop_fence.cpp'
    board = (SP/'scripts/build-sp11-gui-hid.py').read_text()
    hooks = re.findall(r'^__attribute__\(\(weak\)\) bool native_adreno_fences(?:_detail)?\(.*$', board, re.MULTILINE)
    require(len(hooks) == 2, 'SP11 fence fallbacks')
    # Same extraction boundaries and override removal as the pinned test; no method-body edits.
    gpu = between(text, '    bool gpuWrote(', '    static void fenceFired(')
    cancel = between(text, '    bool cancelSwapsAfterTimeout()', '\n    }\n#endif')+'\n    }'
    require(cancel.count(' override') == 1, 'cancellation override')
    methods = gpu+'\n'+cancel.replace(' override', '')
    types = (between(text, 'struct NativeAdrenoSurfaceFenceInfo {', 'extern "C" bool native_adreno_fences(') +
             between(text, 'static uint64_t native_legacy_phase1_obs[', 'static void obsSet('))
    fields = (between(text, '    struct DirectSlot {', '    static constexpr unsigned kDirectSlots=') +
              between(text, '    int shownSlot=-1,', '    uint64_t takeSeq=') +
              between(text, '    struct E1Snapshot {', '    IOTimerEventSource *fenceTimer=') +
              between(text, '    static uint64_t nowUs() {', '\n'))
    harness, = [ast.literal_eval(node.value) for node in ast.parse(source.read_text()).body
                if isinstance(node, ast.Assign) and node.targets[0].id == 'harness']
    mocks = harness[:harness.index('struct Display {')]
    display = between(harness, '    Timer timer;', '#include "methods.inc"')
    cases = harness[harness.index('static void query('):]
    require(cases.count('assert(') == harness.count('assert(') > 20 and cases.count('std::puts(') == 1,
            'original GOP assertions')
    pieces = {'methods': methods, 'driver-fields': fields, 'driver-types': types, 'board-hooks': '\n'.join(hooks),
              'upstream-mocks': mocks, 'upstream-display': display,
              'upstream-cases': cases.replace('std::puts(', 'exercise();\n    std::puts(')}
    for stem, value in pieces.items():
        (Path(temp)/(stem+'.inc')).write_text(value+'\n')
    reports = []
    for mode in (0, 1):
        binary = Path(temp)/f'fence-{mode}'
        subprocess.run(['xcrun', 'clang++', '-std=c++17', *flags, f'-DNATIVE_LEGACY_MACOS={mode}',
                        '-I', temp, '-I', driver.parent, test, '-o', binary], cwd=temp, env=env, check=True, timeout=90)
        log = subprocess.check_output([binary], cwd=temp, env=env, text=True, timeout=60).strip()
        require(log.startswith('PASS'), 'fence control: '+log)
        reports.append(log)
    return {'source': sha(source), 'original_compile_errors': diagnostics, 'adapter': sha(test),
            'driver': sha(driver), 'methods': sha(Path(temp)/'methods.inc'), 'upstream_assertions': cases.count('assert('),
            'control': reports, 'board_unknown_fence_deferred': True, 'no_provider_cpu_path': True}
