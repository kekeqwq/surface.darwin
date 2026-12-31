"""Run a diskless EL1 distributor ID control matrix. No USB or boot-service access."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_gic_id as survey
import denali_gic_survey_tcg as guest
import denali_timer_icc_tcg as trace
import efi
from r0 import require, sha
from sources import ROOT

FIXTURE = {'denali_gic_id_tcg.S': '7cfbda067b503183177a2e444dde355b3eb8a24b6f2be91e142df3464139b9d6',
           'gic_survey_tcg_entry.S': 'cc5de0643ad64df62f40a4f9c7f8e2e4ffa7ba93074098a38f08bd580857dc00'}
VALUES = {'virt': (0x3b, 0x50, 0x037a0008), 'two-state': (0x3b, 0x10, 0x037a0408)}
RAM = {'zero': (0, 0, 0), 'ones': (0xffffffff,)*3, 'mixed': (0xa501473e, 0x800000d0, 0x016b001f),
       'other-revision': (0x10320a4b, 0x735789a6, 0x9b873d42)}
FAULTS = {f'{kind}{n}': (n, color) for kind, color in (('data', survey.RED), ('undef', survey.MAGENTA))
          for n in range(3)}
FAULTS['after'] = (3, survey.MAGENTA)  # returned and fenced, third completion tile not written yet
FAULTS['after-tiles'] = (3, survey.MAGENTA)
CASES = (*VALUES, *RAM, *FAULTS, 'affinity')
QEMU = guest.QEMU_SHA
TRACE = trace.TRACE


def code_for(code, case):
    require(case in CASES and survey.digest(survey.marker.wrap(code)) == survey.VIRT, 'unknown case or non-guest code')
    if case in VALUES:
        return code
    if case in RAM:
        pc, word = 0x184, 0xd2a8801c  # mov x28, #0x44000000
    elif case == 'affinity':
        pc, word = 0x11c, 0xd280003c  # mov x28, #1 in place of guest MPIDR
    else:
        n, color = FAULTS[case]
        pc = survey.LOADS[n] if n < 3 else (0x2d0 if case == 'after' else 0x30c)
        # QEMU-only unaligned word load with alignment checks enabled, or undefined instruction.
        word = 0 if color == survey.MAGENTA else 0xb8401000 | ((27 if n == 0 else 28) << 5) | (6+n)
    return code[:pc]+word.to_bytes(4, 'little')+code[pc+4:]


def fixture(dest, virt, case):
    dest.mkdir()
    require(all(sha(survey.SOURCE/k) == pin for k, pin in FIXTURE.items()), 'changed entry fixture')
    code = code_for((virt/'marker.text').read_bytes(), case)
    (dest/'guest.text').write_bytes(code)
    flags = ['-DDENALI_ID_TWO_STATE=1'] if case == 'two-state' else []
    if case in RAM:
        flags = [f'-DDENALI_ID_WORD{i}={v:#x}' for i, v in enumerate(RAM[case])]

    def run(*args):
        subprocess.run(args, cwd=dest, check=True, timeout=25)

    run(efi.CLANG/'clang', '--target=aarch64-none-elf', '-c', *flags, survey.SOURCE/'denali_gic_id_tcg.S', '-o', 'entry.o')
    run(efi.LLVM/'llvm-objcopy', '--update-section=.text=guest.text', virt/'marker.o', 'control.o')
    run(efi.LLVM/'llvm-objcopy', '--rename-section=.text=.survey', '--redefine-sym=_start=survey_entry',
        'control.o', 'survey.o')
    run(efi.LLD/'ld.lld', '-m', 'aarch64elf', '-Ttext=0x40080000', '--section-start=.survey=0x40080200',
        '-e', '_start', 'entry.o', 'survey.o', '-o', 'survey.elf')
    require((dest/'survey.elf').read_bytes().count(code) == 1, 'wrong linked test code')


def check(dest, virt, case):
    code = code_for((virt/'marker.text').read_bytes(), case)
    require((dest/'guest.text').read_bytes() == code and (dest/'survey.elf').read_bytes().count(code) == 1,
            'unexpected test variant')
    log = (dest/'qemu.log').read_bytes()
    raw = (dest/'frame.raw').read_bytes()
    words = VALUES.get(case, RAM.get(case, VALUES['virt']))
    count, error = FAULTS.get(case, (0, 'affinity') if case == 'affinity' else (3, None))
    reads = 0 if case in RAM else count
    require(log == b''.join(trace.dist(off, word) for off, word in
                            zip(survey.OFFSETS[:reads], words[:reads], strict=True)), 'unexpected I/O: '+case)
    tiles = 2 if case == 'after' else count
    require(raw == survey.expected(words, fault=error, completed=tiles), 'bad terminal or stray pixels: '+case)
    decoded = survey.read_frame(raw) if error is None else None
    if decoded:
        require(decoded['words'] == [f'{v:08x}' for v in words], 'traced and displayed data differ')
    return {'sha256': {name: sha(dest/name) for name in ('guest.text', 'survey.elf', 'frame.raw', 'qemu.log')},
            'reads': [hex(off) for off in survey.OFFSETS[:reads]], 'green_tiles': tiles,
            'dist_writes': 0, 'ram_control': case in RAM,
            'terminal': {None: 'complete', survey.RED: 'data abort', survey.MAGENTA: 'other exception',
                         'affinity': 'checkerboard only'}[error], 'observation': decoded}


def run_one(qemu, dest, virt, case):
    fixture(dest, virt, case)
    # Test the last painted pixel. In the affinity control the checkerboard is the only visible output.
    def terminal(raw):
        x, y = (63, 63) if case == 'affinity' else (151, 59)
        off = survey.STRIDE*y+4*x
        return raw[off:off+4] != bytes(4)

    guest.capture_frame(qemu, dest, terminal, cpu='cortex-a710,cntfrq=19200000', smp='1',
                        trace=TRACE, two_state=case == 'two-state')
    item = check(dest, virt, case)
    print(dest.name, item['terminal'], len(item['reads']), flush=True)
    return item


def review(work):
    require(work.parent == ROOT/'build' and work.name.startswith('gic-id-tcg-') and
            work.resolve() == work and work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700 and
            all(sha(survey.SOURCE/k) == v for k, v in (survey.PINS | FIXTURE).items()), 'unexpected capture')
    pairs = []
    for ix in (0, 1):
        field, virt = (work/f'{name}-{ix}' for name in ('field', 'virt'))
        for path, pin in ((field, survey.FIELD), (virt, survey.VIRT)):
            require(sha(path/'marker.macho') == pin and
                    survey.marker.wrap((path/'marker.text').read_bytes()) == (path/'marker.macho').read_bytes(),
                    'variant changed')
            survey.inspect_asm((path/'disasm').read_text())
        delta = survey.compare((field/'marker.macho').read_bytes(), (virt/'marker.macho').read_bytes())
        cases = {case: check(work/f'case-{case}-{ix}', virt, case) for case in CASES}
        pairs.append({'variant_delta': delta, 'cases': cases})
    require(pairs[0] == pairs[1], 'repeated guest runs differ')
    return {'qemu': QEMU, 'images': {'field': survey.FIELD, 'virt': survey.VIRT}, 'source': survey.PINS | FIXTURE,
            'tools': {k: sha(ROOT/'tools'/k) for k in ('denali_gic_id.py', 'denali_gic_id_tcg.py',
                      'denali_gic_survey_tcg.py', 'denali_timer_icc_tcg.py', 'denali_handoff_marker.py')},
            'trace': list(TRACE), 'guest_runs': 2*len(CASES), 'bytes_checked_per_guest': 64*survey.STRIDE,
            'full_frame_twice': True, 'field_executed': False, **pairs[0]}


def main():
    qemu, _ = guest.firmware()
    require(os.geteuid() and sha(qemu) == QEMU and len(sys.argv) == 1, 'non-root, local pinned QEMU only')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='gic-id-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    for ix in (0, 1):
        field, virt = (work/f'{name}-{ix}' for name in ('field', 'virt'))
        survey.compare(survey.assemble(field, tcg=False), survey.assemble(virt, tcg=True))
        for case in CASES:
            run_one(qemu, work/f'case-{case}-{ix}', virt, case)
    data = review(work)
    path = work/'verified.json'
    with path.open('x') as f:
        json.dump(data, f, indent=2)
        f.write('\n')
    require(json.loads(path.read_bytes()) == review(work), 'replay changed')
    print('verified', data['guest_runs'], sha(path))


if __name__ == '__main__':
    main()
