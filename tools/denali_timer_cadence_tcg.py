"""Denali CADENCE: bounded pre-map observer, then the unchanged PAIR exit and renderer."""
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import denali_timer_pair_tcg as pair
from marker_live import CADENCE_HEADER_SHA, PAIR_GATE_SHA, PAIR_HEADER_SHA
from r0 import require, sha
from sources import ROOT, check

TICKS = 2_304_000
POLLS = 0x400000
RUNS = (*pair.EFI_RUNS, pair.EFI_REFUSE)
LABELS = ('CADENCE HEX DT GAP SKIP DAIF S', 'CADENCE D', 'CADENCE L')


def parse_words(lines, labels, widths):
    require(len(lines) == len(labels) == len(widths), 'missing observer lines')
    fields = []
    for line, label, width in zip(lines, labels, widths):
        require(re.fullmatch(re.escape(label) + rf'(?: [0-9A-F]{{8}}){{{width}}}', line), 'invalid '+label+' line')
        fields.append([int(v, 16) for v in line[len(label):].split()])
    return fields


def parse_lines(lines):
    """Input: three ASCII lines, not the later PAIR pixels. Leads are signed."""
    (dt, gap, skip, masks, status), steps, raw = parse_words(lines, LABELS, (5, 6, 7))
    leads = [n - (1 << 32) if n >> 31 else n for n in raw]
    counts = [d + old - new for d, old, new in zip(steps, leads, leads[1:])]
    require(0 < dt <= TICKS and 0 < gap <= max(counts) and skip <= POLLS-7 and
            masks & ~0x3c0 == 0 and status < 128 and all(steps) and -(1 << 31) not in leads and
            min(counts) > 0 and sum(counts) == dt, 'inconsistent CADENCE ticks or flags')
    return {'ticks': dt, 'largest_coherent_gap': gap, 'skipped': skip, 'initial_daif': masks,
            'istatus_bits': status, 'compare_steps': steps, 'leads': leads, 'count_intervals': counts,
            'all_steps_equal': min(steps) == max(steps), 'multiples_of_min': all(d % min(steps) == 0 for d in steps)}


def compare_exit(observation, rows):
    """Only test the observed minimum as a candidate stride, not a measured period."""
    if not observation['multiples_of_min'] or rows[2] & 3 != 1 or (rows[0] | rows[1] | rows[2]) & 128:
        return None
    v = pair.screen_deltas([('G' if i == 0 else '') + f'{w:040b}'[::-1] for i, w in enumerate(rows)])
    step = min(observation['compare_steps'])
    delta = v['compare_delta_ticks']
    return {'candidate_ticks': step, 'exit_compare_change': delta,
            'compatible_with_forward_multiples': delta >= 0 and delta % step == 0}


def step_envelope(low, high, rows):
    """Could the exit change be a sum of nonnegative-count steps in [low, high]?

    The inclusive interval permits *all* orderings and intermediate sizes.
    Agreement is only a necessary condition for a specific repeating pattern.
    """
    require(0 < low <= high <= pair.MAX32, 'invalid step interval')
    a, b, span = pair.check_rows(rows)
    if span & 3 != 1 or span & 0x64 != 0x64 or (a | b | span) & 128:
        return None
    delta = (span >> 8) + pair.count_minus_compare(a) - pair.count_minus_compare(b)
    least = max(0, (delta + high - 1) // high)
    most = delta // low
    return {'low_ticks': low, 'high_ticks': high, 'exit_compare_change': delta,
            'minimum_steps_required': least, 'maximum_steps_possible': most,
            'fits_interval': least <= most}


def console_lines(run, name, prefix):
    serial = (run/'serial.log').read_bytes()
    start = serial.find(b'BdsDxe: starting Boot0001')
    index = serial.find(prefix)
    require(0 <= start < index, 'missing observer boot witness')
    if name == pair.EFI_REFUSE:
        require(serial.count(prefix) == 1 and serial[index:].startswith(prefix + b'STOP 00000001\r\n')
                and index < serial.find(b'BdsDxe: failed to start Boot0001'), 'wrong context refusal')
        return None
    require(serial.count(prefix) == 3 and index < serial.find(b'EFI PAIR:') and
            serial[:serial.index(b'EFI PAIR:')].endswith(b'\r\n'), 'unexpected observer output or order')
    return serial[index:serial.index(b'EFI PAIR:')].decode('ascii').splitlines()


def inspect(run, name):
    record = pair.inspect(run, name, cadence=True)
    lines = console_lines(run, name, b'CADENCE ')
    if lines is None:
        return record
    obs = parse_lines(lines)
    # Only this QEMU configuration has a known period; never apply this to a Surface photo.
    require(min(obs['compare_steps']) == 192000 and obs['multiples_of_min'], 'unexpected EDK2 fixture steps')
    rows = pair.check_exit((run/'pair.bin').read_bytes(), name)
    return {**record, 'observation': obs, 'comparison': compare_exit(obs, rows)}


def sample(count, compare, ctl=1):
    return ctl, compare, count, compare, ctl


def control_vectors():
    """Scripted host inputs with independently specified output, including console errors."""
    epoch = 1 << 36
    fixed = [sample(epoch + i*96000, epoch + i*96000+200) for i in range(7)]
    irregular = [sample(epoch + i*96000, epoch + i*96000+l, 5 if i == 3 else 1)
                 for i, l in enumerate((200, 305, 404, -21, 133, 504, 447))]
    jump = [fixed[0], *[sample(epoch + i*96000, epoch + i*96000+200) for i in range(2, 8)]]
    flip = [(1, epoch+200, epoch+150, epoch+96200, 1), (1, epoch+96200, epoch+250, epoch+96200, 5)]
    steady = [sample(epoch+100, epoch+200)]
    limit = [sample(epoch+i*384000, epoch+i*384000+1) for i in range(7)]
    # steps, leads, elapsed, maximum gap, skipped, status
    good = ([96000]*6, [200]*7, 576000, 96000, 0, 0)
    yield 'fixed', fixed, 0, 0, good
    yield 'variable', irregular, 0, 0, ([96105, 96099, 95575, 96154, 96371, 95943],
                                      [200, 305, 404, -21, 133, 504, 447], 576000, 96000, 0, 8)
    yield 'multiple', jump, 0, 0, ([192000]+[96000]*5, [200]*7, 672000, 192000, 0, 0)
    yield 'torn', fixed[:1]+steady+flip+fixed[1:], 0, 0, (*good[:4], 2, 0)
    yield 'limit', limit, 0, 0, ([384000]*6, [1]*7, TICKS, 384000, 0, 0)
    yield 'context', fixed, 1, 0, 1
    yield 'changed-context', fixed, 2, 0, 1
    yield 'disabled', [sample(epoch, epoch+1, 0)], 0, 0, 2
    yield 'masked', [*fixed[:3], sample(epoch+289000, epoch+290000, 3)], 0, 0, 2
    yield 'control-flip', [(1, epoch, epoch, epoch, 3)], 0, 0, 2
    yield 'backward', [fixed[0], *steady, sample(epoch+99, epoch+1000)], 0, 0, 3
    yield 'timeout', [*limit[:6], sample(epoch+TICKS+1, epoch+TICKS+2)], 0, 0, 4
    yield 'stalled', fixed[:1], 0, 0, 5
    yield 'decreasing', [fixed[0], sample(epoch+1, epoch+199)], 0, 0, 6
    yield 'wide', [fixed[0], sample(epoch+1, epoch+200+(1 << 32))], 0, 0, 6
    yield 'no-time', [fixed[0], sample(epoch, epoch+201)], 0, 0, 6
    yield 'range', [sample(epoch, epoch+(1 << 31))], 0, 0, 7
    yield 'sentinel', [sample(1, 0)], 0, 0, 7
    for i in (1, 2, 3):
        yield 'output-'+str(i), fixed, 0, i, good


def run_host(work, vectors, *, track=False, period=False, source=False):
    require(sum((track, period, source)) <= 1, 'conflicting host observers')
    hdr = check('edk2')/'MdePkg/Include'
    exe = 'source' if source else 'period' if period else 'track' if track else 'cadence'
    flags = ['-D'+exe.upper()+'_TEST=1'] if track or period or source else []
    if source:
        flags += ['-isystem', check('edk2')/'EmbeddedPkg/Include']
    subprocess.run([pair.probe.CC, *pair.CFLAGS, *flags, '-fshort-wchar', '-isystem', hdr, '-isystem', hdr/'AArch64',
                    ROOT/'probe/test_timer_cadence.c', '-o', exe], cwd=work, check=True, timeout=25)
    for name, samples, context, fail, _, *scenario in vectors:
        require(len(scenario) == int(period or source), 'unexpected host scenario')
        header = struct.pack('<4I' if scenario else '<3I', len(samples), context, fail, *scenario)
        data = header + b''.join(struct.pack('<5Q', *s) for s in samples)
        out = subprocess.check_output([work/exe], input=data, timeout=10)
        (work/(name+'.txt')).write_bytes(out)


def host_controls(work):
    run_host(work, control_vectors())
    return verify_controls(work)


def verify_controls(work):
    results = {}
    for name, samples, context, fail, witness in control_vectors():
        path = work/(name+'.txt')
        if isinstance(witness, int):
            lines = [f'CADENCE STOP {witness:08X}']
            reads = 0 if context == 1 else POLLS if name == 'stalled' else len(samples)
            checks = 2 if context == 2 else 1
            ok = 0
        else:
            steps, leads, dt, gap, skips, status = witness
            values = ([dt, gap, skips, 0x280, status], steps, leads)
            lines = [label + ''.join(f' {v & 0xffffffff:08X}' for v in seq) for label, seq in zip(LABELS, values)]
            parse_lines(lines)
            if fail:
                lines = lines[:fail-1]
            reads, checks, ok = len(samples), 2, int(not fail)
        expected = ''.join(s+'\r\n' for s in lines) + f'RESULT {ok} {reads} {checks} {fail or len(lines)}\n'
        require(path.read_bytes() == expected.encode(), 'CADENCE host mismatch: '+name)
        results[name] = sha(path)
    return results


def verify_capture(work):
    require(work.parent == ROOT/'build' and work.name.startswith('timer-cadence-tcg-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700,
            'expected private CADENCE capture')
    report = json.loads((work/'verified.json').read_text())
    require(report['qemu_sha256'] == pair.QEMU_SHA and report['marker_sha256'] == pair.PAIR_MARKER_SHA and
            sha(ROOT/'probe/denali_timer_cadence.h') == report['cadence_sha256'] == CADENCE_HEADER_SHA and
            sha(ROOT/'probe/denali_timer_pair.h') == PAIR_HEADER_SHA and
            sha(ROOT/'probe/denali_marker_gate.c') == PAIR_GATE_SHA and
            report['host'] == verify_controls(work) and set(report['efi']) == set(RUNS), 'wrong CADENCE inputs')
    for name in RUNS:
        require(inspect(work/name, name) == report['efi'][name], 'CADENCE run drift: '+name)


def main():
    qemu, _ = pair.firmware()
    require(os.geteuid() != 0 and sha(qemu) == pair.QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-cadence-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    report = {'qemu_sha256': sha(qemu), 'marker_sha256': pair.PAIR_MARKER_SHA,
              'cadence_sha256': CADENCE_HEADER_SHA, 'host': host_controls(work), 'efi': {}}
    for name in RUNS:
        pair.efi_exit(qemu, work/name, name, cadence=True)
        result = inspect(work/name, name)
        print(name, result.get('observation', result.get('result')), flush=True)
        report['efi'][name] = result
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    verify_capture(work)
    print('Verified', len(report['host']), 'host controls and', len(report['efi']), 'EFI boots')


if __name__ == '__main__':
    main()
