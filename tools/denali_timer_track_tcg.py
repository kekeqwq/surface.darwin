"""TRACK: 1.65 s of live UEFI timer observations, then the unchanged PAIR gate."""
from collections import Counter
import json
import os
from pathlib import Path
import tempfile

import denali_timer_cadence_tcg as cadence
import denali_timer_pair_tcg as pair
from marker_live import CADENCE_HEADER_SHA, PAIR_GATE_SHA, PAIR_HEADER_SHA, TRACK_HEADER_SHA
from r0 import require, sha
from sources import ROOT

TICKS, LIMIT, POLLS = 31_680_000, 38_400_000, 0x4000000
LABELS = ('TRACK T DT GAP SKIP DAIF N', 'TRACK D', 'TRACK H')
HEADERS = {'denali_timer_track.h': TRACK_HEADER_SHA, 'denali_timer_cadence.h': CADENCE_HEADER_SHA,
           'denali_timer_pair.h': PAIR_HEADER_SHA, 'denali_marker_gate.c': PAIR_GATE_SHA}


def parse_lines(lines):
    """No assumed period. A complete histogram is a multiset, not a write trace."""
    t, d, h = cadence.parse_words(lines, LABELS, (5, 7, 7))
    require((sum(t+d+h) & pair.MAX32) == 0, 'TRACK transcription checksum')
    dt, gap, skip, masks, n = t
    total, low, high, equal, at_max = d[:5]
    leads = [v - (1 << 32) if v >> 31 else v for v in d[5:]]
    require(TICKS <= dt <= LIMIT and dt-TICKS < gap <= dt and masks & ~0x3c0 == 0 and
            n <= dt and skip + max(2, n+1) <= POLLS and at_max <= gap and
            -(1 << 31) not in leads and total == dt + leads[1] - leads[0], 'inconsistent TRACK window')
    bins = []
    for i in range(0, 6, 2):
        value, count = h[i:i+2]
        if not value and not count:
            continue
        require(len(bins)*2 == i and count and low <= value <= high and value and
                all(value != b[0] for b in bins), 'invalid TRACK histogram')
        bins.append([value, count])
    other = n - sum(c for _, c in bins)
    rest = total - sum(v*c for v, c in bins)
    require(other >= 0 and (not other or len(bins) == 3) and low*other <= rest <= high*other,
            'inconsistent TRACK totals')
    if n:
        values = {v for v, _ in bins}
        require(bins and 0 <= equal <= n-len(bins)-bool(other) and
                all(equal >= 2*c-n-1 for _, c in bins), 'inconsistent TRACK repeats')
        if not other:
            require(values >= {low, high}, 'missing TRACK extrema')
            if len(bins) == 2:
                # The first distinct step starts the first run.
                runs = n - equal
                require(bins[0][1] >= (runs+1)//2 and bins[1][1] >= runs//2, 'wrong TRACK run order')
        else:
            # The unreported steps are distinct from all reported values. Each
            # unreported extremum must occur at least once in that remainder.
            missing = {low, high} - values
            count, ticks = other-len(missing), rest-sum(missing)
            lo, hi = low, high
            while lo in values:
                lo += 1
            while hi in values:
                hi -= 1
            require(count >= 0 and lo <= hi and count*lo <= ticks <= count*hi and
                    (count != 1 or ticks not in values), 'impossible TRACK remainder')
    else:
        require(not any(d[:5]), 'nonzero TRACK summary without a change')
    return {'ticks': dt, 'largest_coherent_gap': gap, 'skipped': skip, 'initial_daif': masks,
            'changes': n, 'compare_sum': total, 'step_min': low, 'step_max': high,
            'equal_neighbors': equal, 'gap_at_first_max': at_max, 'leads': leads,
            'bins': bins, 'other_changes': other, 'other_ticks': rest,
            'strictly_alternating_two': not other and len(bins) == 2 and equal == 0}


def compare_exit(obs, rows):
    if not obs['changes']:
        return None
    envelope = cadence.step_envelope(obs['step_min'], obs['step_max'], rows)
    if envelope is None:
        return None
    # When readers miss changes, a multiple does not necessarily represent a
    # different base period. Only test divisibility with a complete histogram.
    steps = [v for v, _ in obs['bins']]
    minimum = {'compare_steps': steps, 'multiples_of_min': not obs['other_changes'] and
               all(v % obs['step_min'] == 0 for v in steps)}
    return {'range': envelope, 'minimum_stride': cadence.compare_exit(minimum, rows)}


def inspect(run, name):
    record = pair.inspect(run, name, track=True)
    lines = cadence.console_lines(run, name, b'TRACK ')
    if lines is None:
        return record
    obs = parse_lines(lines)
    rows = pair.check_exit((run/'pair.bin').read_bytes(), name)
    # Expected only on this QEMU/EDK2 fixture. No such condition in the EFI observer.
    require(obs['step_min'] == 192000 and not obs['other_changes'] and
            all(v % 192000 == 0 for v, _ in obs['bins']), 'unexpected TRACK fixture grid')
    return {**record, 'observation': obs, 'comparison': compare_exit(obs, rows)}


def scripted(steps):
    origin = 1 << 36
    v = origin + 100
    result = [cadence.sample(origin, v)]
    for i, step in enumerate(steps, 1):
        v += step
        t = origin + i*TICKS//len(steps)
        result.append(cadence.sample(t, v, 1 if t < v else 5))
    return result


def control_vectors():
    start = 1 << 36
    fixed = scripted([192000]*165)
    alt = [192023, 192022]*82 + [192023]
    yield 'fixed', fixed, 0, 0, 0
    yield 'alternating', scripted(alt), 0, 0, 0
    yield 'broken', scripted([*alt[:81], 192023, *alt[82:]]), 0, 0, 0
    yield 'multiple', scripted([384045, *alt[2:]]), 0, 0, 0
    yield 'irregular', scripted([174000, 190000, 180000, 170000, 190000, 195000, 174000]), 0, 0, 0
    yield 'unchanged', scripted([0]*4), 0, 0, 0
    prefix = [cadence.sample(start+11, start+100), (1, start+100, start+12, start+100, 5),
              (1, start+100, start+13, start+200, 1)]
    yield 'torn', [fixed[0], *prefix, *fixed[1:]], 0, 0, 0
    yield 'initial-torn', [(1, start, start-1, start+100, 1), *fixed], 0, 0, 0
    yield 'limit', [fixed[0], cadence.sample(start+LIMIT, start+LIMIT+1)], 0, 0, 0
    yield 'context', fixed, 1, 0, 1
    yield 'changed-context', fixed, 2, 0, 1
    yield 'disabled', [cadence.sample(0, 100, 0)], 0, 0, 2
    yield 'masked', [*fixed[:80], cadence.sample(start+TICKS, start+TICKS+1, 3)], 0, 0, 2
    yield 'control-flip', [(1, 1, 0, 1, 3)], 0, 0, 2
    yield 'backward', [fixed[0], cadence.sample(start-1, start+100)], 0, 0, 3
    yield 'timeout', [fixed[0], cadence.sample(start+LIMIT+1, start+LIMIT+2)], 0, 0, 4
    yield 'stalled', fixed[:1], 0, 0, 5
    yield 'decreasing', [fixed[0], cadence.sample(start+1, start+99)], 0, 0, 6
    yield 'no-time', [fixed[0], cadence.sample(start, start+101)], 0, 0, 6
    yield 'overflow', [cadence.sample(start, start-0x7fffffff), cadence.sample(start+1, start),
                       cadence.sample(start+2, start+0x80000001)], 0, 0, 6
    yield 'range', [cadence.sample(start, start+(1 << 31))], 0, 0, 7
    yield 'sentinel', [cadence.sample(1, 0)], 0, 0, 7
    for i in (1, 2, 3):
        yield 'output-'+str(i), fixed, 0, i, 0


def expected_lines(samples):
    # Batch reduction independent of the streaming implementation in the driver.
    coherent = [(s[2], s[1]) for s in samples if s[1] == s[3] and s[0] == s[4]]
    gaps = [b[0]-a[0] for a, b in zip(coherent, coherent[1:])]
    changes = [(b[1]-a[1], gap) for a, b, gap in zip(coherent, coherent[1:], gaps) if b[1] != a[1]]
    steps = [v for v, _ in changes]
    t = [coherent[-1][0]-coherent[0][0], max(gaps), len(samples)-len(coherent), 0x280, len(steps)]
    d = [sum(steps), min(steps, default=0), max(steps, default=0), sum(x == y for x, y in zip(steps, steps[1:])),
         max(changes, key=lambda item: item[0], default=(0, 0))[1], *(v-c for c, v in (coherent[0], coherent[-1]))]
    h = [x for b in Counter(steps).items() for x in b][:6]
    h += [0]*(6-len(h)) + [-sum(t+d+h)]
    return [label + ''.join(f' {v & pair.MAX32:08X}' for v in row) for label, row in zip(LABELS, (t, d, h))]


def verify_controls(work):
    results = {}
    for name, samples, context, fail, error in control_vectors():
        if error:
            lines = [f'TRACK STOP {error:08X}']
        else:
            lines = expected_lines(samples)
            parse_lines(lines)
            if fail:
                lines = lines[:fail-1]
        reads = 0 if context == 1 else POLLS if name == 'stalled' else len(samples)
        checks = 1 if error and context != 2 else 2
        status = f'RESULT {int(not (error or fail))} {reads} {checks} {fail or len(lines)}\n'
        path = work/(name+'.txt')
        require(path.read_bytes() == (''.join(s+'\r\n' for s in lines)+status).encode(), 'TRACK host mismatch: '+name)
        results[name] = sha(path)
    return results


def verify_capture(work):
    require(work.parent == ROOT/'build' and work.name.startswith('timer-track-tcg-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700,
            'expected private TRACK capture')
    report = json.loads((work/'verified.json').read_text())
    require(report['qemu_sha256'] == pair.QEMU_SHA and report['marker_sha256'] == pair.PAIR_MARKER_SHA and
            report['headers'] == HEADERS == {p: sha(ROOT/'probe'/p) for p in HEADERS} and
            report['host'] == verify_controls(work) and set(report['efi']) == set(cadence.RUNS), 'wrong TRACK inputs')
    for name in cadence.RUNS:
        require(inspect(work/name, name) == report['efi'][name], 'TRACK run drift: '+name)


def main():
    qemu, _ = pair.firmware()
    require(os.geteuid() != 0 and sha(qemu) == pair.QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-track-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    cadence.run_host(work, control_vectors(), track=True)
    report = {'qemu_sha256': sha(qemu), 'marker_sha256': pair.PAIR_MARKER_SHA, 'headers': HEADERS,
              'host': verify_controls(work), 'efi': {}}
    for name in cadence.RUNS:
        pair.efi_exit(qemu, work/name, name, track=True)
        result = inspect(work/name, name)
        print(name, result.get('observation', result.get('result')), flush=True)
        report['efi'][name] = result
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    verify_capture(work)
    print('Verified', len(report['host']), 'host controls and', len(report['efi']), 'EFI boots')


if __name__ == '__main__':
    main()
