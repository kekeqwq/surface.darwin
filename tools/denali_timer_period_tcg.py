"""PERIOD: read the DXE timer period around a bounded CNTV reference window, then PAIR."""
import json
import os
from pathlib import Path
import tempfile

import denali_timer_cadence_tcg as cadence
import denali_timer_pair_tcg as pair
import denali_timer_track_tcg as track
from marker_live import PERIOD_HEADER_SHA, TIMER_PROTOCOL_SHA
from r0 import require, sha
from sources import ROOT, check

LABELS = ('PERIOD T DT GAP SKIP DAIF N', 'PERIOD D', 'PERIOD P')
HEADERS = {**track.HEADERS, 'denali_timer_period.h': PERIOD_HEADER_SHA}


def parse_lines(lines):
    return parse_fields(*cadence.parse_words(lines, LABELS, (5, 7, 7)))


def parse_fields(t, d, p):
    require(not (sum(t+d+p) & pair.MAX32), 'PERIOD transcription checksum')
    dt, gap, skip, masks, n = t
    total, low, high = d[:3]
    first, last, lower, upper = [v-(1 << 32) if v >> 31 else v for v in d[3:]]
    require(track.TICKS <= dt <= track.LIMIT and dt-track.TICKS < gap <= dt and masks & ~0x3c0 == 0 and
            n <= dt and skip + max(2, n+1) <= track.POLLS and (1 << 31) not in d[3:] and
            total == dt + last - first, 'inconsistent PERIOD window')
    if n:
        # Every reported extremum must occur. Empty intersections are meaningful.
        require(0 < low <= high and (n-1)*low + high <= total <= (n-1)*high + low and
                upper-lower <= gap and lower >= last and upper <= first+high and
                (n != 1 or lower <= upper), 'impossible PERIOD steps or bounds')
    else:
        require(not any((total, low, high, lower, upper)), 'PERIOD summary without changes')
    periods = []
    for i in (0, 3):
        status, lo, hi = p[i:i+3]
        value = lo | hi << 32
        require(status <= 6 and (not status or value == 0) and value != pair.MAX64, 'invalid getter result')
        periods.append(None if status else value)
    return {'ticks': dt, 'largest_coherent_gap': gap, 'skipped': skip, 'initial_daif': masks,
            'changes': n, 'compare_sum': total, 'step_min': low, 'step_max': high, 'leads': [first, last],
            'offset_bounds': [lower, upper] if n else None, 'getter_status': [p[0], p[3]], 'period_100ns': periods}


def offset_test(obs):
    """Conditional test only: one positive integer offset applied to a count in each bracket."""
    if not obs['changes']:
        return None
    lo, hi = obs['offset_bounds']
    a, b = obs['period_100ns']
    # At 19.2 MHz a 100 ns unit is exactly 48/25 ticks. Do not assume rounding.
    candidates = []
    if a and a == b:
        candidates = sorted({48*a//25, (48*a+24)//25})
    return {'positive_integer_possible': max(1, lo) <= hi, 'nominal_floor_ceil_ticks': candidates,
            'nominal_fits': any(lo <= k <= hi for k in candidates) if candidates else None}


def inspect(run, name):
    record = pair.inspect(run, name, period=True)
    lines = cadence.console_lines(run, name, b'PERIOD ')
    if lines is None:
        return record
    obs = parse_lines(lines)
    rows = pair.check_exit((run/'pair.bin').read_bytes(), name)
    # Fixture only. Firmware on the board might not expose the protocol at all.
    require(obs['period_100ns'] == [100000, 100000] and obs['step_min'] == 192000 and
            obs['step_max'] % 192000 == obs['compare_sum'] % 192000 == 0, 'unexpected DXE timer fixture')
    return {**record, 'observation': obs, 'offset_test': offset_test(obs),
            'exit_range': cadence.step_envelope(obs['step_min'], obs['step_max'], rows)}


def brackets(displaced=False):
    # Only the two narrow transitions constrain the intersection. An earlier
    # unchanged read and a torn one are not valid substitutes for the last old read.
    t = 1 << 36
    s = cadence.sample
    v = t+192000
    w = v+192022
    k = w+192023+(100 if displaced else 0)
    return [s(t, v), s(v+20, v, 5), (5, v, v+21, w, 1), s(v+24, w),
            s(w+22, w, 5), s(w+25, k), s(t+track.TICKS, k, 5)]


def control_vectors():
    for case in track.control_vectors():
        yield (*case, 0)
    yield 'bracket', brackets(), 0, 0, 0, 0
    yield 'empty', brackets(True), 0, 0, 0, 0
    yield 'upper-overflow', [cadence.sample(1, 2), cadence.sample(4, 4+0x7fffffff)], 0, 0, 7, 0
    for scenario, name in enumerate(('no-locate', 'not-found', 'null', 'no-get', 'get-error', 'untouched',
                                     'zero', 'changed', 'high-word', 'lost', 'misaligned'), 1):
        yield name, brackets(), 0, 0, 0, scenario


def expected_lines(samples, scenario):
    coherent = [(s[2], s[1]) for s in samples if s[0] == s[4] and s[1] == s[3]]
    changes = [(b[1]-a[1], b[1]-b[0], b[1]-a[0]) for a, b in zip(coherent, coherent[1:]) if b[1] != a[1]]
    t, data, _ = cadence.parse_words(track.expected_lines(samples), track.LABELS, (5, 7, 7))
    d = data[:3] + data[5:] + [max((v[1] for v in changes), default=0), min((v[2] for v in changes), default=0)]
    ok = [0, 100000, 0]
    if 1 <= scenario <= 6 or scenario == 11:
        p = [3 if scenario == 11 else scenario, 0, 0]*2
    else:
        p = {0: ok*2, 7: [0]*6, 8: ok+[0, 50000, 0], 9: [0, 1, 1]*2, 10: ok+[2, 0, 0]}[scenario]
    p.append(-sum(t+d+p))
    return [label + ''.join(f' {v & pair.MAX32:08X}' for v in row) for label, row in zip(LABELS, (t, d, p))]


def verify_controls(work):
    results = {}
    for name, samples, context, fail, error, scenario in control_vectors():
        if error:
            lines = [f'PERIOD STOP {error:08X}']
        else:
            lines = expected_lines(samples, scenario)
            parse_lines(lines)
            if fail:
                lines = lines[:fail-1]
        reads = 0 if context == 1 else track.POLLS if name == 'stalled' else len(samples)
        checks = 1 if error and context != 2 else 2
        locates = 0 if context == 1 or scenario == 1 else 1 if error else 2
        gets = 0 if scenario in (2, 3, 4, 11) else 1 if scenario == 10 else locates
        status = f'CALLS {locates} {gets}\nRESULT {int(not (error or fail))} {reads} {checks} {fail or len(lines)}\n'
        path = work/(name+'.txt')
        require(path.read_bytes() == (''.join(s+'\r\n' for s in lines)+status).encode(), 'PERIOD host mismatch: '+name)
        results[name] = sha(path)
    return results


def verify_capture(work):
    require(work.parent == ROOT/'build' and work.name.startswith('timer-period-tcg-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700,
            'expected private PERIOD capture')
    report = json.loads((work/'verified.json').read_text())
    require(report['qemu_sha256'] == pair.QEMU_SHA and report['marker_sha256'] == pair.PAIR_MARKER_SHA and
            report['headers'] == HEADERS == {p: sha(ROOT/'probe'/p) for p in HEADERS} and
            report['timer_protocol_sha256'] == TIMER_PROTOCOL_SHA == sha(check('edk2')/'MdePkg/Include/Protocol/Timer.h') and
            report['host'] == verify_controls(work) and set(report['efi']) == set(cadence.RUNS), 'wrong PERIOD inputs')
    for name in cadence.RUNS:
        require(inspect(work/name, name) == report['efi'][name], 'PERIOD run drift: '+name)


def main():
    qemu, _ = pair.firmware()
    require(os.geteuid() != 0 and sha(qemu) == pair.QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-period-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    cadence.run_host(work, control_vectors(), period=True)
    report = {'qemu_sha256': sha(qemu), 'marker_sha256': pair.PAIR_MARKER_SHA, 'headers': HEADERS,
              'timer_protocol_sha256': TIMER_PROTOCOL_SHA, 'host': verify_controls(work), 'efi': {}}
    for name in cadence.RUNS:
        pair.efi_exit(qemu, work/name, name, period=True)
        result = inspect(work/name, name)
        print(name, result.get('observation', result.get('result')), flush=True)
        report['efi'][name] = result
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    verify_capture(work)
    print('Verified', len(report['host']), 'host controls and', len(report['efi']), 'EFI boots')


if __name__ == '__main__':
    main()
