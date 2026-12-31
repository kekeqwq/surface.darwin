"""STATUS: preserve 64-bit UEFI results and initial/output bytes, then run ROUTE."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

import denali_timer_cadence_tcg as cadence
import denali_timer_pair_tcg as pair
import denali_timer_source_tcg as source
from marker_live import CADENCE_HEADER_SHA, GTDT_HEADER_SHA, INTERRUPT_HEADERS, STATUS_HEADER_SHA
from r0 import require, sha
from sources import ROOT, check

HEADERS = {'denali_timer_status.h': STATUS_HEADER_SHA, 'denali_timer_gtdt.h': GTDT_HEADER_SHA,
           'denali_timer_cadence.h': CADENCE_HEADER_SHA, 'denali_timer_pair.h': pair.PAIR_HEADER_SHA,
           'denali_marker_gate.c': pair.PAIR_GATE_SHA}
APP = 'a7eb18754890807b0e03b4f195245894fcf6c66100f8b16abf32948cbfd331ee'
STALE = '82c73ae7130a8be45dc8326e8f085705b0a11b708d408862164edf0838ada222'
LABELS = ('STATUS L V1 V2 CODE SUM', 'STATUS A1', 'STATUS B1', 'STATUS A2', 'STATUS B2')
IDS = (26, 27, 29, 30, 27, 27)
INITIAL = (255, 255, 255, 255, 0, 1)
ERROR = 1 << 63
CASES = ('only27', 'no-locator', 'not-found', 'null', 'misaligned', 'no-getter', 'unsupported',
         'device-error', 'sentinel-rejected', 'untouched', 'invalid-byte', 'warning', 'full-width',
         'denied', 'wide', 'suffix', 'prefix', 'different', 'not-ready', 'lookup-warning', 'only-v2',
         'context', 'between', 'after', 'output1', 'output2', 'output3', 'output4', 'output5')


def parse_lines(lines):
    header, *rows = cadence.parse_words(lines, LABELS, (6, 7, 7, 7, 7))
    total = 0
    for word in header[:5]+sum(rows, []):
        total = (33*total + word) & pair.MAX32
    require(not (total+header[5]) & pair.MAX32, 'STATUS order checksum')
    require(header[4] <= 0xffff, 'invalid STATUS metadata')
    protocols = {}
    for v in range(2):
        code = header[4] >> (8*v) & 255
        lookup = header[2*v] << 32 | header[2*v+1]
        require(code <= 4 and bool(lookup) == (code == 2), 'inconsistent LocateProtocol status')
        calls = []
        for row in rows[2*v:2*v+2]:
            require(row[6] < 1 << 24 and (not code or not any(row)), 'unexpected or oversized getter results')
            if code:
                continue
            for i in range(3):
                status = row[2*i] << 32 | row[2*i+1]
                byte = row[6] >> (16-8*i) & 255
                index = len(calls)
                calls.append({'source': IDS[index], 'initial': INITIAL[index], 'status': status, 'output': byte})
        # The two valid initial bytes must converge to the same Boolean. A
        # failed sentinel is retained, not counted as a negative observation.
        agreement = None
        if calls:
            seen = [c['output'] if c['status'] == 0 and c['output'] in (0, 1) else None
                    for c in (calls[1], calls[4], calls[5])]
            if seen[1] is not None and seen[1] == seen[2] and seen[0] in (None, seen[1]):
                agreement = seen[1]
        protocols['v'+str(v+1)] = {'code': code, 'locate_status': None if code == 1 else lookup,
                                   'calls': calls, 'ppi27_boolean_agreement': agreement}
    return protocols


def host(work):
    hdr = check('edk2')/'MdePkg/Include'
    subprocess.run([pair.probe.CC, *pair.CFLAGS, '-fshort-wchar', '-isystem', hdr, '-isystem', hdr/'AArch64',
                    '-isystem', check('edk2')/'EmbeddedPkg/Include', ROOT/'probe/test_timer_status.c', '-o', 'host'],
                   cwd=work, check=True, timeout=25)
    for i, name in enumerate(CASES):
        (work/(name+'.txt')).write_bytes(subprocess.check_output([work/'host', str(i)], timeout=10))


def expected(name):
    # Independently specify the protocol results and output for the scripted ABI.
    codes = {'no-locator': (1, 1), 'not-found': (2, 2), 'null': (3, 3), 'misaligned': (3, 3),
             'no-getter': (4, 4), 'unsupported': (0, 2), 'denied': (0, 2), 'lookup-warning': (2, 2),
             'only-v2': (2, 0)}.get(name, (0, 0))
    words = []
    results = []
    for v, code in enumerate(codes):
        locate = (3, ERROR+3)[v] if name == 'lookup-warning' else ERROR+14 if code == 2 else 0
        words.extend(divmod(locate, 1 << 32))
        for j, (source_id, initial) in enumerate(zip(IDS, INITIAL)):
            status = {'unsupported': ERROR+3, 'device-error': ERROR+7, 'warning': 3, 'not-ready': ERROR+6,
                      'sentinel-rejected': ERROR+2 if initial == 255 else 0, 'denied': ERROR+15,
                      'full-width': 0xc123456780000003+j}.get(name, 0)
            value = initial if status or name == 'untouched' else int(source_id == 27)
            if name == 'device-error':
                value = 1
            if name == 'different':
                value = (v+j) % 2
            if name == 'invalid-byte':
                value = 2
            results.append((0, 0) if code else (status, value))
    words.append(codes[0] | codes[1] << 8)
    rows = []
    for i in range(0, 12, 3):
        chunk = results[i:i+3]
        rows.append([word for status, _ in chunk for word in divmod(status, 1 << 32)] +
                    [int.from_bytes(bytes(v for _, v in chunk), 'big')])
    checkword = -sum(w * 33**i for i, w in enumerate(reversed(words + sum(rows, [])))) & pair.MAX32
    lines = [label+''.join(f' {x:08X}' for x in row) for label, row in zip(LABELS, [words+[checkword], *rows])]
    return lines, (3, 0 if name == 'no-locator' else 2, *[0 if code else 6 for code in codes])


def verify_controls(work):
    stops = {'context': (1, 1, 0, 0, 0), 'between': (1, 2, 1, 6, 0), 'after': (1, 3, 2, 6, 6),
             'wide': (2, 1, 1, 2, 0), 'suffix': (2, 2, 2, 6, 6), 'prefix': (2, 2, 2, 6, 1)}
    results = {}
    for name in CASES:
        fail = int(name[-1]) if name.startswith('output') else 0
        if name in stops:
            reason, *counts = stops[name]
            lines = [f'STATUS STOP {reason:08X}']
        else:
            lines, counts = expected(name)
            parse_lines(lines)
            if fail:
                lines = lines[:fail-1]
        status = 'RESULT '+' '.join(map(str, (int(not fail and name not in stops), *counts, fail or len(lines))))+'\n'
        path = work/(name+'.txt')
        require(path.read_bytes() == (''.join(s+'\r\n' for s in lines)+status).encode(), 'STATUS mock drift: '+name)
        results[name] = sha(path)
    return results


def check_trace(data, attempt):
    """Check all selected trace events from the first getter to the last ROUTE read."""
    lines = source.check_registers(data, 12)
    enabled = b'gicv3_redist_read GICv3 redistributor 0x0 read: offset 0x10100 data 0x6c000000 size 4 secure 0'
    require(enabled in lines and lines.index(enabled) > 0, 'missing STATUS getters')
    # The shared decoder checks the register addresses, values, widths and
    # security state. Keep the entry/exit ordering and intervening IRQs too.
    tail = lines[lines.index(enabled)-1:-12]
    spi = [f'gicv3_dist_write GICv3 distributor write: offset {0x180 + 4*(i//32):#x} '
           f'data {1 << (i%32):#x} size 4 secure 0' for i in range(32, 288)]
    require(tail[-256:] == [s.encode() for s in spi] and
            all(x.startswith(b'gicv3_redist_read ') for x in tail[:24]) and
            len(source.accesses(b'\n'.join(tail[-320:-256]))) == 64,
            'unexpected STATUS query or shutdown sequence')
    stops = [b'arm_gt_ctl_write gt_ctl_write: timer 1 value 0x0']*(attempt+1)
    timer = tail[24:-320]
    require(timer[-len(stops):] == stops, 'missing firmware timer disable')
    return source.check_irqs(timer[:-len(stops)])


def inspect(run, name):
    result = source.inspect_survey(run, name, STALE if name in pair.RETRY_RUNS else APP, b'STATUS', 5)
    if name != pair.EFI_REFUSE:
        observation = parse_lines(result['console'])
        for protocol in observation.values():
            require(protocol['locate_status'] == protocol['code'] == 0 and
                    [(call['status'], call['output']) for call in protocol['calls']] == [(0, 1)]*6,
                    'unexpected virt EFI statuses or source enables')
        check_trace((run/'qemu.log').read_bytes(), result['attempt'])
        result['observation'] = observation
    return result


def report(work):
    require(work.parent == ROOT/'build' and work.name.startswith('timer-status-tcg-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700, 'private STATUS capture')
    include = check('edk2')/'EmbeddedPkg/Include/Protocol'
    require(HEADERS == {p: sha(ROOT/'probe'/p) for p in HEADERS} and
            INTERRUPT_HEADERS == {p: sha(include/p) for p in INTERRUPT_HEADERS}, 'wrong STATUS headers')
    return {'qemu_sha256': pair.QEMU_SHA, 'marker_sha256': source.route.ROUTE_MARKER_SHA,
            'headers': HEADERS, 'irq_headers': INTERRUPT_HEADERS, 'host': verify_controls(work),
            'efi': {name: inspect(work/name, name) for name in source.RUNS}}


def verify_capture(work):
    require(report(work) == json.loads((work/'verified.json').read_text()), 'STATUS capture drift')


def main():
    qemu, _ = pair.firmware()
    require(os.geteuid() and sha(qemu) == pair.QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-status-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    host(work)
    print('Host controls:', len(verify_controls(work)), flush=True)
    for name in source.RUNS:
        source.run_survey(qemu, work/name, name, '-DSTATUS_TEST=1', STALE if name in pair.RETRY_RUNS else APP)
        r = inspect(work/name, name)
        print(name, r.get('attempt', r.get('result')), flush=True)
    (work/'verified.json').write_text(json.dumps(report(work), indent=2)+'\n')
    verify_capture(work)
    print('Verified STATUS mock controls and five independent EFI boots in virt only')


if __name__ == '__main__':
    main()
