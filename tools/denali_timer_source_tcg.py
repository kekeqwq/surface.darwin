"""UEFI source-state getters and a same-boot ROUTE survey. No host device access."""
import json
import os
from pathlib import Path
import re
import struct
import tempfile

import denali_timer_cadence_tcg as cadence
import denali_timer_pair_tcg as pair
import denali_timer_period_tcg as period
import denali_timer_route_tcg as route
import denali_timer_track_tcg as track
from denali_timer_clear_tcg import accesses, ENABLE, WAKER, CONFIG, PENDING, ACTIVE
from denali_timer_preflight_tcg import terminal, verify_tiles
from marker_live import GTDT_HEADER_SHA, INTERRUPT_HEADERS, SOURCE_HEADER_SHA, TIMER_PROTOCOL_SHA
from r0 import require, sha
from sources import ROOT, check

IDS = (26, 27, 29, 30)
LABELS = ('SOURCE T DT GAP SKIP DAIF N', 'SOURCE D', 'SOURCE P', 'SOURCE I 26 27 29 30 A1 A2 B1 B2')
HEADERS = {**period.HEADERS, 'denali_timer_source.h': SOURCE_HEADER_SHA, 'denali_timer_gtdt.h': GTDT_HEADER_SHA}
APP = '2952f14e36e3adee9005543aa0b22448e29ca4bd5c1fcfda2ef748755a8a287a'
STALE = 'f9e9f9903a1fa5c752d67bd521b10b5b7007bb6d974ff6f6142980d020e56dd2'
TRACE = pair.TRACE + ('gicv3_dist_read', 'gicv3_dist_write', 'gicv3_dist_badread', 'gicv3_dist_badwrite')
RUNS = {'efi': 'on', 'efi-repeat': 'off', 'stale': 'on', 'stale-repeat': 'off', pair.EFI_REFUSE: 'on'}


def parse_lines(lines):
    t, d, p, interrupts = cadence.parse_words(lines, LABELS, (5, 7, 7, 5))
    obs = period.parse_fields(t, d, p)
    total = -p[-1]
    result = {}
    for name, word in zip(('A1', 'A2', 'B1', 'B2'), interrupts[:4]):
        total = 33*total + word
        codes = list(word.to_bytes(4, 'big'))
        require(max(codes) <= 7 and (not set(codes).intersection(range(2, 6)) or len(set(codes)) == 1),
                'invalid per-source or protocol status')
        result[name] = codes
    require(not (total + interrupts[4]) & pair.MAX32, 'SOURCE order/window checksum')
    return {**obs, 'interrupt_codes': result}


def compare_sources(obs, rows):
    """Keep each firmware result separate. A missing result is not a disabled source."""
    require(len(rows) == 3 and re.fullmatch('G[01]{32}', rows[0]) and
            all(re.fullmatch('[01]{32}', s) for s in rows[1:]), 'incomplete ROUTE rows')
    entry = rows[0][1:9]
    pending, active, group, enable = (s[i:i+16] for s in rows[1:] for i in (0, 16))
    require(entry[5:] == enable[11]+pending[11]+active[11], 'inconsistent ROUTE PPI27 entry')
    comparison = {}
    for i, source in enumerate(IDS):
        before = [obs['interrupt_codes'][name][i] for name in ('A1', 'A2', 'B1', 'B2')]
        comparison[str(source)] = {'firmware_enabled': [k if k < 2 else None for k in before],
                                   'post_enable': int(enable[source-16]), 'post_pending': int(pending[source-16]),
                                   'post_active': int(active[source-16]), 'post_group_bit': int(group[source-16])}
    return comparison


def control_vectors():
    for name, samples, ctx, fail, error in track.control_vectors():
        yield name, samples, 3 if ctx == 2 else ctx, fail, error, 0
    for name, ctx in (('before-loop', 2), ('after-queries', 4)):
        yield name, period.brackets(), ctx, 0, 1, 0
    yield 'output-4', period.brackets(), 0, 4, 0, 0
    yield 'empty', period.brackets(True), 0, 0, 0, 0
    for scenario, name in enumerate(('no-locate', 'not-found', 'null', 'misaligned', 'no-get', 'get-error',
                                      'untouched', 'invalid', 'disagree', 'lost-v1', 'no-v2', 'no-timer'), 1):
        yield name, period.brackets(), 0, 0, 0, scenario


def expected_lines(samples, scenario):
    base = period.expected_lines(samples, {1: 1, 12: 2}.get(scenario, 0))
    lines = [line.replace('PERIOD ', 'SOURCE ') for line in base]
    only27 = 0x00010000
    value = {1: 0x02020202, 2: 0x03030303, 3: 0x04040404, 4: 0x04040404, 5: 0x05050505,
             6: 0x00060000, 7: 0x00010700, 8: 0x00010007}.get(scenario, only27)
    words = {9: [1 << 24, only27, 1 << 8, 1], 10: [only27, only27, 0x03030303, only27],
             11: [only27, 0x03030303]*2}.get(scenario, [value]*4)
    checkword = int(lines[2][-8:], 16)*33**4 - sum(w * 33**(3-i) for i, w in enumerate(words))
    return [*lines, LABELS[3] + ''.join(f' {v & pair.MAX32:08X}' for v in (*words, checkword))]


def verify_controls(work):
    results = {}
    for name, samples, ctx, fail, error, scenario in control_vectors():
        if error:
            lines = [f'SOURCE STOP {error:08X}']
        else:
            lines = expected_lines(samples, scenario)
            parse_lines(lines)
            if fail:
                lines = lines[:fail-1]
        reads = 0 if ctx in (1, 2) else track.POLLS if name == 'stalled' else len(samples)
        checks = ctx or (2 if error else 4)
        sides = 0 if checks == 1 or scenario == 1 else 2 if checks == 4 else 1
        v1 = v2 = 0 if 2 <= scenario <= 5 else 4*sides
        calls = f'CALLS {3*sides} {0 if scenario == 12 else sides} {4 if scenario == 10 else v1} {0 if scenario == 11 else v2}\n'
        result = f'RESULT {int(not (error or fail))} {reads} {checks} {fail or len(lines)}\n'
        path = work/(name+'.txt')
        require(path.read_bytes() == (''.join(s+'\r\n' for s in lines)+calls+result).encode(),
                'SOURCE host mismatch: '+name)
        results[name] = sha(path)
    return results


def check_irqs(events, obs=None):
    # A level can remain high across a late CVAL update and another ACK.
    # Check every ACK -> EOI -> CVAL triple, not one edge per write.
    wire = b'gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to '
    i = pulses = 0
    writes = []
    while i < len(events):
        require(events[i] == wire+b'1', 'expected PPI27 assertion')
        pulses += 1
        i += 1
        first = len(writes)
        while i < len(events) and events[i] != wire+b'0':
            require(i+3 <= len(events), 'partial firmware IRQ')
            ack, end, timer = events[i:i+3]
            match = re.fullmatch(rb'arm_gt_cval_write gt_cval_write: timer 1 value (0x[0-9a-f]+)', timer)
            require(match and ack == b'gicv3_icc_iar1_read GICv3 ICC_IAR1 read cpu 0x0 value 0x1b' and
                    end == b'gicv3_icc_eoir_write GICv3 ICC_EOIR1 write cpu 0x0 value 0x1b',
                    'unexpected firmware IRQ sequence')
            writes.append(int(match[1], 16))
            i += 3
        require(i < len(events) and len(writes) > first, 'unfinished or empty PPI27 assertion')
        i += 1
    require((obs is None or len(writes) >= obs['changes'] > 0) and
            all(b > a and not (b-a) % 192000 for a, b in zip(writes, writes[1:])), 'wrong virt CVAL trace')
    return {'assertions': pulses, 'ack_eoi_cval': len(writes)}


def check_registers(data, reads):
    # The guest firmware, unlike the marker, changes timers and disables
    # interrupts. Require the full redistributor sequence from getter A onward.
    typer = ('read', 8, 0x1000011)
    enabled = ('read', ENABLE, sum(1 << irq for irq in IDS))
    query = [typer, enabled]*reads
    disable = [op for i in range(32) for op in (typer, ('write', 0x10180, 1 << i))]
    post = [typer, ('read', WAKER, 6), ('write', WAKER, 4), ('read', WAKER, 0), ('read', CONFIG, 0),
            ('read', ENABLE, 0), ('read', PENDING, 0), ('read', ACTIVE, 0), ('read', 0x10080, pair.MAX32)]
    lines = data.splitlines()
    # set_irq is a wire transition, not a redistributor MMIO transaction.
    levels = b'gicv3_redist_set_irq '
    regs = accesses(b'\n'.join(line for line in lines if not line.startswith(levels)))
    require(regs.count(enabled) == reads and regs[regs.index(enabled)-1:] == query+disable+post,
            'wrong survey getters, firmware shutdown or ROUTE reads')
    # After the firmware's last distributor disable, no further trace events
    # except these eleven accesses, including a single WAKER store.
    end = lines[-12:]
    require(end[0] == b'gicv3_dist_write GICv3 distributor write: offset 0x0 data 0x0 size 4 secure 0' and
            accesses(b'\n'.join(end[1:-2])) == post and end[-2:] == [
                b'gicv3_dist_read GICv3 distributor read: offset 0x0 data 0x50 size 4 secure 0',
                b'gicv3_dist_read GICv3 distributor read: offset 0x4 data 0x37a0008 size 4 secure 0'],
            'unreviewed post-firmware I/O')
    return lines


def check_trace(data, obs):
    lines = check_registers(data, 16)
    indices = [i for i, line in enumerate(lines) if line.startswith(b'gicv3_redist_read ') and
               b'offset 0x10100 data 0x6c000000 ' in line]
    # In this QEMU firmware all four are enabled, but only 27 is acknowledged
    # between the two sets of queries. These are firmware operations, not the probe's.
    between = lines[indices[7]+1:indices[8]]
    require(between and between[-1] == b'gicv3_redist_read GICv3 redistributor 0x0 read: offset 0x8 data 0x1000011 size 8 secure 0',
            'bad getter boundary')
    return check_irqs(between[:-1], obs)


def survey_files(run, name, digest, tag, nlines, marker_sha):
    code = (run/'marker.text').read_bytes()
    route.check_field_page(code, marker_sha, route=True)
    page = route.marker.wrap(code)
    files = ['marker.text', 'p0.efi', 'serial.log', 'qemu.log']
    require(sha(run/'p0.efi') == sha(run/'synthetic/EFI/BOOT/BOOTAA64.EFI') == digest and
            (run/'p0.efi').read_bytes().count(page) == 1, 'wrong survey EFI app')
    serial = (run/'serial.log').read_bytes()
    begin = route.LINES[RUNS[name]]+b'\r\n'
    require(serial.count(b'GTDT ') == 1 and begin in serial and b'BdsDxe: starting Boot0001' in serial.split(begin)[0]
            and b'EFI PAIR:' not in serial and b'QEMU NOTIFY:' not in serial, 'missing survey GTDT witness')
    result = {'acpi': RUNS[name]}
    captures = ['attempt.bin', 'frame.raw', 'loaded.macho']
    prefix = b'EFI '+tag+b':'
    if name == pair.EFI_REFUSE:
        pair.check_refusal(serial)
        require(begin+tag+b' STOP 00000001\r\n' in serial and serial.count(tag+b' ') == 1 and
                prefix not in serial and
                not any((run/f).exists() for f in captures), 'wrong survey refusal')
        result['result'] = 'wrong frequency; aborted and returned to BDS'
    else:
        files += captures
        attempt = 2 if name in pair.RETRY_RUNS else 1
        require((run/'attempt.bin').read_bytes() == struct.pack('<Q56x', attempt) and
                (run/'loaded.macho').read_bytes() == page, 'wrong accepted attempt or page')
        witness = prefix+b' virt RAM prepared; attempting EBS\r\n'
        require(serial.endswith(witness) and serial.count(prefix) == 1 and serial.count(tag+b' ') == nlines,
                'missing survey exit')
        text = serial.split(begin)[1].removesuffix(witness)
        lines = text.decode('ascii').splitlines()
        require(text == ''.join(line+'\r\n' for line in lines).encode(), 'wrong console boundaries')
        result.update(attempt=attempt, console=lines)
    return {**result, 'sha256': {f: sha(run/f) for f in files}}


def inspect_survey(run, name, digest, tag, nlines):
    result = survey_files(run, name, digest, tag, nlines, route.ROUTE_MARKER_SHA)
    if name != pair.EFI_REFUSE:
        entry, ctlr, typer = '10000000', '00001010', '0001000000000000'
        masks = ['0'*16, '0'*16, '1'*16, '0'*16]
        verify_tiles((run/'frame.raw').read_bytes(), pair.GREEN, bits_row=entry, dist_bits=ctlr,
                     typer_bits=typer, route_masks=masks)
        rows = ['G'+entry+ctlr+typer, masks[0]+masks[1], masks[2]+masks[3]]
        result['rows'] = rows
    return result


def inspect(run, name):
    digest = STALE if name in pair.RETRY_RUNS else APP
    result = inspect_survey(run, name, digest, b'SOURCE', 4)
    if name != pair.EFI_REFUSE:
        obs = parse_lines(result['console'])
        require(obs['period_100ns'] == [100000]*2 and obs['step_min'] == 192000 and
                obs['step_max'] % 192000 == obs['compare_sum'] % 192000 == 0 and
                all(codes == [1]*4 for codes in obs['interrupt_codes'].values()), 'unexpected virt source state')
        irq = check_trace((run/'qemu.log').read_bytes(), obs)
        result.update(observation=obs, firmware_trace=irq, comparison=compare_sources(obs, result['rows']))
    return result


def run_survey(qemu, run, name, define, digest):
    run.mkdir()
    page = route.marker.assemble(run, probe=True, wake=True, snapshot=True, route=True, tcg=True)
    flags = [define, '-isystem', check('edk2')/'EmbeddedPkg/Include']
    if name in pair.RETRY_RUNS:
        flags.append('-DPAIR_TEST_STALE_KEY=1')
    pair.build_guest(run, page, flags, digest)
    pair.run_guest(qemu, run, name, terminal, source_acpi=RUNS[name], trace=TRACE)


def run_efi(qemu, run, name):
    run_survey(qemu, run, name, '-DSOURCE_TEST=1', STALE if name in pair.RETRY_RUNS else APP)
    return inspect(run, name)


def report(work):
    require(work.parent == ROOT/'build' and work.name.startswith('timer-source-tcg-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700, 'private SOURCE capture')
    edk = check('edk2')
    require(HEADERS == {p: sha(ROOT/'probe'/p) for p in HEADERS} and
            sha(edk/'MdePkg/Include/Protocol/Timer.h') == TIMER_PROTOCOL_SHA and
            INTERRUPT_HEADERS == {p: sha(edk/'EmbeddedPkg/Include/Protocol'/p) for p in INTERRUPT_HEADERS},
            'wrong SOURCE headers')
    cases = {name: route.inspect(work/name, name) for name in route.CASES}
    for name in route.REPEATS:
        require(route.inspect(work/(name+'-repeat'), name) == cases[name], 'ROUTE repeat drift')
    return {'qemu_sha256': pair.QEMU_SHA, 'marker_sha256': route.ROUTE_MARKER_SHA, 'headers': HEADERS,
            'timer_protocol_sha256': TIMER_PROTOCOL_SHA, 'irq_headers': INTERRUPT_HEADERS,
            'host': verify_controls(work), 'cases': cases, 'efi': {name: inspect(work/name, name) for name in RUNS}}


def verify_capture(work):
    require(report(work) == json.loads((work/'verified.json').read_text()), 'SOURCE capture drift')


def main():
    qemu, _ = pair.firmware()
    require(os.geteuid() and sha(qemu) == pair.QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-source-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    cadence.run_host(work, control_vectors(), source=True)
    print('Host controls:', len(verify_controls(work)), flush=True)
    for name in route.CASES:
        route.capture(qemu, work/name, name)
        if name in route.REPEATS:
            route.capture(qemu, work/(name+'-repeat'), name)
    for name in RUNS:
        r = run_efi(qemu, work/name, name)
        print(name, r.get('console', r.get('result')), flush=True)
    (work/'verified.json').write_text(json.dumps(report(work), indent=2)+'\n')
    verify_capture(work)
    print('Verified SOURCE: host, diskless ROUTE cases and real EFI boots in virt only')


if __name__ == '__main__':
    main()
