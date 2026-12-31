"""PAIR: deterministic gate/renderer controls and independent real EBS in QEMU. No device access."""
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import denali_handoff_marker as marker
from denali_gic_survey_tcg import STRIDE, WHITE, capture_frame, capture_guest, link_fixture
from denali_shadow import MODULE
from denali_smp_virt import QEMU_SHA
from denali_timer_clear_tcg import check_field_page
from denali_timer_snapshot_tcg import TRACE
import efi
from host import CFLAGS
from lease import firmware
from marker_live import ENTRY, PAIR_HEADER_SHA, PAIR_GATE_SHA
from marker_rehearsal import PAIR_MARKER_SHA
import probe
from r0 import require, sha
from sources import ROOT, check

GREEN, YELLOW, RED, BLUE = 0xff00ff00, 0xffffff00, 0xffff0000, 0xff0000ff
MAGIC, MAX32, MAX64 = 0x50414952, (1 << 32)-1, (1 << 64)-1
APP_SHA = 'af7fc575ef6d09c816e775a461b3a150590f2dce86dc68ba446042db3474b02f'
STALE_SHA = '17b3f8173541e2b59c38980cc7134f98f5637f4bb368df7ad2e018ffd9b1d3a7'
CADENCE_APP_SHA = 'a5cb18f2ed2c37caf29e8637877ba03731cae96ca1d39c539ab55aba4be6331f'
CADENCE_STALE_SHA = 'd94a61375752405d37c8b3f646f49437d2c4ef94988731ed67e8739eeca7f867'
TRACK_APP_SHA = 'eeba04bcb5de0259881d31ab3c62b2c7e1f6ee6b72b4afd4f39d8bed0b191c31'
TRACK_STALE_SHA = '9b31945d8af4bd3eaef2e91c997dc9266393c0f941433a4b0a42427006186d64'
PERIOD_APP_SHA = '98bcf15dd1981ca57cb02cd13e054e6a2e611217d4a1165a7f7419570fa651fa'
PERIOD_STALE_SHA = 'f446e9ac82c1721a886e4ba2782d849d5393b194b3878ee50363077444e76172'
NOTIFY_APP_SHA = '2e28abc453108b887dc16ff4c4303ea3b9f527e42f9fce0fc0949c3a45a98769'
NOTIFY_STALE_SHA = '93a15f6b658e11346b1dfccb8123be419e0196d632726b425ae035db444a3a0d'
# CTL, CVAL, counter, CVAL', CTL'. No guest fixture programs a timer.
FUTURE = (1, 1000, 400, 1000, 1)
DUE = (5, 1000, 1200, 1000, 5)
CASES = {
    'cross': (1, FUTURE, DUE),
    'already': (1, DUE, (5, 1000, 0x12345678, 1000, 5)),
    'disabled': (2, FUTURE, (0, 1000, 1200, 1000, 4)),  # ignore disabled ISTATUS
    'masked': (3, DUE, (7, 1000, 1300, 1000, 7)),
    'rearmed': (1, DUE, (1, 2000, 1500, 2000, 1)),
    'high-half': (1, FUTURE, (1, (1 << 32)+1000, 401, (1 << 32)+1000, 1)),
    'extremes': (1, (5, 0, 11, 0, 5), (2, MAX64, 1 << 34, MAX64, 2)),
    'unstable-pre': (1, (1, 1000, 999, 1000, 5), DUE),
    'unstable-post': (1, FUTURE, (1, 1000, 600, 1001, 1)),
    'backward': (1, DUE, FUTURE),
    'stationary': (1, DUE, DUE),
}
BAD = ('absent', 'damaged', 'wrong-attempt', 'oversize')
REPEATS = ('cross', 'already', 'disabled', 'masked', 'unstable-pre', 'backward', 'damaged')
RETRY_RUNS = ('stale', 'stale-repeat')
EFI_RUNS = ('efi', 'efi-repeat', *RETRY_RUNS)
EFI_REFUSE = 'wrong-frequency'


def flags(bits):
    return sum(int(bit) << i for i, bit in enumerate(bits))


def row(status, magnitude):
    return status | (128 if magnitude > MAX32 else 0) | min(MAX32, magnitude) << 8


def timer(s):
    ctl, v, count, again, last = s
    if v != again or (ctl & 3) != (last & 3) or (ctl & 1 and (ctl ^ last) & 4):
        return 0
    t = ctl & 1
    return row(flags((t, bool(ctl & 2), bool(t and ctl & 4), count >= v, v == 0, v == MAX64, True)), abs(count-v))


def expected(case):
    n, a, b = CASES[case]
    pre, post = timer(a), timer(b)
    good = bool(pre and post)
    delta = b[2]-a[2]
    status = flags((n & 1, n >> 1, good, good and a[1] == b[1], good and (a[0] & 3) == (b[0] & 3),
                    delta >= 0, delta > 0))
    return pre, post, row(status, max(0, delta))


def encode(rows):
    return struct.pack('<8Q', MAGIC, *rows, *(MAX64 ^ v for v in rows), MAX64 ^ MAGIC)


def invalid(case):
    pre, post, span = expected('cross')
    if case == 'absent':
        return bytes(64)
    if case == 'damaged':
        data = bytearray(encode((pre, post, span)))
        data[8] ^= 1
        return bytes(data)
    if case == 'wrong-attempt':
        return encode((pre, post, span & ~3))
    require(case == 'oversize', 'unknown damage case')
    return encode((pre | (1 << 40), post, span))


def decode(data):
    require(len(data) == 64, 'wrong mailbox size')
    rows = struct.unpack_from('<3Q', data, 8)
    require(encode(rows) == data, 'invalid PAIR record')
    return check_rows(rows)


def count_minus_compare(word):
    return (word >> 8) * (1 if word & 8 else -1)


def check_rows(rows):
    a, b, span = rows
    require(0 <= min(rows) and max(rows) < 1 << 40 and span & 3, 'invalid PAIR rows')
    for word in rows:
        require(not word & 128 or word >> 8 == MAX32, 'unsaturated overflow')
    for word in (a, b):
        require(not word or (word & 64 and (word & 1 or not word & 4) and (word & 48) != 48),
                'invalid sample flags')
        if word:
            # A strictly negative count-CVAL cannot have a zero magnitude.
            require((word & 8 or word >> 8) and (not word & 16 or word & 8) and
                    (not word & 32 or not word & 8 or not word >> 8), 'invalid numeric ordering')
    require(bool(span & 4) == bool(a and b) and (not span & 64 or span & 32) and
            bool(span >> 8) == bool(span & 64), 'invalid span flags')
    if not span & 4:
        require(not span & 24, 'unstable comparison')
    else:
        require(bool(span & 16) == ((a & 3) == (b & 3)), 'writable CTL comparison mismatch')
        if span & 8:
            require((a & 48) == (b & 48), 'equal CVAL with different sentinel flags')
        if span & 32 and not (a | b | span) & 128:
            same = count_minus_compare(b) - count_minus_compare(a) == span >> 8
            require(same == bool(span & 8), 'counter/compare identity mismatch')
    return rows


def screen_deltas(lines):
    """Exact endpoint differences from a complete green PAIR display, not a RAM dump."""
    require(len(lines) == 3 and lines[0].startswith('G'), 'need a green PAIR completion tile')
    bits = (lines[0][1:], lines[1], lines[2])
    require(all(len(s) == 40 and set(s) <= {'0', '1'} for s in bits), 'need three 40-bit PAIR rows')
    a, b, span = check_rows(tuple(int(s[::-1], 2) for s in bits))
    require(span & 0x64 == 0x64 and not (a | b | span) & 128, 'unstable, non-advancing or saturated PAIR')
    pre, post, elapsed = count_minus_compare(a), count_minus_compare(b), span >> 8
    # Numerical order and ISTATUS are separate observations. In particular, the
    # status placeholder is not a negative observation for a disabled timer.
    return {'accepted_attempt': span & 3, 'CNTV_CTL_normalized': [a & 7, b & 7],
            'CVAL_equal': bool(span & 8), 'writable_CTL_equal': bool(span & 16),
            'pre_count_minus_compare_ticks': pre, 'post_count_minus_compare_ticks': post,
            'counter_span_ticks': elapsed, 'post_count_minus_pre_compare_ticks': elapsed + pre,
            'compare_delta_ticks': elapsed + pre - post}


def verify_frame(raw, rows):
    require(len(raw) == STRIDE*64, 'PAIR frame size')
    color = RED if rows is None else GREEN if rows[2] & 0x64 == 0x64 else YELLOW
    for y in range(64):
        pixels = [WHITE if (x ^ y) & 8 == 0 else 0 for x in range(64)]
        if y % 20 < 16 and y < 56:
            pixels += [color if y < 16 else 0]*16
            if rows:
                for i in range(40):
                    pixels += [0]*(24 if i in (8, 24) else 4)
                    pixels += [WHITE if rows[y//20] & (1 << i) else BLUE]*16
        start = y*STRIDE
        require(struct.unpack_from(f'<{len(pixels)}I', raw, start) == tuple(pixels) and
                not any(raw[start+4*len(pixels):start+STRIDE]), f'PAIR row {y} differs or spills')
    return color


def terminal(raw):
    return struct.unpack_from('<I', raw, 15*STRIDE+79*4)[0] in (GREEN, YELLOW, RED)


def check_refusal(serial):
    # An unrelated earlier image may also report Aborted. Bind this one to
    # the synthetic boot option and require BDS to advance after the refusal.
    start = b'BdsDxe: starting Boot0001 "UEFI Misc Device"'
    failed = b'BdsDxe: failed to start Boot0001 "UEFI Misc Device"'
    shell = b'BdsDxe: starting Boot0002 "EFI Internal Shell"'
    require(b'EFI PAIR:' not in serial and serial.count(start) == serial.count(failed) == 1 and
            0 <= serial.find(start) < serial.find(failed) < serial.find(shell) and
            serial.partition(failed)[2].splitlines()[0].endswith(b': Aborted'), 'wrong PAIR frequency refusal')


def check_exit(data, case):
    rows = decode(data)
    require(case in EFI_RUNS and rows[2] & 0x64 == 0x64 and
            rows[2] & 3 == (2 if case in RETRY_RUNS else 1), 'unstable EFI pair or wrong accepted attempt')
    return rows


def app_digest(case, cadence, track=False, period=False, notify=False):
    require(sum((cadence, track, period, notify)) <= 1, 'select just one EFI observer')
    if notify:
        return NOTIFY_STALE_SHA if case in RETRY_RUNS else NOTIFY_APP_SHA
    if period:
        return PERIOD_STALE_SHA if case in RETRY_RUNS else PERIOD_APP_SHA
    if track:
        return TRACK_STALE_SHA if case in RETRY_RUNS else TRACK_APP_SHA
    if cadence:
        return CADENCE_STALE_SHA if case in RETRY_RUNS else CADENCE_APP_SHA
    return STALE_SHA if case in RETRY_RUNS else APP_SHA


def inspect(run, case, *, cadence=False, track=False, period=False, notify=False):
    code = (run/'marker.text').read_bytes()
    check_field_page(code, PAIR_MARKER_SHA, pair=True)
    files = ['marker.text', 'qemu.log']
    require(not (run/'qemu.log').read_bytes(), 'unexpected QEMU warning or traced access')
    if case in EFI_RUNS or case == EFI_REFUSE:
        files += ['p0.efi', 'serial.log']
        page = marker.wrap(code)
        digest = app_digest(case, cadence, track, period, notify)
        require(sha(run/'p0.efi') == sha(run/'synthetic/EFI/BOOT/BOOTAA64.EFI') == digest and
                (run/'p0.efi').read_bytes().count(page) == 1, 'unexpected QEMU exit application')
        serial = (run/'serial.log').read_bytes()
        if case == EFI_REFUSE:
            check_refusal(serial)
            require(not any((run/name).exists() for name in ('frame.raw', 'pair.bin', 'loaded.macho', 'notify.bin')),
                    'unexpected capture for refused exit')
            return {'result': 'aborted, returned to BDS', 'sha256': {name: sha(run/name) for name in files}}
        files.append('loaded.macho')
        require((run/'loaded.macho').read_bytes() == page, 'wrong loaded PAIR page')
        require(serial.count(b'EFI PAIR:') == 1 and b'BdsDxe: starting Boot' in serial and
                serial.endswith(b'EFI PAIR: virt RAM prepared; attempting EBS\r\n'), 'missing EFI witness')
    files += ['frame.raw', 'pair.bin']
    data = (run/'pair.bin').read_bytes()
    if case in EFI_RUNS:
        rows = check_exit(data, case)
    else:
        files.append('survey.elf')
        elf = (run/'survey.elf').read_bytes()
        require(elf.count(code) == 1 and data in elf, 'PAIR fixture mismatch')
        if case in BAD:
            require(data == invalid(case), 'missing damaged fixture')
            rows = None
        else:
            rows = decode(data)
            require(rows == expected(case), 'wrong PAIR sample')
    color = verify_frame((run/'frame.raw').read_bytes(), rows)
    return {'color': hex(color), 'rows': [f'{n:040b}'[::-1] for n in rows or ()],
            'sha256': {name: sha(run/name) for name in files}}


def host(work):
    hdr = check('edk2')/'MdePkg/Include'
    subprocess.run([probe.CC, *CFLAGS, '-fshort-wchar', '-isystem', hdr, '-isystem', hdr/'AArch64',
                    ROOT/'probe/test_timer_pair.c', '-o', 'sample'], cwd=work, check=True, timeout=25)
    return work/'sample'


def produce(exe, case):
    n, a, b = CASES[case]
    record = subprocess.check_output([exe], input=struct.pack('<I10Q', n, *a, *b), timeout=10)
    require(decode(record) == expected(case), 'host callback/packing mismatch')
    return record


def capture(qemu, dest, exe, case):
    dest.mkdir()
    marker.assemble(dest, pair=True, tcg=True)
    (dest/'pair.bin').write_bytes(invalid(case) if case in BAD else produce(exe, case))
    link_fixture(dest, ['-DDENALI_PAIR_TC_RECORD=1'])
    trace = TRACE + ('gicv3_dist_read', 'gicv3_dist_badread', 'gicv3_dist_write', 'gicv3_dist_badwrite')
    capture_frame(qemu, dest, terminal, cpu='cortex-a710,cntfrq=19200000', smp='1', trace=trace)
    return inspect(dest, case)


def efi_exit(qemu, dest, case, *, cadence=False, track=False, period=False, notify=False):
    # Separate virt-only app; does not replace the Denali-specific final map gate.
    dest.mkdir()
    page = marker.assemble(dest, pair=True, tcg=True)
    flags = ['-DPAIR_TEST_STALE_KEY=1'] if case in RETRY_RUNS else []
    digest = app_digest(case, cadence, track, period, notify)
    if notify:
        flags.append('-DNOTIFY_TEST=1')
    if period:
        flags.append('-DPERIOD_TEST=1')
    if cadence:
        flags.append('-DCADENCE_TEST=1')
    if track:
        flags.append('-DTRACK_TEST=1')
    build_guest(dest, page, flags, digest)
    run_guest(qemu, dest, case, terminal, notify=notify)
    return inspect(dest, case, cadence=cadence, track=track, period=period, notify=notify)


def build_guest(dest, page, flags, digest):
    (dest/'pair_page.h').write_text('static const unsigned char page[4096]={'+','.join(map(str, page))+'};\n')
    hdr = check('edk2')/'MdePkg/Include'
    entry = MODULE/'OUTPUT/Entry.obj'
    require(sha(entry) == ENTRY, 'wrong DarwinEnter')
    subprocess.run([efi.CLANG/'clang', *probe.CROSS, *flags, '-isystem', hdr, '-isystem', hdr/'AArch64', '-I', dest,
                    ROOT/'probe/test_timer_pair_efi.c', '-o', 'entry.obj'], cwd=dest, check=True, timeout=20)
    subprocess.run([efi.LLD/'lld-link', *probe.LINK, entry], cwd=dest, check=True, timeout=20)
    app = (dest/'p0.efi').read_bytes()
    require(probe.inspect(app)['sha256'] == digest,
            'unreviewed EFI test app')
    boot = dest/'synthetic/EFI/BOOT'
    boot.mkdir(parents=True)
    (boot/'BOOTAA64.EFI').write_bytes(app)


def run_guest(qemu, dest, case, ready, *, notify=False, source_acpi=None, trace=()):
    source = source_acpi is not None
    require(not source or (not notify and source_acpi in ('on', 'off')), 'wrong SOURCE controls')
    cmd = probe.tcg_args(dest, False)
    require(cmd[0] == qemu and cmd[1:5] == ['-machine', 'virt,accel=tcg,gic-version=3', '-cpu', 'cortex-a76'],
            'unexpected EFI controls')
    cmd[4] += ',cntfrq=20000000' if case == EFI_REFUSE else ',cntfrq=19200000'
    cmd[cmd.index('stdio')] = 'file:serial.log'
    if source:
        cmd[2] += ',acpi='+source_acpi
    for event in trace:
        cmd.extend(['-trace', 'enable='+event])
    if case == EFI_REFUSE:
        # The rejected application returns to BDS; the shell doesn't shut down.
        with (dest/'qemu.log').open('xb') as err:
            try:
                subprocess.run(cmd, cwd=dest, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=err, check=True, timeout=16)
            except subprocess.TimeoutExpired:
                pass
    else:
        capture_guest(cmd+['-qmp', 'stdio', '-S'], dest, ready, efi_pair=not source, notify=notify, efi_source=source)


def verify_capture(work):
    require(work.parent == ROOT/'build' and work.name.startswith('timer-pair-tcg-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700,
            'expected a private PAIR capture')
    report = json.loads((work/'verified.json').read_text())
    require(report['qemu_sha256'] == QEMU_SHA and report['field_sha256'] == PAIR_MARKER_SHA and
            sha(ROOT/'probe/denali_timer_pair.h') == report['pair_header_sha256'] == PAIR_HEADER_SHA and
            sha(ROOT/'probe/denali_marker_gate.c') == report['gate_sha256'] == PAIR_GATE_SHA and
            set(report['cases']) == set(CASES) | set(BAD) | set(EFI_RUNS) | {EFI_REFUSE}, 'unreviewed PAIR controls')
    for name, record in report['cases'].items():
        require(inspect(work/name, name) == record, 'PAIR trace/frame drift')
        if name in REPEATS:
            require(inspect(work/(name+'-repeat'), name) == record, 'PAIR repeat drift')


def main():
    qemu, _ = firmware()
    require(os.geteuid() != 0 and sha(qemu) == QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-pair-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    exe = host(work)
    results = {name: capture(qemu, work/name, exe, name) for name in (*CASES, *BAD)}
    for name in REPEATS:
        require(capture(qemu, work/(name+'-repeat'), exe, name) == results[name], 'PAIR repeat mismatch')
    for name in EFI_RUNS:
        results[name] = efi_exit(qemu, work/name, name)
        print(name, results[name]['rows'], flush=True)
    results[EFI_REFUSE] = efi_exit(qemu, work/EFI_REFUSE, EFI_REFUSE)
    report = {'qemu_sha256': QEMU_SHA, 'field_sha256': PAIR_MARKER_SHA, 'pair_header_sha256': PAIR_HEADER_SHA,
              'gate_sha256': PAIR_GATE_SHA, 'cases': results}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    verify_capture(work)
    print('Passed', len(CASES)+len(BAD), 'fixtures,', len(REPEATS), 'repeats, two normal exits, two retries and a frequency refusal')


if __name__ == '__main__':
    main()
