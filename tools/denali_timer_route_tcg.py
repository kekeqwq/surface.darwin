"""Independent EFI GTDT and diskless post-EBS register-view controls for ROUTE."""
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import denali_handoff_marker as marker
from denali_gic_survey_tcg import STRIDE, capture_frame, link_fixture
from denali_smp_virt import QEMU_SHA
from denali_timer_clear_tcg import check_field_page
from denali_timer_preflight_tcg import verify_tiles
from denali_timer_snapshot_tcg import CASES as SNAPSHOTS, TRACE, check_samples
import efi
from lease import firmware
from marker_live import GTDT_HEADER_SHA
from marker_rehearsal import ROUTE_MARKER_SHA
import probe
from r0 import require, sha
from sources import ROOT, check

CASES = {
    **SNAPSHOTS,
    'due': (('WAKER', 'DUE'), '10101010'),
    'sticky': (('WAKER', 'PENDING', 'DUE'), '10101010'),
    'matrix': (('WAKER', 'MATRIX', 'DUE'), '10101010'),
    'two-state': (('TWO_STATE', 'OTHER', 'DUE'), '00101010'),
    'fault': (('WAKER', 'DUE'), '10101010'),
}
REPEATS = ('due', 'sticky', 'matrix', 'two-state', 'fault')
APP_SHA = 'd3dcd18afde50028f9594e5ab2f405d079d0c4fc340ef634220ce54e772fe3f0'
LINES = {'on': b'GTDT virtual=27 physical=30 level', 'off': b'GTDT no ACPI'}


def masks(case):
    # LSB first PPI16..31. Raw pending, active, group and enable, not transitions.
    _, bits = CASES[case]
    if case == 'fault' or bits is None:
        return None
    if case == 'matrix':
        words = (0x2804, 0x1010, 0x8921, 0x4002)
    else:
        words = (int(bits[6]) << 11, int(bits[7]) << 11, 0, int(bits[5]) << 11)
    return [f'{w:016b}'[::-1] for w in words]


def inspect(run, case):
    code = (run/'marker.text').read_bytes()
    if case != 'fault':
        check_field_page(code, ROUTE_MARKER_SHA, route=True)
    require((run/'survey.elf').read_bytes().count(code) == 1, 'unexpected route page in guest')
    flags, bits = CASES[case]
    check_samples((run/'qemu.log').read_bytes(), flags, bits, route=case != 'fault')
    color = 0xff00a0a0 if case == 'fault' else 0xff909090 if bits is None else 0xff00ff00
    rows = masks(case)
    entry = bits if rows else None
    ctlr, typer = None, None
    if rows:
        ctlr, typer = (('00001000', '0001000000100000') if case == 'two-state' else
                       ('00001010', '0001000000000000'))
    verify_tiles((run/'frame.raw').read_bytes(), color, bits_row=entry, route_masks=rows,
                 dist_bits=ctlr, typer_bits=typer)
    return {'entry': entry, 'color': hex(color), 'PAGI': rows, 'GICD_CTLR_bits': ctlr, 'GICD_TYPER_bits': typer,
            'elf_sha256': sha(run/'survey.elf'),
            'trace_sha256': sha(run/'qemu.log'), 'frame_sha256': sha(run/'frame.raw')}


def capture(qemu, dest, case):
    dest.mkdir()
    marker.assemble(dest, probe=True, wake=True, snapshot=True, route=True, tcg=True,
                    fault='group' if case == 'fault' else None)
    link_fixture(dest, ['-DDENALI_TIMER_TC_ENTRY=1', *(f'-DDENALI_TIMER_TC_{s}=1' for s in CASES[case][0])])
    hz = 20000000 if case == 'context' else 19200000
    capture_frame(qemu, dest, lambda raw: struct.unpack_from('<I', raw, 15*STRIDE+79*4)[0] != 0,
                  cpu=f'cortex-a710,cntfrq={hz}', smp='1', two_state=case == 'two-state',
                  trace=TRACE+('gicv3_dist_read', 'gicv3_dist_badread', 'gicv3_dist_write', 'gicv3_dist_badwrite'))
    return inspect(dest, case)


def build_observer(directory):
    headers = check('edk2')/'MdePkg/Include'
    subprocess.run([efi.CLANG/'clang', *probe.CROSS, '-isystem', headers, '-isystem', headers/'AArch64',
                    ROOT/'probe/test_gtdt_efi.c', '-o', 'entry.obj'], cwd=directory, check=True, timeout=20)
    subprocess.run([efi.LLD/'lld-link', *probe.LINK], cwd=directory, check=True, timeout=20)
    app = (directory/'p0.efi').read_bytes()
    require(probe.inspect(app)['sha256'] == APP_SHA, 'unreviewed test app')
    return app


def check_console(data, mode):
    first, sep, rest = data.partition(LINES[mode]+b'\r\n')
    require(sep and b'BdsDxe: starting Boot' in first and b'BdsDxe:' in rest and
            data.count(b'GTDT ') == 1 and b'MARKER ARMED' not in data, 'missing GTDT result or return to BDS')


def smoke(qemu, dest, app, mode):
    # Same header and ABI as the field driver. Separate app, no EBS or MMIO.
    esp = dest/'synthetic/EFI/BOOT'
    esp.mkdir(parents=True)
    (esp/'BOOTAA64.EFI').write_bytes(app)
    cmd = probe.tcg_args(dest, False)
    require(cmd[0] == qemu and cmd[1] == '-machine', 'wrong GTDT firmware harness')
    cmd[2] += ',acpi='+mode
    try:
        subprocess.run(cmd, cwd=dest, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=15, check=True)
        raise ValueError('unexpected guest exit')
    except subprocess.TimeoutExpired as stopped:
        log = stopped.stdout or b''
    (dest/'serial.log').write_bytes(log)
    check_console(log, mode)
    return sha(dest/'serial.log')


def verify_capture(work):
    require(work.parent == ROOT/'build' and work.name.startswith('timer-route-tcg-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700,
            'expected a private ROUTE capture')
    report = json.loads((work/'verified.json').read_text())
    require(report['qemu_sha256'] == QEMU_SHA and report['field_sha256'] == ROUTE_MARKER_SHA and
            sha(ROOT/'probe/denali_timer_gtdt.h') == report['gtdt_header_sha256'] == GTDT_HEADER_SHA and
            sha(work/'p0.efi') == report['observer_sha256'] == APP_SHA and
            set(report['cases']) == set(CASES) and set(report['firmware']) == set(LINES), 'wrong route controls')
    for mode, digest in report['firmware'].items():
        dest = work/mode
        require(sha(dest/'serial.log') == digest and sha(dest/'synthetic/EFI/BOOT/BOOTAA64.EFI') == APP_SHA,
                'GTDT fixture drift')
        check_console((dest/'serial.log').read_bytes(), mode)
    for name, record in report['cases'].items():
        require(inspect(work/name, name) == record, f'{name}: route evidence drift')
        if name in REPEATS:
            require(inspect(work/(name+'-repeat'), name) == record, f'{name}: repeat drift')


def main():
    qemu, _ = firmware()
    require(os.geteuid() != 0 and sha(qemu) == QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-route-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    app = build_observer(work)
    with tempfile.TemporaryDirectory() as tmp:
        require(build_observer(Path(tmp)) == app, 'GTDT observer rebuild differs')
    results = {name: capture(qemu, work/name, name) for name in CASES}
    for name in REPEATS:
        require(capture(qemu, work/(name+'-repeat'), name) == results[name], f'{name}: repeat mismatch')
    consoles = {mode: smoke(qemu, work/mode, app, mode) for mode in LINES}
    report = {'qemu_sha256': QEMU_SHA, 'field_sha256': ROUTE_MARKER_SHA, 'gtdt_header_sha256': GTDT_HEADER_SHA,
              'observer_sha256': APP_SHA, 'firmware': consoles, 'cases': results}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    verify_capture(work)
    print('Passed', len(CASES), 'marker frames and traces,', len(REPEATS), 'repeats, EFI ACPI on/off')


if __name__ == '__main__':
    main()
