"""Check the original version branch and distributor stores against independent RAM snapshots."""
import json
import os
import re
import struct
import sys
import tempfile
from pathlib import Path

import denali_armcpu_ram_tcg as t
from denali_armcpu_ram_tcg import (
    DONE,
    FUNC,
    INPUTS,
    LANES,
    PANEL,
    RAM,
    SIZE,
    TEST,
    TEXT,
    VERSIONS,
)
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

EVIDENCE = ROOT/'evidence/denali-armcpu-ram-tcg.json'


def image():
    """Independent byte expectation, including untouched padding and the object itself."""
    expected = bytearray(t.initial())
    for i, value in enumerate(INPUTS):
        struct.pack_into('<I', expected, VERSIONS+8*i+4, (value >> 4) % 16 == 3)
    struct.pack_into('<I', expected, PANEL+0xffe8, INPUTS[-1])
    for i, (ctl, typer) in enumerate(LANES):
        base = i*4096
        ok = ctl < 1 << 31
        struct.pack_into('<I', expected, base, (ctl & 0xfffffffc) | (16 if ok else 0))
        struct.pack_into('<I', expected, base+0x300, ok)
        if ok:
            for off in t.layout.disable_words(typer):
                struct.pack_into('<I', expected, base+off, 0xffffffff)
    struct.pack_into('<I', expected, DONE, 0x6b31)
    return bytes(expected)


def parse(raw):
    lines = raw.splitlines()
    require(len(lines) == 3096*12 and '\n'.join(lines)+'\n' == raw, 'wrong record count, MMIO or unexpected event')
    names = [f'X{i:02}' for i in range(31)]+['SP']
    for i in range(0, len(lines), 12):
        first, *other, last = lines[i:i+12]
        require(re.fullmatch(r' PC=[a-f0-9]{16} .*', first) and
                re.fullmatch(r'PSTATE=[0-9a-f]{16} [NZCV-]{4} EL1h  BTYPE=0', last), 'PC or privilege')
        psr = int(last[7:23], 16)
        pc = int(first[4:20], 16)
        fields = (first[21:]+' '+' '.join(other)).split()
        require(pc in t.PCS and (psr & 0xfffffff) == 0x3c5 and
                [r.partition('=')[0] for r in fields] == names and
                all(re.fullmatch(r'(?:X\d\d|SP)=[0-9a-f]{16}', f) for f in fields), 'register row or DAIF')
        yield pc, tuple(int(f[-16:], 16) for f in fields), psr


def check(rows, raw):
    require(raw == image(), 'full RAM readback differs')
    it = iter(rows)

    def next_pc(want, ordinal, lr):
        item = next(it, None)
        require(item is not None, 'short trace')
        pc, x, psr = item
        require(pc == want and x[19] == ordinal and x[30] == lr and x[31] == 0, 'wrong case, return site or PC')
        return x, psr

    passed = 0
    for i, value in enumerate(INPUTS):
        accept = (value & 0xf0) == 0x30
        for off, reg in ((8, RAM+PANEL+0xffe8), (12, value), (0x14, value & 0xf0),
                         (0x18 if accept else 0xa4, value & 0xf0)):
            x, psr = next_pc(TEST+off, i, TEXT+0x34)
            require(x[0] == RAM+PANEL and x[8] == reg and x[9] == value and
                    x[20:23] == (RAM+VERSIONS, RAM+PANEL, 0xffe8), 'version operand or load')
            if off >= 0x14:
                require(bool(psr & (1 << 30)) == accept, 'wrong condition flags')
        passed += int(accept)
    lanes = []
    for i, (initial, typer) in enumerate(LANES):
        mem = RAM+4096*i
        first = initial & ~3
        second = first | 16

        def at(off, *, result=None, i=i, mem=mem):
            x, _ = next_pc(FUNC+off, i, TEXT+0x58)
            require(x[20] == mem and x[0] == (mem+0x400 if result is None else result), 'RAM lane or return value')
            return x

        at(0)
        require(at(8)[8] == mem and at(0x14)[8:10] == (first, mem) and at(0x28)[9] == mem and
                at(0x2c)[12] == first, 'initial CTLR store or readback')
        row = {'input_ctl': hex(initial), 'typer': hex(typer), 'ctl_stores': [hex(first)]}
        if initial & (1 << 31):
            timeout = at(0xdc)
            require(timeout[12] > 100000 and timeout[14] > timeout[10] > 0, 'wrong busy timeout')
            at(0xe0, result=0)
            lanes.append(row | {'return': 0, 'disable_stores': 0, 'first_wait_timeout': True})
            continue
        require(at(0x38)[8:10] == (second, mem) and at(0x4c)[8] == mem and at(0x50)[11] == second and
                at(0x5c)[8] == mem+4 and at(0x60)[8] == typer, 'second CTLR or TYPER')
        row['ctl_stores'].append(hex(second))
        limit = min((typer & 31)*32, 988)
        stores = []
        for counter in range(0, limit, 32):
            x = at(0x88)
            off = 0x184+counter//8
            require(x[8:13] == (counter, limit, off, 0xffffffff, mem+off), 'changed disable store')
            stores.append(off)
        at(0x9c)
        at(0xa0, result=1)
        lanes.append(row | {'return': 1, 'disable_stores': len(stores),
                            'last_offset': hex(stores[-1]) if stores else None})
    require(next(it, None) is None and passed == 32 and len(lanes) == 38 and
            [r['disable_stores'] for r in lanes[5:-1]] == list(range(32)) and
            sum(r['disable_stores'] for r in lanes) == 597, 'coverage or extra record')
    return {'version_inputs': len(INPUTS), 'branch_equal': passed, 'branch_not_equal': len(INPUTS)-passed,
            'distributor_calls': len(lanes), 'successful': sum(r['return'] for r in lanes),
            'disable_stores': sum(r['disable_stores'] for r in lanes), 'lanes': lanes}


LEDGER = ROOT/'build/armcpu-ram-c490hhvq'
PINS = {'first': 'ec72e3351fa143a6333929aafbc9a4d999ff2436973ec7b79a72a735e936fead',
        'repeat': '9be3b0270a790da91d6c698a8bbb286387883b3aa051275a37713ab4913d5d50'}


def compare(first, repeat):
    """Follow the absolute CNTVCT values only until the corresponding register is reused."""
    require(len(first) == len(repeat) == 3096, 'wrong row count')
    expected = {10: 0, 11: 0}
    shift = None
    carry = None
    for (pc, x, psr), (other, y, state) in zip(first, repeat, strict=True):
        require(pc == other and psr == state, 'different control flow')
        off = pc-FUNC
        allowed = set()
        if off in (0x28, 0x2c, 0x38, 0x4c, 0xdc, 0xe0):
            allowed.add(11)  # mrs x11 at +0x24
        if off in (0x4c, 0x50, 0x5c, 0x60):
            allowed.add(10)  # mrs x10 at +0x48
            carry = x[10]
        if off == 0x88:
            carry = None  # SPI loop replaces it with the register offset
        if off in (0x9c, 0xa0, 0, 8, 0x14) and carry is not None:
            require(x[10] == carry, 'stale CNTVCT value drift')
            allowed.add(10)
        if off == 0x28:
            carry = None  # mrs x10,CNTFRQ_EL0 at +0x1c
            if shift is None:
                shift = y[11]-x[11]
        for j, (left, right) in enumerate(zip(x, y, strict=True)):
            if j in allowed:
                require(shift is not None and right-left == shift, 'different CNTVCT shift')
                expected[j] += 1
            else:
                require(left == right, 'non-counter register differs')
    require(expected == {10: 158, 11: 152}, 'timer liveness count')
    return {'cntvct_delta': shift, 'x10_counter_samples': expected[10], 'x11_counter_samples': expected[11],
            'other_registers_pstate_and_pcs_identical': True}


def verify():
    require(t.previous.cal.private(LEDGER) and {p.name for p in LEDGER.iterdir()} == set(PINS), 'other ledger')
    qemu, snippets = t.qualify()
    with tempfile.TemporaryDirectory(dir=ROOT/'build') as folder:
        p = Path(folder)
        t.stage(p, snippets)
        files = {k: sha(p/k) for k in ('initial.bin', 'code.bin', 'survey.elf')}
    logs, checks, captured = [], [], {}
    for name, pin in PINS.items():
        d = LEDGER/name
        require(t.previous.cal.private(d) and {f.name for f in d.iterdir()} == {'run.json', 'qemu.log', 'frame.raw'} and
                all(f.is_file() and not f.is_symlink() and f.stat().st_size < 4 << 20 and
                    f.stat().st_uid == os.geteuid() and f.stat().st_mode & 0o777 == 0o600 for f in d.iterdir()) and
                sha(d/'run.json') == pin, 'capture changed')
        snapshot, log = (d/'frame.raw').read_bytes(), (d/'qemu.log').read_bytes()
        result = {'frame.raw': t.layout.digest(snapshot), 'qemu.log': t.layout.digest(log)}
        require(json.loads((d/'run.json').read_bytes()) ==
                {'qemu': t.guest.QEMU_SHA, 'args': t.recipe(qemu)[1:], 'sha256': files | result}, 'launch or capture drift')
        rows = list(parse(log.decode('ascii')))
        checks.append(check(rows, snapshot))
        logs.append(rows)
        captured[name] = {'run.json': pin, **result}
    require(checks[0] == checks[1], 'different results')
    inputs = [t.WRAPPER, Path(t.__file__), Path(__file__), Path(t.guest.__file__)]
    return {'scope': 'Two runs in guarded QEMU RAM. The six version instructions and complete 292-byte distributor '
                     'method run separately. Neither mapping nor actual device semantics are simulated.',
            'board_run': False, 'device_mmio_observed': False, 'irq_delivery_tested': False, 'prior': t.PRIOR,
            'inputs': {str(p.relative_to(ROOT)): sha(p) for p in inputs}, 'dist_sha256': t.layout.DIST_SHA,
            'version_instructions_sha256': t.layout.digest(snippets[1]), 'qemu': t.guest.QEMU_SHA,
            'linked': files, 'captures': captured, 'comparison': compare(*logs), 'rows_each': len(logs[0]),
            'all_ram_bytes_checked_per_run': SIZE, 'lane_zero': 'virt inputs only',
            'lane_one': 'Prior field TYPER, prior CTLR low byte with all upper bits synthesized as zero.',
            'timeout': 'Synthetic stuck bit 31 tests only the first wait. No second-wait timeout injected.',
            'version_inputs': 'Each low byte paired with upper bits 0 or 0xa53c7f00. Both landing pads are test code.',
            'per_run': checks[0]}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed offline replay')
    os.umask(0o077)
    record(EVIDENCE, verify())
