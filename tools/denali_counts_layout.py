"""Check the actual fileset relocation, retained display pages and the S049 stop in both field builds."""
import hashlib
import json
import re
import struct
from pathlib import Path

import denali_counts as counts
import denali_counts_pins as pins
import denali_counts_tcg as tcg
import denali_counts_window as window
from collection import commands
from denali_vm_layout import BASE, VA
from r0 import require, sha

FIELD_PAIR = (tcg.FIELD, tcg.FIELD.with_name('counts-field-rrhlein0'))
SIM_PAIR = (tcg.WORK, tcg.WORK.with_name('counts-sim-yn2d0x5q'))
FIELD_MAPS = ('d1258b15e6dd0a1fd570e1c144693b6e7d6cf3a2d22e0e29cb659c0cda8e062f',
              '82a08a33e8906d770d8e49c526d8c692ea1dd5330854ba7cd072e5b59393d3fc')
FIELD_KERNEL = '8aaf6dd8a50c1f8f1b9ee81485f0b1a3330aa3557ded28ec63aac264aa08a8ec'
SIM_MEMBERS = '043ff8b2f9ec0bf064ec1674be926d3f2338a03d194509dd012080f5bdc5e2ae'
SOURCES = {'arm_vm_init.c': '3cc0e52f6630be3e6785c024189a1e2d208763c6c2f2044896c8a3270e361d82',
           'machine_routines.c': 'cdeb75fa86134030db05edb69e21489ef90c71bb4b1547941086974767dc88ad',
           'start.s': '427c3dda1bbffe314cf1a84b2744e7592d7a3d0c338d51f841961882a722737b'}
NEEDED = {'__DATA_CONST': ('_bootstrap_pagetables', '_const_boot_args', '_BootArgs', '_PE_state', '_invalid_ttep',
                           '_trust_cache_static_init', '_trust_cache_static_loaded', '_num_static_trust_caches',
                           '_num_engineering_trust_caches'),
          '__TEXT': ('_denali_status_glyph.glyphs',), '__DATA': ('_denali_field_phase', '_stored_phase', '_stored_result'),
          '__TEXT_EXEC': ('_denali_startup_mark', '_denali_vm_mark', '_denali_status_draw', '_denali_return_draw',
                          '_kernel_bootstrap_thread', '_machine_lockdown', '_arm_vm_prot_finalize')}


def segments(blob, pos, kind):
    result = {}
    for cmd, at, size in commands(blob, pos, kind):
        if cmd == 25:
            name, va, n, off, _, _, _, sections = struct.unpack_from('<16s4Q3I', blob, at+8)
            name = name.rstrip(b'\0').decode('ascii')
            require(name not in result and size == 72+80*sections and (not pos or not n or va == VA+off), 'bad segment')
            result[name] = (va-VA, n)
    return result


def lifetime(dest, data):
    native = segments((dest/'mach.development.bcm2837').read_bytes(), 0, 2)
    where = []
    for cmd, pos, size in commands(data, 0, 12):
        if cmd == 0x80000035:
            va, off, name = struct.unpack_from('<QQI', data, pos+8)
            require(32 <= name < size and va == VA+off, 'fileset member drift')
            if data[pos+name:data.index(b'\0', pos+name, pos+size)] == b'com.apple.kernel':
                where.append(off)
    require(where == [0x198000], 'not the expected nested kernel')
    linked = segments(data, where[0], 2)
    discarded = ('__BOOTDATA', '__KLD', '__KLDDATA', '__LINKEDIT')
    symbols = {k for v in NEEDED.values() for k in v} | set(pins.BODIES)
    rows = {}
    text = (dest/'mach.development.map').read_text(errors='replace')
    require('_denali_sim_' not in text and '_denali_window_' not in text and '_denali_ec0_trial' not in text,
            'simulation code in field kernel')
    for addr, size, key in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *\d+\] (\S+)$', text, re.MULTILINE):
        if key in symbols:
            require(key not in rows, 'duplicate live symbol')
            rows[key] = int(addr, 16)-VA, int(size, 16)
    require(set(rows) == symbols, 'missing live symbol')
    for key, (off, n, _) in pins.BODIES.items():
        require(rows[key] == (off-0x4648000, 16 if key == '_set_mmu_ttb_alternate' else n), 'code map drift: '+key)
    result = {}
    for seg, group in NEEDED.items():
        for key in group:
            a, size = rows[key]
            start, span = native[seg]
            dst, length = linked[seg]
            rel = dst+a-start
            require(size and 0 <= a-start <= min(span, length)-size and all(rel+size <= linked[k][0] or
                    rel >= sum(linked[k]) for k in discarded), 'late dependency in discarded range: '+key)
            result[key] = [seg, hex(rel), size]
    require(result['_bootstrap_pagetables'] == ['__DATA_CONST', '0xdd7000', 65536] and
            result['_const_boot_args'] == ['__DATA_CONST', '0xdd53a0', 1152], 'wrong bootstrap lifetime')
    return {'retained': result, 'excluded': {k: list(map(hex, linked[k])) for k in discarded},
            'display_tables_pa': [hex(BASE+0xdd7000+i*4096) for i in (6, 7, 8)]}


def check_stop(data):
    # Source anchors and the compiled marker must agree. Check the call order,
    # the MOV w0 immediates, and the closed WFE loops including both refusal paths.
    caller, length, _ = pins.BODIES['_kernel_bootstrap_thread']
    targets = {v[0]: key for key, v in pins.BODIES.items()}
    sequence = []
    for i in range(caller, caller+length, 4):
        word = struct.unpack_from('<I', data, i)[0]
        if word >> 26 != 0x25:
            continue
        addr = i + (((word & 0x3ffffff) ^ 0x2000000)-0x2000000)*4
        key = targets.get(addr)
        if key == '_trust_cache_runtime_init' or sequence and key:
            if key == tcg.MARK:
                arg = struct.unpack_from('<I', data, i-4)[0]
                require(arg & 0xffe0001f == 0x52800000, 'unknown stage argument')
                key = (arg >> 5) & 0xffff
            sequence.append(key)
            if key == '_PE_lockdown_iokit':
                break
    require(sequence == ['_trust_cache_runtime_init', 59, '_load_static_trust_cache', 46,
            '_kernel_startup_initialize_upto', 47, tcg.REMOVE, 48, tcg.LOCK, 49, '_PE_lockdown_iokit'], 'stop order')
    at = pins.BODIES[tcg.MARK][0]
    require(data[at+0x70:at+0xac] == bytes.fromhex(
        '082038d5 1f0116eb e1000054 35421bd5 df3f03d5 7fc60071 21010054 5f2003d5 ffffff17 '
        '5f2003d5 ffffff17 7fc60071 61000054 5f2003d5 ffffff17'), 'TTBR0, restore or terminal path drift')
    return sequence


def qualify():
    tcg.qualify()
    old = counts.field.OLD
    require(all(sha(old/file) == pin for file, pin in SOURCES.items()) and
            (counts.ROOT/'probe/denali_vm_display_table.inc').read_text().strip() in (old/'start.s').read_text(),
            'unreviewed VM or display source')
    snapshots = []
    for work in (*FIELD_PAIR, *SIM_PAIR):
        real = work in FIELD_PAIR
        profile = counts.PROFILE if real else 'c2'
        origin = counts.BASE if real else counts.SIM
        units = ('startup.o', 'arm_init.o', 'return.o') if real else ('startup.o', 'return.o')
        dest = work/profile
        out = work/(profile+'-fileset')
        image = out/'kernel.macho'
        require(tcg.cal.private(work) and sha(image) == (pins.IMAGE if real else tcg.IMAGE) and
                sha(out/'kernel.macho.trustcache') == tcg.cal.guest.STOCK and sha(dest/'return.o') == tcg.OBSERVER and
                (dest/'startup.c').read_text() == counts.startup((origin/'startup.c').read_text()) and
                (dest/'denali_return.inc').read_text() == counts.observer((counts.BASE/'denali_return.inc').read_text()),
                'different image, trust cache or observer')
        rows = (origin/'link.filelist').read_text().splitlines()
        for obj in units:
            rows[rows.index(str(origin/obj))] = str(dest/obj)
        require(rows == (dest/'link.filelist').read_text().splitlines() and
                hashlib.sha256(b''.join(bytes.fromhex(sha(Path(f))) for f in rows)).hexdigest() ==
                (window.MEMBERS if real else SIM_MEMBERS), 'non-observer unit changed')
        if not real:
            continue
        require(sha(dest/'mach.development.map') == FIELD_MAPS[FIELD_PAIR.index(work)] and
                sha(dest/'mach.development.bcm2837') == FIELD_KERNEL and
                sha(dest/'arm_init.c') == '72bc8379a2b292b5b091ca1c3de480166cb91528b9831eca8fa46500758c42f2' and
                all(str(old/obj) in rows for obj in ('arm_vm_init.o', 'machine_routines.o', 'start.o')), 'field drift')
        data = image.read_bytes()
        snapshots.append(lifetime(dest, data) | {'call_sites_including_excluded_next': check_stop(data)})
    require(snapshots[0] == snapshots[1], 'nonreproducible layout')
    return snapshots[0]


if __name__ == '__main__':
    print(json.dumps(qualify(), indent=2))
