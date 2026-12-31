"""Bind both image pairs, relocated calls, S049 refusal stops and display lifetime."""
import hashlib
import json
import re
import struct
from pathlib import Path

import denali_interval as src
import denali_interval_pins as pins
import denali_lockdown_tcg as old
from denali_counts_layout import NEEDED, segments
from denali_interval import PROFILE, STEPS
from denali_lockdown_tcg import (
    ALLOC,
    BOOT,
    FINALIZE,
    FREE,
    LOCK,
    LOG,
    MARK,
    MBUF,
    PROTECT,
    RELEASE,
    REPLACE,
    VM,
    span,
)
from denali_vm_layout import BASE, VA
from r0 import require, sha
from sources import ROOT

FIELDS = tuple(ROOT/'build'/('interval-field-'+k) for k in ('vfgp6d0k', '63qvhrge'))
WINDOWS = tuple(ROOT/'build'/('interval-window-'+k) for k in ('c0k90i2s', '3hsex9cp'))
MAPS = dict(zip((*FIELDS, *WINDOWS), (
    'a047322541b562113ea7720af59d76f6f0ccffa9238c97b81de8ca6e8fc1cf63',
    '96be67b019e6acc31e48a46b1f1a19bc3e6fdfa7edd215235d3be06d92a9d315',
    '3164e8fd177b80372f6081361b505733302bc1c06419165c9c6cb8183bdcd1d0',
    '687e32d3370e970baa5bfb10aad2a96677b211ba4d648f767a482c65902001a3'), strict=True))
WIN_IMAGE = 'dfc6e7c7645f5c5d8f3aa252971d1f5c631ab87daabf10acf12275a563f90e71'
WIN_KERNEL = 'd1a9d2fb6365b9da8dcdb30c94632941176a4b8167f8f00f40db99a4237e8d65'
MEMBERS = ('4f3fabeb6c182e5cbf8e1839c77cfcbad8431867533235531c4f28798bf16f72',
           '65c79066c82527e102d3f0b4c71a06f89e1f00dede653c57c7f093e610a03c71')
STOCK = '002db2e6ee9000c891bad43247bfa9c55ad6d3b2ee62e6c0b9e1965e78926da6'
# Offsets AFTER each BL relative to its own mapped function. No call between the
# stack pair, inside a protection operation or between DATA_CONST and the TLBI.
MARKS = {BOOT: {48: 0x3d4, 126: 0x3dc, 127: 0x3e8, 128: 0x418, 49: 0x424},
         FINALIZE: {129: 0x20, 130: 0x90, 131: 0xdc, 132: 0xfc, 133: 0x12c},
         LOCK: {134: 0x28, 135: 0x4c}}
RETURNS = {f's{step}.return': (owner, off, MARK) for owner, rows in MARKS.items() for step, off in rows.items()} | {
    'mbuf.return': (BOOT, 0x3e0, MBUF), 'log.return': (BOOT, 0x410, LOG), 'lock.return': (BOOT, 0x41c, LOCK),
    'finalize.return': (LOCK, 0x20, FINALIZE), 'deferred.return': (LOCK, 0x38, FREE),
    'prefix.return': (FINALIZE, 0x44, RELEASE), 'prelink.return': (FINALIZE, 0xb0, PROTECT),
    'plkdata.return': (FINALIZE, 0xd4, PROTECT), 'alloc.return': (FINALIZE, 0xec, ALLOC),
    'stack.return': (FINALIZE, 0xf4, REPLACE), 'bootdata.return': (FINALIZE, 0x124, RELEASE),
    'dataconst.return': (FINALIZE, 0x154, PROTECT)}


def fileset(work):
    return work/(PROFILE+'-fileset/kernel.macho')


def symbols(work, keys):
    path = work/PROFILE/'mach.development.map'
    require(work in MAPS and sha(path) == MAPS[work], 'wrong interval map')
    text = path.read_text(errors='replace')
    require('_denali_sim_' not in text and '_denali_ec0_trial' not in text and
            ('_denali_window_' in text) == (work in WINDOWS), 'mixed profiles')
    found = {}
    for a, n, k in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *\d+\] (\S+)$', text, re.MULTILINE):
        if k in keys:
            require(k not in found, 'repeated symbol: '+k)
            found[k] = int(a, 16)-VA, int(n, 16)
    require(set(found) == set(keys), 'missing interval symbols: '+str(set(keys)-set(found)))
    return found


def branch(data, pos, dest, opcode=37):
    word, = struct.unpack_from('<I', data, pos)
    require(word >> 26 == opcode and pos+(((word & 0x3ffffff) ^ 0x2000000)-0x2000000)*4 == dest,
            f'different branch at {pos:#x}')


def calls(data, mapped, *, narrow):
    def offset(name):
        return mapped[name][0]+0x4648000

    points = {}
    draw = 0x74 if narrow else 0x78
    for key, (owner, after, target) in (RETURNS | {'draw.return': (MARK, draw, VM)}).items():
        require(4 <= after < mapped[owner][1], 'outside caller')
        site = offset(owner)+after
        branch(data, site-4, offset(target))
        points[key] = site
    for owner, marks in MARKS.items():
        for step, after in marks.items():
            arg, = struct.unpack_from('<I', data, offset(owner)+after-8)
            require(arg == 0x52800000 | step << 5, 'wrong MOV w0, stage')
    for i, tag in enumerate(old.TAGS):
        branch(data, offset(MBUF)+(0xd8+4*i if i < 7 else 0x108), offset(tag), 37 if i < 7 else 5)
    branch(data, offset(BOOT)+0x424, offset('_kernel_list_tests'))
    branch(data, offset(BOOT)+0x428, offset('_kernel_do_post'))
    stack = points['alloc.return']
    require(data[stack:stack+4] == bytes.fromhex('e00313aa'), 'unexpected stack handoff')
    barrier = points['dataconst.return']
    require(data[barrier:barrier+16] == bytes.fromhex('9f3b03d5 1f8308d5 9f3b03d5 df3f03d5'), 'TLB sequence drift')
    where = points['draw.return']
    require(data[where-16:where-12] == bytes.fromhex('177438d5') and
            data[where:where+12] == bytes.fromhex('177418d5 df3f03d5 082038d5'), 'PAR/TTBR0 restore moved')
    if narrow:
        branch(data, offset(MARK)+0x9c, offset(old.STOP))
    else:
        require(data[where+12:where+68] == bytes.fromhex(
            '1f0116eb e1000054 35421bd5 df3f03d5 7fc60071 21010054 5f2003d5 ffffff17 '
            '5f2003d5 ffffff17 7fc60071 61000054 5f2003d5 ffffff17'), 'terminal stop drift')
    return points


def lifetime(work, data):
    keys = set(pins.BODIES).union(*(set(group) for group in NEEDED.values()))
    mapped = symbols(work, keys)
    for k, (off, n, digest) in pins.BODIES.items():
        require(mapped[k] == (off-0x4648000, 16 if k == '_set_mmu_ttb_alternate' else n) and
                hashlib.sha256(data[off:off+n]).hexdigest() == digest, 'wrong code: '+k)
    native = segments((work/PROFILE/'mach.development.bcm2837').read_bytes(), 0, 2)
    linked = segments(data, 0x198000, 2)
    discarded = {k: linked[k] for k in ('__BOOTDATA', '__KLD', '__KLDDATA', '__LINKEDIT')}
    retained = {}
    for seg, names in NEEDED.items():
        for key in names:
            off, length = mapped[key]
            rel = off-native[seg][0]
            where = linked[seg][0]+rel
            require(0 < length and 0 <= rel <= min(native[seg][1], linked[seg][1])-length and
                    all(where+length <= a or where >= a+n for a, n in discarded.values()), 'discarded display input')
            retained[key] = [seg, hex(where), length]
    require(retained['_bootstrap_pagetables'] == ['__DATA_CONST', '0xdd7000', 65536] and
            retained['_const_boot_args'] == ['__DATA_CONST', '0xdd53a0', 1152], 'display lifetime drift')
    points = calls(data, mapped, narrow=False)
    return {'retained': retained, 'excluded': {k: list(map(hex, r)) for k, r in discarded.items()},
            'display_tables_pa': [hex(BASE+0xdd7000+i*4096) for i in (6, 7, 8)],
            'static_continuations_not_execution': {k: hex(v) for k, v in points.items()},
            'steps': [48, *STEPS, 49], 's049_returns': False}


def verify():
    baseline = src.inputs()
    require(len(baseline) == 1090 and len(pins.CHECKS) == 55 and len({p[0] for p in pins.CHECKS}) == 55 and
            sha(ROOT/'probe/denali_interval.h') == '9e2531e135d3811e8e7cd0e8502eca1ed4489d82ffae36393bfb4c5f19bf27cd',
            'other interval inputs')
    layouts, objects = [], []
    for work in (*FIELDS, *WINDOWS):
        narrow = work in WINDOWS
        dest = work/PROFILE
        image = fileset(work)
        report = json.loads(image.with_name('verified.json').read_bytes())
        require(old.cal.private(work) and sha(dest/'mach.development.map') == MAPS[work] and
                sha(image) == report['sha256'] == (WIN_IMAGE if narrow else pins.IMAGE) and
                sha(dest/'mach.development.bcm2837') == report['native_sha256'] == (WIN_KERNEL if narrow else pins.KERNEL)
                and sha(image.with_name('kernel.macho.trustcache')) == report['trust_sha256'] == span.CACHE == STOCK
                and report['entry'] == '0xfffffff00bb97488' and report['members'] == 80 and report['text_delta'] == 0x4648000
                and report['bytes'] == 0x8804000 and report['missing'] == report['stubbed'] == report['branches'] == 0,
                'wrong twin filesets')
        require(all((dest/k).read_text() == source for k, source in src.files(narrow).items()), 'wrong source')
        rows = baseline.copy()
        for name in src.UNITS:
            obj = name+'.o'
            rows[rows.index(str(src.origin(name)/obj))] = str(dest/obj)
        require(rows == (dest/'link.filelist').read_text().splitlines() and
                hashlib.sha256(b''.join(bytes.fromhex(sha(Path(p))) for p in rows)).hexdigest() == MEMBERS[narrow],
                'unexpected member change')
        objects.append({n: sha(dest/(n+'.o')) for n in src.UNITS})
        if not narrow:
            layouts.append(lifetime(work, image.read_bytes()))
    shared = {n: objects[0][n] for n in src.UNITS if all(r[n] == objects[0][n] for r in objects)}
    require(layouts[0] == layouts[1] and objects[0] == objects[1] and objects[2] == objects[3] and
            set(shared) == {'arm_vm_init', 'machine_routines', 'return'}, 'divergent twins or window simulation')
    return layouts[0] | {'shared_objects': shared}


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
