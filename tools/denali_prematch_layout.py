"""Bind both pre-match field builds, memory lifetime and immutable stop paths to the EFI comparisons."""
import hashlib
import json

import denali_prematch_tcg as tcg
from denali_hint_tcg import COLD, HELPER
from denali_prematch_tcg import (
    BOOT,
    FIELDS,
    MARK,
    MATCH,
    PE,
    PROFILE,
    XLIST,
    XRUN,
    ZALLOC,
    build,
    layout,
    pins,
    span,
)
from denali_protection_bundle import loader
from denali_protection_tcg import PROTECT
from r0 import require, sha

KLD = '__ZN12KLDBootstrap22loadSecurityExtensionsEv'
INIT = '_arm_vm_prot_init'
NAMES = (*pins.BODIES, INIT, ZALLOC, XLIST, XRUN, HELPER, COLD)
BLOCK_PIN = '712ecb14e256e8555670ac8f38d74cd444de448b195a9fcb92fe43daec6df966'
FIRST_PIN = '33f7580530807dac5ea889835bfe3e29551c230b91965cf5b83d01fbeb5f8fdc'
FIRST = loader.FIRST


def bodies(data, mapped):
    rows = []
    for name in NAMES:
        base, length = mapped[name]
        pos = base+0x4648000
        if name == '_set_mmu_ttb_alternate':
            require(length == 16 and pos == loader.TTB, 'moved TTB guard')
            length = 32
        require(0 < length and pos+length <= len(data), 'unbounded body')
        rows.append((name, pos, length, span.digest(data[pos:pos+length])))
    require(len(rows) == len(set(NAMES)) == 61 and
            span.digest(json.dumps(rows, separators=(',', ':')).encode()) == BLOCK_PIN,
            'different map, order or linked body')
    return tuple(row[1:] for row in rows)


def entry(data, previous):
    code = data[FIRST:FIRST+1644]
    before = previous[FIRST:FIRST+1644]
    require(span.digest(before) == pins.FIRST and span.digest(code) == FIRST_PIN and
            code == before[:108]+bytes.fromhex('de730c91')+before[112:] and
            code[104:112] == bytes.fromhex('fe3700f0 de730c91') and loader.tables.check_pool(code) == 0xdd7000,
            'unexpected entry code or page-table pool')
    adrp = int.from_bytes(code[104:108], 'little')
    pages = ((((adrp >> 5) & 0x7ffff) << 2 | ((adrp >> 29) & 3)) ^ 0x100000)-0x100000
    require(adrp & 0x9f00001f == 0x9000001e and ((FIRST+104) & -4096)+4096*pages+0x31c == 0x529431c,
            'wrong first CPU arm_init')
    layout.branch(data, 0x4b93488, FIRST, 5)
    layout.branch(data, FIRST+1060, loader.TTB+16)
    for off, n in ((loader.TTB, 32), (0x4e8489, 3), (0x257e740, 0x2599c)):
        require(data[off:off+n] == previous[off:off+n], 'other fixed entry checks')
    return code, before


def paths(data, previous, mapped):
    def at(name):
        return mapped[name][0]+0x4648000

    points = tcg.calls(data, mapped, False)
    require(at('_arm_init') == 0x529431c and at(MARK) == pins.BODIES[MARK][0], 'wrong marker or first CPU entry')
    start = at(MARK)
    raw = data[start:start+mapped[MARK][1]]
    orig = previous[start:start+len(raw)]
    # The field marker only changes the two stage comparisons and the relocated return-note BL.
    require(len(raw) == len(orig) == 208 and
            [i for i in range(0, len(raw), 4) if raw[i:i+4] != orig[i:i+4]] == [0x64, 0x94, 0xac] and
            all(orig[p:p+4] == bytes.fromhex('7fc60071') and raw[p:p+4] == bytes.fromhex('7f260271')
                for p in (0x94, 0xac)) and raw[0x28:0x2c] == bytes.fromhex('340400b4') and
            raw[0x40:0x44] == bytes.fromhex('61030054'), 'wrong refusal or successful terminal branch')
    layout.branch(data, start+0x64, at('_denali_return_note'))
    pe = at(PE)
    require(data[pe:pe+16] == previous[pe:pe+16] and data[pe+24:pe+44] == previous[pe+16:pe+36]
            and data[pe+16:pe+20] == bytes.fromhex('20118052') and points['s137.return'] == pe+24 and
            points['pe.return'] == at(BOOT)+0x48c and points['s136.return'] == at(BOOT)+0x488,
            'different PE operation')
    hint = at(INIT)+0x3ec
    helper = at(HELPER)
    require(data[hint:hint+4] == bytes.fromhex('26008052') and
            data[helper+0x2a8:helper+0x2bc] == bytes.fromhex('c87a7cf8 a8feffb4 080101ca 68fea7b6 1f000014') and
            data[at(COLD)+12:at(COLD)+16] == bytes.fromhex('80ff37d4'), 'local initializer or assertion drift')
    layout.branch(data, hint+4, at(PROTECT))
    layout.branch(data, helper+0x334, at(COLD))
    build.wide.local.nested(layout.segments(data, 0, 12), layout.segments(data, 0x198000, 2))
    return {'continuations_not_execution': {k: hex(v) for k, v in points.items()},
            'hint_arg': hex(hint), 'matching_tail_branch': hex(pe+44), 'matching_entry': hex(at(MATCH)),
            'terminal_stage': 137, 'wfe_sites': [hex(start+i) for i in (0x9c, 0xa4, 0xb4)]}


def lifetime(work, data, mapped):
    native = layout.segments((work/PROFILE/'mach.development.bcm2837').read_bytes(), 0, 2)
    linked = layout.segments(data, 0x198000, 2)
    discarded = {k: linked[k] for k in ('__BOOTDATA', '__KLD', '__KLDDATA', '__LINKEDIT')}
    # EFI checks the KLD bootstrap body before handoff. KLD itself is deliberately
    # discarded before S048 and is never a dependency of either new observation.
    kld, n = mapped[KLD]
    require(KLD not in set().union(*layout.NEEDED.values()) and
            0 <= kld-native['__KLD'][0] <= min(native['__KLD'][1], linked['__KLD'][1])-n and
            kld+0x4648000 == linked['__KLD'][0]+kld-native['__KLD'][0], 'wrong pre-release KLD body')
    retained = {}
    for seg, keys in layout.NEEDED.items():
        for k in (set(keys).union(NAMES)-{KLD} if seg == '__TEXT_EXEC' else keys):
            off, length = mapped[k]
            rel = off-native[seg][0]
            where = linked[seg][0]+rel
            require(0 < length and 0 <= rel <= min(native[seg][1], linked[seg][1])-length and
                    all(where+length <= a or where >= a+n for a, n in discarded.values()), 'unavailable: '+k)
            if seg == '__TEXT_EXEC':
                require(where == off+0x4648000, 'different relocated function')
            retained[k] = [seg, hex(where), length]
    require(retained['_bootstrap_pagetables'] == ['__DATA_CONST', '0xdd7000', 65536] and
            retained['_const_boot_args'] == ['__DATA_CONST', '0xdd53a0', 1152], 'display lifetime drift')
    return dict(sorted(retained.items()))


def verify():
    require(sha(layout.fileset(build.wide.FIELD)) == build.wide.IMAGE, 'not the text-hint baseline')
    previous = layout.fileset(build.wide.FIELD).read_bytes()
    result = None
    for work in FIELDS:
        tcg.image_info(work)
        mapped = tcg.symbols(work, set(NAMES).union(*layout.NEEDED.values()))
        data = layout.fileset(work).read_bytes()
        checks = bodies(data, mapped)
        code, _ = entry(data, previous)
        item = {'field': tcg.IMAGE, 'bodies': len(checks), 'before_release_only': KLD, 'body_manifest_sha256': BLOCK_PIN,
                'first_cpu_sha256': hashlib.sha256(code).hexdigest(), 'retained': lifetime(work, data, mapped),
                'stop': paths(data, previous, mapped)}
        require(result is None or result == item, 'twins differ')
        result = item
    return result
