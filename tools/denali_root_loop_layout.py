"""Bind both root work-loop field builds, memory lifetime and immutable stop paths to the EFI comparisons."""
import hashlib
import json

import denali_prematch_layout as prior
import denali_root_loop_tcg as tcg
from denali_hint_tcg import COLD, HELPER
from denali_prematch_tcg import (
    BOOT,
    MARK,
    MATCH,
    PE,
    PROFILE,
    layout,
    pins,
    span,
)
from denali_protection_tcg import PROTECT
from denali_root_loop_tcg import FIELDS
from r0 import require, sha

KLD = '__ZN12KLDBootstrap22loadSecurityExtensionsEv'
INIT = '_arm_vm_prot_init'
NAMES = (*prior.NAMES, tcg.NUB, tcg.FACTORY, tcg.INIT, tcg.THREAD, tcg.TAG, tcg.MAIN)
BLOCK_PIN = '7743023ba41787a31c324784f707268d2cf2d9288a037646b2aafafd67a8f8cb'
FIRST_PIN = '2216ba338bbb658b1d92e996900da161bca80f5a400f3994f719e44dcecf5e23'
FIRST, TTB, ENTRY = 0x4b9605c, 0x4b9c5d8, 0x4b94488


def bodies(data, mapped):
    rows = []
    for name in NAMES:
        base, length = mapped[name]
        pos = base+0x4648000
        if name == '_set_mmu_ttb_alternate':
            require(length == 16 and pos == TTB, 'moved TTB guard')
            length = 32
        require(0 < length and pos+length <= len(data), 'unbounded body')
        rows.append((name, pos, length, span.digest(data[pos:pos+length])))
    require(len(rows) == len(set(NAMES)) == 67 and
            span.digest(json.dumps(rows, separators=(',', ':')).encode()) == BLOCK_PIN,
            'different map, order or linked body')
    return tuple(row[1:] for row in rows)


def page(data, pc, register):
    word = int.from_bytes(data[pc:pc+4], 'little')
    require(word & 0x9f00001f == 0x90000000 | register, 'not the expected ADRP register')
    pages = ((((word >> 5) & 0x7ffff) << 2 | ((word >> 29) & 3)) ^ 0x100000)-0x100000
    return (pc & -4096)+4096*pages


def entry(data, previous):
    code = data[FIRST:FIRST+1644]
    before = previous[prior.FIRST:prior.FIRST+1644]
    # The start section moved one 4K page. Decode each relocated ADRP at its
    # actual PC and verify that the resulting targets remain the same.
    pages = {40: (25, 0xdd7000), 56: (0, 0x87fc000), 80: (0, 0x87f4000), 148: (0, 0x198000),
             1176: (0, 0xdd5000), 1212: (0, 0x5888000)}
    require(span.digest(before) == prior.FIRST_PIN and span.digest(code) == FIRST_PIN and
            {i for i in range(0, 1644, 4) if code[i:i+4] != before[i:i+4]} == {*pages, 108} and
            all(page(data, FIRST+i, reg) == wanted == page(previous, prior.FIRST+i, reg)
                for i, (reg, wanted) in pages.items()), 'first CPU or pool relocation drift')
    require(page(data, FIRST+104, 30) == 0x5295000 and
            int.from_bytes(code[108:112], 'little') == 0x910003de | (0x2f4 << 10), 'wrong arm_init address')
    layout.branch(data, ENTRY, FIRST, 5)
    layout.branch(data, FIRST+1060, TTB+16)
    require(data[TTB:TTB+32] == previous[prior.loader.TTB:prior.loader.TTB+32] and
            data[ENTRY:ENTRY+4] == bytes.fromhex('f5060014'), 'entry or TTB program drift')
    for off, n in ((0x4e8489, 3), (0x257e740, 0x2599c)):
        require(data[off:off+n] == previous[off:off+n], 'different component or panic format')
    return code, before


def paths(data, previous, mapped):
    def at(name):
        return mapped[name][0]+0x4648000

    points = tcg.calls(data, mapped, False)
    require(at('_arm_init') == 0x52952f4 and at(MARK) == pins.BODIES[MARK][0], 'wrong marker or first CPU entry')
    start = at(MARK)
    raw = data[start:start+mapped[MARK][1]]
    require(len(raw) == 216 and raw[0x28:0x2c] == bytes.fromhex('540400b4') and
            raw[0x40:0x44] == bytes.fromhex('81030054') and raw[0x44:0x54] ==
            previous[start+0x44:start+0x54], 'wrong refusal or masking path')
    layout.branch(data, start+0x64, at('_denali_return_note'))
    pe = at(PE)
    require(data[pe:pe+12] == bytes.fromhex('7f2303d5 fd7bbfa9 fd030091') and
            data[pe+24:pe+44] == bytes.fromhex('fd7bc1a8 ff2303d5 d0071eca 5000f0b6 208e38d4') and
            points['s137.return'] == pe+24 and points['pe.return'] == at(BOOT)+0x48c and
            points['s136.return'] == at(BOOT)+0x488, 'different PE operation')
    hint = at(INIT)+0x3ec
    helper = at(HELPER)
    require(data[hint:hint+4] == bytes.fromhex('26008052') and
            data[helper+0x2a8:helper+0x2bc] == bytes.fromhex('c87a7cf8 a8feffb4 080101ca 68fea7b6 1f000014') and
            data[at(COLD)+12:at(COLD)+16] == bytes.fromhex('80ff37d4'), 'local initializer or assertion drift')
    layout.branch(data, hint+4, at(PROTECT))
    layout.branch(data, helper+0x334, at(COLD))
    tcg.parent.build.wide.local.nested(layout.segments(data, 0, 12), layout.segments(data, 0x198000, 2))
    return {'continuations_not_execution': {k: hex(v) for k, v in points.items()},
            'hint_arg': hex(hint), 'matching_tail_branch': hex(pe+44), 'matching_entry': hex(at(MATCH)),
            'terminal_stages': {'null': 139, 'non_null': 140}, 'before_factory': 138,
            'wfe_sites': [hex(start+i) for i in (0xa0, 0xa8, 0xbc)]+[hex(at(tcg.NUB)+0x34)],
            'root_registration_reachable': False}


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
    require(sha(layout.fileset(tcg.parent.FIELD)) == tcg.parent.IMAGE, 'not the S137 baseline')
    previous = layout.fileset(tcg.parent.FIELD).read_bytes()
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
