"""Synthetic captures for the conservative Denali memory-handoff audit."""
import struct
import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_handoff as d

P = 4096
BASE = 0x880004000
TOP = BASE+(144 << 20)
HEAD = TOP+(96 << 20)
END = BASE+(6 << 30)
EDGE = HEAD+64*P
GOP = d.Gop(EDGE+256*P+4, 24 << 20, 2880, 1920, 3072, 1)
GOP_START, GOP_END = EDGE+256*P, EDGE+256*P+(24 << 20)+P
KEEP = ((HEAD+8*P, P), (0x50000000, 2*P))
EXCLUDED = [(HEAD+8*P, HEAD+9*P), (EDGE, EDGE+6*P), (GOP_START, GOP_END), (END-P, END)]
PRE = [(0x80000000, 0x84000000, 7, 8), (BASE-P, END, 7, 8)]
FINAL = [(BASE, HEAD, 1, 8), (HEAD, EDGE, 7, 8), (EDGE+P, EDGE+4*P, 2, 8), (EDGE+4*P, EDGE+5*P, 4, 8),
         (EDGE+5*P, EDGE+6*P, 7, 8 | 1 << 63), (EDGE+6*P, END-P, 7, 8)]


def snapshot(items, key=1, stride=48):
    return d.Snapshot(key, stride, 1, b''.join(struct.pack('<I4sQQQQ', kind, b'fuzz', start, 0, (end-start)//P, attr)+
                                             b'P'*(stride-40) for start, end, kind, attr in items))


def encode(regions):
    return b''.join(struct.pack('<QQ', a, b-a) for a, b in regions).ljust(16*64, b'\0')


def run(**override):
    plan = {'before': snapshot(PRE), 'final': snapshot(FINAL, 2), 'claim': d.Allocation(BASE, BASE, HEAD-BASE, 0, TOP),
            'gop': GOP, 'protected': KEEP, 'table': encode(EXCLUDED), 'actual': 6*(1 << 30)-sum(b-a for a, b in EXCLUDED),
            'ebs_key': 2, 'ebs_status': 0, 'outside_adopted': 0}
    return d.audit(**(plan|override))


class Handoff(unittest.TestCase):
    def test_canonical_full_handoff_counts_and_unordered_efi_map(self):
        result = run()
        self.assertEqual(result, {'window_bytes': 6442450944, 'head_bytes': 251658240, 'excluded_bytes': 25202688,
                                  'excluded_ranges': 4, 'usable_bytes': 6417248256, 'outside_pages': 0, 'hardware_authorized': False})
        self.assertEqual(run(before=snapshot(PRE[::-1]), final=snapshot(FINAL[::-1], 2)), result)
        self.assertEqual(run(before=snapshot(PRE, stride=64), final=snapshot(FINAL, 2, stride=64)), result)

    def test_each_missing_protected_range_fails_independent_of_total(self):
        for i in range(len(EXCLUDED)):
            rest = EXCLUDED[:i]+EXCLUDED[i+1:]
            with self.subTest(removed=i), self.assertRaises(ValueError):
                run(table=encode(rest), actual=d.SIZE-sum(b-a for a, b in rest))
        # All arithmetic agrees, but an omitted firmware LoaderData page still cannot be reused.
        first, (lo, hi), *rest = EXCLUDED
        shortened = [first, (lo, lo+P), *rest, (END-P, END)]
        shortened = sorted(set(shortened))
        with self.assertRaisesRegex(ValueError, 'non-owned'):
            run(table=encode(shortened), actual=d.SIZE-sum(b-a for a, b in shortened))
        self.assertEqual(hi-lo, 6*P)

    def test_failed_or_unproven_allocation_and_final_map(self):
        claim = d.Allocation(BASE, BASE, HEAD-BASE, 0, TOP)
        for wrong in (replace(claim, status=0x8000000000000009), replace(claim, returned=BASE+P),
                      replace(claim, bytes=claim.bytes-P), replace(claim, request=BASE-P, returned=BASE-P),
                      replace(claim, top_of_kernel_data=TOP+P), replace(claim, request=0x48004000, returned=0x48004000)):
            with self.subTest(claim=wrong), self.assertRaises(ValueError):
                run(claim=wrong)
        for changed in ([(BASE, HEAD, 2, 8), *FINAL[1:]], [(BASE, HEAD, 1, 0x1008), *FINAL[1:]],
                        [(BASE-P, HEAD, 1, 8), *FINAL[1:]], [(BASE, HEAD-P, 1, 8), *FINAL[1:]]):
            with self.assertRaisesRegex(ValueError, 'exact AllocateAddress'):
                run(final=snapshot(changed, 2))
        with self.assertRaisesRegex(ValueError, 'selection descriptor'):
            run(before=snapshot([(BASE-P, BASE+P, 7, 8), (BASE+P, END, 7, 8)]))

    def test_gop_and_reserved_pages_not_just_a_size(self):
        self.assertEqual(GOP.region(), (GOP_START, GOP_END))
        for wrong in (replace(GOP, size=1), replace(GOP, format=0), replace(GOP, stride_pixels=2879),
                      replace(GOP, base=BASE), replace(GOP, base=BASE+1), replace(GOP, base=(1 << 64)-4)):
            with self.assertRaises(ValueError):
                run(gop=wrong)
        for keep in ((), ((HEAD, 0),), ((HEAD-P, 2*P),), ((HEAD+1, P),), ((HEAD+25*P, P),)):
            with self.assertRaises(ValueError):
                run(protected=keep)
        # Page immediately after the active pixels is still inside the actual aperture.
        outside_last = [*EXCLUDED[:2], (GOP_START, GOP_END-P), EXCLUDED[3]]
        with self.assertRaisesRegex(ValueError, 'GOP'):
            run(table=encode(outside_last), actual=d.SIZE-sum(b-a for a, b in outside_last))

    def test_stale_map_and_no_outside_adoption(self):
        for kwargs in ({'ebs_key': 1}, {'ebs_status': 0x8000000000000002}, {'outside_adopted': 1},
                       {'final': snapshot(FINAL, 1)}, {'final': snapshot(FINAL, 2, stride=40)}, {'actual': d.SIZE}):
            with self.subTest(kwargs=tuple(kwargs)), self.assertRaises(ValueError):
                run(**kwargs)

    def test_table_number_alignment_order_and_padding(self):
        packed = encode(EXCLUDED)
        for value in (packed[:-1], packed+b'\0'*16, encode(EXCLUDED[::-1]), encode([(BASE, BASE+P), *EXCLUDED]),
                      b'\0'*16+packed[:-16], encode([(HEAD, HEAD+1), *EXCLUDED]),
                      encode([EXCLUDED[0], *EXCLUDED])):
            with self.assertRaises(ValueError):
                run(table=value)

    def test_descriptor_geometry_and_non_wb_tail_not_reclaimable(self):
        good = snapshot(FINAL, 2)
        for map_ in (replace(good, version=2), replace(good, stride=42), replace(good, buffer=good.buffer[:-1]),
                     snapshot([(BASE, HEAD, 16, 8)], 2), snapshot([*FINAL, FINAL[-1]], 2),
                     snapshot([(BASE+1, HEAD+1, 1, 8), *FINAL[1:]], 2)):
            with self.assertRaises(ValueError):
                run(final=map_)
        bad_count = bytearray(good.buffer)
        struct.pack_into('<Q', bad_count, 24, 1 << 52)
        with self.assertRaises(ValueError):
            run(final=replace(good, buffer=bytes(bad_count)))
        non_wb_after = [FINAL[0], (HEAD, EDGE, 7, 1), *FINAL[2:]]
        with self.assertRaisesRegex(ValueError, 'non-owned or non-WB'):
            run(final=snapshot(non_wb_after, 2))


if __name__ == '__main__':
    unittest.main()
