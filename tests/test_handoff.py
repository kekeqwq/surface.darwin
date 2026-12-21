"""Host-only constraints. There is deliberately no MMIO or EFI service binding here."""
import json
import unittest
from dataclasses import dataclass, replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIDRS = (0x512f0011,) * 4 + (0x511f0011,) * 8


@dataclass(frozen=True)
class Interrupts:
    slots: int
    spi_base: int  # first *absolute* INTID used by the linked implementation
    last_intid: int | None
    owned: frozenset[int] | None = None
    its: bool | None = None
    midrs: tuple[int, ...] = MIDRS
    timer_hz: int = 19_200_000

    def smp_allowed(self):
        # Only a model of the SPI option. ITS can service MSI; it never grants SPI ownership.
        if (self.slots not in (12, 16) or self.last_intid not in (991, 1019)
                or self.midrs != MIDRS or self.timer_hz != 19_200_000 or not self.owned):
            return False
        ids = range(self.spi_base, self.spi_base + self.slots)
        return ids.start >= 32 and ids.stop <= self.last_intid + 1 and self.owned.issuperset(ids)


def single_core_args():
    # A fresh allowlist, NOT the packer's smp=0 substitution. No probe services or write switches.
    return ('-v', 'serial=0', 'vc-text=1', 'timebase-hz=19200000', 'smp=0', 'armcpu-spi-ipi=0',
            'armcpu-self-ipi=0', 'window-auto=0', 'use_contiguous_hint=0')


def simulated_exit(firmware):
    # A stale key permits only a fresh map + retry. Never a console call, rollback into
    # the firmware UI, or an unbounded loop after the first ExitBootServices attempt.
    for _ in range(2):
        sample, key = firmware.get_map()
        if not sample:
            return 'stop'
        result = firmware.exit(key)
        if result == 'success':
            return 'kernel'
        if result != 'invalid-parameter':
            return 'stop'
    return 'stop'


class FakeBoot:
    def __init__(self, outcomes):
        self.outcomes = iter(outcomes)
        self.events = []
        self.closed = False

    def get_map(self):
        if self.closed:
            raise AssertionError('boot services already gone')
        self.events.append('map')
        return True, len(self.events)

    def exit(self, key):
        if self.closed or key != len(self.events) or self.events[-1] != 'map':
            raise AssertionError('old key or repeated exit')
        self.events.append(key)
        result = next(self.outcomes)
        self.closed = result == 'success'
        return result


class Handoff(unittest.TestCase):
    def test_intid_limits(self):
        for slots, base in [(8, 1008), (12, 960), (12, 1008), (16, 1004)]:
            for last in (991, 1019, None):
                for its in (True, False, None):
                    irq = Interrupts(slots, base, last, its=its)
                    self.assertFalse(irq.smp_allowed())
                    ids = frozenset(range(base, base + slots))
                    self.assertFalse(replace(irq, owned=ids - {base+5}).smp_allowed())
                    self.assertEqual(replace(irq, owned=ids).smp_allowed(),
                                     slots >= 12 and (last == 1019 or (last == 991 and base == 960)))
        # Even a complete synthetic grant cannot include the reserved INTIDs 1020+.
        self.assertFalse(Interrupts(16, 1008, 1019, frozenset(range(1008, 1024))).smp_allowed())

    def test_topology_and_clocks(self):
        good = Interrupts(12, 960, 991, frozenset(range(960, 972)))
        self.assertTrue(good.smp_allowed())  # wholly synthetic grant
        for invalid in [MIDRS[:-1], (MIDRS[0],) * 12, (0,) * 12]:
            self.assertFalse(replace(good, midrs=invalid).smp_allowed())
        for hz in (0, 24_000_000):
            self.assertFalse(replace(good, timer_hz=hz).smp_allowed())
        # XNU 24 MHz reference ticks are *not* counted at physical CNTFRQ.
        for count in (1, 4, 19_200_000, 19_200_000 * 3600):
            self.assertEqual(count * 24_000_000 // 19_200_000, count * 5 // 4)

    def test_packer_args_not_safe(self):
        recorded = json.loads((ROOT / 'evidence/r0.json').read_text())['stages']['stage1_menu_args']
        self.assertIn('smp=0', recorded)
        self.assertIn('armcpu-spi-ipi=1', recorded)
        self.assertIn('armcpu-self-ipi=1', recorded)
        for key in ('armcpu-spi-ipi', 'armcpu-self-ipi', 'smp'):
            self.assertEqual([v for v in single_core_args() if v.startswith(key + '=')], [key + '=0'])
        self.assertFalse(any(x.startswith('sp11-') for x in single_core_args()))

    def test_no_unbounded_or_late_services(self):
        for outcomes, result in [(['success'], 'kernel'), (['invalid-parameter', 'success'], 'kernel'),
                                 (['invalid-parameter'] * 2, 'stop'), (['device-error'], 'stop')]:
            fw = FakeBoot(outcomes)
            self.assertEqual(simulated_exit(fw), result)
            self.assertEqual(fw.events, ['map', 1, 'map', 3][:2*len(outcomes)])
            if result == 'kernel':
                with self.assertRaises(AssertionError):
                    fw.get_map()
