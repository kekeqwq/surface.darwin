"""Synthetic DMA authority and memory-reuse controls; no devices, logs or cache dependencies."""
import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from dma_lifetime import Claim, Event, PageMapping, Plan, Range, Result, verify

P = 4096
OLD = Claim((6, 1, 0, 0), 9, 17, 193, 230)
NEW = Claim((6, 1, 0, 0), 11, 18, 193, 236)
# Separate CPU and DMA spaces. A hardcoded PA or a guessed segment-based SID won't satisfy the fixture.
CPU = 0x481000000
BUS = 0x74080000


def fixture():
    return Plan(OLD, NEW, Range(CPU, 20480), Range(BUS, 20480), 32, (Range(CPU-P, 262144),),
                (Range(CPU-P, P), Range(CPU+5*P, P)), (Range(CPU+9*P, 8*P),),
                (PageMapping(CPU, BUS, 'read'), PageMapping(CPU+P, BUS+P, 'write'),
                 PageMapping(CPU+2*P, BUS+2*P, 'read'), PageMapping(CPU+3*P, BUS+3*P, 'write'),
                 PageMapping(CPU+4*P, BUS+4*P, 'write')))


def trace():
    firmware = ('firmware_exited', 'old_master_disabled', 'old_queues_stopped', 'old_dma_drained', 'old_translation_invalidated')
    start = ('exclusive_new_owner', 'arena_pinned', 'domain_attached', 'mapping_installed', 'published_to_device',
             'master_enabled', 'queue_live')
    stop = ('reject_new_requests', 'interrupts_masked', 'controller_stopped', 'master_disabled', 'dma_drained',
            'synchronized_for_cpu', 'map_revoked', 'translation_invalidation_done', 'domain_detached', 'arena_released')
    return tuple(Event(i, tag, OLD if i <= 5 else NEW) for i, tag in enumerate((*firmware, *start, *stop), 1))


class Geometry(unittest.TestCase):
    def bad_plans(self, *plans):
        for plan in plans:
            with self.subTest(plan=plan), self.assertRaises(ValueError):
                verify(plan, trace())

    def test_end_exclusive_intervals_and_widths(self):
        self.assertEqual(Range((1 << 64)-P, P).bounds(), ((1 << 64)-P, 1 << 64))
        for item in (Range((1 << 64)-P, 2*P), Range(1, P), Range(P, P+1), Range(-P, P), Range(P, 0), Range(True, P)):
            with self.assertRaises(ValueError):
                item.bounds()
        plan = fixture()
        self.assertEqual(verify(plan, ()).state, 'retained')
        self.bad_plans(replace(plan, arena=Range(CPU, 4*P)), replace(plan, address_bits=31), replace(plan, address_bits=65),
                       replace(plan, address_bits=32.0), replace(plan, aperture=Range((1 << 32)-P, 5*P)),
                       replace(plan, aperture=Range(0, 5*P)), replace(plan, arena=Range(0, 5*P)))
        bus = (1 << 32)-5*P
        clipped = replace(plan, aperture=Range(bus, 5*P),
                          mappings=tuple(replace(m, iova=bus+i*P) for i, m in enumerate(plan.mappings)))
        self.assertEqual(verify(clipped, trace()).state, 'released-in-model')

    def test_dram_ownership_excluded_old_ranges_and_ambiguous_tables(self):
        plan = fixture()
        self.bad_plans(replace(plan, owned=()), replace(plan, owned=(Range(CPU, 4*P), Range(CPU+4*P, P))),
                       replace(plan, owned=plan.owned+(Range(CPU, P),)), replace(plan, excluded=(Range(CPU+4*P, P),)),
                       replace(plan, old_dma_pages=()), replace(plan, old_dma_pages=(Range(CPU-P, 2*P),)),
                       replace(plan, excluded=tuple(Range(CPU+i*P, P) for i in range(65))))

    def test_explicit_translation_and_device_direction_per_page(self):
        plan = fixture()
        for i, m in enumerate(plan.mappings):
            for sampled in (replace(m, iova=m.pa), replace(m, pa=m.pa+P), replace(m, device='rw'),
                            replace(m, device='write' if m.device == 'read' else 'read')):
                self.bad_plans(replace(plan, mappings=(*plan.mappings[:i], sampled, *plan.mappings[i+1:])))
        self.bad_plans(replace(plan, mappings=plan.mappings[:-1]), replace(plan, mappings=plan.mappings[::-1]),
                       replace(plan, mappings=plan.mappings+(PageMapping(CPU+5*P, BUS+5*P, 'write'),)))
        identity = replace(plan, aperture=plan.arena, address_bits=40,
                           mappings=tuple(replace(m, iova=m.pa) for m in plan.mappings))
        self.assertEqual(verify(identity, trace()).state, 'released-in-model')

    def test_old_and_new_mapping_identity(self):
        plan = fixture()
        for new in (replace(NEW, stream=0x60100), replace(NEW, function=(6, 0, 0, 0)),
                    replace(NEW, function=(6, True, 0, 0)), replace(NEW, domain=OLD.domain),
                    replace(NEW, mapping_id=OLD.mapping_id), replace(NEW, generation=OLD.generation),
                    replace(NEW, generation=OLD.generation-1), replace(NEW, domain=0), replace(NEW, stream=1 << 32)):
            self.bad_plans(replace(plan, new=new))


class Lifetime(unittest.TestCase):
    def test_only_complete_chain_releases(self):
        plan, events = fixture(), trace()
        self.assertEqual(verify(plan, events), Result('released-in-model', 22, 'arena_released'))
        for n in range(len(events)):
            self.assertEqual(verify(plan, events[:n]), Result('retained', n, events[n-1].tag if n else None))

    def test_missing_reordered_repeated_and_foreign_events(self):
        plan, events = fixture(), trace()
        for i, e in enumerate(events):
            edited = [events[:i]+(e,)+events[i:],
                      (*events[:i], replace(e, claim=replace(e.claim, domain=e.claim.domain+30)), *events[i+1:]),
                      (*events[:i], replace(e, claim=replace(e.claim, generation=e.claim.generation+2)), *events[i+1:]),
                      (*events[:i], replace(e, claim=replace(e.claim, stream=0x60100)), *events[i+1:]),
                      (*events[:i], replace(e, claim=replace(e.claim, mapping_id=e.claim.mapping_id+1)), *events[i+1:]),
                      (*events[:i], replace(e, serial=e.serial+1), *events[i+1:])]
            if i+1 < len(events):
                # Even if a dropped record's successor renumbers all records, the missing stage is not inferred.
                dropped = (*events[:i], *(replace(v, serial=v.serial-1) for v in events[i+1:]))
                swapped = (*events[:i], replace(events[i+1], serial=i+1), replace(e, serial=i+2), *events[i+2:])
                edited.extend((dropped, swapped))
            else:
                self.assertEqual(verify(plan, events[:-1]).state, 'retained')
            for records in edited:
                with self.assertRaises(ValueError):
                    verify(plan, records)

    def test_bare_ebs_rdy_and_iotlb_ack_are_not_sufficient(self):
        plan, events = fixture(), trace()
        for keep in (1, 15, 16, 17, 19, 20, 21):
            with self.subTest(keep=keep):
                self.assertEqual(verify(plan, events[:keep]).state, 'retained')
                if keep < 21:
                    early = replace(events[-1], serial=keep+1, claim=OLD if keep < 5 else NEW)
                    with self.assertRaises(ValueError):
                        verify(plan, (*events[:keep], early))

    def test_all_fault_locations_retain_even_if_late_success_shows_up(self):
        plan, events = fixture(), trace()
        for i, step in enumerate(events):
            for reason in ('timeout', 'link_lost', 'fatal', 'unexpected_reset', 'missing_ack'):
                fault = replace(step, tag=reason)
                partial = (*events[:i], fault)
                self.assertEqual(verify(plan, partial), Result('quarantined', i+1, reason))
                if i+1 < len(events):
                    with self.assertRaises(ValueError):
                        verify(plan, (*partial, *events[i+1:]))


if __name__ == '__main__':
    unittest.main()
