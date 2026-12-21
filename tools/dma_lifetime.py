"""Host-only oracle for a borrowed NVMe DMA arena. No IO, MMIO, firmware or kernel entry points.

Records are observations which a future platform adapter must independently establish. The oracle
checks consistency and order only. A caller manufacturing the records has not proved device safety.
"""
from dataclasses import dataclass
from itertools import pairwise

from r0 import require

PAGE = 4096
PAGES = 5  # ASQ, ACQ, IOSQ, IOCQ, Identify/Read bounce (probe/nvme_ro.h)
END = 1 << 64
FUNCTION = (6, 1, 0, 0)
# Device permissions for the future read-only polling experiment, not CPU access permissions.
RIGHTS = ('read', 'write', 'read', 'write', 'write')
ORDER = ('firmware_exited', 'old_master_disabled', 'old_queues_stopped', 'old_dma_drained',
         'old_translation_invalidated', 'exclusive_new_owner', 'arena_pinned', 'domain_attached',
         'mapping_installed', 'published_to_device', 'master_enabled', 'queue_live', 'reject_new_requests',
         'interrupts_masked', 'controller_stopped', 'master_disabled', 'dma_drained',
         'synchronized_for_cpu', 'map_revoked', 'translation_invalidation_done', 'domain_detached', 'arena_released')
# A fault does not itself prove that old requests, writes or translations stopped.
FAULTS = {'timeout', 'link_lost', 'fatal', 'unexpected_reset', 'missing_ack'}


@dataclass(frozen=True)
class Range:
    start: int
    count: int  # Bytes, not pages.

    def bounds(self, limit=END):
        a, n = self.start, self.count
        require(type(a) is int and type(n) is int and 0 <= a < limit and 0 < n <= limit-a and
                not (a | n) % PAGE, 'DMA interval alignment, size or overflow')
        return a, a+n


def overlap(left, right):
    return left[0] < right[1] and right[0] < left[1]


def intervals(regions):
    require(type(regions) is tuple and len(regions) <= 64 and all(type(x) is Range for x in regions), 'bounded ranges')
    bounds = sorted(x.bounds() for x in regions)
    require(all(a[1] <= b[0] for a, b in pairwise(bounds)), 'overlapping range table')
    return bounds


@dataclass(frozen=True)
class Claim:
    function: tuple
    domain: int
    generation: int
    stream: int
    mapping_id: int

    def check(self):
        require(type(self.function) is tuple and all(type(x) is int for x in self.function) and self.function == FUNCTION,
                'wrong PCI identity')
        require(all(type(x) is int and 0 < x < (1 << 32) for x in (self.domain, self.generation, self.mapping_id)) and
                type(self.stream) is int and 0 <= self.stream < (1 << 32), 'invalid ownership/mapping identity')


@dataclass(frozen=True)
class PageMapping:
    pa: int
    iova: int
    device: str


@dataclass(frozen=True)
class Plan:
    old: Claim
    new: Claim
    arena: Range
    aperture: Range
    address_bits: int
    owned: tuple
    excluded: tuple
    old_dma_pages: tuple
    mappings: tuple

    def check(self):
        require(type(self.old) is Claim and type(self.new) is Claim, 'missing old/new binding')
        self.old.check()
        self.new.check()
        require(self.old.function == self.new.function and self.old.stream == self.new.stream and
                self.old.domain != self.new.domain and self.old.generation < self.new.generation and
                self.old.mapping_id != self.new.mapping_id, 'must retire the old binding, not reuse it')
        require(type(self.arena) is type(self.aperture) is Range and self.arena.count == self.aperture.count == PAGES*PAGE and
                type(self.address_bits) is int and 32 <= self.address_bits <= 64, 'fixed page count and IOVA width')
        pa, end = self.arena.bounds()
        iova, _ = self.aperture.bounds(1 << self.address_bits)
        require(pa and iova, 'zero DMA base')
        owned, excluded, old = map(intervals, (self.owned, self.excluded, self.old_dma_pages))
        require(old and any(a <= pa < end <= b for a, b in owned) and
                not any(overlap((pa, end), blocked) for blocked in (*excluded, *old)), 'arena not wholly owned and free')
        require(type(self.mappings) is tuple and len(self.mappings) == PAGES and
                all(type(x) is PageMapping and type(x.pa) is int and type(x.iova) is int and type(x.device) is str
                    for x in self.mappings), 'exact per-page mapping evidence required')
        require(self.mappings == tuple(PageMapping(pa+i*PAGE, iova+i*PAGE, access) for i, access in enumerate(RIGHTS)),
                'wrong translation, permissions, alias or order')


@dataclass(frozen=True)
class Event:
    serial: int  # Strictly monotonic observation order, not a clock or firmware counter.
    tag: str
    claim: Claim


@dataclass(frozen=True)
class Result:
    state: str
    observed: int
    last: str | None


def verify(plan, records):
    """Classify a prefix. A fault or incomplete transcript cannot release memory.

    No recovery/re-arm from a fault is modeled. The old epochs remain distinct from the
    new epoch, including at reset and shutdown. A platform cannot get release credit by
    presenting a later successful trace for a different domain or mapping.
    """
    require(type(plan) is Plan, 'untyped DMA plan')
    plan.check()
    require(type(records) is tuple and len(records) <= len(ORDER), 'unbounded DMA trace')
    for index, event in enumerate(records):
        require(type(event) is Event and type(event.serial) is int and event.serial == index+1 and
                type(event.tag) is str and type(event.claim) is Claim, 'malformed or missing event')
        event.claim.check()
        # The firmware-side proof belongs to its original binding, not our new domain.
        require(event.claim == (plan.old if index < ORDER.index('exclusive_new_owner') else plan.new),
                'stale or foreign DMA event')
        if event.tag in FAULTS:
            require(index == len(records)-1, 'no transition after quarantine')
            return Result('quarantined', index+1, event.tag)
        require(event.tag == ORDER[index], 'operation out of order: '+event.tag)
    if len(records) == len(ORDER):
        return Result('released-in-model', len(records), ORDER[-1])
    return Result('retained', len(records), records[-1].tag if records else None)
