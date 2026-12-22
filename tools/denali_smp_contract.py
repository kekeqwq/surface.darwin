"""Pure host oracle for a future two-core Denali observation stream.

The observer supplying the records must establish the events independently.
Constructing records that match this oracle is not evidence of actual hardware.
"""
from dataclasses import dataclass

from r0 import require

TARGET = {'same-cluster': 0x100, 'cross-cluster': 0x10000}
TIMER_PPI = 27
IPI_SGI = 0


@dataclass(frozen=True)
class Event:
    sequence: int
    kind: str
    cpu: int
    value: int


@dataclass(frozen=True)
class Result:
    cpu_on_returned: bool
    secondary_executed: bool
    secondary_timer_delivered: bool
    ipi_round_trip: bool
    count: int


def expected(pair):
    require(type(pair) is str and pair in TARGET, 'unreviewed topology')
    boot, peer = 0, TARGET[pair]
    return (
        ('cpu_on_request', boot, peer),
        ('cpu_on_return', boot, 0),
        ('secondary_entry', peer, peer),
        ('redistributor_ready', peer, peer),
        ('timer_programmed', peer, TIMER_PPI),
        ('timer_handler_entered', peer, TIMER_PPI),
        ('ipi_to_peer', boot, peer),
        ('ipi_handler_entered', peer, IPI_SGI),
        ('ipi_to_boot', peer, boot),
        ('ipi_handler_entered', boot, IPI_SGI),
    )


# The secondary may execute before the primary observes the SMC return;
# likewise IRQ chains can interleave. Only enforce real prerequisites.
AFTER = ((), (0,), (0,), (2,), (3,), (4,), (3,), (6,), (7,), (8,))


def verify(pair, events):
    """Accept coherent partial observations without inferring a missing event."""
    sequence = {row: i for i, row in enumerate(expected(pair))}
    require(type(events) is tuple and len(events) <= len(sequence), 'unbounded SMP observations')
    proved = set()
    for index, seen in enumerate(events):
        require(type(seen) is Event and type(seen.sequence) is int and seen.sequence == index+1 and
                type(seen.cpu) is int and type(seen.value) is int and type(seen.kind) is str,
                f'malformed SMP observation at {index+1}')
        phase = sequence.get((seen.kind, seen.cpu, seen.value))
        require(phase is not None and phase not in proved and set(AFTER[phase]) <= proved,
                f'foreign, repeated or premature SMP observation at {index+1}')
        proved.add(phase)
    return Result(1 in proved, 2 in proved, 5 in proved, 9 in proved, len(events))


def sgi_value(pair):
    """Expected GICv3 SGI0 register value, not proof a write or delivery occurred."""
    expected(pair)
    aff = TARGET[pair]
    aff2, aff1, aff0 = (aff >> 16) & 255, (aff >> 8) & 255, aff & 255
    return aff2 << 32 | aff1 << 16 | (1 << aff0)
