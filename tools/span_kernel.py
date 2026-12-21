"""Check XNU's receipt, page-by-page exclusions and later page sources against one accepted EFI map."""
import guard
import span_image as s
from r0 import require
from span_window import LIMIT, total

EARLY = 0x604003c4  # EL1t, DAIF masked
LATE = 0x60400204
CPP = '_OSRuntimeInitializeCPP'
STATIC = '_ml_static_mfree'
# Inner __KLD, __KLDDATA, outer __LINKEDIT and __BOOTDATA in this fileset, in release order.
RETURNED = ((0x531c000, 4), (0x8724000, 8), (0x5d3c000, 0x2620), (0x872c000, 0xd4))


def memory(layout, start):
    size = s.SIZE-layout.usable
    sane = layout.usable-(s.TOP+0x57000-s.PA)
    # XNU stores (base, end), not the flattened tree's (base, length).
    return (s.BANK, s.END-s.BANK, s.PA, s.SIZE, s.VA, s.SIZE, s.TOP, start, LIMIT, 12,
            s.SIZE, layout.usable, layout.usable, sane, layout.usable, 0, 0, 0, 0, size, s.TOP, s.TOP,
            len(layout.excluded), *(x for pair in layout.excluded for x in pair))


def pages(trace, layout):
    trace.expect('_initialize_ram_ranges', EARLY)
    avail = trace.pop('available', EARLY, 6)
    start = avail[0]
    withheld = total(layout.excluded)
    free = (LIMIT-start-withheld)//s.PAGE
    require(s.TOP+0x57000 < start < s.PA+s.HEAD and not start % s.PAGE and
            avail == (start, start, LIMIT, withheld, free, free), 'initial first_avail, excluded bytes or available pages')
    # vm_page_bootstrap steals the buckets/locks and then pmap_startup allocates the linear 48 B array.
    array = start+0x140000
    trace.expect('_pmap_startup', EARLY, array, free-(array-start)//s.PAGE)
    n = (LIMIT-array+s.PAGE+47)//(s.PAGE+48)
    first = array//s.PAGE+(n*48+s.PAGE-1)//s.PAGE
    entries = LIMIT//s.PAGE-first
    marks = withheld//s.PAGE
    queued = entries-marks
    require(0 <= n-entries <= 1 and s.TOP < first*s.PAGE <= s.PA+s.HEAD, 'linear array allocation outside head')
    trace.expect('enumerate', None, first, queued)
    # Canonical RLE comparison includes the exact first/last page of every run.
    for pa, size, excluded in layout.decisions(first*s.PAGE):
        trace.expect('pages', None, pa//s.PAGE, size//s.PAGE, excluded)
    counts = (LIMIT, 0, first, entries, marks, queued)
    trace.expect('counted', EARLY, *counts)
    aperture = [x for a, b, bad in layout.decisions(s.TOP) for x in (a, b, 1-bad)]
    trace.expect('_pmap_init', EARLY, *memory(layout, start), *aperture)
    return counts, {'initial_available_pages': free, 'array_entries_used': entries, 'queued_at_startup': queued}


def proxy(trace):
    trace.expect(guard.UNPACK, 0x60400bc4)
    a, b, key, var, inner = guard.SET_CHAIN
    provider, symbol, value, lr = trace.pop(a, 0x400bc4, 4)
    require(lr == trace.pc['init_set_result'], 'wrong boot-args caller')
    trace.expect(b, 0x4003c4, provider, symbol, value, trace.pc[a]+16)
    owner, name, obj = trace.pop(key, 0x804003c4, 3)
    handler, other, entry = trace.pop(var, 0x20400bc4, 3)
    # The observer checked the actual boot-args C string at each of the three uses.
    identities = {provider, symbol, value, name, handler}
    require(owner == provider and entry == obj == value and other == name and len(identities) == 5 and
            all(p >= 0xfffffff000000000 for p in identities), 'CHRP provider, name or value identity')
    trace.expect(inner, EARLY, handler, name, value)
    trace.expect('init_set_result', EARLY, 1)


def reclaim(trace):
    # All four runs precede the end of machine_lockdown. Each new page goes on the deferred list;
    # neither the direct canonical path nor a call to pmap_adopt_outside_page is allowed here.
    received = 0
    for index, (offset, count) in enumerate(RETURNED):
        if index == 3:
            trace.expect('_machine_lockdown', LATE)
            trace.expect(STATIC, 0x80400204, 0, received)
        trace.expect(STATIC, 0x80400204, count*s.PAGE, received)
        trace.expect('reclaimed', None, (s.PA+offset)//s.PAGE, count)
        received += count
    trace.expect('_vm_page_free_list', LATE, 1, 0, trace.pc['released'], received)
    trace.expect('released', 0x20400204, received)
    return received


def search(trace, counts, returned, layout):
    for name in ('_PE_lockdown_iokit', '_StartIOKitMatching'):
        trace.expect(name, LATE)
    for _ in range(25):
        trace.expect(CPP, LATE)
    trace.expect('__ZN6ArmCpu5startEP9IOService', 0x60400a04)
    for name in ('_bsd_init', '_bsd_bufferinit'):
        trace.expect(name, LATE)
    # Asynchronous IOKit start: try9 observed one additional C++ initializer
    # between buffer setup and autoconfiguration, with no peripheral events.
    late_cpp = bool(trace.rows and trace.rows[0][0] == CPP)
    if late_cpp:
        trace.expect(CPP, LATE)
    trace.expect('_ml_unsafe_kernel_text', 0x20400204)
    trace.expect('_ml_unsafe_kernel_text', LATE)
    trace.expect('_IOKitBSDInit', LATE)
    state = trace.pop('_IOFindBSDRoot', LATE, 41)
    require(state[:6] == (*counts[:5], counts[5]+returned) and state[-6:] == (0, 0, returned, 1, 0, layout.usable),
            'later pages not explained by static returns, zero-length drop or outside adoption')
    cpu = state[6:-6]
    ticks = cpu[12]
    require(0 < ticks < 1 << 32 and cpu == (1, 1, 0x20000, *(0,)*9, ticks, ticks, *(0,)*15),
            'ArmCpu registration, GIC, timers, IPI, SMP or halt')
    trace.expect('end', None)
    return ticks, int(late_cpp)


def verify(trace, layout, data):
    args = layout.boot_sha
    copy = data['const_boot_args']
    va = s.VA+copy-s.PA
    trace.expect('_arm_init', 0x600003c4, s.VA+s.BOOT-s.PA, 0xfc54793d, s.BOOT, s.TREE, args, layout.tree_sha)
    trace.expect('_PE_init_platform', 0x600003c4, 0, va, va, copy, args)
    trace.expect('_ml_unsafe_kernel_text_init', 0x60000bc4)
    trace.expect('_arm_vm_init', EARLY, 0, va, s.BANK, s.END-s.BANK, args)
    trace.expect('_pmap_bootstrap', 0x804003c4, *memory(layout, s.TOP+0x57000))
    trace.expect('_PE_init_platform', EARLY, 1)
    for name in ('_machine_startup', '_kernel_bootstrap', '_bsd_exec_setup', '_vm_page_bootstrap'):
        trace.expect(name, EARLY)
    counts, actual = pages(trace, layout)
    for name in ('_kernel_bootstrap_thread', '_source_corecrypto14_bootstrap'):
        trace.expect(name, 0x60400bc4)
    trace.expect('_PE_init_iokit', EARLY)
    trace.expect('_InitIOKit', 0x804003c4)
    trace.expect(CPP, EARLY)
    trace.expect('_iokit_post_constructor_init', 0xa04003c4)
    trace.expect(CPP, EARLY)
    trace.expect(CPP, EARLY)
    trace.expect('_source_corecrypto14_start_once', EARLY)
    proxy(trace)
    trace.expect('_ml_adopt_outside_memory', 0x60400bc4, *counts)
    trace.expect('_arm_vm_outside_range', EARLY, 0, trace.pc['_ml_adopt_outside_memory']+0x34)
    for n, name, flags in ((3, '_img4_interface_register', 0x60400604), (2, '_image4_v2_interface_register', 0x60400604),
                           (1, '_amfi_interface_register', 0x20400604), (6, '_trust_cache_runtime_init', LATE)):
        for _ in range(n):
            trace.expect(CPP, LATE)
        trace.expect(name, flags)
    trace.expect('_load_static_trust_cache', 0x40400204)
    trace.expect('_OSKextRemoveKextBootstrap', LATE)
    returned = reclaim(trace)
    actual['cpu0_timer_interrupts'], actual['late_cpp'] = search(trace, counts, returned, layout)
    return {'constant_boot_args_copy': True, 'aperture_pages_checked': (LIMIT-s.TOP)//s.PAGE,
            'aperture_unmapped_pages': counts[4], 'page_error_stores': counts[4], 'excluded_queue_calls': 0,
            'static_deferred_pages': returned, 'static_drop_calls': 1, 'static_drop_bytes': 0,
            'outside_pages_adopted': 0, 'outside_pages_refused': 0, 'boot_args_proxy_sets': 1, 'proxy_syncs': 0,
            'registered_cpus': 1, 'gic_ready': True, 'cpu0_timer_only': True, 'ipi': 0, 'smp': False,
            'required_cpp_initializations': 40, 'max_additional_cpp': 1, 'root_search': True}, actual
