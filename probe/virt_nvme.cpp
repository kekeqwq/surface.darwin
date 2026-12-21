/* TCG virt,highmem=off only. No Surface addresses or runtime overrides.
 * Exactly one test device: QEMU NVMe at 00:03.0, synthetic namespace, coherent DMA. */
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include "nvme_ro.h"
#ifdef DENALI_TCG_ROOT
#include "nvme_window.h"
#endif

namespace {
struct Mapping {
    IOMemoryDescriptor *desc;
    IOMemoryMap *map;
    volatile uint32_t *ptr;
    bool open(uint64_t pa, unsigned length) {
        desc = IOMemoryDescriptor::withPhysicalAddress(pa, length, kIODirectionInOut);
        if (!desc || !(map = desc->map(kIOMapInhibitCache))) return false;
        ptr = reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());
        return ptr != nullptr;
    }
    void close() {
        if (map) map->release();
        if (desc) desc->release();
    }
};
struct Session {
    Mapping cfg, bar;
    IOBufferMemoryDescriptor *dma;
    bool prepared, enabled;
    uint32_t original;
#ifdef DENALI_TCG_ROOT
    ro_window window;
#else
    ro_probe probe;
#endif
};
static Session device;
static unsigned started;

uint32_t load(void *ctx, uint32_t off) {
    auto *s = static_cast<Session *>(ctx);
    uint32_t word = s->bar.ptr[off/4];
    __asm__ volatile("dsb sy" ::: "memory");
    return word;
}
void store(void *ctx, uint32_t off, uint32_t word) {
    auto *s = static_cast<Session *>(ctx);
    s->bar.ptr[off/4] = word;
    __asm__ volatile("dsb sy" ::: "memory");
}
void coherent(void *, size_t, size_t, bool) { __asm__ volatile("dsb sy" ::: "memory"); }
uint64_t now(void *) {
    uint64_t ticks = 0, ns = 0;
    clock_get_uptime(&ticks);
    absolutetime_to_nanoseconds(ticks, &ns);
    return ns / 1000;
}
void delay(void *, unsigned us) { IODelay(us); }

unsigned inspect(Session &s) {
    if (!s.cfg.open(0x3f018000, RO_PAGE)) return 101;
    volatile uint32_t *pci = s.cfg.ptr;
    if (pci[0] != 0x00101b36 || (pci[2] >> 8) != 0x010802) return 102;
    uint32_t low = pci[4];
    uint64_t bar = low & ~15u;
    if ((low & 7) != 4 || pci[5] || bar < 0x10000000 || bar > 0x3eff0000-0x2000 || (bar & 0x1fff)) return 103;
    if (!s.bar.open(bar, 0x2000)) return 104;
    s.dma = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
        (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous,
        RO_ARENA, 0xfffff000ULL);
    if (!s.dma || s.dma->prepare() != kIOReturnSuccess) return 105;
    s.prepared = true;
    IOByteCount span = 0;
    uint64_t pa = s.dma->getPhysicalSegment(0, &span, kIOMemoryMapperNone);
    if (pa < 0x40000000 || pa > 0x80000000-RO_ARENA || span < RO_ARENA || (pa & (RO_PAGE-1))) return 106;
    uint8_t *arena = static_cast<uint8_t *>(s.dma->getBytesNoCopy());
    if (!arena) return 107;
    s.original = pci[1] & 0xffff;
    pci[1] = s.original | 0x406;
    __asm__ volatile("dsb sy" ::: "memory");
    s.enabled = true;
    if ((pci[1] & 0x406) != 0x406) return 108;
    const ro_bus bus = {&s, load, store, coherent, now, delay, arena, pa, RO_ARENA};
#ifdef DENALI_TCG_ROOT
    return denali_window_open(&s.window, &bus);
#else
    const ro_expect expected = {"QEMU NVMe Ctrl", 131072, 512};
    return denali_ro_scan(&s.probe, &bus, &expected);
#endif
}
void release(Session &s, const ro_probe &probe) {
    if (s.enabled) {
        s.cfg.ptr[1] = probe.quiesced ? s.original : (s.original & ~4u);
        __asm__ volatile("dsb sy" ::: "memory");
    }
    // Never recycle an arena if the device could still DMA into it after a timeout.
    if (!probe.claimed || probe.quiesced) {
        if (s.prepared) s.dma->complete();
        if (s.dma) s.dma->release();
        s.bar.close();
        s.cfg.close();
    }
}
} // namespace

#ifdef DENALI_TCG_ROOT
extern "C" unsigned denali_tcg_open(void) {
    if (__atomic_exchange_n(&started, 1, __ATOMIC_ACQ_REL)) return RO_BUSY;
    unsigned status = inspect(device);
    if (status) release(device, device.window.probe);
    return status;
}
extern "C" unsigned denali_tcg_read(uint32_t page, void *out) {
    if (!device.window.online) return RO_ARGUMENT;
    unsigned rc = denali_window_read(&device.window, page, out);
    if (!device.window.online) release(device, device.window.probe);
    return rc;
}
extern "C" void denali_tcg_close(void) {
    if (!device.window.online) return;
    denali_window_close(&device.window);
    release(device, device.window.probe);
}
#else
extern "C" __attribute__((noinline, used)) void denali_ro_result(unsigned status, unsigned parts,
                                                               unsigned reads, unsigned quiesced) {
    IOLog("Denali TCG metadata: status=%u parts=%u reads=%u quiesced=%u\n", status, parts, reads, quiesced);
}
extern "C" void denali_ro_start(void) {
    unsigned requested = 0;
    if (!PE_parse_boot_argn("denali-tcg-ro", &requested, sizeof(requested)) || requested != 1 ||
        __atomic_exchange_n(&started, 1, __ATOMIC_ACQ_REL)) return;
    Session &s = device;
    unsigned status = inspect(s);
    release(s, s.probe);
    denali_ro_result(status, s.probe.parts, s.probe.reads, s.probe.quiesced);
}
#endif
