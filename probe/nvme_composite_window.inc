/* Included only by the isolated composite transport derivative. */
#include "nvme_composite_window.h"

_Static_assert(COMPOSITE_APFS_LBA + (uint64_t)COMPOSITE_APFS_PAGES*8 <= COMPOSITE_LAST+1,
               "APFS store exceeds the reviewed partition");

/* open_checked has already read both GPT copies and matched the first APFS
 * page byte for byte. On any error it either refused before opening or ran
 * stop(); the caller owns the DMA arena until quiesced. */
enum ro_status denali_composite_open(struct ro_composite_window *w, const struct ro_bus *bus) {
    if (!w || !bus) return RO_ARGUMENT;
    const struct ro_expect fixture = {"QEMU NVMe Ctrl", COMPOSITE_LBAS, 512};
    enum ro_status rc = open_checked(&w->probe, bus, &fixture);
    if (rc != RO_OK) return rc;
    w->bus = *bus;
    w->online = true;
    return RO_OK;
}

enum ro_status denali_composite_close(struct ro_composite_window *w) {
    if (!w || !w->online) return RO_ARGUMENT;
    w->online = false;
    return stop(&w->probe, &w->bus, RO_OK);
}

enum ro_status denali_composite_read(struct ro_composite_window *w, uint32_t page, void *output) {
    if (!w || !w->online || !output || page >= COMPOSITE_APFS_PAGES || w->probe.tail[1] >= 0xae00u)
        return RO_ARGUMENT;
    uintptr_t dst = (uintptr_t)output, arena = (uintptr_t)w->bus.arena, state = (uintptr_t)w;
    if (dst > UINTPTR_MAX-RO_PAGE || arena > UINTPTR_MAX-RO_ARENA || state > UINTPTR_MAX-sizeof(*w) ||
        (dst < arena+RO_ARENA && arena < dst+RO_PAGE) ||
        (dst < state+sizeof(*w) && state < dst+RO_PAGE)) return RO_ARGUMENT;
    uint64_t lba = COMPOSITE_APFS_LBA + (uint64_t)page*8;
    enum ro_status rc = issue(&w->probe, &w->bus, 1, 2, 1, DATA, (uint32_t)lba, (uint32_t)(lba >> 32), 7);
    if (rc != RO_OK) return denali_composite_close(w) == RO_OK ? rc : RO_QUARANTINE;
    for (unsigned i = 0; i < RO_PAGE; ++i) ((uint8_t *)output)[i] = w->bus.arena[DATA+i];
    return RO_OK;
}
