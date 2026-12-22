/* Only for the private, separately linked composite NVMe experiment. */
#ifndef DENALI_NVME_COMPOSITE_WINDOW_H
#define DENALI_NVME_COMPOSITE_WINDOW_H
#include "nvme_composite.h"

/* The original APFS physical store, not the full GPT partition's capacity. */
#define COMPOSITE_APFS_PAGES 997366u

/* Single serialized caller, zero-initialized non-stack state. No write API.
 * Keep DMA pinned on any outcome for which probe.quiesced is false. */
struct ro_composite_window {
    struct ro_probe probe;
    struct ro_bus bus;
    bool online;
};

#ifdef __cplusplus
extern "C" {
#endif
enum ro_status denali_composite_open(struct ro_composite_window *, const struct ro_bus *);
enum ro_status denali_composite_read(struct ro_composite_window *, uint32_t page, void *output);
enum ro_status denali_composite_close(struct ro_composite_window *);
#ifdef __cplusplus
}
#endif
#endif
