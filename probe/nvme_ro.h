/* Single-owner metadata probe. No general block API and no media write operation. */
#ifndef DENALI_NVME_RO_H
#define DENALI_NVME_RO_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RO_PAGE 4096u
#define RO_ARENA (5u * RO_PAGE)
#define RO_TABLE (128u * 128u)

enum ro_status {
    RO_OK, RO_ARGUMENT, RO_BUSY, RO_CAP, RO_TIMEOUT, RO_FATAL, RO_COMPLETION,
    RO_IDENTIFY, RO_HEADER, RO_ARRAY, RO_ENTRY, RO_QUARANTINE
};

/* Platform guarantees exclusive BAR access, a contiguous DMA mapping and cache coherence.
 * sync(..., true) publishes CPU changes; sync(..., false) acquires DMA results. */
struct ro_bus {
    void *ctx;
    uint32_t (*read)(void *, uint32_t);
    void (*reg)(void *, uint32_t, uint32_t);
    void (*sync)(void *, size_t, size_t, bool);
    uint64_t (*micros)(void *);
    void (*delay)(void *, unsigned);
    uint8_t *arena;
    uint64_t device_address;
    size_t bytes;
};
struct ro_expect {
    const char *model;
    uint64_t lbas;
    uint32_t block;
};
/* Caller supplies a zero-initialized, non-stack object. It can never be re-armed.
 * Keep the DMA allocation pinned unless quiesced, even on error. */
struct ro_probe {
    unsigned claimed, reads, parts;
    bool quiesced;
    uint32_t stride, timeout_us, tail[2];
    uint8_t guid[16], table[RO_TABLE];
};
#ifdef __cplusplus
extern "C" {
#endif
enum ro_status denali_ro_scan(struct ro_probe *, const struct ro_bus *, const struct ro_expect *);
#ifdef __cplusplus
}
#endif
#endif
