/* TCG fixture only. No caller-supplied LBA, namespace, length, geometry or disk selection. */
#ifndef DENALI_NVME_WINDOW_H
#define DENALI_NVME_WINDOW_H
#include "nvme_ro.h"
#ifndef DENALI_TCG_ROOT
#error Only for the separate synthetic root build
#endif
#define ROOT_PAGES 4096u
#define ROOT_LBA 32768u
#define ROOT_SECTORS 131072u
struct ro_window {
    struct ro_probe probe;
    struct ro_bus bus;
    bool online;
};
#ifdef __cplusplus
extern "C" {
#endif
/* The owner serializes calls and keeps the bus, including its DMA arena, alive. */
enum ro_status denali_window_open(struct ro_window *, const struct ro_bus *);
enum ro_status denali_window_read(struct ro_window *, uint32_t page, void *output);
enum ro_status denali_window_close(struct ro_window *);
unsigned denali_tcg_open(void);
unsigned denali_tcg_read(uint32_t, void *);
void denali_tcg_close(void);
#ifdef __cplusplus
}
#endif
#endif
