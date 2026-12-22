/* Fixed TCG test image only. Never included in the stock NVMe probe. */
#ifndef DENALI_NVME_COMPOSITE_H
#define DENALI_NVME_COMPOSITE_H
#include "nvme_ro.h"

#define COMPOSITE_LBAS UINT64_C(2000409264)
#define COMPOSITE_FIRST UINT64_C(2048)
#define COMPOSITE_LAST UINT64_C(2000408575)
#define COMPOSITE_APFS_LBA UINT64_C(2099200)

/* Linker-supplied identities from the reviewed synthetic fixture. */
extern const uint8_t denali_composite_guid[16];
extern const uint8_t denali_composite_entries[256];
extern const uint8_t denali_composite_nxsb[RO_PAGE];
#endif
