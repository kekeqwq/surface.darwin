/* Fail-closed test monitor for the optional RamBlock persistence interface.
 * The static kernel linker refuses absent weak imports. Mode 0 is volatile;
 * a second negotiation or ANY store operation is a fatal test failure. */
#ifndef DENALI_TCG_APFS
#error "only for volatile TCG APFS"
#endif
#include <IOKit/IOLib.h>
extern "C" {
unsigned native_ufs_store_mode(void) {
    static unsigned negotiated;
    if (__atomic_exchange_n(&negotiated, 1, __ATOMIC_RELAXED)) panic("TCG APFS: duplicate negotiation");
    return 0;
}
unsigned native_ufs_store_gpt_check(void) { panic("TCG APFS: unexpected GPT access"); }
int native_ufs_store_open(uint64_t, uint64_t *, const char **) { panic("TCG APFS: unexpected store open"); }
int native_ufs_store_read(uint64_t, uint32_t, void *) { panic("TCG APFS: unexpected store read"); }
int native_ufs_store_write(uint64_t, uint32_t, const void *) { panic("TCG APFS: unexpected store write"); }
int native_ufs_store_write_cached(uint64_t, uint32_t, const void *) { panic("TCG APFS: unexpected cached write"); }
int native_ufs_store_sync(void) { panic("TCG APFS: unexpected store sync"); }
}
