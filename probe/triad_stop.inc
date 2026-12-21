// Stop only at the terminal test boundary: preparation rollback or after the actual root ioctl and audit.
// No mount, authorization, retry or return-value substitution is performed here.
extern "C" __attribute__((noinline, used)) void denali_triad_stop(void) {
    if (!readLock) panic("Denali TCG triad: no session");
    IOLockLock(readLock);
    if (!live) panic("Denali TCG triad: already stopped");
    live = false;
    denali_tcg_close();
    denali_triad_event(13, native_ufs_verified_blocks, native_ufs_block_reads, native_ufs_block_failures);
    denali_triad_event(14, gVrootCache.stats.hits, gVrootCache.stats.reads, gVrootCache.stats.failures);
    denali_triad_event(15, gWindowRequests, gWindowBytes, native_ufs_integrity_failures);
    denali_triad_event(16, gVrootCache.count, gVrootCache.stats.evictions, gVrootCache.stats.waits);
    IOLockUnlock(readLock);
}

// Even a successful or unexpectedly skipped root authentication may not start userspace in this experiment.
extern "C" __attribute__((noinline, used)) void denali_triad_limit(void) {
    panic("Denali TCG triad: end of root audit");
}
