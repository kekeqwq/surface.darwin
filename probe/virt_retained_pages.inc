/* Private TCG read-only receiver, under the existing store lock. The scan is
 * not authoritative until inspect() compares the entire window to the claim.
 * Never pass later DMA contents to the consumer before rechecking every page. */
#if !DEVELOPMENT || !defined(DENALI_TCG_COMMIT) || !defined(DENALI_TCG_RETAINED_READER)
#error "not a board driver or writable ticket profile"
#endif
static uint8_t retainedHashes[Blocks][32];

static void retainedRemember(unsigned block, unsigned count) {
    for (unsigned i = 0; i < count; ++i) {
        SHA256_CTX h;
        SHA256_Init(&h);
        SHA256_Update(&h, scratch + i*Page, Page);
        SHA256_Final(retainedHashes[block+i], &h);
    }
}

static bool retainedRead(unsigned block, unsigned count, void *dst) {
    if (!qualified || failed || ctrl.allow_write || ctrl.fence_armed || block >= Blocks || !count ||
        count > Blocks-block || count > sizeof(scratch)/Page || !dst ||
        sp11_nvme_read(&ctrl, First + block*8, count*8, scratch)) return false;
    for (unsigned i = 0; i < count; ++i) {
        if (!matches(scratch + i*Page, Page, retainedHashes[block+i])) return false;
    }
    memcpy(dst, scratch, count*Page);
    return true;
}
