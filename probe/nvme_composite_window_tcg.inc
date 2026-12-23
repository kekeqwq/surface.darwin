/* Private virt-ro derivative; stock and physical builds do not include this. */
extern "C" __attribute__((noinline, used)) void denali_ro_result(unsigned status, unsigned parts,
                                                               unsigned reads, unsigned quiesced) {
    IOLog("Denali TCG window: status=%u parts=%u reads=%u quiesced=%u\n", status, parts, reads, quiesced);
}
#ifdef DENALI_COMPOSITE_PUBLISH
extern "C" unsigned denali_composite_publish(void);
extern "C" unsigned denali_composite_guest_read(uint32_t page, void *out) {
    if (!device.window.online) return RO_ARGUMENT;
    unsigned status = denali_composite_read(&device.window, page, out);
    if (!device.window.online) release(device, device.window.probe);
    return status;
}
#endif

extern "C" void denali_ro_start(void) {
    unsigned requested = 0;
    if (!PE_parse_boot_argn("denali-tcg-ro", &requested, sizeof(requested)) || requested != 1 ||
        __atomic_exchange_n(&started, 1, __ATOMIC_ACQ_REL)) return;
    Session &s = device;
    unsigned status = inspect(s);
#ifdef DENALI_COMPOSITE_PUBLISH
    if (status == RO_OK) status = denali_composite_publish();
    denali_ro_result(status, s.window.probe.parts, s.window.probe.reads, s.window.probe.quiesced);
    // The native matching jobs may still read after successful publication.
    // Keep the bounded read-only window live until this terminal guest exits.
    if (status != RO_OK) {
        if (s.window.online) denali_composite_close(&s.window);
        release(s, s.window.probe);
    }
#else
    static uint8_t page[RO_PAGE];
    if (status == RO_OK) {
        if (denali_composite_read(&s.window, COMPOSITE_APFS_PAGES, page) != RO_ARGUMENT ||
            denali_composite_read(&s.window, UINT32_MAX, page) != RO_ARGUMENT) status = 109;
        for (unsigned i = 0; status == RO_OK && i < 38; ++i) {
            unsigned pos = i == 1 ? COMPOSITE_APFS_PAGES-1 : i*17;
            status = denali_composite_read(&s.window, pos, page);
            if (i == 0 && status == RO_OK && memcmp(page, denali_composite_nxsb, RO_PAGE)) status = 110;
        }
        if (s.window.online) {
            unsigned closed = denali_composite_close(&s.window);
            if (closed != RO_OK) status = closed;
        }
        if (denali_composite_read(&s.window, 0, page) != RO_ARGUMENT) status = 111;
    }
    release(s, s.window.probe);
    denali_ro_result(status, s.window.probe.parts, s.window.probe.reads, s.window.probe.quiesced);
#endif
}
