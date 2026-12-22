/* Private virt-ro derivative; stock and physical builds do not include this. */
extern "C" __attribute__((noinline, used)) void denali_ro_result(unsigned status, unsigned parts,
                                                               unsigned reads, unsigned quiesced) {
    IOLog("Denali TCG window: status=%u parts=%u reads=%u quiesced=%u\n", status, parts, reads, quiesced);
}
extern "C" void denali_ro_start(void) {
    unsigned requested = 0;
    if (!PE_parse_boot_argn("denali-tcg-ro", &requested, sizeof(requested)) || requested != 1 ||
        __atomic_exchange_n(&started, 1, __ATOMIC_ACQ_REL)) return;
    static uint8_t page[RO_PAGE];
    Session &s = device;
    unsigned status = inspect(s);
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
}
