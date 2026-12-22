/* Host-only bus. Every submitted command is inspected, including failed requests.
 * Input is two synthetic GPT copies from test_disk.py; no drive access. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nvme_ro.h"
#ifdef DENALI_TCG_COMPOSITE
#include "nvme_composite.h"
#ifdef DENALI_TCG_COMPOSITE_WINDOW
#include "nvme_composite_window.h"
#endif
static uint8_t composite_page[RO_PAGE];
#endif
#ifdef DENALI_TCG_ROOT
#include "nvme_window.h"
#endif

static uint8_t arena[RO_ARENA], primary[RO_TABLE+RO_PAGE], backup[RO_TABLE+RO_PAGE];
static const uint64_t dma = UINT64_C(0xa00000000);
#if !defined(DENALI_TCG_ROOT) && !defined(DENALI_TCG_COMPOSITE_WINDOW)
static struct ro_probe probe;
#endif
static struct ro_expect expected = {"TestDevice", 0, 0};
enum fault { NONE, BAD_CID, BAD_HEAD, BAD_QID, BAD_STATUS, NO_CQE, CFS, LOST_RESET,
             BAD_MODEL, WRONG_SIZE, BAD_LBAF, METADATA, NO_NS, BAD_CAP, LOST_CLOCK, BAD_SERIAL, STALE };
struct mock { enum fault fault; unsigned admin, reads, enabled, doors; uint64_t now; bool ready; };

static void put32(uint8_t *d, uint32_t x) { memcpy(d, &x, 4); }
static void put64(uint8_t *d, uint64_t x) { memcpy(d, &x, 8); }
static uint32_t get32(const uint8_t *p) { uint32_t x; memcpy(&x, p, 4); return x; }
static uint64_t get64(const uint8_t *p) { uint64_t x; memcpy(&x, p, 8); return x; }
#ifdef DENALI_TCG_COMPOSITE_WINDOW
static uint32_t composite_expected_page(unsigned index) {
    return index == 1 ? COMPOSITE_APFS_PAGES-1 : 17*index;
}
#endif
static uint32_t status(void *ctx, uint32_t off) {
    struct mock *m = ctx;
    if (off == 0) return m->fault == BAD_CAP ? 0 : 0x010003ff;
    if (off == 4) return 1u << 5;
    assert(off == 0x1c);
    return m->ready ? (m->fault == CFS ? 3 : 1) : 0;
}
static void mmio(void *ctx, uint32_t off, uint32_t v) {
    struct mock *m = ctx;
    if (off == 0x14) {
        if (v) { assert(v == 0x460001u); ++m->enabled; m->ready = true; }
        else if (m->fault != LOST_RESET) m->ready = false;
        return;
    }
    if (off < 0x1000) {
        switch (off) {
            case 0x0c: assert(v == UINT32_MAX); break;
            case 0x24: assert(v == 0x000f000f); break;
            case 0x28: assert(v == (uint32_t)dma); break;
            case 0x30: assert(v == (uint32_t)dma+RO_PAGE); break;
            case 0x2c: case 0x34: assert(v == dma >> 32); break;
            default: assert(0);
        }
        return;
    }
    assert(m->ready && off <= 0x100c && off % 4 == 0);
    ++m->doors;
    unsigned q = (off-0x1000)/8;
    unsigned index = q ? m->reads : m->admin;
    if (off & 4) { assert(v == index%16); return; }
    assert(v == (index+1)%16);
    uint8_t *sq = arena + q*2*RO_PAGE + 64*(index%16), *cq = arena + (q*2+1)*RO_PAGE + 16*(index%16);
    uint8_t *result = arena + 4*RO_PAGE;
    unsigned op = get32(sq) & 0xffff, cid = get32(sq) >> 16;
    uint64_t buffer = get64(sq+24);
    assert(!get64(sq+32));
    if (!q) {
        ++m->admin;
        assert(m->admin <= 4);
        if (v == 1) {
            assert(op == 6 && get32(sq+40) == 1 && !get32(sq+4) && buffer == dma+4*RO_PAGE);
            memset(result+4, ' ', 60);
#ifdef DENALI_TCG_COMPOSITE
            memcpy(result+4, m->fault == BAD_SERIAL ? "DifferentID" : "C2Composite", 11);
#else
            memcpy(result+4, m->fault == BAD_SERIAL ? "DifferentID" : "C2Synthetic", 11);
#endif
            const char *model = m->fault == BAD_MODEL ? "FakeDevice" : expected.model;
            memcpy(result+24, model, strlen(model));
            put32(result+516, m->fault == NO_NS ? 0 : 256);
        } else if (v == 2) {
            assert(op == 6 && !get32(sq+40) && get32(sq+4) == 1 && buffer == dma+4*RO_PAGE);
            put64(result, expected.lbas + (m->fault == WRONG_SIZE)); put64(result+8, expected.lbas);
            result[26] = m->fault == BAD_LBAF ? 16 : 0;
            result[128] = m->fault == METADATA ? 8 : 0;
            result[130] = expected.block == 512 ? 9 : 12;
        } else {
            assert(op == (v == 3 ? 5u : 1u) && buffer == dma+(v == 3 ? 3 : 2)*RO_PAGE);
            assert(get32(sq+40) == 0x000f0001 && get32(sq+44) == (v == 3 ? 1u : 0x10001u));
        }
    } else {
        assert(op == 2 && m->admin == 4 && get32(sq+4) == 1 && buffer == dma+4*RO_PAGE);
        unsigned block = expected.block, n = m->reads++, page = n%5;
        uint64_t end = expected.lbas-1, lba = get64(sq+40);
        assert(cid == 0x5200+n);
        if (n >= 10) {
#ifdef DENALI_TCG_ROOT
            assert(get32(sq+48) == 7 && lba >= ROOT_LBA && lba < ROOT_LBA + ROOT_PAGES*8u && !(lba%8));
            memset(result, (int)((lba-ROOT_LBA)/8), RO_PAGE);
            if (m->fault == STALE) return;
#elif defined(DENALI_TCG_COMPOSITE)
            assert(get32(sq+48) == 7);
#ifndef DENALI_TCG_COMPOSITE_WINDOW
            assert(n == 10);
#endif
            if (n == 10) {
                assert(lba == COMPOSITE_APFS_LBA);
                memcpy(result, composite_page, RO_PAGE);
#ifdef DENALI_TCG_COMPOSITE_WINDOW
            } else {
                uint32_t pos = composite_expected_page(n-11);
                assert(lba == COMPOSITE_APFS_LBA + (uint64_t)pos*8 && pos < COMPOSITE_APFS_PAGES);
                if (m->fault == STALE) return;
                if (!pos) memcpy(result, composite_page, RO_PAGE);
                else memset(result, (int)(pos & 255), RO_PAGE);
#endif
            }
#else
            assert(0);
#endif
        } else if (!page) {
            assert(!get32(sq+48));
            assert(lba == (n ? end : 1));
            memcpy(result, n ? backup+RO_TABLE : primary, block);
        } else {
            assert(get32(sq+48) == RO_PAGE/block-1);
            unsigned skip = (page-1)*RO_PAGE;
            assert(lba == (n < 5 ? 2 : end-RO_TABLE/block) + skip/block);
            memcpy(result, (n < 5 ? primary+block : backup) + skip, RO_PAGE);
        }
        if (m->fault == NO_CQE || m->fault == LOST_CLOCK) return;
        if (m->fault == BAD_CID) ++cid;
    }
    put32(cq+8, ((q ^ (q && m->fault == BAD_QID)) << 16) | (v + (q && m->fault == BAD_HEAD)));
    put32(cq+12, (index/16%2 ? 0u : 0x10000u) | cid | (q && m->fault == BAD_STATUS ? 0x20000 : 0));
}
static uint64_t micros(void *ctx) { return ((struct mock *)ctx)->now; }
static void delay(void *ctx, unsigned us) {
    struct mock *m = ctx;
    if (m->fault != LOST_CLOCK) m->now += us*100u;
}
static void sync_dma(void *ctx, size_t off, size_t len, bool publish) {
    (void)ctx; (void)publish;
    assert(off <= RO_ARENA && len && len <= RO_ARENA-off);
}
#ifdef DENALI_TCG_ROOT
static void window_test(enum fault fault, enum ro_status wanted) {
    struct mock m = {.fault=fault == BAD_SERIAL ? fault : NONE};
    struct ro_bus bus = {&m, status, mmio, sync_dma, micros, delay, arena, dma, sizeof(arena)};
    static struct ro_window w;
    memset(&w, 0, sizeof(w));
    uint8_t data[RO_PAGE];
    assert(denali_window_read(&w, 0, data) == RO_ARGUMENT && !m.doors);
    assert(denali_window_open(&w, &bus) == wanted);
    if (wanted != RO_OK) {
        assert(!m.ready && !w.online && w.probe.quiesced && m.reads <= 10);
        return;
    }
    assert(m.reads == 10 && w.online && !w.probe.quiesced);
    assert(denali_window_open(&w, &bus) == RO_BUSY && m.enabled == 1 && w.online);
    assert(denali_window_read(&w, ROOT_PAGES, data) == RO_ARGUMENT);
    assert(denali_window_read(&w, UINT32_MAX, data) == RO_ARGUMENT);
    assert(denali_window_read(&w, 0, NULL) == RO_ARGUMENT && m.reads == 10);
    for (unsigned i = 0; i < 54; ++i) {
        unsigned page = i == 1 ? ROOT_PAGES-1 : 17*i;
        assert(denali_window_read(&w, page, data) == RO_OK);
        for (unsigned j = 0; j < RO_PAGE; ++j) assert(data[j] == (uint8_t)page);
    }
    m.fault = fault;
    assert(m.reads == 64);
    if (fault == NONE || fault == LOST_RESET) {
        assert(denali_window_close(&w) == (fault == NONE ? RO_OK : RO_QUARANTINE));
    } else {
        memset(data, 0x7b, RO_PAGE);
        assert(denali_window_read(&w, 0, data) == (fault == STALE ? RO_TIMEOUT : RO_COMPLETION));
        for (unsigned i = 0; i < RO_PAGE; ++i) assert(data[i] == 0x7b);
    }
    unsigned doors = m.doors;
    assert(!w.online && w.probe.quiesced == (fault != LOST_RESET));
    assert(denali_window_read(&w, 0, data) == RO_ARGUMENT && denali_window_open(&w, &bus) == RO_BUSY);
    assert(m.doors == doors);
}
#elif defined(DENALI_TCG_COMPOSITE_WINDOW)
static void window_composite_test(enum ro_status wanted, unsigned initial, enum fault late) {
    struct mock m = {.fault=wanted == RO_IDENTIFY ? BAD_SERIAL : NONE};
    struct ro_bus bus = {&m, status, mmio, sync_dma, micros, delay, arena, dma, sizeof(arena)};
    static struct ro_composite_window w;
    memset(&w, 0, sizeof(w));
    expected.model = "QEMU NVMe Ctrl";
    uint8_t tmp[RO_PAGE];
    assert(denali_composite_read(&w, 0, tmp) == RO_ARGUMENT && !m.doors);
    enum ro_status rc = denali_composite_open(&w, &bus);
    assert(rc == wanted && m.reads == initial && w.probe.reads == initial);
    if (rc != RO_OK) {
        assert(!w.online && !m.ready && w.probe.quiesced && w.probe.parts == 0);
        return;
    }
    assert(w.online && m.ready && !w.probe.quiesced && w.probe.parts == 2);
    unsigned previous = m.doors;
    assert(denali_composite_open(&w, &bus) == RO_BUSY);
    assert(denali_composite_read(&w, COMPOSITE_APFS_PAGES, tmp) == RO_ARGUMENT);
    assert(denali_composite_read(&w, UINT32_MAX, tmp) == RO_ARGUMENT);
    assert(denali_composite_read(&w, 0, NULL) == RO_ARGUMENT);
    assert(denali_composite_read(&w, 0, arena) == RO_ARGUMENT);
    assert(denali_composite_read(&w, 0, &w) == RO_ARGUMENT && previous == m.doors);
    for (unsigned i = 0; i < 38; ++i) {
        uint32_t page = composite_expected_page(i);
        assert(denali_composite_read(&w, page, tmp) == RO_OK);
        if (!page) assert(!memcmp(tmp, composite_page, RO_PAGE));
        else for (unsigned j = 0; j < RO_PAGE; ++j) assert(tmp[j] == (uint8_t)page);
    }
    assert(m.reads == 49);
    m.fault = late;
    if (late == STALE) {
        memset(tmp, 0x7b, sizeof(tmp));
        assert(denali_composite_read(&w, composite_expected_page(38), tmp) == RO_TIMEOUT);
        assert(m.reads == 50 && w.probe.reads == 49);
        for (unsigned i = 0; i < RO_PAGE; ++i) assert(tmp[i] == 0x7b);
    } else {
        if (late == NONE) {
            w.probe.tail[1] = 0xae00u; /* artificial exhausted-CID negative control */
            assert(denali_composite_read(&w, 0, tmp) == RO_ARGUMENT && m.reads == 49);
        }
        assert(denali_composite_close(&w) == (late == LOST_RESET ? RO_QUARANTINE : RO_OK));
    }
    assert(!w.online && w.probe.quiesced == (late != LOST_RESET));
    previous = m.doors;
    assert(denali_composite_read(&w, 0, tmp) == RO_ARGUMENT);
    assert(denali_composite_close(&w) == RO_ARGUMENT);
    assert(denali_composite_open(&w, &bus) == RO_BUSY && m.doors == previous);
}
#elif defined(DENALI_TCG_COMPOSITE)
static void composite_test(enum ro_status wanted, unsigned reads) {
    struct mock m = {.fault=wanted == RO_IDENTIFY ? BAD_SERIAL : NONE};
    struct ro_bus bus = {&m, status, mmio, sync_dma, micros, delay, arena, dma, sizeof(arena)};
    expected.model = "QEMU NVMe Ctrl";
    struct ro_expect bad_capacity = expected;
    bad_capacity.lbas--;
    assert(denali_ro_scan(&probe, &bus, &bad_capacity) == RO_ARGUMENT && !m.doors);
    enum ro_status rc = denali_ro_scan(&probe, &bus, &expected);
    assert(rc == wanted && probe.parts == (rc == RO_OK ? 2u : 0u));
    assert(probe.quiesced && !m.ready && m.reads == reads && probe.reads == reads);
    unsigned prior = m.doors;
    assert(denali_ro_scan(&probe, &bus, &expected) == RO_BUSY && m.doors == prior);
    printf("status=%u reads=%u quiesced=1\n", rc, reads);
}
#else
static void test(enum fault fault, enum ro_status wanted, unsigned count) {
    struct mock m = {.fault=fault};
    struct ro_bus bus = {&m, status, mmio, sync_dma, micros, delay, arena, dma, sizeof(arena)};
    memset(&probe, 0, sizeof(probe));
    enum ro_status rc = denali_ro_scan(&probe, &bus, &expected);
    if (rc != wanted) fprintf(stderr,"fault %u wanted %u got %u\n", fault, wanted, rc);
    assert(rc == wanted && probe.parts == count);
    assert(probe.quiesced == (fault != LOST_RESET) && m.ready == (fault == LOST_RESET));
    if (rc == RO_OK) assert(m.admin == 4 && m.reads == 10 && probe.reads == 10);
    if (rc == RO_IDENTIFY || rc == RO_CAP || rc == RO_FATAL) assert(m.reads == 0);
    if (rc == RO_COMPLETION || rc == RO_TIMEOUT) assert(m.reads == 1 && probe.reads == 0);
    unsigned issued = m.doors;
    /* A late CQE does not allow re-entry, even following a successful reset. */
    put32(arena+3*RO_PAGE+12, 0x15200);
    assert(denali_ro_scan(&probe, &bus, &expected) == RO_BUSY && m.doors == issued);
}
#endif
int main(int argc, char **argv) {
    assert(argc == 5);
    expected.block = (uint32_t)strtoul(argv[1], NULL, 10);
    expected.lbas = strtoull(argv[2], NULL, 10);
    assert(expected.block == 512 || expected.block == 4096);
    size_t bytes = RO_TABLE + expected.block;
    assert(fread(primary, 1, bytes, stdin) == bytes && fread(backup, 1, bytes, stdin) == bytes);
#ifdef DENALI_TCG_COMPOSITE
    assert(fread(composite_page, 1, RO_PAGE, stdin) == RO_PAGE);
#endif
    assert(getchar() == EOF);
    enum ro_status wanted = (enum ro_status)atoi(argv[3]);
#ifdef DENALI_TCG_ROOT
    expected.model = "QEMU NVMe Ctrl";
    window_test(NONE, wanted);
    if (wanted == RO_OK) {
        window_test(BAD_SERIAL, RO_IDENTIFY);
        window_test(BAD_CID, RO_OK);
        window_test(STALE, RO_OK);
        window_test(LOST_RESET, RO_OK);
    }
#elif defined(DENALI_TCG_COMPOSITE_WINDOW)
    unsigned reads = (unsigned)atoi(argv[4]);
    window_composite_test(wanted, reads, NONE);
    if (wanted == RO_OK) {
        window_composite_test(wanted, reads, STALE);
        window_composite_test(wanted, reads, LOST_RESET);
    }
    printf("status=%u reads=%u quiesced=1\n", wanted, reads);
#elif defined(DENALI_TCG_COMPOSITE)
    composite_test(wanted, (unsigned)atoi(argv[4]));
#else
    test(NONE, wanted, (unsigned)atoi(argv[4]));
    if (wanted == RO_OK) {
        for (unsigned f = BAD_CID; f <= BAD_STATUS; ++f) test((enum fault)f, RO_COMPLETION, 0);
        test(NO_CQE, RO_TIMEOUT, 0); test(LOST_CLOCK, RO_TIMEOUT, 0);
        test(LOST_RESET, RO_QUARANTINE, 0); test(CFS, RO_FATAL, 0); test(BAD_CAP, RO_CAP, 0);
        for (unsigned f = BAD_MODEL; f <= NO_NS; ++f) test((enum fault)f, RO_IDENTIFY, 0);
    }
#endif
    return 0;
}
