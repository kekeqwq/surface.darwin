/* A3: one polling NVMe queue pair, NSID 1. Default build stops after GPT.
 * No interrupts, arbitrary LBA entry point, command passthrough, write or flush. */
#include "nvme_ro.h"
#ifdef DENALI_TCG_ROOT
#include "nvme_window.h"
#endif

enum { CAP = 0, INTMS = 0x0c, CC = 0x14, CSTS = 0x1c, AQA = 0x24, ASQ = 0x28, ACQ = 0x30,
       DB = 0x1000, DEPTH = 16, DATA = 4 * RO_PAGE, HEADER = 92, ENTRY = 128 };
_Static_assert(2 + RO_TABLE / RO_PAGE * 2 < DEPTH, "single phase only");

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint64_t le64(const uint8_t *p) {
    return le32(p) | (uint64_t)le32(p + 4) << 32;
}
static bool equal(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; ++i) if (a[i] != b[i]) return false;
    return true;
}
static bool zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; ++i) if (p[i]) return false;
    return true;
}
static uint32_t crc32(const uint8_t *p, size_t n) {
    uint32_t c = UINT32_MAX;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (unsigned j = 0; j < 8; ++j) c = (c >> 1) ^ ((0u - (c & 1u)) & 0xedb88320u);
    }
    return ~c;
}

static enum ro_status wait_ready(const struct ro_bus *b, uint32_t limit, bool on) {
    uint64_t start = b->micros(b->ctx);
    for (unsigned polls = 0; polls <= limit / 100; ++polls) {
        uint32_t state = b->read(b->ctx, CSTS);
        if (state == UINT32_MAX || (on && (state & 2))) return RO_FATAL;
        if ((state & 1) == (unsigned)on) return RO_OK;
        if (b->micros(b->ctx) - start >= limit) break;
        b->delay(b->ctx, 100);
    }
    return RO_TIMEOUT;
}

/* One command outstanding. The CQ phase flips at each wrap. Never reuse a CID,
 * even in the longer-running TCG window build. The only IO opcode is Read. */
static enum ro_status issue(struct ro_probe *s, const struct ro_bus *b, unsigned q,
                            uint32_t op, uint32_t ns, uint32_t buffer, uint32_t d10, uint32_t d11, uint32_t d12) {
    if (q > 1 || s->tail[q] >= (q ? 0xae00u : 4u) || (q ? (op != 2 || ns != 1 || buffer != DATA) :
        !((op == 6 && buffer == DATA) || (op == 5 && buffer == 3 * RO_PAGE) ||
          (op == 1 && buffer == 2 * RO_PAGE)))) return RO_ARGUMENT;
    unsigned index = s->tail[q]++;
    unsigned slot = index % DEPTH, next = (slot + 1) % DEPTH;
    unsigned phase = (1u ^ ((index / DEPTH) & 1u)) << 16;
    unsigned cid = (q ? 0x5200 : 0x4100) + index;
    unsigned sq = q * 2 * RO_PAGE + slot * 64;
    unsigned cq = (q * 2 + 1) * RO_PAGE + slot * 16;
    uint64_t prp = b->device_address + buffer;
    uint32_t words[16] = {op | (cid << 16), ns, 0, 0, 0, 0, (uint32_t)prp, (uint32_t)(prp >> 32),
                          0, 0, d10, d11, d12, 0, 0, 0};
    for (unsigned i = 0; i < 64; ++i) b->arena[sq+i] = (uint8_t)(words[i/4] >> (8*(i%4)));
    if (buffer == DATA) {
        for (unsigned i = 0; i < RO_PAGE; ++i) b->arena[DATA+i] = 0;
        b->sync(b->ctx, DATA, RO_PAGE, true);
    }
    b->sync(b->ctx, sq, 64, true);
    b->reg(b->ctx, DB + 2 * q * s->stride, next);
    uint64_t start = b->micros(b->ctx);
    for (unsigned polls = 0; polls <= s->timeout_us / 20; ++polls) {
        b->sync(b->ctx, cq, 16, false);
        uint32_t status = le32(b->arena + cq + 12);
        if ((status & 0x10000u) == phase) {
            if (status != (cid | phase) || le32(b->arena + cq + 8) != ((q << 16) | next))
                return RO_COMPLETION;
            b->reg(b->ctx, DB + (2*q+1) * s->stride, next);
            if (buffer == DATA) b->sync(b->ctx, DATA, RO_PAGE, false);
            if (q) ++s->reads;
            return RO_OK;
        }
        if (b->read(b->ctx, CSTS) & 2) return RO_FATAL;
        if (b->micros(b->ctx) - start >= s->timeout_us) break;
        b->delay(b->ctx, 20);
    }
    return RO_TIMEOUT;
}

#define CHECK(call) do { enum ro_status rc_ = (call); if (rc_ != RO_OK) return rc_; } while (0)

static enum ro_status read_gpt(struct ro_probe *s, const struct ro_bus *b, const struct ro_expect *e) {
    const uint64_t end = e->lbas - 1, low = 2 + RO_TABLE / e->block, high = end - RO_TABLE / e->block - 1;
    uint8_t *page = b->arena + DATA;
    for (unsigned backup = 0; backup < 2; ++backup) {
        uint64_t head = backup ? end : 1, table = backup ? high + 1 : 2;
        CHECK(issue(s, b, 1, 2, 1, DATA, (uint32_t)head, (uint32_t)(head >> 32), 0));
        uint32_t check = le32(page + 16), array_crc = le32(page + 88);
        for (unsigned i = 16; i < 20; ++i) page[i] = 0;
        if (!equal(page, (const uint8_t *)"EFI PART", 8) || le32(page+8) != 0x10000 || le32(page+12) != HEADER ||
            crc32(page, HEADER) != check || le32(page+20) || !zero(page+HEADER, e->block-HEADER) ||
            le64(page+24) != head || le64(page+32) != (backup ? 1 : end) || le64(page+40) != low ||
            le64(page+48) != high || zero(page+56, 16) || le64(page+72) != table ||
            le32(page+80) != RO_TABLE/ENTRY || le32(page+84) != ENTRY) return RO_HEADER;
        if (backup && !equal(s->guid, page+56, 16)) return RO_HEADER;
        for (unsigned i = 0; i < 16; ++i) s->guid[i] = page[56+i];
        for (unsigned off = 0; off < RO_TABLE; off += RO_PAGE) {
            uint64_t lba = table + off / e->block;
            CHECK(issue(s, b, 1, 2, 1, DATA, (uint32_t)lba, (uint32_t)(lba >> 32), RO_PAGE/e->block-1));
            if (backup && !equal(s->table+off, page, RO_PAGE)) return RO_ARRAY;
            if (!backup) for (unsigned i = 0; i < RO_PAGE; ++i) s->table[off+i] = page[i];
        }
        if (crc32(s->table, RO_TABLE) != array_crc) return RO_ARRAY;
    }
    unsigned parts = 0;
    for (unsigned i = 0; i < RO_TABLE; i += ENTRY) {
        const uint8_t *p = s->table+i;
        if (zero(p, ENTRY)) continue;
        uint64_t first = le64(p+32), last = le64(p+40);
        if (zero(p, 16) || zero(p+16, 16) || equal(p+16, s->guid, 16) ||
            first < low || first > last || last > high) return RO_ENTRY;
        for (unsigned j = 0; j < i; j += ENTRY) {
            const uint8_t *prev = s->table+j;
            if (zero(prev, 16)) continue;
            if (equal(prev+16, p+16, 16) || (first <= le64(prev+40) && last >= le64(prev+32))) return RO_ENTRY;
        }
        ++parts;
    }
    if (!parts) return RO_ENTRY;
    s->parts = parts;
    return RO_OK;
}

static enum ro_status scan(struct ro_probe *s, const struct ro_bus *b, const struct ro_expect *e) {
    CHECK(wait_ready(b, s->timeout_us, true));
    const uint8_t *id = b->arena + DATA;
    CHECK(issue(s, b, 0, 6, 0, DATA, 1, 0, 0));
    unsigned len = 40;
    while (len && (id[24+len-1] == ' ' || !id[24+len-1])) --len;
    /* NN bounds the highest valid namespace ID; it is not an active namespace count. */
    if (!len || le32(id+516) < 1) return RO_IDENTIFY;
    for (unsigned i = 0; i < len; ++i) if (!e->model[i] || (uint8_t)e->model[i] != id[24+i]) return RO_IDENTIFY;
    if (e->model[len]) return RO_IDENTIFY;
#ifdef DENALI_TCG_ROOT
    if (!equal(id+4, (const uint8_t *)"C2Synthetic         ", 20)) return RO_IDENTIFY;
#endif
    CHECK(issue(s, b, 0, 6, 1, DATA, 0, 0, 0));
    unsigned fmt = id[26];
    if (le64(id) != e->lbas || le64(id+8) != e->lbas || fmt > 15 || fmt > id[25] || (id[29] & 7)) return RO_IDENTIFY;
    const uint8_t *lbaf = id + 128 + 4*fmt;
    if (lbaf[0] || lbaf[1] || lbaf[2] != (e->block == 512 ? 9 : 12)) return RO_IDENTIFY;
    uint32_t qsize = ((DEPTH-1) << 16) | 1;
    CHECK(issue(s, b, 0, 5, 0, 3*RO_PAGE, qsize, 1, 0));
    CHECK(issue(s, b, 0, 1, 0, 2*RO_PAGE, qsize, 0x10001, 0));
    return read_gpt(s, b, e);
}

static enum ro_status begin(struct ro_probe *s, const struct ro_bus *b, const struct ro_expect *e) {
    if (!s || !b || !e || !e->model || !b->read || !b->reg || !b->micros || !b->delay || !b->sync ||
        !b->arena || b->bytes < RO_ARENA || !b->device_address || (b->device_address & (RO_PAGE-1)) ||
        b->device_address > UINT64_MAX - RO_ARENA || (e->block != 512 && e->block != 4096) ||
        e->lbas < 4 + 2 * RO_TABLE / e->block || e->lbas > UINT64_MAX/e->block) return RO_ARGUMENT;
    if (__atomic_exchange_n(&s->claimed, 1, __ATOMIC_ACQ_REL)) return RO_BUSY;
    s->quiesced = true;
    uint32_t lo = b->read(b->ctx, CAP), hi = b->read(b->ctx, CAP+4);
    if ((lo & 0xffff) < DEPTH-1 || !(hi & (1u << 5)) || (hi & 15) > 4 || (hi & 0xf0000)) return RO_CAP;
    s->stride = 4u << (hi & 15);
    s->timeout_us = (lo >> 24) * 500000u;
    if (s->timeout_us < 5000000u) s->timeout_us = 5000000u;
    if (s->timeout_us > 10000000u) return RO_CAP;
    b->reg(b->ctx, INTMS, UINT32_MAX);
    b->reg(b->ctx, CC, 0);
    CHECK(wait_ready(b, s->timeout_us, false));
    for (unsigned i = 0; i < RO_ARENA; ++i) b->arena[i] = 0;
    b->sync(b->ctx, 0, RO_ARENA, true);
    b->reg(b->ctx, AQA, ((DEPTH-1) << 16) | (DEPTH-1));
    for (unsigned i = 0; i < 2; ++i) {
        uint64_t address = b->device_address + i*RO_PAGE;
        unsigned reg = i ? ACQ : ASQ;
        b->reg(b->ctx, reg, (uint32_t)address);
        b->reg(b->ctx, reg+4, (uint32_t)(address >> 32));
    }
    s->quiesced = false;
    b->reg(b->ctx, CC, 1 | (6u<<16) | (4u<<20));
    return scan(s, b, e);
}

static enum ro_status stop(struct ro_probe *s, const struct ro_bus *b, enum ro_status result) {
    b->reg(b->ctx, CC, 0);
    if (wait_ready(b, s->timeout_us, false) != RO_OK) {
        s->parts = 0;
        return RO_QUARANTINE;
    }
    s->quiesced = true;
    return result;
}

#ifndef DENALI_TCG_ROOT
enum ro_status denali_ro_scan(struct ro_probe *s, const struct ro_bus *b, const struct ro_expect *e) {
    enum ro_status result = begin(s, b, e);
    if (result == RO_ARGUMENT || result == RO_BUSY || s->quiesced) return result;
    return stop(s, b, result);
}
#else
/* Exactly one 16 MiB synthetic partition, including its type, GUID, role, label,
 * attributes and both bounds. The real machine cannot match this contract. */
static bool scratch(const struct ro_probe *p) {
    static const uint8_t disk[16] = {[14] = 3, [15] = 231};
    static const uint8_t part[128] = {
        [15] = 107, [31] = 7, [33] = 0x80, [40] = 0xff, [41] = 0xff,
        [56] = 'C', [58] = '2', [60] = 'R', [62] = 'o', [64] = 'o', [66] = 't'
    };
    return p->parts == 1 && equal(p->guid, disk, 16) && equal(p->table, part, sizeof(part));
}
enum ro_status denali_window_open(struct ro_window *w, const struct ro_bus *bus) {
    if (!w || !bus) return RO_ARGUMENT;
    const struct ro_expect e = {"QEMU NVMe Ctrl", ROOT_SECTORS, 512};
    enum ro_status rc = begin(&w->probe, bus, &e);
    if (rc == RO_ARGUMENT || rc == RO_BUSY || w->probe.quiesced) return rc;
    if (rc != RO_OK || !scratch(&w->probe)) return stop(&w->probe, bus, rc == RO_OK ? RO_ENTRY : rc);
    w->bus = *bus;
    w->online = true;
    return RO_OK;
}
enum ro_status denali_window_close(struct ro_window *w) {
    if (!w || !w->online) return RO_ARGUMENT;
    w->online = false;
    return stop(&w->probe, &w->bus, RO_OK);
}
enum ro_status denali_window_read(struct ro_window *w, uint32_t page, void *output) {
    if (!w || !w->online || !output || page >= ROOT_PAGES) return RO_ARGUMENT;
    enum ro_status rc = issue(&w->probe, &w->bus, 1, 2, 1, DATA, ROOT_LBA + 8 * page, 0, 7);
    if (rc != RO_OK) return denali_window_close(w) == RO_OK ? rc : RO_QUARANTINE;
    for (unsigned i = 0; i < RO_PAGE; ++i) ((uint8_t *)output)[i] = w->bus.arena[DATA+i];
    return RO_OK;
}
#endif
