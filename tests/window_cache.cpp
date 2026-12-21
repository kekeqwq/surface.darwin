// Host only. A planned SHNGROOT header and one real read-only App window, never a disk device.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <openssl/sha.h>
#include "verified_root.h"
#include "VerifiedTableCache.h"
#include "RootTransportLayout.h"

extern "C" int vr_host_open(const uint8_t *, size_t, const uint8_t *, uint64_t, vr_view *);
extern "C" int vr_host_open_header(const uint8_t *, size_t, const uint8_t *, uint64_t, vr_view *);
extern "C" int vr_host_block(const vr_view *, uint64_t, const void *, size_t);
static constexpr size_t page = 4096, appBytes = 52ull<<20, tableBytes = appBytes/128;
static_assert(kDataMax == 131072);
static constexpr uint64_t first = 256;
using IOReturn = int;
static constexpr int kIOReturnSuccess = 0, kIOReturnBadArgument = 1, kIOReturnIOError = 2;
static struct { uint64_t first, last; const char *stage; uint32_t magic0, magic1, manifest, windows; } gRootDiagnostic;
static uint8_t header[page], table[tableBytes];
static uint64_t span, tableLba;
static unsigned tableReads;

static bool sp11NvmeRootRange(uint64_t *start, uint64_t *end, const char **) {
    *start = first; *end = first + span/page - 1;
    return true;
}
static int hostRead4k(unsigned lun, uint64_t lba, uint32_t count, void *dst) {
    assert(!lun && count && count <= kDataMax/page);
    if (lba == first && count == 1) {
        memcpy(dst, header, page);
        return 0;
    }
    // No bytes at all exist here for the two system volumes or their tables.
    assert(tableLba && lba >= tableLba && lba-tableLba < tableBytes/page && count <= tableBytes/page-(lba-tableLba));
    memcpy(dst, table+(lba-tableLba)*page, count*page);
    ++tableReads;
    return 0;
}
#include "RootLayout.h"
#include "RootWindowRead.h"

static int digest(const void *data, size_t bytes, uint8_t out[32]) {
    return SHA256(static_cast<const uint8_t *>(data), bytes, out) == out;
}
// OpenSSL is the host provider. The extracted hasher needs only the digest callback, not signature validation.
using SHA384_CTX = SHA512_CTX;
static const vr_crypto vr_xnu_crypto{digest, nullptr};
#include "policy_table.inc"

struct Ops {
    bool held = false;
    void lock() { assert(!held); held = true; }
    void unlock() { assert(held); held = false; }
    void sleep(void *) { assert(false); } // no concurrent readers in this fixture
    void wakeup(void *) { assert(held); }
    bool sha256(const void *p, size_t n, uint8_t out[32]) { return digest(p, n, out); }
    bool readPage(const VrootTable &t, uint64_t index, void *dst) {
        assert(!held && index < t.pages);
        return !hostRead4k(0, t.firstLba+index, 1, dst);
    }
};
// RootWindowRead takes a separate snapshot lock. Compare bytes at the copy boundary after both verifiers run.
struct Reader {
    uint64_t base;
    const uint8_t *image;
    const vr_view &whole, &cached;
    VrootTableCache &cache;
    Ops &ops;
    VrootTable &t;
    uint64_t offset = 0, corrupt = UINT64_MAX;
    unsigned reads = 0, checked = 0, copies = 0;
    bool held = false;
    void lock() { assert(!held); held = true; }
    void unlock() { assert(held); held = false; }
    int read(uint64_t lba, uint32_t count, uint8_t *dst) {
        assert(held && count && count <= kDataMax/page && lba >= base && lba-base <= appBytes/page-count);
        ++reads;
        memcpy(dst, image+(lba-base)*page, count*page);
        if (corrupt >= lba-base && corrupt < lba-base+count) dst[(corrupt-(lba-base))*page] ^= 1;
        return 0;
    }
    int verify(uint64_t index, const uint8_t *src, size_t n) {
        assert(held && n == page);
        int result = vrootVerifyBlock(cache, ops, t, cached, index, src, n, &vr_xnu_crypto);
        assert(result == vr_host_block(&whole, index, src, n));
        ++checked;
        return result == VR_OK ? 0 : kIOReturnIOError;
    }
    uint64_t copy(uint64_t at, const uint8_t *src, uint64_t n) {
        assert(held && offset+at+n <= appBytes && !memcmp(image+offset+at, src, n));
        ++copies;
        return n;
    }
};
static void input(void *dst, size_t bytes) { assert(fread(dst, 1, bytes, stdin) == bytes); }

int main() {
    const char *reason = nullptr;
    RootLayout layout{};
    input(&span, sizeof(span));
    assert(span % (1<<20) == 0 && span > 16ull<<30 && span < 18ull<<30);
    for (unsigned status : {1, 2, 3, 4, 5, 6, 7, 0}) {
        input(header, sizeof(header));
        assert(findRootLayout(&layout, &reason) && !reason && layout.manifestStatus == status);
        if (status) assert(!layout.windows && !layout.objects && !layout.imageBytes);
    }
    assert(layout.windows == 3 && layout.objects == 3 && layout.imageBytes == span);
    gRootObjectBase = layout.userdataFirst*page;
    gRootObjects = layout.objects;
    memcpy(gRootObject, layout.object, sizeof(gRootObject));
    const char *names[] = {"OS", "SystemOS", "App"};
    uint64_t cursor = 1<<20, lba = 0;
    for (unsigned i = 0; i < 6; ++i) {
        const RootWindow &row = i < 3 ? layout.window[i] : layout.object[i-3];
        assert(row.offset == cursor && row.size && row.size%page == 0);
        cursor += (row.size+(1<<20)-1) & ~uint64_t((1<<20)-1);
        if (i < 3) {
            assert(!strcmp(row.name, names[i]));
            assert(policyTableLba(row.name, row.size/128, &lba));
            assert(lba == first+layout.object[i].offset/page && layout.object[i].size == row.size/128);
            assert(!policyTableLba(row.name, row.size/128-1, &lba));
        }
    }
    assert(cursor == span && !policyTableLba("Unknown", tableBytes, &lba));
    assert(layout.window[2].size == appBytes && policyTableLba("App", tableBytes, &tableLba));
    uint8_t key[VR_KEY_BYTES], sum[32];
    std::vector<uint8_t> image(appBytes), manifest(544+tableBytes), pageHashes(tableBytes/page*32);
    input(key, sizeof(key)); input(manifest.data(), 544); input(table, sizeof(table)); input(image.data(), image.size());
    assert(getchar() == EOF && !ferror(stdin));
    assert(readPolicyTable("App", manifest.data()+544, tableBytes) && tableReads == 4);
    assert(!memcmp(table, manifest.data()+544, sizeof(table)));
    vr_view whole{}, cached{}, unused{};
    assert(vr_host_open(manifest.data(), manifest.size(), key, 1, &whole) == VR_OK);
    assert(vr_host_open_header(manifest.data(), 544, key, 1, &cached) == VR_OK && !cached.hashes);
    assert(whole.image_bytes == image.size() && whole.block_count == image.size()/page && whole.generation == 1);
    assert(digest(image.data(), image.size(), sum) && !memcmp(sum, layout.window[2].sha256, 32));
    assert(!memcmp(sum, whole.image_sha256, 32) && !memcmp(cached.volume_uuid, whole.volume_uuid, 16));
    assert(digest(table, sizeof(table), sum) && !memcmp(sum, layout.object[2].sha256, 32));
    assert(!memcmp(sum, manifest.data()+88, 32));
    assert(vr_host_open(manifest.data(), 544, key, 1, &unused) == VR_FORMAT);
    auto bad = manifest;
    bad.back() ^= 1;
    assert(vr_host_open(bad.data(), bad.size(), key, 1, &unused) == VR_HASH_TABLE && !unused.hashes);
    bad = manifest;
    bad[160] ^= 1;
    assert(vr_host_open(bad.data(), bad.size(), key, 1, &unused) == VR_SIGNATURE && !unused.hashes);
    assert(vr_host_open(manifest.data(), manifest.size(), key, 2, &unused) == VR_FORMAT && !unused.hashes);
    std::vector<uint32_t> where(tableBytes/page);
    uint8_t outer[48], oracle[48];
    assert(hashPolicyTable(tableLba, tableBytes, gScratch, pageHashes.data(), manifest.data(), sum, outer));
    assert(tableReads == 8 && vrootSame(sum, manifest.data()+88, 32));
    assert(SHA384(manifest.data(), manifest.size(), oracle) && !memcmp(outer, oracle, 48));
    for (size_t i = 0; i < where.size(); ++i) {
        assert(digest(whole.hashes+i*page, page, sum) && !memcmp(sum, pageHashes.data()+i*32, 32));
    }
    VrootTable t{pageHashes.data(), where.data(), tableBytes, where.size(), tableLba};
    uint8_t memory[2*page];
    VrootCacheEntry entries[2]{};
    VrootTableCache cache{memory, entries, 2, 0, {}};
    Ops ops;
    auto verify = [&](size_t i) {
        return vrootVerifyBlock(cache, ops, t, cached, i, image.data()+i*page, page, &vr_xnu_crypto);
    };
    const auto absolute = gRootObjectBase+layout.window[2].offset;
    Reader reader{absolute/page, image.data(), whole, cached, cache, ops, t};
    auto window = [&](uint64_t sector, uint64_t count, int status, uint64_t done) {
        reader.offset = sector*512;
        auto result = ufsReadWindow(reader, absolute, appBytes, sector, count, gScratch);
        assert(!reader.held && !ops.held && result.status == status && result.done == done);
    };
    window(0, appBytes/512, 0, appBytes);
    assert(reader.reads == 416 && reader.copies == 416 && reader.checked == 13312);
    assert(cache.stats.misses == 104 && cache.stats.hits == 13208 && cache.stats.evictions == 102);
    assert(!cache.stats.failures && tableReads == 112 && !where[0]);
    table[0] ^= 1;
    assert(verify(0) == VR_HASH_TABLE && verify(127) == VR_HASH_TABLE && !where[0] && cache.stats.failures == 2);
    table[0] ^= 1;
    assert(verify(0) == VR_OK && where[0]);
    image[page-1] ^= 1;
    assert(verify(0) == VR_BLOCK && vr_host_block(&whole, 0, image.data(), page) == VR_BLOCK);
    image[page-1] ^= 1;
    assert(verify(0) == VR_OK && verify(whole.block_count) == VR_BLOCK);
    window(7, 2, 0, 1024);
    window(appBytes/512-1, 1, 0, 512);
    window(appBytes/512-1, 2, kIOReturnBadArgument, 0);
    window(0, 0, kIOReturnBadArgument, 0);
    assert(reader.reads == 418 && reader.copies == 418);
    reader.corrupt = 31;
    window(0, 512, kIOReturnIOError, 0);
    reader.corrupt = 32;
    window(0, 512, kIOReturnIOError, kDataMax);
    assert(reader.reads == 421 && reader.copies == 419);
    vrootTableDrop(cache, ops, t);
    for (auto slot : where) assert(!slot);
    puts("PASS: layout 3+3, 7 refusals; App 13312 blocks twice, 104 fills, 102 evictions, 2 refused fills");
}
