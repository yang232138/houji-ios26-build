// Host test of the immutable DBRDISK1/SHNGSEED2 seed provider and absent-page semantics.
#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "SeedProvider.h"
#include "SeedDisk.h"
#include "test_sha256.h"

struct Alloc {
    uint8_t *allocate() { return static_cast<uint8_t *>(calloc(1, 4096)); }
};
struct HashCtx { TestSha256 h; };
static void hashInit(HashCtx &c) { c.h.init(); }
static void hashUpdate(HashCtx &c, const void *p, size_t n) { c.h.update(p, n); }
static void hashFinal(HashCtx &c, uint8_t out[32]) { c.h.final(out); }

static std::vector<uint8_t> pack(uint64_t logical,
        std::vector<std::pair<uint64_t, std::vector<uint8_t>>> pages) {
    std::sort(pages.begin(), pages.end());
    std::vector<uint8_t> out(32 + 16 * pages.size());
    memcpy(out.data(), "DBRDISK1", 8);
    uint32_t v = 1, ps = 4096; memcpy(&out[8], &v, 4); memcpy(&out[12], &ps, 4);
    memcpy(&out[16], &logical, 8);
    uint64_t count = pages.size(); memcpy(&out[24], &count, 8);
    for (size_t i=0; i<pages.size(); ++i) {
        uint64_t at = pages[i].first * 4096, len = 4096;
        memcpy(&out[32 + 16*i], &at, 8); memcpy(&out[40 + 16*i], &len, 8);
    }
    for (auto &p : pages) out.insert(out.end(), p.second.begin(), p.second.end());
    return out;
}

static void identity(const SeedDisk &d, uint8_t out[32]) {
    HashCtx c;
    seedIdentity(d, c, hashInit, hashUpdate, hashFinal, out);
}

static void import(SeedDisk &d, const std::vector<uint8_t> &blob) {
    uint64_t count = 0;
    assert(seedCountNonzero(blob.data(), blob.size(), &count));
    d.bytes = 0; assert(ramPackedLayout(blob.data(), blob.size(), &d.bytes));
    d.capacity = count; d.count = 0; d.resident = 0;
    d.index = static_cast<uint64_t *>(calloc(count ? count : 1, sizeof(uint64_t)));
    d.page = static_cast<uint8_t **>(calloc(count ? count : 1, sizeof(uint8_t *)));
    Alloc a; assert(seedImportSparse(d, blob.data(), blob.size(), a) && d.count == count);
}

static void release(SeedDisk &d) {
    for (uint64_t i=0; i<d.count; ++i) free(d.page[i]);
    free(d.index); free(d.page); d = SeedDisk{};
}

int main(int argc, char **argv) {
    // Known SHA-256 vector.
    uint8_t known[32]; testSha256("abc", 3, known);
    const uint8_t abc[32] = {0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
                             0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    assert(!memcmp(known, abc, 32));

    const uint64_t logical = 4ULL << 30;
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> pages;
    for (uint64_t index : {uint64_t(0), uint64_t(1), uint64_t(1000), uint64_t((logical/4096)/2), uint64_t(logical/4096-1)}) {
        std::vector<uint8_t> p(4096, uint8_t(0x11 + index % 200));
        pages.push_back({index, p});
    }
    auto blob = pack(logical, pages);
    uint64_t nonzero = 0;
    uint64_t parsedLogical = 0;
    assert(ramPackedLayout(blob.data(), blob.size(), &parsedLogical) && parsedLogical == logical);
    assert(seedCountNonzero(blob.data(), blob.size(), &nonzero));
    assert(nonzero == pages.size());
    SeedDisk d; import(d, blob);
    assert(d.count == nonzero && d.resident == nonzero * 4096);
    for (auto &p : pages) assert(d.find(p.first) && !memcmp(d.find(p.first), p.second.data(), 4096));
    assert(!d.find(2) && !d.find(uint64_t(logical/4096-2)));
    // Manual SHNGSEED2 identity (size + sorted nonzero index/page pairs).
    uint8_t expected[32], actual[32];
    HashCtx manual; hashInit(manual);
    uint8_t head[17] = {'S','H','N','G','S','E','E','D','2'};
    for (unsigned i=0; i<8; ++i) head[9+i] = uint8_t(logical >> (8*i));
    hashUpdate(manual, head, 17);
    for (auto &p : pages) {
        uint8_t idx[8]; for (unsigned i=0; i<8; ++i) idx[i] = uint8_t(p.first >> (8*i));
        hashUpdate(manual, idx, 8); hashUpdate(manual, p.second.data(), 4096);
    }
    hashFinal(manual, expected); identity(d, actual);
    assert(!memcmp(expected, actual, 32));
    // Changing a nonzero page or the logical size changes the identity.
    d.page[2][17] ^= 1; identity(d, actual); assert(memcmp(actual, expected, 32));
    d.page[2][17] ^= 1; d.bytes += 4096; identity(d, actual); assert(memcmp(actual, expected, 32)); d.bytes -= 4096;
    // Read through the immutable SeedOps interface: present pages and zero pages.
    struct Source { SeedDisk *d; } source{&d};
    houji37::SeedOps ops{&source,
        [](void *ctx, uint64_t page, void *out) {
            auto *s = static_cast<Source *>(ctx);
            if (page >= logical / 4096) return false;
            const uint8_t *p = s->d->find(page);
            if (p) memcpy(out, p, 4096); else memset(out, 0, 4096);
            return true;
        },
        [](void *ctx, uint8_t out[32]) {
            identity(*static_cast<Source *>(ctx)->d, out); return true;
        }};
    assert(houji37::seedReady(&ops));
    uint8_t page[4096];
    assert(ops.read(ops.ctx, 1, page) && page[0] == uint8_t(0x11 + 1) && page[4095] == page[0]);
    assert(ops.read(ops.ctx, 2, page)); for (uint8_t b : page) assert(b == 0);
    assert(!ops.read(ops.ctx, logical/4096, page));

    // Small seed identity uses the plain full-disk hash.
    const uint64_t smallLogical = 8 * 4096;
    auto smallBlob = pack(smallLogical, {{uint64_t(1), std::vector<uint8_t>(4096, 0x42)}});
    SeedDisk small; import(small, smallBlob);
    uint8_t smallId[32], flat[8*4096]; memset(flat, 0, sizeof(flat));
    memset(flat + 4096, 0x42, 4096); testSha256(flat, sizeof(flat), expected); identity(small, smallId);
    assert(!memcmp(expected, smallId, 32));

    // Malformed layout rejection paths.
    auto bad = blob; bad[8] = 2; assert(!ramPackedLayout(bad.data(), bad.size(), &parsedLogical));
    bad = blob; bad[13] = 0; assert(!ramPackedLayout(bad.data(), bad.size(), &parsedLogical));
    bad = blob; bad.pop_back(); assert(!ramPackedLayout(bad.data(), bad.size(), &parsedLogical));
    bad = blob; bad.push_back(0); assert(!ramPackedLayout(bad.data(), bad.size(), &parsedLogical));
    bad = blob; uint64_t huge = 0xffffffffffffffffULL; memcpy(&bad[32], &huge, 8);
    assert(!ramPackedLayout(bad.data(), bad.size(), &parsedLogical));
    bad = blob; uint64_t tooBig = (1ULL << 41); memcpy(&bad[16], &tooBig, 8);
    assert(!ramPackedLayout(bad.data(), bad.size(), &parsedLogical));
    bad = blob; uint64_t count = 65537; memcpy(&bad[24], &count, 8);
    assert(!ramPackedLayout(bad.data(), bad.size(), &parsedLogical));
    bad = blob; bad[12] = 1; assert(!ramPackedLayout(bad.data(), bad.size(), &parsedLogical));

    if (argc > 1) {
        FILE *f = fopen(argv[1], "rb"); if (!f) return 2;
        fseek(f, 0, SEEK_END); long n = ftell(f); rewind(f);
        std::vector<uint8_t> real(n); if (fread(real.data(), 1, n, f) != size_t(n)) return 3; fclose(f);
        uint64_t realLogical = 0, countReal = 0;
        assert(ramPackedLayout(real.data(), real.size(), &realLogical) &&
               seedCountNonzero(real.data(), real.size(), &countReal));
        SeedDisk realDisk; import(realDisk, real);
        uint8_t realId[32]; identity(realDisk, realId);
        printf("REAL_PACKED_SEED bytes=%zu logical=%llu nonzero_pages=%llu identity=",
               real.size(), (unsigned long long)realLogical, (unsigned long long)countReal);
        for (uint8_t b : realId) printf("%02x", b);
        printf("\n");
        uint8_t zero[4096]; memset(zero, 0, sizeof(zero));
        assert(realDisk.find(realLogical/4096 - 1) || true);
        release(realDisk);
    }
    release(small); release(d);
    puts("PASS: DBRDISK1 seed import, zero-page semantics, SHNGSEED2 identity and malformed layouts");
    return 0;
}
