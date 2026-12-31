// U3.7 host test of Window35 sparse bitmap reads. Synthetic in-memory medium
// only: no image, UFS, NAND or real device identifier is used.
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <thread>
#include <vector>
#include "Window35.hpp"

using namespace houji35;

struct Fake {
    uint8_t id[32] = {1};
    uint8_t header[4096]{};
    uint8_t bits[bitmapBytes]{};
    bool bad = false, badSeed = false;
    uint64_t seedCalls = 0, headerReads = 0, pageReads = 0;
    std::map<uint64_t, std::vector<uint8_t>> overlay; // page index -> 4096 bytes
    uint8_t scratchPage[4096]{};

    bool authorized() const { return false; }
    bool identity(const uint8_t *p) const { return !memcmp(p, id, 32); }
    static uint8_t seedByte(uint64_t page, uint64_t off)
    {
        return uint8_t(page + off);
    }
    bool seed(uint64_t i, void *p)
    {
        ++seedCalls;
        if (badSeed || i >= count) return false;
        uint8_t *q = static_cast<uint8_t *>(p);
        for (uint64_t k = 0; k < 4096; ++k) q[k] = seedByte(i, k);
        return true;
    }
    bool read(uint64_t l, uint32_t n, void *p)
    {
        const uint64_t i = l - origin;
        if (bad || !n || i >= window || n > window - i) return false;
        uint8_t *q = static_cast<uint8_t *>(p);
        if (!i) {
            if (n != 1) return false;
            memcpy(q, header, 4096);
            ++headerReads;
            return true;
        }
        if (i < 33) {
            if (n != 1) return false;
            memcpy(q, bits + 4096 * (i - 1), 4096);
            return true;
        }
        for (uint32_t j = 0; j < n; ++j) {
            const uint64_t page = i - 33 + j;
            if (page >= count) return false;
            auto it = overlay.find(page);
            if (it == overlay.end()) memset(q + j * 4096, 0, 4096);
            else memcpy(q + j * 4096, it->second.data(), 4096);
        }
        ++pageReads;
        return true;
    }
    // The mock never grants a write; a Publish open must be refused.
    bool write(uint64_t, uint32_t, const void *)
    {
        fprintf(stderr, "unexpected write\n");
        return false;
    }
    bool sync() { return false; }
    uint8_t *scratch() { return scratchPage; }
    static constexpr uint64_t origin = 31457280 + dataStart;
};

static constexpr Geometry layout = {
    31457280, 31457280 + part - 1, 31457279, 31457280 + part,
    61951999, 0, 4096, true
};

static void fresh(Fake &s, const uint8_t *id = nullptr)
{
    s = Fake{};
    if (id) memcpy(s.id, id, 32);
    persist::encodeHeader(s.header, houji35::count, s.id, 1);
}

static void mark(Fake &s, uint64_t page)
{
    s.bits[page / 8] |= uint8_t(1u << (page % 8));
}

static void overlay(Fake &s, uint64_t page, uint8_t fill)
{
    s.overlay[page] = std::vector<uint8_t>(4096, fill);
    mark(s, page);
}

int main()
{
    Fake store;
    uint8_t bits[bitmapBytes], bounce[4096], buf[8192];
    using D = Disk<Fake>;

    // 1. Seed-only (all-zero bitmap): every page falls back to the immutable
    // seed; sequential and last-byte accesses are in bounds; writes are denied.
    fresh(store);
    {
        D d;
        assert(layout.ok());
        assert(d.open(Intent::Inspect, layout, store, store.id, bits, sizeof(bits), bounce));
        assert(d.state() == State::Inspect && d.ready() && !d.writable());
        assert(!memcmp(bits, store.bits, sizeof(bits)));
        assert(d.transfer(0, buf, 4097, 0) == 0);
        assert(buf[0] == Fake::seedByte(0, 0));
        assert(buf[4095] == Fake::seedByte(0, 4095));
        assert(buf[4096] == Fake::seedByte(1, 0));
        uint8_t tail = 0;
        assert(d.transfer(length - 1, &tail, 1, 0) == 0);
        assert(tail == Fake::seedByte(count - 1, 4095));
        assert(d.transfer(UINT64_MAX, buf, 2, 0) == EINVAL);
        assert(d.transfer(length - 1, buf, 2, 0) == EINVAL);
        assert(d.transfer(length, buf, 1, 0) == EINVAL);
        assert(d.transfer(0, nullptr, 1, 0) == EINVAL);
        assert(d.transfer(0, buf, 1, 1) == EROFS);
        assert(d.synchronize() == 0);
        // A second open on an already-active disk is refused.
        assert(!d.open(Intent::Inspect, layout, store, store.id, bits, sizeof(bits), bounce));
        // Repeated reads do not cache: the seed is consulted every time.
        const uint64_t before = store.seedCalls;
        assert(d.transfer(0, buf, 1, 0) == 0 && d.transfer(1, buf, 1, 0) == 0);
        assert(store.seedCalls == before + 2);
        assert(d.state() == State::Inspect);
    }

    // 2. Sparse bitmap: set bits read the overlay page, clear bits read the
    // seed; crossing a block boundary reads each page from its own source.
    fresh(store);
    overlay(store, 0, 0xAA);
    overlay(store, 1, 0xBB);
    overlay(store, 12345, 0xCC);
    overlay(store, count - 1, 0xDD);
    {
        D d;
        assert(d.open(Intent::Inspect, layout, store, store.id, bits, sizeof(bits), bounce));
        assert(d.state() == State::Inspect);
        assert(!memcmp(bits, store.bits, sizeof(bits)));
        assert(d.transfer(0, buf, 4096, 0) == 0 && buf[0] == 0xAA && buf[4095] == 0xAA);
        assert(d.transfer(4096, buf, 4096, 0) == 0 && buf[0] == 0xBB);
        assert(d.transfer(4095, buf, 2, 0) == 0 && buf[0] == 0xAA && buf[1] == 0xBB);
        assert(d.transfer(12345ULL * 4096, buf, 4096, 0) == 0 && buf[0] == 0xCC);
        // 12346 is clear: it must come from the seed, not the overlay.
        assert(d.transfer(12346ULL * 4096, buf, 4096, 0) == 0);
        assert(buf[0] == Fake::seedByte(12346, 0));
        assert(d.transfer((count - 1) * 4096, buf, 4096, 0) == 0 && buf[0] == 0xDD);
        assert(d.transfer((count - 1) * 4096 + 4095, buf, 1, 0) == 0 && buf[0] == 0xDD);
        assert(d.transfer(0, buf, 1, 1) == EROFS);
    }

    // 3. Rejection paths before any medium access.
    fresh(store);
    {
        D d;
        uint8_t wrong[32];
        memcpy(wrong, store.id, 32);
        wrong[0] ^= 1;
        assert(!d.open(Intent::Inspect, layout, store, wrong, bits, sizeof(bits), bounce));
        assert(d.state() == State::Rejected);
        assert(d.transfer(0, buf, 1, 0) == EIO);
    }
    fresh(store);
    {
        // A zero identity is refused without touching the medium.
        memset(store.id, 0, sizeof(store.id));
        D d;
        assert(!d.open(Intent::Inspect, layout, store, store.id, bits, sizeof(bits), bounce));
        assert(d.state() == State::Rejected);
        assert(store.headerReads == 0);
    }
    fresh(store);
    {
        // Publish requires a write grant, which the sealed Inspect mock lacks.
        D d;
        assert(!d.open(Intent::Publish, layout, store, store.id, bits, sizeof(bits), bounce));
        assert(d.state() == State::Rejected);
    }
    fresh(store);
    {
        // Insufficient staging capacity is rejected before reading.
        D d;
        assert(!d.open(Intent::Inspect, layout, store, store.id, bits, sizeof(bits) - 1, bounce));
        assert(d.state() == State::Rejected && store.headerReads == 0);
    }

    // 4. Damaged header and a header bound to another seed both fail closed.
    fresh(store);
    {
        store.header[60] ^= 1; // CRC byte
        D d;
        assert(!d.open(Intent::Inspect, layout, store, store.id, bits, sizeof(bits), bounce));
        assert(d.state() == State::Failed);
        assert(d.transfer(0, buf, 1, 0) == EIO);
    }
    fresh(store);
    {
        store.id[0] = 2; // header was encoded with id {1}
        D d;
        assert(!d.open(Intent::Inspect, layout, store, store.id, bits, sizeof(bits), bounce));
        assert(d.state() == State::Failed);
    }

    // 5. Geometry rejection at every checked field.
    {
        Geometry g = layout;
        assert(g.ok());
        g = layout; ++g.first; assert(!g.ok());
        g = layout; g.nextFirst = g.last; assert(!g.ok());
        g = layout; ++g.maxLba; assert(!g.ok());
        g = layout; g.sector = 512; assert(!g.ok());
        g = layout; g.lun = 1; assert(!g.ok());
        g = layout; g.first = UINT64_MAX - 255; assert(!g.ok());
        g = layout; g.predecessorEnd = 0; assert(!g.ok());
        Medium<Fake> m{&store, Fake::origin, false};
        assert(!m.read(window - 1, 2, buf) && !m.write(0, 1, buf) && !m.write(UINT64_MAX, 1, buf));
    }

    // 6. Seed failure on read marks the disk Failed and refuses further access.
    fresh(store);
    {
        D d;
        assert(d.open(Intent::Inspect, layout, store, store.id, bits, sizeof(bits), bounce));
        store.badSeed = true;
        assert(d.transfer(0, buf, 1, 0) == EIO);
        assert(d.state() == State::Failed && !d.ready());
        const uint64_t calls = store.seedCalls;
        assert(d.transfer(0, buf, 1, 0) == EIO && store.seedCalls == calls);
    }

    // 7. Overlay page read failure also fails closed.
    fresh(store);
    overlay(store, 0, 0xAA);
    {
        D d;
        assert(d.open(Intent::Inspect, layout, store, store.id, bits, sizeof(bits), bounce));
        store.bad = true;
        assert(d.transfer(0, buf, 1, 0) == EIO);
        assert(d.state() == State::Failed);
    }

    // 8. Concurrent readers must be serialized by the controller lock; each
    // call still returns the page from the correct source.
    fresh(store);
    overlay(store, 0, 0xAA);
    overlay(store, 1, 0xBB);
    overlay(store, 12345, 0xCC);
    {
        D d;
        assert(d.open(Intent::Inspect, layout, store, store.id, bits, sizeof(bits), bounce));
        std::mutex lock;
        bool ok = true;
        std::vector<std::thread> threads;
        for (int t = 0; t < 4; ++t) {
            threads.emplace_back([&] {
                uint64_t offset = (t % 2) ? 0 : 4095;
                const uint8_t second = (t % 2) ? 0xAA : 0xBB;
                for (int i = 0; i < 1500 && ok; ++i) {
                    uint8_t local[2];
                    std::lock_guard<std::mutex> guard(lock);
                    if (d.transfer(offset, local, 2, 0) != 0 ||
                        local[0] != 0xAA || local[1] != second) {
                        ok = false;
                        break;
                    }
                }
            });
        }
        for (auto &t : threads) t.join();
        assert(ok);
        assert(d.state() == State::Inspect);
    }

    puts("PASS: U3.7 Window35 sparse bitmap, seed fallback, cross-block, bounds, failures and serialized concurrent reads");
    return 0;
}
