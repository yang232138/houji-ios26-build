// U3.7 host test of the production Data.inc admission path. Synthetic GPT,
// sparse UFS window and an in-memory immutable seed provider are used. No
// real serial, real GUIDs, device bytes, image, UFS or hardware is involved.
#include <sys/types.h>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>

#ifndef HOUJI35_HOST_TEST
#define HOUJI35_HOST_TEST 1
#endif
#include "test_sha256.h"
#include "U1Range.h"
#include "HoujiGptCheck.h"
#include "U2Discovery.h"

// Deterministic digest bridge used by the production admission helpers.
static int usbCacheSha256(const void *p, size_t n, uint8_t *out)
{
    testSha256(p, n, out);
    return 0;
}

#include "RootWindow.h"
#include "Window35.hpp"
#include "SeedProvider.h"

using IOLock = int;
using IOReturn = int;
static constexpr int kIOReturnSuccess = 0;

struct mdev_ops {
    int (*transfer)(void *, uint64_t, void *, size_t, int);
    int (*synchronize)(void *);
};

static struct { bool poisoned, ready; } gHost{false, true};
static bool gCacheReadOnly = true, u23UsbOk = true;
static int houji35_data_mode = 2, houji35_data_rdev = -1, u31Mode = 1;
static char houji35_data_device[9];
static houji_u2::Metadata u2Media;
static houji_u2::Gate u2Gate{};
static houji_u31::Reader u31Root;
static uint8_t u31Page[4096];
static volatile houji_u31::Pins u31Manifest = {};
static int mutex;
static IOLock *u31Lock = &mutex;

static int publishCount, registrations, reads;
static dev_t registeredDev = dev_t(-1);
static uint64_t registeredSize = 0;
static const mdev_ops *registeredOps = nullptr;
static void *registeredCtx = nullptr;

static bool cacheDmaObserved() { return !gHost.poisoned; }
static void IOLockLock(IOLock *v) { assert(v && !*v); *v = 1; }
static void IOLockUnlock(IOLock *v) { assert(v && *v); *v = 0; }
static dev_t mdevlookup(int devid) { return devid == 5 ? registeredDev : dev_t(-1); }
static dev_t mdevadd_ops(int devid, uint64_t size, const mdev_ops *ops, void *ctx)
{
    assert(devid == 5 && ops && ctx);
    ++registrations;
    registeredDev = dev_t(5);
    registeredSize = size;
    registeredOps = ops;
    registeredCtx = ctx;
    return registeredDev;
}
struct OSNumber {
    static OSNumber *withNumber(unsigned, unsigned) { static OSNumber n; return &n; }
    void release() {}
};
struct IOService {
    static void publishResource(const char *, OSNumber *) { ++publishCount; }
};

// Synthetic layout: userdata -> unixnu -> gap -> super_ext. These are not
// device values; the U3.7 identity tools are what verify the real GPT.
static constexpr uint32_t PD_USER_FIRST = 2260480;
static constexpr uint32_t PD_FIRST = 44650240;            // unixnu first
static constexpr uint32_t PD_USER_END = PD_FIRST - 1;
static constexpr uint32_t PD_SUPER_FIRST = 61427707;
static constexpr uint32_t PD_SUPER_LAST = 61951994;       // usableEnd
static constexpr uint32_t PD_WINDOW_FIRST = PD_FIRST + uint32_t(houji35::dataStart);

static const uint8_t unixType[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
static const uint8_t unixGuid[16] = {0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
                                     0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20};
static const uint8_t superType[16] = {0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,
                                      0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,0x30};
static const uint8_t superGuid[16] = {0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,
                                      0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,0x40};
static const uint8_t userType[16] = {0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,
                                     0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,0x50};
static const uint8_t userGuid[16] = {0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,
                                     0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,0x60};
static const uint8_t fillerType[16] = {0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,
                                       0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,0x70};
static const uint8_t fillerGuid[16] = {0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,
                                       0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f,0x80};

static uint8_t gSeedId[32];
static std::map<uint64_t, std::vector<uint8_t>> gWindow;
static uint8_t gBits[houji35::bitmapBytes];

static void be32(uint8_t *p, uint32_t v)
{
    p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16);
    p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}
static void hfsxHeader(uint8_t *h)
{
    be32(h, 0x48580005u);
    be32(h + 4, 0x00000100u);
    be32(h + 40, 4096);
    be32(h + 44, uint32_t(houji35::count));
}
static void putLabel(uint8_t *e, const char *name)
{
    for (unsigned i = 0; i < 36; ++i) {
        e[56 + 2 * i] = name[i] ? uint8_t(name[i]) : 0;
        e[57 + 2 * i] = 0;
        if (!name[i]) break;
    }
}
static void putEntry(uint8_t *e, const uint8_t *type, const uint8_t *guid,
                     uint64_t first, uint64_t last, const char *name)
{
    memcpy(e, type, 16);
    memcpy(e + 16, guid, 16);
    for (unsigned i = 0; i < 8; ++i) e[32 + i] = uint8_t(first >> (8 * i));
    for (unsigned i = 0; i < 8; ++i) e[40 + i] = uint8_t(last >> (8 * i));
    putLabel(e, name);
}

static void buildMedia()
{
    memset(&u2Media, 0, sizeof u2Media);
    for (unsigned i = 0; i < 4096; ++i) u2Media.header[i] = uint8_t(i * 7 + 3);
    for (unsigned i = 0; i < 4096; ++i) u2Media.backup[i] = uint8_t(i * 11 + 5);
    putEntry(u2Media.entries + 128 * 32, userType, userGuid, PD_USER_FIRST, PD_USER_END, "userdata");
    putEntry(u2Media.entries + 128 * 34, unixType, unixGuid,
             PD_FIRST, uint64_t(PD_FIRST) + houji35::part - 1, "unixnu");
    putEntry(u2Media.entries + 128 * 35, superType, superGuid,
             PD_SUPER_FIRST, PD_SUPER_LAST, "super_ext");
    u2Media.start = PD_USER_FIRST;
    u2Media.count = uint64_t(PD_USER_END) - PD_USER_FIRST + 1;
    u2Media.unixnu = 1;
}

static void buildPins(houji_u31::Pins &p)
{
    memset(&p, 0, sizeof p);
    memcpy(p.type, unixType, 16);
    memcpy(p.guid, unixGuid, 16);
    p.first = PD_FIRST;
    p.userdataEnd = PD_USER_END;
    memcpy(p.superType, superType, 16);
    memcpy(p.superGuid, superGuid, 16);
    p.superFirst = PD_SUPER_FIRST;
    p.superLast = PD_SUPER_LAST;
    testSha256(u2Media.header, 4096, p.primary);
    testSha256(u2Media.backup, 4096, p.peer);
    testSha256(u2Media.entries, houji_u2::tableBytes, p.entries);
    memset(p.volume, 0x5A, sizeof p.volume);
}

template <typename T>
static void writeVolatile(volatile T &dst, const T &src)
{
    volatile uint8_t *q = reinterpret_cast<volatile uint8_t *>(&dst);
    const uint8_t *p = reinterpret_cast<const uint8_t *>(&src);
    for (size_t i = 0; i < sizeof(T); ++i) q[i] = p[i];
}
template <typename T>
static void readVolatile(const volatile T &src, T &dst)
{
    const volatile uint8_t *q = reinterpret_cast<const volatile uint8_t *>(&src);
    uint8_t *p = reinterpret_cast<uint8_t *>(&dst);
    for (size_t i = 0; i < sizeof(T); ++i) p[i] = q[i];
}

static void setWindowBlock(uint64_t block, const uint8_t *data)
{
    gWindow[block] = std::vector<uint8_t>(data, data + 4096);
}
static void markPage(uint64_t page)
{
    gBits[page >> 3] |= uint8_t(1u << (page & 7));
}

static void buildWindow()
{
    gWindow.clear();
    memset(gBits, 0, sizeof gBits);
    uint8_t page[4096], header[4096];
    persist::encodeHeader(header, houji35::count, gSeedId, 1);
    setWindowBlock(0, header);
    // The first HFSX half comes from overlay page 0 (bit 0 set).
    memset(page, 0, sizeof page);
    hfsxHeader(page + 1024);
    markPage(0);
    setWindowBlock(33 + 0, page);
    // One ordinary overlay page.
    memset(page, 0xEE, sizeof page);
    markPage(12345);
    setWindowBlock(33 + 12345, page);
    // Bitmap blocks are copied after all bits are final.
    for (unsigned b = 0; b < 32; ++b) setWindowBlock(1 + b, gBits + b * 4096);
}

struct SeedCtx {
    uint8_t id[32];
    bool failTail = false;
};
static SeedCtx gSeed{};

// Defined after Data.inc includes SeedProvider.h.
static bool seedRead(void *ctx, uint64_t page, void *out);
static bool seedIdentity(void *ctx, uint8_t out[32]);
static const houji37::SeedOps gSeedOps = {&gSeed, seedRead, seedIdentity};

using namespace houji_u2;
static int hostRead4k(int lun, uint32_t lba, int n, void *p);
#include "Data.inc"

static void buildManifest()
{
    DataSeal s{};
    memcpy(s.seed, gSeedId, 32);
    testSha256(gWindow[0].data(), 4096, s.header);
    testSha256(gBits, sizeof gBits, s.bitmap);
    testSha256(gWindow[33].data() + 1024, 512, s.primary);
    uint8_t tail[4096];
    memset(tail, 0, sizeof tail);
    hfsxHeader(tail + 3072);
    testSha256(tail + 3072, 512, s.alternate);
    writeVolatile(u35Manifest, s);
}

static bool seedRead(void *ctx, uint64_t page, void *out)
{
    auto *s = static_cast<SeedCtx *>(ctx);
    uint8_t *b = static_cast<uint8_t *>(out);
    memset(b, 0, 4096);
    if (s->failTail && page == houji35::count - 1) return false;
    if (page == 0) {
        hfsxHeader(b + 1024);
        return true;
    }
    if (page == houji35::count - 1) {
        hfsxHeader(b + 3072);
        return true;
    }
    if (page == 777) {
        memset(b, 0x5A, 4096);
        return true;
    }
    if (page == 12346) {
        memset(b, 0x33, 4096);
        return true;
    }
    return true;
}
static bool seedIdentity(void *ctx, uint8_t out[32])
{
    memcpy(out, static_cast<SeedCtx *>(ctx)->id, 32);
    return true;
}

static bool submit(uint32_t lba, uint8_t opcode, uint8_t lun = 0, uint8_t n = 1, int dir = 2)
{
    uint8_t p[32] = {1, 0x40, lun};
    p[14] = uint8_t(n * 16);
    p[16] = opcode;
    for (int i = 0; i < 4; ++i) p[18 + i] = uint8_t(lba >> (24 - 8 * i));
    p[24] = n;
    return u2Gate.take(p, dir, 4096 * n);
}

static int hostRead4k(int lun, uint32_t lba, int n, void *p)
{
    ++reads;
    assert(lun == 0 && n == 1 && mutex);
    assert(submit(lba, 0x28));
    assert(lba >= PD_WINDOW_FIRST && lba - PD_WINDOW_FIRST < houji35::window);
    const uint64_t index = lba - PD_WINDOW_FIRST;
    auto it = gWindow.find(index);
    if (it == gWindow.end()) memset(p, 0, 4096);
    else memcpy(p, it->second.data(), 4096);
    return 0;
}

static void resetEnv()
{
    gHost.poisoned = false;
    gHost.ready = true;
    gCacheReadOnly = true;
    u23UsbOk = true;
    u31Mode = 1;
    u35Inspect = 1;
    houji35_data_mode = 2;
    houji35_data_rdev = -1;
    memset(houji35_data_device, 0, sizeof houji35_data_device);
    mutex = 0;
    u31Lock = &mutex;
    reads = registrations = publishCount = 0;
    registeredDev = dev_t(-1);
    registeredSize = 0;
    registeredOps = nullptr;
    registeredCtx = nullptr;
    memset(&u2Gate, 0, sizeof u2Gate);
    memset(&u31Root, 0, sizeof u31Root);
    u31Root.base = PD_FIRST + houji_u31::rootOffset;
    u31Root.online = true;
    u31Root.failed = false;
    u2Gate.rootFirst = PD_FIRST + houji_u31::rootOffset;
    u2Gate.dataFirst = PD_WINDOW_FIRST;
    memset(u31Page, 0, sizeof u31Page);
    gSeed = SeedCtx{};
    memcpy(gSeed.id, gSeedId, 32);
    buildMedia();
    buildWindow();
    houji_u31::Pins pins;
    buildPins(pins);
    writeVolatile(u31Manifest, pins);
    u35Port = NativeData{};
    u35Disk = houji35::Disk<NativeData>{};
    buildManifest();
    assert(u35Port.attachSeed(&gSeedOps));
}

static uint8_t text[2] = {0};

int main()
{
    static_assert(sizeof(houji_u31::Pins) == 208, "U3.7 Pins size");
    static_assert(sizeof(DataSeal) == 160, "DataSeal size");
    memset(gSeedId, 0xA1, sizeof gSeedId);

    // 1. No provider at all: admission fails before any UFS read.
    {
        resetEnv();
        u35Port = NativeData{};
        assert(!u35Port.authorized() && !u35Port.write(0, 1, text) && !u35Port.sync());
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && reads == 0 && publishCount == 0);
        assert(!mutex && !u31Root.failed && gCacheReadOnly);
    }
    // 2. Provider identity differs from the sealed seed digest.
    {
        resetEnv();
        gSeed.id[0] ^= 1;
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && reads == 0);
    }
    // 3. A zero seed pin is refused even if a provider exists.
    {
        resetEnv();
        DataSeal s;
        readVolatile(u35Manifest, s);
        memset(s.seed, 0, 32);
        writeVolatile(u35Manifest, s);
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && reads == 0);
    }
    // 4. super_ext neighbor pin mismatch is refused before any read.
    {
        resetEnv();
        houji_u31::Pins pins;
        buildPins(pins);
        pins.superFirst += 1;
        writeVolatile(u31Manifest, pins);
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && reads == 0);
    }
    // 5. Missing super_ext entry (entries digest matches the modified table).
    {
        resetEnv();
        putLabel(u2Media.entries + 128 * 35, "other_ext");
        houji_u31::Pins pins;
        buildPins(pins);
        writeVolatile(u31Manifest, pins);
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && reads == 0);
    }
    // 6. Intervening partition: super_ext is not the immediate successor.
    {
        resetEnv();
        putEntry(u2Media.entries + 128 * 36, fillerType, fillerGuid,
                 uint64_t(PD_FIRST) + houji35::part,
                 uint64_t(PD_FIRST) + houji35::part, "filler");
        houji_u31::Pins pins;
        buildPins(pins);
        writeVolatile(u31Manifest, pins);
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && reads == 0);
    }
    // 7. Missing unixnu entry is refused even when the parser count is forced.
    {
        resetEnv();
        putLabel(u2Media.entries + 128 * 34, "not_unix");
        houji_u31::Pins pins;
        buildPins(pins);
        writeVolatile(u31Manifest, pins);
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && reads == 0);
    }
    // 8. Sparse bitmap pin mismatch: read happens, then admission is denied
    // without destroying the read-only state.
    {
        resetEnv();
        u35Manifest.bitmap[0] ^= 1;
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && reads == 33);
        assert(!u31Root.failed && gCacheReadOnly && houji35_data_mode == 2);
    }
    // 9. Successful sparse admission, read-only registration and page reads.
    {
        resetEnv();
        const char *result = u35Publish();
        assert(!strcmp(result, "u35 md5 HFSX inspection only"));
        assert(registrations == 1 && publishCount == 1);
        assert(houji35_data_rdev == 5 && !strcmp(houji35_data_device, "/dev/md5"));
        assert(houji35_data_mode == 2);
        assert(!u31Root.failed && gCacheReadOnly && !gHost.poisoned && !mutex);
        assert(registeredCtx == &u35Disk && registeredOps &&
               registeredSize == houji35::length);
        assert(!u35Port.authorized() && !u35Port.write(0, 1, text) && !u35Port.sync());
        assert(!u35Disk.writable());
        // Registered read-only device: write is EROFS, sync is a no-op.
        assert(registeredOps->transfer(registeredCtx, 0, text, 1, 1) == EROFS);
        assert(registeredOps->synchronize(registeredCtx) == 0);

        uint8_t a[4096], b[512];
        assert(u35Transfer(&u35Disk, 0, a, 4096, 0) == 0);
        assert(a[1024] == 0x48 && a[1025] == 0x58 && a[1026] == 0 && a[1027] == 5);
        assert(u35Transfer(&u35Disk, 1024, b, 512, 0) == 0);
        assert(!memcmp(b, a + 1024, 512));
        // Last page is clear in the bitmap: it must come from the seed.
        assert(u35Transfer(&u35Disk, houji35::length - 4096, a, 4096, 0) == 0);
        assert(a[3072] == 0x48 && a[3073] == 0x58 && a[3075] == 5);
        // Overlay page 12345, seed pages 12346/777/888 (last is all zero).
        assert(u35Transfer(&u35Disk, 12345ULL * 4096, a, 4096, 0) == 0);
        assert(a[0] == 0xEE && a[4095] == 0xEE);
        assert(u35Transfer(&u35Disk, 12346ULL * 4096, a, 4096, 0) == 0);
        assert(a[0] == 0x33 && a[4095] == 0x33);
        assert(u35Transfer(&u35Disk, 777ULL * 4096, a, 4096, 0) == 0 && a[0] == 0x5A);
        assert(u35Transfer(&u35Disk, 888ULL * 4096, a, 4096, 0) == 0 && a[0] == 0);
        // Bounds and ownership refusals.
        assert(u35Transfer(&u35Disk, houji35::length - 1, a, 2, 0) == EINVAL);
        assert(u35Transfer(&u35Disk, 0, a, 1, 1) == EROFS);
        assert(u35Transfer(nullptr, 0, a, 1, 0) == ENXIO);
        assert(u35Sync(&u35Disk) == 0);
        assert(!u31Root.failed && gCacheReadOnly);
        // Corruption of the final gate fails closed and revokes read-only mode.
        gHost.poisoned = true;
        assert(u35Transfer(&u35Disk, 0, a, 1, 0) == EIO);
        assert(u31Root.failed && !gCacheReadOnly && houji35_data_mode == 2);
    }
    // 10. Bad HFSX magic with a matching pin: denied, no registration, no
    // destructive state change.
    {
        resetEnv();
        gWindow[33][1024] ^= 0xFF;
        DataSeal s;
        readVolatile(u35Manifest, s);
        testSha256(gWindow[33].data() + 1024, 512, s.primary);
        writeVolatile(u35Manifest, s);
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && publishCount == 0 && reads == 34);
        assert(!u31Root.failed && gCacheReadOnly && houji35_data_mode == 2);
    }
    // 11. Seed page read failure while checking the HFSX tail: denied and the
    // failure is recorded.
    {
        resetEnv();
        gSeed.failTail = true;
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && publishCount == 0 && reads == 34);
        assert(u31Root.failed && !gCacheReadOnly && houji35_data_mode == 2);
    }
    // 12. Window header is damaged but its pin matches: SHNGDATA check fails
    // closed.
    {
        resetEnv();
        gWindow[0][60] ^= 1;
        DataSeal s;
        readVolatile(u35Manifest, s);
        testSha256(gWindow[0].data(), 4096, s.header);
        writeVolatile(u35Manifest, s);
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && reads == 1);
        assert(u31Root.failed && !gCacheReadOnly);
    }
    // 13. Window header pin mismatch is rejected by the read-time pin check.
    {
        resetEnv();
        gWindow[0][70] ^= 0xFF;
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && reads == 1);
        assert(u31Root.failed && !gCacheReadOnly);
    }
    // 14. The inspection mode gate is still required (mode stays denied).
    {
        resetEnv();
        u31Mode = 0;
        assert(!strcmp(u35Publish(), "u35 Data admission denied"));
        assert(registrations == 0 && reads == 0);
        assert(!u31Root.failed && gCacheReadOnly);
    }
    puts("PASS: U3.7 production Data.inc sparse seed admission, read-only md5 registration and all refusal paths");
    return 0;
}
