// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <initializer_list>
#include <cerrno>
#include <cstdlib>
#include <sys/types.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <openssl/sha.h>
#include "HoujiGptCheck.h"
#include "HoujiReadPolicy.h"

static bool hashMatches(const uint8_t *data, size_t size, const uint8_t *expected) {
    uint8_t digest[32];
    return SHA256(data, size, digest) && !memcmp(digest, expected, 32);
}
static bool u1Read(uint32_t, uint32_t, void *);
#include "HoujiU1.h"
using namespace houji_u1;
static Reader reader;
static uint8_t table[4096], osNx[4096], systemNx[4096];
static uint8_t primary[12288], backup[12288], manifest[4096];
static constexpr uint32_t base = 8000000;
static uint64_t activeBlocks;
static int requests, faults, manifestReads;
static bool failRead;
static uint8_t cmd[32];
static void be32(uint8_t *p, uint32_t value) {
    for (int i = 3; i >= 0; --i, value >>= 8) p[i] = uint8_t(value);
}

static bool u1Read(uint32_t lba, uint32_t count, void *out) {
    ++requests;
    memset(cmd, 0, sizeof(cmd));
    cmd[0] = 1;
    cmd[1] = 0x40;
    cmd[16] = 0x28;
    be32(cmd + 12, count * block);
    be32(cmd + 18, lba);
    cmd[24] = uint8_t(count);
    if (!reader.permits(cmd, 2, count * block)) {
        ++faults;
        return false;
    }
    if (failRead) return false;
    if (lba == 1 && count == 1) memcpy(out, primary, block);
    else if (lba == 2 && count == 2) memcpy(out, primary + block, 2 * block);
    else if (lba == last && count == 1) memcpy(out, backup, block);
    else if (lba == last - 4 && count == 2) memcpy(out, backup + block, 2 * block);
    else if (lba == base && count == 1) {
        ++manifestReads;
        memcpy(out, manifest, block);
    } else if (lba == base + 6291712 && count == 1) memcpy(out, osNx, block);
    else if (lba == base + 6291712 + activeBlocks - 1 && count == 1) memcpy(out, systemNx, block);
    else if (lba == base + 256 && count == 1) memcpy(out, table, block);
    else if (lba == base + 512 && count == 1) memcpy(out, osNx, block);
    else if (lba == base + 6079643648ULL / block && count == 1) memcpy(out, systemNx, block);
    else {
        assert(reader.ready);
        for (size_t i = 0; i < count * block; ++i)
            static_cast<uint8_t *>(out)[i] = uint8_t((lba + i / block) ^ (i % block));
    }
    return true;
}

// Compile the same XNU binding with only the hardware/registration surface mocked.
static Reader &u1Reader = reader;
using IOLock = int;
static IOLock lock;
static IOLock *IOLockAlloc() { return &lock; }
static void IOLockLock(IOLock *p) { assert(p == &lock && !lock); ++lock; }
static void IOLockUnlock(IOLock *p) { assert(p == &lock && lock == 1); --lock; }
static bool gGptVerified, started;
static bool hostBringUp(const char **) { started = true; return true; }
static void nativeStage(const char *) { abort(); }
static void panic(const char *) { abort(); }
#include "memdev_ops.h"
static const mdev_ops *bound[2];
static void *contexts[2];
static dev_t mdevadd_ops(int id, uint64_t size, const mdev_ops *ops, void *ctx) {
    assert(id == 4 || id == 5);
    assert(size == reader.windows[id - 4].count * block);
    assert(!bound[id - 4]);
    contexts[id - 4] = ctx;
    bound[id - 4] = ops;
    return id;
}
#include "U1Bind.inc"

static void exercise(unsigned index, uint64_t offset, size_t length) {
    static uint8_t result[300000];
    assert(length <= sizeof(result));
    assert(reader.transfer(index, offset, result, length, 0) == 0);
    uint64_t first = base + (index ? 6079643648ULL : 2097152) / block;
    for (size_t i = 0; i < length; ++i) {
        uint64_t pos = offset + i;
        if (pos < block)
            assert(result[i] == (index ? systemNx : osNx)[pos]);
        else
            assert(result[i] == uint8_t((first + pos / block) ^ (pos % block)));
    }
}

int main() {
    Policy pins;
    assert(fread(primary, 1, sizeof(primary), stdin) == sizeof(primary));
    assert(fread(backup, 1, sizeof(backup), stdin) == sizeof(backup));
    assert(fread(manifest, 1, sizeof(manifest), stdin) == sizeof(manifest));
    for (auto *page : {table, osNx, systemNx}) assert(fread(page, 1, block, stdin) == block);
    assert(fread(&pins, 1, sizeof(pins), stdin) == sizeof(pins));
    int expected = getchar();
    assert(expected >= 0 && getchar() == EOF);
    u1Attach();
    assert(!started && !requests && !bound[0] && !bound[1]);
    activeBlocks = pins.hfs.count;
    bool accepted = reader.probe(pins);
    if (pins.hfs.count) {
        assert(accepted == (expected == 9) && !faults && !reader.grant.count);
        assert(!manifestReads && requests == (expected == 9 ? 6 : expected));
        if (accepted) {
            u1Publish();
            uint8_t result[512];
            assert(bound[0] && !bound[1] && reader.devices == 1);
            assert(!bound[0]->transfer(contexts[0], 1024, result, sizeof(result), 0));
            assert(!memcmp(result, "HX", 2));
            assert(bound[0]->transfer(contexts[0], 0, result, 512, 1) == EROFS);
            assert(reader.transfer(1, 0, result, 1, 0) == EINVAL);
            assert(reader.transfer(0, activeBlocks * block, result, 1, 0) == EINVAL);
            assert(!u1Read(base + 6291712 - 1, 1, table));
            assert(!u1Read(base + 6291712 + activeBlocks, 1, table));
            printf("PASS: HFSX geometry (%llu blocks), RO registration, protected neighbors\n",
                   (unsigned long long)activeBlocks);
        }
        return 0;
    }
    assert(requests == (expected == 9 ? 8 : expected) && !faults && !reader.grant.count);
    assert(accepted == (expected == 9));
    if (!accepted) {
        assert(manifestReads == (expected >= 5));
        assert(reader.transfer(0, 0, cmd, 1, 0) == EINVAL);
        assert(!reader.permits(cmd, 2, block));
        return 0;
    }
    assert(manifestReads == 1 && !reader.probe(pins));
    for (unsigned i = 0; i < 2; ++i) {
        uint64_t size = i ? 3303014400ULL : 5368709120ULL;
        exercise(i, 0, 512);
        exercise(i, 4095, 262148);
        exercise(i, size - 513, 513);
        exercise(i, size, 0);
        int before = requests;
        assert(reader.transfer(i, size, cmd, 1, 0) == EINVAL);
        assert(reader.transfer(i, UINT64_MAX, cmd, 3, 0) == EINVAL);
        assert(reader.transfer(i, 0, cmd, 1, 1) == EROFS);
        assert(reader.transfer(i, 0, nullptr, 1, 0) == EINVAL);
        assert(reader.transfer(2, 0, cmd, 1, 0) == EINVAL);
        assert(before == requests);
    }
    u1Publish();
    assert(bound[0] && bound[1]);
    for (unsigned i = 0; i < 2; ++i) {
        uint8_t data[512];
        assert(!bound[i]->transfer(contexts[i], 0, data, sizeof(data), 0));
        assert(!memcmp(data, i ? systemNx : osNx, sizeof(data)));
        assert(bound[i]->transfer(contexts[i], 0, data, sizeof(data), 1) == EROFS);
        assert(bound[i]->synchronize(contexts[i]) == 0 && lock == 0);
    }
    failRead = true;
    assert(reader.transfer(0, 0, cmd, 2, 0) == EIO);
    assert(!faults);
    assert(reader.permits(cmd, 2, block));
    for (int i = 0; i < 32; ++i) {
        if (i >= 18 && i <= 21) continue;
        cmd[i] ^= 1;
        assert(!reader.permits(cmd, 2, block));
        cmd[i] ^= 1;
    }
    assert(!reader.permits(cmd, 1, block));
    assert(!reader.permits(cmd, 0, 0));
    for (unsigned op = 0; op < 256; ++op) {
        cmd[16] = uint8_t(op);
        assert(reader.permits(cmd, 2, block) == (op == 0x28));
    }
    cmd[16] = 0x28;
    for (uint32_t lba : {1u, 2u, base - 1, base, last, UINT32_MAX}) {
        be32(cmd + 18, lba);
        assert(!reader.permits(cmd, 2, block));
    }
    be32(cmd + 18, uint32_t(reader.windows[0].first + reader.windows[0].count - 1));
    assert(reader.permits(cmd, 2, block));
    cmd[24] = 2;
    be32(cmd + 12, 2 * block);
    assert(!reader.permits(cmd, 2, 2 * block));
    printf("PASS: native RO windows, unaligned reads, EOF, injected I/O failure, 256 opcodes\n");
}
