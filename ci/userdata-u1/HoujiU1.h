// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stddef.h>
#include <stdint.h>
#ifndef KERNEL
#include <string.h>
#endif

// Caller supplies the existing houjiLe32/64, houjiCrc32, SHA-256 and transport.
namespace houji_u1 {
constexpr uint32_t block = 4096;
constexpr uint32_t last = 61951999; // 256 GB houji LUN0 only
struct Range {
    uint64_t first, count;
    bool contains(uint64_t lba, uint64_t blocks) const {
        return blocks && blocks <= count && first <= lba && lba - first <= count - blocks;
    }
};

struct Policy {
    // Offsets relative to the dedicated partition, never absolute phone LBAs.
    // A zero length selects the separate legacy two-window reference profile.
    Range hfs;
    uint8_t primary[32];   // SHA-256(header block || two entry blocks)
    uint8_t backup[32];    // same order as primary, not physical order
    uint8_t osTable[32], volumeFirst[32], volumeSecond[32];
    uint8_t manifest[32];  // SHA-256(full 4K SHNGROOT header)
};

struct Reader {
    Range grant;
    Range windows[2];
    bool ready;
    unsigned devices;
    uint8_t primary[3 * block], backup[3 * block], page[block];

    // Run inside the existing UFS submission lock. Only boot-time discovery
    // changes grant. Runtime requests can access only the two immutable windows.
    bool permits(const uint8_t *u, unsigned dir, uint32_t bytes) const {
        if (!u) return false;
        if (!bytes) return houjiUfsReadCommandAllowed(u, 32, dir, bytes);
        if (bytes > 32 * block || dir != 2 || u[0] != 1 || u[1] != 0x40 ||
            u[16] != 0x28 || !zero(u + 2, 10) || u[17] || u[22] || !zero(u + 25, 7))
            return false;
        uint32_t lba = be32(u + 18);
        uint32_t count = uint32_t(u[23]) * 256 + u[24];
        if (!count || bytes != count * block || bytes != be32(u + 12)) return false;
        if (!ready) return grant.contains(lba, count);
        return windows[0].contains(lba, count) || windows[1].contains(lba, count);
    }

    bool probe(const Policy &pins) {
        if (ready) return false;
        if (!metadata(1, 1, primary) || !metadata(2, 2, primary + block) ||
            !hashMatches(primary, sizeof(primary), pins.primary) ||
            !header(primary, 1, last, 2)) return false;
        if (!metadata(last, 1, backup)) return false;
        uint64_t table = houjiLe64(backup + 72);
        if (table <= 61951994 || table > last - 2 ||
            !metadata(uint32_t(table), 2, backup + block) ||
            !hashMatches(backup, sizeof(backup), pins.backup) ||
            !header(backup, last, 1, table) ||
            memcmp(primary + 56, backup + 56, 16) ||
            memcmp(primary + block, backup + block, 2 * block)) return false;

        Range target = {};
        if (!dedicated(primary + block, target)) return false;
        if (pins.hfs.count) {
            if (!hfsRoot(target, pins)) return false;
            devices = 1;
            ready = true;
            return true;
        }
        if (target.count < 9382658048ULL / block ||
            !metadata(uint32_t(target.first), 1, page) ||
            !hashMatches(page, block, pins.manifest) ||
            !hashMatches(page, 4064, page + 4064) ||
            memcmp(page, "SHNGROOT", 8) || houjiLe32(page + 8) != 1 ||
            houjiLe32(page + 12) != 2 || houjiLe64(page + 16) != 9382658048ULL ||
            !zero(page + 280, 4064 - 280)) return false;

        // 23G90 OS is a nested disk image. SystemOS is a raw APFS container.
        // Do not map the enclosing disk as a bare APFS root.
        if (!window(target, 0, "OS", 1048576, 6077580800ULL) ||
            !window(target, 1, "SystemOS", 6079643648ULL, 3303014400ULL))
            return false;
        // The outer OS length is sector-aligned but not page-aligned.
        // Expose only its inner, page-aligned APFS partition.
        if (!metadata(uint32_t(windows[0].first), 1, page) ||
            !hashMatches(page, block, pins.osTable) || !innerOS() ||
            !container(0, pins.volumeFirst) || !container(1, pins.volumeSecond)) return false;
        devices = 2;
        ready = true;
        return true;
    }

    // Called with a serialized 4 KiB scratch page. The lower transport owns
    // DMA and bounce copying. A failed call never reports a partial success.
    int transfer(unsigned index, uint64_t offset, void *buf, size_t bytes, int write) {
        if (write) return EROFS;
        if (!ready || index >= devices || (!buf && bytes)) return EINVAL;
        Range w = windows[index];
        uint64_t limit = w.count * block;
        if (offset > limit || bytes > limit - offset) return EINVAL;
        auto *dst = static_cast<uint8_t *>(buf);
        while (bytes) {
            uint64_t lba = w.first + offset / block;
            size_t skip = offset % block;
            size_t n = block - skip;
            if (!skip && bytes >= block) {
                size_t blocks = bytes / block;
                if (blocks > 32) blocks = 32;
                n = blocks * block;
                if (!u1Read(uint32_t(lba), uint32_t(blocks), dst)) return EIO;
            } else {
                if (n > bytes) n = bytes;
                if (!u1Read(uint32_t(lba), 1, page)) return EIO;
                memcpy(dst, page + skip, n);
            }
            dst += n;
            offset += n;
            bytes -= n;
        }
        return 0;
    }

private:
    bool metadata(uint32_t start, uint32_t count, void *buffer) {
        grant = Range{start, count};
        bool ok = u1Read(start, count, buffer);
        grant = Range{};
        return ok;
    }
    static uint32_t be32(const uint8_t *p) {
        return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
               (uint32_t(p[2]) << 8) | p[3];
    }
    static bool zero(const uint8_t *p, unsigned n) {
        for (unsigned i = 0; i < n; ++i) if (p[i]) return false;
        return true;
    }
    static bool header(const uint8_t *p, uint64_t self, uint64_t peer, uint64_t table) {
        return !memcmp(p, "EFI PART", 8) && houjiLe32(p + 8) == 0x10000 &&
            houjiLe32(p + 12) == 92 && !houjiLe32(p + 20) &&
            houjiLe64(p + 24) == self && houjiLe64(p + 32) == peer &&
            houjiLe64(p + 40) == 6 && houjiLe64(p + 48) == 61951994 &&
            !zero(p + 56, 16) && houjiLe64(p + 72) == table &&
            houjiLe32(p + 80) == 64 && houjiLe32(p + 84) == 128 &&
            houjiLe32(p + 16) == houjiCrc32(p, 92, true) &&
            houjiLe32(p + 88) == houjiCrc32(p + block, 2 * block);
    }
    static bool named(const uint8_t *p, const char *s) {
        for (unsigned i = 0; i < 36; ++i) {
            if (p[i * 2] != uint8_t(*s) || p[i * 2 + 1]) return false;
            if (!*s) return true;
            ++s;
        }
        return false;
    }
    static bool dedicated(const uint8_t *table, Range &target) {
        static const uint8_t linuxData[] = {
            0xaf,0x3d,0xc6,0x0f,0x83,0x84,0x72,0x47,0x8e,0x79,0x3d,0x69,0xd8,0x47,0x7d,0xe4
        };
        bool android = false;
        for (unsigned i = 0; i < 64; ++i) {
            const uint8_t *e = table + i * 128;
            if (zero(e, 16)) continue;
            uint64_t first = houjiLe64(e + 32), end = houjiLe64(e + 40);
            if (zero(e + 16, 16) || first < 6 || end < first || end > 61951994) return false;
            for (unsigned j = 0; j < i; ++j) {
                const uint8_t *b = table + j * 128;
                if (zero(b, 16)) continue;
                if (!memcmp(e + 16, b + 16, 16) ||
                    (first <= houjiLe64(b + 40) && houjiLe64(b + 32) <= end)) return false;
            }
            if (named(e + 56, "userdata")) {
                if (android) return false;
                android = true;
            }
            if (named(e + 56, "unixnu")) {
                if (target.count || memcmp(e, linuxData, 16)) return false;
                target = Range{first, end - first + 1};
            }
        }
        return android && target.count;
    }
    bool hfsRoot(Range partition, const Policy &pins) {
        Range w = pins.hfs;
        if (!w.first || !w.count || w.first > partition.count ||
            w.count > partition.count - w.first) return false;
        w.first += partition.first;
        for (unsigned copy = 0; copy < 2; ++copy) {
            uint64_t lba = copy ? w.first + w.count - 1 : w.first;
            if (!metadata(uint32_t(lba), 1, page) ||
                !hashMatches(page, block, copy ? pins.volumeSecond : pins.volumeFirst)) return false;
            const uint8_t *h = page + (copy ? block - 1024 : 1024);
            if (memcmp(h, "HX", 2) || h[2] || h[3] != 5 || be32(h + 40) != block ||
                be32(h + 44) != w.count || be32(h + 48) > w.count) return false;
        }
        windows[0] = w;
        return true;
    }
    bool innerOS() {
        const uint8_t *h = page + 512;
        const uint8_t *part = page + 1024;
        uint64_t start = houjiLe64(part + 32), end = houjiLe64(part + 40);
        if (memcmp(h, "EFI PART", 8) || houjiLe32(h + 12) != 92 ||
            houjiLe32(h + 16) != houjiCrc32(h, 92, true) ||
            houjiLe64(h + 24) != 1 || houjiLe64(h + 72) != 2 ||
            !houjiLe32(h + 80) || houjiLe32(h + 84) != 128 || zero(part, 16) ||
            start < 34 || end < start || end >= 6077580800ULL / 512 ||
            (start & 7) || ((end + 1) & 7)) return false;
        windows[0] = Range{windows[0].first + start / 8, (end + 1 - start) / 8};
        return true;
    }
    bool container(unsigned i, const uint8_t *digest) {
        if (!metadata(uint32_t(windows[i].first), 1, page) ||
            !hashMatches(page, block, digest) || memcmp(page + 32, "NXSB", 4) ||
            houjiLe32(page + 36) != block || houjiLe64(page + 40) != windows[i].count)
            return false;
        const uint64_t mod = 0xffffffffULL;
        uint64_t a = 0, b = 0;
        for (unsigned j = 8; j < block; j += 4) {
            a = (a + houjiLe32(page + j)) % mod;
            b = (b + a) % mod;
        }
        uint64_t low = mod - (a + b) % mod;
        return houjiLe32(page) == low && houjiLe32(page + 4) == mod - (a + low) % mod;
    }
    bool window(Range target, unsigned index, const char *name, uint64_t base, uint64_t size) {
        const uint8_t *entry = page + 24 + index * 128;
        size_t n = strlen(name);
        if (memcmp(entry, name, n) || !zero(entry + n, 32 - n) ||
            houjiLe64(entry + 32) != base || houjiLe64(entry + 40) != size ||
            houjiLe32(entry + 48) != 512 || houjiLe32(entry + 52) != 1 ||
            zero(entry + 56, 32) || !zero(entry + 88, 40) ||
            !target.contains(target.first + base / block, (size + block - 1) / block)) return false;
        windows[index] = Range{target.first + base / block, (size + block - 1) / block};
        return true;
    }
};
} // namespace houji_u1
