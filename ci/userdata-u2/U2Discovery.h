// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Shared with the offline tests. U1 supplies the overflow-safe Range, LE and
// GPT CRC helpers. LUN0 identity is specific to this board and capacity class.
namespace houji_u2 {
constexpr uint32_t pageBytes = 4096;
constexpr uint32_t last = 61951999;
constexpr uint32_t usableEnd = last - 5;
constexpr unsigned tableBytes = 64 * 128;
enum Request { Closed, DeviceActiveOnce, NopOut, PowerRead, UnitReady, Capacity, Primary, Entries, Mirror, Copy, Repeat };

static uint32_t big32(const uint8_t *p) {
    return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
}
static bool empty(const uint8_t *p, unsigned length) {
    for (unsigned i = 0; i < length; ++i) if (p[i]) return false;
    return true;
}
static bool geometry(uint32_t maxLba, uint32_t bytes) {
    return maxLba == last && bytes == pageBytes;
}

// This gate operates on the final UPIU. No variable LUN, no user-provided LBA.
// The owner arms exactly one matching command and consumes it before submission.
struct Gate {
    Request expected;
    uint32_t table;
    // A bad attempt also burns the opportunity. No other command can borrow it.
    bool armed = false;
    bool spent = false;
    bool authorize(uint32_t value, bool owner) {
        if (spent || expected != Closed || !owner || value != 0x33) {
            expected = Closed;
            armed = false;
            return false;
        }
        spent = armed = true;
        expected = DeviceActiveOnce;
        return true;
    }
    bool take(const uint8_t *p, unsigned direction, uint32_t bytes) {
        const Request op = expected;
        expected = Closed;
        const bool permit = armed;
        armed = false;
        if (!p || op == Closed) return false;
        if (op == DeviceActiveOnce) {
            return permit && spent && !direction && !bytes && p[0] == 1 && !p[1] &&
                   p[2] == 0xd0 && empty(p+3,13) && p[16] == 0x1b &&
                   empty(p+17,3) && p[20] == 0x10 && empty(p+21,11);
        }
        if (permit) return false;
        if (!bytes) {
            if (direction) return false;
            if (op == NopOut && p[0] == 0) return p[3] == 1 && empty(p + 1, 2) && empty(p + 4, 28);
            if (op == PowerRead && p[0] == 0x16)
                return !p[1] && !p[2] && p[3] == 1 && !p[4] && p[5] == 1 &&
                    empty(p + 6, 6) && p[12] == 3 && p[13] == 2 && empty(p + 14, 18);
            return op == UnitReady && p[0] == 1 && empty(p + 1, 31); // TEST UNIT READY
        }
        if (direction != 2 || p[0] != 1 || p[1] != 0x40 || !empty(p + 2, 10) ||
            bytes != big32(p + 12)) return false;
        const uint8_t *cdb = p + 16;
        if (op == Capacity)
            return bytes == 8 && cdb[0] == 0x25 && empty(cdb + 1, 15);
        if (cdb[0] != 0x28 || cdb[1] || cdb[6] || cdb[7] || !empty(cdb + 9, 7) ||
            !cdb[8] || bytes != cdb[8] * pageBytes) return false;
        const uint32_t lba = big32(cdb + 2);
        if (op == Primary || op == Repeat) return lba == 1 && cdb[8] == 1;
        if (op == Entries) return lba == 2 && cdb[8] == 2;
        if (op == Mirror) return lba == last && cdb[8] == 1;
        return op == Copy && table > usableEnd && table <= last - 2 && lba == table && cdb[8] == 2;
    }
};

struct Metadata {
    uint8_t header[pageBytes], entries[tableBytes], backup[pageBytes], copy[tableBytes];
    uint64_t start, count;
    uint32_t unixnu;
    static bool headerValid(const uint8_t *h, bool mirror) {
        uint64_t table = houjiLe64(h + 72);
        return !memcmp(h, "EFI PART", 8) && houjiLe32(h + 8) == 0x10000 &&
            houjiLe32(h + 12) == 92 && !houjiLe32(h + 20) &&
            houjiLe32(h + 16) == houjiCrc32(h, 92, true) &&
            houjiLe64(h + 24) == (mirror ? last : 1) &&
            houjiLe64(h + 32) == (mirror ? 1 : last) &&
            houjiLe64(h + 40) == 6 && houjiLe64(h + 48) == usableEnd &&
            houjiLe32(h + 80) == 64 && houjiLe32(h + 84) == 128 &&
            !empty(h + 56, 16) &&
            (mirror ? table > usableEnd && table <= last - 2 : table == 2);
    }
    bool peer() const {
        return headerValid(backup, true) && !memcmp(header + 56, backup + 56, 16) &&
               houjiLe32(header + 88) == houjiLe32(backup + 88);
    }
    static bool label(const uint8_t *e, const char *name) {
        for (unsigned j = 0; j < 36; ++j) {
            if (e[56 + 2*j] != uint8_t(*name) || e[57 + 2*j]) return false;
            if (!*name) return true;
            ++name;
        }
        return false;
    }
    bool inspect() {
        if (!headerValid(header, false) || !peer() ||
            houjiCrc32(entries, tableBytes) != houjiLe32(header + 88) ||
            houjiCrc32(copy, tableBytes) != houjiLe32(backup + 88) ||
            memcmp(entries, copy, tableBytes)) return false;
        const houji_u1::Range usable = {6, usableEnd - 6 + 1};
        unsigned matches = 0, dedicated = 0;
        for (unsigned i = 0; i < 64; ++i) {
            const uint8_t *e = entries + i * 128;
            if (empty(e, 16)) continue;
            const uint64_t first = houjiLe64(e + 32), end = houjiLe64(e + 40);
            if (empty(e + 16, 16) || first > end || !usable.contains(first, end - first + 1))
                return false;
            for (unsigned j = 0; j < i; ++j) {
                const uint8_t *b = entries + j * 128;
                if (empty(b, 16)) continue;
                if (!memcmp(e + 16, b + 16, 16) ||
                    (first <= houjiLe64(b + 40) && houjiLe64(b + 32) <= end)) return false;
            }
            if (label(e, "userdata")) {
                if (i != 32) return false; // Android sda33 on the surveyed phone
                ++matches;
                start = first;
                count = end - first + 1;
            }
            if (label(e, "unixnu")) ++dedicated;
        }
        unixnu = dedicated;
        return matches == 1 && dedicated <= 1;
    }
};
}
