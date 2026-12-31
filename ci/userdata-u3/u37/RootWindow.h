// U3.1 root window identity with U3.7 super_ext neighbor pins.
// These values are block offsets relative to the dedicated partition.
#pragma once
namespace houji_u31 {
using namespace houji_u2;
constexpr uint32_t rootOffset = 6291712;
constexpr uint32_t pages = 8388608;
constexpr uint32_t dataOffset = 15466496;
constexpr uint32_t window = 1048609;
constexpr uint32_t partSize = 16777216;
constexpr uint64_t length = uint64_t(pages) * pageBytes;
static_assert(rootOffset + pages <= dataOffset && dataOffset + window < partSize, "windows");
struct Pins {
    uint8_t primary[32], peer[32], entries[32], type[16], guid[16], volume[32];
    uint32_t first, userdataEnd;
    uint8_t superType[16], superGuid[16];
    uint32_t superFirst, superLast;
};
static bool matches(const void *ptr, size_t n, const uint8_t *digest) {
    uint8_t actual[32];
    return !empty(digest,32) && !usbCacheSha256(ptr,n,actual) && !memcmp(actual,digest,32);
}
static bool admit(const Metadata &m, const Pins &pins) {
    if (m.unixnu != 1 || m.start != 2260480 || m.start + m.count != uint64_t(pins.userdataEnd)+1 ||
        !pins.first || pins.first % 256 || pins.first <= pins.userdataEnd ||
        uint64_t(pins.first) + partSize > uint64_t(pins.superFirst) ||
        empty(pins.guid,16) || empty(pins.type,16) ||
        empty(pins.superType,16) || empty(pins.superGuid,16) ||
        pins.superFirst <= pins.first || pins.superFirst > pins.superLast ||
        pins.superLast != usableEnd ||
        !matches(m.header,pageBytes,pins.primary) || !matches(m.backup,pageBytes,pins.peer) ||
        !matches(m.entries,tableBytes,pins.entries)) return false;
    bool unix = false, super = false;
    uint64_t next = ~0ULL;
    for (unsigned i=0; i<64; ++i) {
        const uint8_t *e=m.entries+128*i;
        if (empty(e,16)) continue;
        const uint64_t first=houjiLe64(e+32), last=houjiLe64(e+40);
        if (first > pins.first && first < next) next=first;
        if (Metadata::label(e,"unixnu")) {
            if (unix || memcmp(e,pins.type,16) != 0 ||
                memcmp(e+16,pins.guid,16) != 0 || houjiLe64(e+48) ||
                first != pins.first || last != uint64_t(pins.first)+partSize-1) return false;
            unix = true;
        } else if (Metadata::label(e,"super_ext")) {
            if (super || memcmp(e,pins.superType,16) != 0 ||
                memcmp(e+16,pins.superGuid,16) != 0 || houjiLe64(e+48) ||
                first != pins.superFirst || last != pins.superLast) return false;
            super = true;
        }
    }
    // The next partition after unixnu must be the verified super_ext entry;
    // a missing, duplicate or non-immediate super_ext is refused.
    return unix && super && next == pins.superFirst;
}
static bool volume(const uint8_t *h) {
    return h[0]=='H' && h[1]=='X' && big32(h+0)==0x48580005 &&
           big32(h+40)==pageBytes && big32(h+44)==pages &&
           big32(h+48)<=pages && (big32(h+4)&0x8100)==0x100;
}
struct Reader {
    uint32_t base;
    bool failed, online;
    template<typename Fetch>
    int read(uint64_t pos, void *dest, size_t size, int write, uint8_t *scratch, Fetch fetch) {
        if (write) return EROFS;
        if (failed || !online) return EIO;
        if (pos>length || size>length-pos || (!dest && size)) return EINVAL;
        auto *out=static_cast<uint8_t *>(dest);
        while (size) {
            unsigned skip=unsigned(pos%pageBytes);
            unsigned n=pageBytes-skip;
            if (n>size) n=unsigned(size);
            if (!fetch(base+uint32_t(pos/pageBytes),scratch)) {
                failed=true;
                return EIO;
            }
            memcpy(out,scratch+skip,n);
            out+=n;
            pos+=n;
            size-=n;
        }
        return 0;
    }
};
}
