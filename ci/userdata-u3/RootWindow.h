// U3.1. Offline-only admission pins. No firmware or user payloads.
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
};
static bool matches(const void *ptr, size_t n, const uint8_t *digest) {
    uint8_t actual[32];
    return !empty(digest,32) && !usbCacheSha256(ptr,n,actual) && !memcmp(actual,digest,32);
}
static bool admit(const Metadata &m, const Pins &pins) {
    if (m.unixnu != 1 || m.start != 2260480 || m.start + m.count != uint64_t(pins.userdataEnd)+1 ||
        !pins.first || pins.first % 256 || pins.first <= pins.userdataEnd ||
        uint64_t(pins.first)+partSize > 61427707 || empty(pins.guid,16) || empty(pins.type,16) ||
        !matches(m.header,pageBytes,pins.primary) || !matches(m.backup,pageBytes,pins.peer) ||
        !matches(m.entries,tableBytes,pins.entries)) return false;
    for (unsigned i=0; i<64; ++i) {
        const uint8_t *e=m.entries+128*i;
        if (empty(e,16) || !Metadata::label(e,"unixnu")) continue;
        return !memcmp(e,pins.type,16) && !memcmp(e+16,pins.guid,16) &&
            !houjiLe64(e+48) && houjiLe64(e+32)==pins.first &&
            houjiLe64(e+40)==uint64_t(pins.first)+partSize-1;
    }
    return false;
}
static bool volume(const uint8_t *h) {
    return h[0]=='H' && h[1]=='X' && big32(h+0)==0x48580005 &&
           big32(h+40)==pageBytes && big32(h+44)==pages &&
           big32(h+48)<=pages && (big32(h+4)&0x8100)==0x100;
}
struct Reader {
    uint32_t base;
    bool failed, online;
    // read() is called with the stream exclusively locked. The caller
    // supplies one aligned staging page, never a DMA pointer.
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
