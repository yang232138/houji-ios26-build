// SPDX-License-Identifier: BSD-2-Clause-Patent
// Serialized by the shared controller lock. No allocation, DMA or sleeps in this layer.
#pragma once
#include "ramblock_ref/PersistOverlay.h"

namespace houji35 {
constexpr uint64_t block = 4096;
constexpr uint64_t count = 1ULL << 20;
constexpr uint64_t length = count * block;
constexpr uint64_t dataStart = 15466496;
constexpr uint64_t window = 1 + 32 + count;
constexpr uint64_t part = 1ULL << 24;
constexpr uint64_t bitmapBytes = 32 * block;
static_assert(dataStart + window < part && persist::kBlock == block, "layout");
enum class State : uint8_t { Closed, Rejected, Failed, Inspect, Persistent };
enum class Intent : uint8_t { Off, Inspect, Publish };
struct Geometry {
    uint64_t first, last, predecessorEnd, nextFirst, maxLba;
    uint32_t lun, sector;
    bool signedPair;
    bool ok() const {
        return signedPair && !lun && sector == block && predecessorEnd >= 2260480 && first > predecessorEnd &&
            first % 256 == 0 && first < nextFirst && nextFirst < maxLba &&
            maxLba == 61951999 && nextFirst <= maxLba-4 && part <= nextFirst - first && last == first + part - 1;
    }
};

// Only the mock owns an explicit write grant. XNU passes a sealed read-only transport.
template<class Port>
struct Medium {
    Port *port;
    uint64_t base;
    bool writable;
    bool range(uint64_t i, uint32_t n) const {
        return n && i < window && n <= window - i && base <= UINT32_MAX - window;
    }
    uint8_t *scratch() { return port->scratch(); }
    bool read(uint64_t i, uint32_t n, void *p) {
        return p && range(i,n) && port->read(base+i,n,p);
    }
    bool write(uint64_t i, uint32_t n, const void *p) {
        return writable && i != 0 && p && range(i,n) && port->write(base+i,n,p);
    }
    bool sync() { return writable && port->sync(); }
};

// The memory image is a pinned, reserved, immutable 4 GiB baseline. No device
// offsets in the header are interpreted as host addresses or DMA descriptors.
template<class Port>
class Disk {
    persist::Overlay map{};
    Medium<Port> medium{};
    uint8_t *page = nullptr;
    State current = State::Closed;
    bool fault() {
        medium.writable=false;
        current=State::Failed;
        return false;
    }
    bool load(uint64_t n, void *p) {
        return map.has(n) ?
            medium.read(persist::pageBlock(count,n),1,p) : medium.port->seed(n,p);
    }
    bool save(uint64_t n,const void *p) {
        // Ordered payload -> barrier -> first-use bitmap -> barrier. No
        // atomicity guarantee for replacement of an already referenced page.
        uint64_t off=n/8, group=off/block;
        if (!medium.write(persist::pageBlock(count,n),1,p) || !medium.sync())
            return fault();
        if (!map.has(n)) {
            map.bitmap[off] |= uint8_t(1u << (n&7));
            if (!medium.write(1+group,1,map.bitmap+group*block) || !medium.sync())
                return fault();
            ++map.present;
        }
        return true;
    }
public:
    State state() const { return current; }
    bool ready() const { return current==State::Inspect || current==State::Persistent; }
    bool writable() const { return current==State::Persistent && medium.writable; }
    bool open(Intent intent,const Geometry &g, Port &port, const uint8_t *id,
              uint8_t *bitmap, size_t capacity,uint8_t *staging) {
        if (current!=State::Closed || intent==Intent::Off) return false;
        current=State::Rejected;
        if (!g.ok() || !id || !bitmap || !staging || capacity<bitmapBytes ||
            (intent!=Intent::Inspect && intent!=Intent::Publish)) return false;
        bool want=intent==Intent::Publish;
        if (want && !port.authorized()) return false;
        uint8_t bit=0;
        for (unsigned i=0;i!=32;++i) bit|=id[i];
        if (!bit || !port.identity(id)) return false;
        medium={&port,g.first+dataStart,want};
        page=staging;
        if (map.open(medium,count,id,!want,bitmap,false)!=persist::Open::Resumed)
            return fault();
        if (!map.active || map.readOnly==want || map.pages!=count) return fault();
        current=want?State::Persistent:State::Inspect;
        return true;
    }
    int transfer(uint64_t pos,void *ptr,size_t bytes,int write) {
        if (write && !writable()) return EROFS;
        if (!ready()) return EIO;
        if (pos>length || bytes>length-pos || (!ptr && bytes) || (write!=0 && write!=1)) return EINVAL;
        uint8_t *p=static_cast<uint8_t *>(ptr);
        while (bytes) {
            const uint64_t n=pos/block;
            const unsigned skip=unsigned(pos%block);
            const size_t len=bytes<block-skip?bytes:block-skip;
            if ((!write || skip || len!=block) && !load(n,page)) {
                fault();
                return EIO;
            }
            if (write) {
                memcpy(page+skip,p,len);
                if (!save(n,page)) return EIO;
            } else {
                memcpy(p,page+skip,len);
            }
            p+=len;
            pos+=len;
            bytes-=len;
        }
        return 0;
    }
    int synchronize() {
        if (!ready()) return EIO;
        if (writable() && !medium.sync()) {
            fault();
            return EIO;
        }
        return 0;
    }
};
} // namespace houji35
