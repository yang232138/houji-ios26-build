// U3.7 Data implementation with a read-only immutable seed provider.
// Writes and synchronization remain denied until a separate authorization.
#include "SeedProvider.h"
static_assert(houji35::dataStart==houji_u31::dataOffset &&
              houji35::window==houji_u31::window && houji35::part==houji_u31::partSize, "md4/md5");
struct DataSeal {
    uint8_t seed[32], header[32], bitmap[32], primary[32], alternate[32];
};
#ifdef HOUJI35_HOST_TEST
static volatile DataSeal u35Manifest = {};
#else
static const volatile DataSeal u35Manifest = {};
#endif
static uint8_t u35Bits[houji35::bitmapBytes], u35Scratch[4096];

struct NativeData {
    DataSeal pins{};
    uint32_t start = 0;
    const houji37::SeedOps *seedOps = nullptr;
    uint8_t *scratch() { return u35Scratch; }
    // No persistent write, synchronization or authorization producer exists.
    bool authorized() const { return false; }
    bool write(uint64_t, uint32_t, const void *) { return false; }
    bool sync() { return false; }
    bool attachSeed(const houji37::SeedOps *ops) {
        if (seedOps || !houji37::seedReady(ops)) return false;
        seedOps = ops;
        return true;
    }
    bool seedReady() const { return houji37::seedReady(seedOps); }
    bool seedMatches(const uint8_t *digest) const {
        if (!seedReady() || !digest || houji_u2::empty(digest,32)) return false;
        uint8_t actual[32];
        return seedOps->identity(seedOps->ctx, actual) && !memcmp(actual,digest,32);
    }
    bool seed(uint64_t page,void *out) {
        if (!seedReady() || !out || page >= houji37::seedPages) return false;
        return seedOps->read(seedOps->ctx, page, out);
    }
    bool identity(const uint8_t *id) const {
        return start && !memcmp(id,pins.seed,32) &&
            !houji_u2::empty(pins.header,32) && !empty(pins.bitmap,32) &&
            !empty(pins.primary,32) && !empty(pins.alternate,32);
    }
    bool read(uint64_t lba,uint32_t pages,void *out) {
        if (!out || !pages || pages>32 || !start || lba<start ||
            lba-start>=houji35::window || pages>houji35::window-(lba-start)) return false;
        for (uint32_t i=0; i<pages; ++i) {
            if (gHost.poisoned || !gHost.ready || !gCacheReadOnly || !cacheDmaObserved() ||
                u31Root.failed || !u31Root.online || u2Gate.expected!=Closed) return false;
            u2Gate.target=uint32_t(lba+i);
            u2Gate.expected=DataPage;
            IOReturn rc=hostRead4k(0,uint32_t(lba+i),1,static_cast<uint8_t *>(out)+i*pageBytes);
            u2Gate.expected=Closed;
            u2Gate.target=0;
            if (rc!=kIOReturnSuccess || gHost.poisoned || !cacheDmaObserved()) return false;
        }
        return lba!=start || (pages==1 && houji_u31::matches(out,pageBytes,pins.header));
    }
};
static NativeData u35Port;
static houji35::Disk<NativeData> u35Disk;
static int u35Inspect;

static int u35Transfer(void *ctx,uint64_t pos,void *ptr,size_t n,int write)
{
    if (write) return EROFS;
    if (ctx!=&u35Disk || !u31Lock) return ENXIO;
    IOLockLock(u31Lock);
    int err=(u31Root.failed || gHost.poisoned || !gCacheReadOnly) ?
        EIO : u35Disk.transfer(pos,ptr,n,write);
    if (err==EIO) {
        u31Root.failed=true;
        gCacheReadOnly=false;
        houji35_data_mode=2;
    }
    IOLockUnlock(u31Lock);
    return err;
}
static int u35Sync(void *ctx)
{
    if (ctx!=&u35Disk || !u31Lock) return ENXIO;
    IOLockLock(u31Lock);
    int err=(u31Root.failed || gHost.poisoned || !gCacheReadOnly) ? EIO : u35Disk.synchronize();
    IOLockUnlock(u31Lock);
    return err;
}

static bool u35Open()
{
    using namespace houji_u31;
    if (!u31Root.online || u31Root.failed || !u31Lock || !u31Mode ||
        !u23UsbOk || u35Inspect!=1 || mdevlookup(5)!=(dev_t)-1) return false;
    Pins pins={};
    const auto *src=reinterpret_cast<const volatile uint8_t *>(&u31Manifest);
    for (unsigned i=0;i<sizeof(pins);++i) reinterpret_cast<uint8_t *>(&pins)[i]=src[i];
    if (!admit(u2Media,pins) || u31Root.base!=pins.first+rootOffset) return false;
    auto *dst=reinterpret_cast<uint8_t *>(&u35Port.pins);
    const auto *data=reinterpret_cast<const volatile uint8_t *>(&u35Manifest);
    for (unsigned i=0;i<sizeof(DataSeal);++i) dst[i]=data[i];
    // The immutable seed provider is mandatory, and its identity must match
    // the sealed seed digest. No provider means no sparse Data admission.
    if (!u35Port.seedReady() || !u35Port.seedMatches(u35Port.pins.seed)) return false;
    u35Port.start=pins.first+dataOffset;
    u2Gate.dataFirst=u35Port.start;
    // superFirst/superLast were verified against the GPT entries by admit();
    // use that verified neighbor, never an arbitrary later partition start.
    houji35::Geometry g={pins.first,uint64_t(pins.first)+partSize-1,pins.userdataEnd,
        pins.superFirst,last,0,pageBytes,true};
    if (!g.ok()) return false;
    if (!u35Disk.open(houji35::Intent::Inspect,g,u35Port,u35Port.pins.seed,
        u35Bits,sizeof(u35Bits),u35Scratch) || u35Disk.writable() ||
        !matches(u35Bits,sizeof(u35Bits),u35Port.pins.bitmap))
        return false;
    for (unsigned i=0;i<2;++i) {
        uint64_t off=i?houji35::length-1024:1024;
        if (u35Disk.transfer(off,u31Page,512,0) ||
            !matches(u31Page,512,i?u35Port.pins.alternate:u35Port.pins.primary) ||
            big32(u31Page)!=0x48580005 || big32(u31Page+40)!=4096 ||
            big32(u31Page+44)!=houji35::count || (big32(u31Page+4)&0x8100)!=0x100) return false;
    }
    return true;
}

static const char *u35Publish()
{
    IOLockLock(u31Lock);
    bool verified=u35Open();
    if (!verified) {
        u2Gate.dataFirst=0;
        if (u35Disk.state()==houji35::State::Failed || gHost.poisoned) {
            u31Root.failed=true;
            gCacheReadOnly=false;
        }
    }
    IOLockUnlock(u31Lock);
    if (!verified) return "u35 Data admission denied";
    static const struct mdev_ops ops={u35Transfer,u35Sync};
    dev_t dev=mdevadd_ops(5,houji35::length,&ops,&u35Disk);
    if (dev==(dev_t)-1 || mdevlookup(5)!=dev) return "u35 md5 registration failed";
    OSNumber *number=OSNumber::withNumber(uint32_t(dev),32);
    if (!number) return "u35 md5 resource allocation";
    IOService::publishResource("Houji35ReadOnlyData",number);
    number->release();
    houji35_data_rdev=int(dev);
    memcpy(houji35_data_device,"/dev/md5",sizeof("/dev/md5"));
    // Inspection is never a mount grant. Mode remains denied.
    return "u35 md5 HFSX inspection only";
}
