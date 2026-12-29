// Prepared for an approved post-install pair. No boot argument supplies pins.
#include "RootWindow.h"
static const volatile houji_u31::Pins u31Manifest = {};
static houji_u31::Reader u31Root;
static IOLock *u31Lock;
static uint8_t u31Page[4096];

static bool u31Fetch(uint32_t block, uint8_t *page)
{
    if (gHost.poisoned || !gHost.ready || !cacheDmaObserved() ||
        u2Gate.expected != Closed || block < u31Root.base ||
        block-u31Root.base >= houji_u31::pages) return false;
    u2Gate.target = block;
    u2Gate.expected = RootPage;
    IOReturn result = hostRead4k(0,block,1,page);
    u2Gate.expected = Closed;
    u2Gate.target = 0;
    return result == kIOReturnSuccess && !gHost.poisoned && cacheDmaObserved();
}
static int u31Transfer(void *, uint64_t offset, void *dst, size_t size, int write)
{
    if (write) return EROFS;
    IOLockLock(u31Lock);
    int error = u31Root.read(offset,dst,size,write,u31Page,u31Fetch);
    if (u31Root.failed) gCacheReadOnly=false;
    IOLockUnlock(u31Lock);
    return error;
}
static int u31Sync(void *) { return 0; }

static const char *u31Publish()
{
    using namespace houji_u31;
    Pins u31Pins = {};
    const auto *sealed = reinterpret_cast<const volatile uint8_t *>(&u31Manifest);
    for (unsigned i=0; i<sizeof(Pins); ++i)
        reinterpret_cast<uint8_t *>(&u31Pins)[i] = sealed[i];
    if (!admit(u2Media,u31Pins) || u31Lock || mdevlookup(4)!=(dev_t)-1)
        return "u31 identity or md4 conflict";
    u31Root.base=u31Pins.first+rootOffset;
    u2Gate.rootFirst=u31Root.base;
    if (!u31Fetch(u31Root.base,u31Page) || !volume(u31Page+1024) ||
        !matches(u31Page+1024,512,u31Pins.volume)) return "u31 primary";
    if (!u31Fetch(u31Root.base+pages-1,u31Page) || !volume(u31Page+3072))
        return "u31 alternate";
    u31Lock=IOLockAlloc();
    if (!u31Lock) return "u31 lock";
    static const struct mdev_ops ops={u31Transfer,u31Sync};
    u31Root.online=true;
    if (mdevadd_ops(4,length,&ops,nullptr)==(dev_t)-1) {
        u31Root.online=false;
        return "u31 registration";
    }
    return "u31 md4 HFSX read-only";
}
