// Compile the same XNU callbacks and the final UPIU gate. Hardware alone is substituted.
#include <sys/types.h>
#include <cassert>
#include <cstdio>
#include <cstdint>
#include <cerrno>
#include <cstring>
#include "Window35.hpp"
#ifdef U35_XNU_CALLBACKS
#include "HoujiGptCheck.h"
#include "U1Range.h"
#include "U2Discovery.h"
#endif
#ifdef U35_XNU_CALLBACKS
using namespace houji_u2;
#endif
using namespace houji35;

struct Fake {
    bool grant=false, bad=false;
    int fail=0, step=0, writes=0;
    uint8_t id[32]={1}, header[4096], bits[bitmapBytes]{}, payload[4096]{};
    bool authorized() const { return grant; }
    bool identity(const uint8_t *p) const { return !memcmp(p,id,32); }
    bool seed(uint64_t i,void *p) { memset(p,uint8_t(i+2),4096); return !bad; }
    bool read(uint64_t l,uint32_t n,void *p) {
        uint64_t i=l-origin;
        if (bad || i>=window || n>window-i) return false;
        if (!i && n==1) memcpy(p,header,4096);
        else if (i>=1 && i<33 && n==1) memcpy(p,bits+4096*(i-1),4096);
        else if (i>=33 && n==1) memcpy(p,payload,4096);
        else return false;
        return true;
    }
    bool write(uint64_t l,uint32_t n,const void *p) {
        ++writes;
        assert(grant && l>origin && l<origin+window && n==1);
        if (++step==fail) return false;
        if (l<origin+33) memcpy(bits+4096*(l-origin-1),p,4096);
        else memcpy(payload,p,4096);
        return true;
    }
    bool sync() { return ++step!=fail; }
    uint8_t *scratch() { return scratchPage; }
    static constexpr uint64_t origin=31457280+dataStart;
    uint8_t scratchPage[4096];
    void reset() {
        step=writes=fail=0;
        grant=bad=false;
        memset(bits,0,sizeof(bits));
        persist::encodeHeader(header,houji35::count,id,1);
    }
};
static Fake store;
static uint8_t bits[bitmapBytes], bounce[4096], buf[8192];
static Geometry layout={31457280,31457280+part-1,31457279,31457280+part,61951999,0,4096,true};
static bool start(Disk<Fake>&d,Intent op) {
    return d.open(op,layout,store,store.id,bits,sizeof(bits),bounce);
}

#ifdef U35_XNU_CALLBACKS
#include "callback_test.inc"
#endif
int main() {
    using D=Disk<Fake>;
    store.reset();
    D a,b,c;
    assert(!start(a,Intent::Publish) && !store.step);
    assert(start(b,Intent::Inspect) && b.transfer(0,buf,1,1)==EROFS && !store.step);
    assert(b.transfer(UINT64_MAX,buf,2,0)==EINVAL);
    assert(b.transfer(houji35::length-1,buf,2,0)==EINVAL);
    assert(b.transfer(0,buf,4097,0)==0 && buf[4095]==2 && buf[4096]==3);
    store.header[60]^=1;
    assert(!start(c,Intent::Inspect) && !store.step);
    store.reset();
    for (int i=1;i<=4;++i) {
        D d;
        store.reset();
        store.grant=true;
        store.fail=i;
        assert(start(d,Intent::Publish));
        assert(d.transfer(1,buf,4,1)==EIO && !d.ready());
        assert(d.transfer(0,buf,1,1)==EROFS && d.synchronize()==EIO && store.step==i);
    }
    store.reset();
    store.grant=true;
    D d,e;
    assert(start(d,Intent::Publish));
    buf[0]=79;
    assert(!d.transfer(houji35::length-1,buf,1,1) && store.step==4);
    assert(!d.synchronize() && store.step==5);
    assert(start(e,Intent::Inspect));
    assert(!e.transfer(houji35::length-2,buf,2,0) && buf[0]==1 && buf[1]==79);
    store.bad=true;
    assert(e.transfer(houji35::length-2,buf,2,0)==EIO && e.state()==State::Failed);
    Geometry g=layout;
    assert(g.ok());
    ++g.first;
    assert(!g.ok());
    g=layout; g.nextFirst=g.last; assert(!g.ok());
    g=layout; ++g.maxLba; assert(!g.ok());
    g=layout; g.sector=512; assert(!g.ok());
    g=layout; g.lun=1; assert(!g.ok());
    g=layout; g.first=UINT64_MAX-255; assert(!g.ok());
    Medium<Fake> m{&store,Fake::origin,true};
    assert(!m.read(window-1,2,buf) && !m.write(0,1,buf) && !m.write(UINT64_MAX,1,buf));
#ifdef U35_XNU_CALLBACKS
    callbacks();
#endif
    puts("U35 driver OK: resume, identity, RO, bounds, simulated ordered writes and four failure positions");
}
