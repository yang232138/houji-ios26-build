// Deterministic digest stub only for this in-memory bus fixture.
static int usbCacheSha256(const void *,size_t,uint8_t *out) { memset(out,7,32); return 0; }
#include "RootWindow.h"
using IOLock=int;
using IOReturn=int;
struct mdev_ops {
    int (*transfer)(void *,uint64_t,void *,size_t,int);
    int (*synchronize)(void *);
};
static struct { bool poisoned, ready; } gHost{false,true};
static bool gCacheReadOnly=true,u23UsbOk=true;
static int houji35_data_mode=2,houji35_data_rdev=-1,u31Mode=1;
static char houji35_data_device[9];
static Metadata u2Media;
static Gate u2Gate{};
static houji_u31::Reader u31Root;
static uint8_t u31Page[4096];
static const volatile houji_u31::Pins u31Manifest={};
static int mutex;
static IOLock *u31Lock=&mutex;
static int reads=0, registrations=0;
static void IOLockLock(int *v) { assert(!*v); *v=1; }
static void IOLockUnlock(int *v) { assert(*v); *v=0; }
static bool cacheDmaObserved() { return !gHost.poisoned; }
static dev_t mdevlookup(int) { return dev_t(-1); }
static dev_t mdevadd_ops(int,uint64_t,const mdev_ops *,void *) { ++registrations; return -1; }
struct OSNumber {
    static OSNumber *withNumber(unsigned,unsigned) { return nullptr; }
    void release() {}
};
struct IOService { static void publishResource(const char *,OSNumber *) { assert(false); } };
constexpr int kIOReturnSuccess=0;
static bool submit(uint32_t lba,uint8_t opcode,uint8_t lun=0,uint8_t n=1,int dir=2) {
    uint8_t p[32]={1,0x40,lun};
    p[14]=uint8_t(n*16);
    p[16]=opcode;
    for(int i=0;i<4;++i) p[18+i]=uint8_t(lba>>(24-8*i));
    p[24]=n;
    return u2Gate.take(p,dir,4096*n);
}
static int hostRead4k(int lun,uint32_t lba,int n,void *p) {
    ++reads;
    assert(lun==0 && n==1 && mutex && submit(lba,0x28));
    if (lba==Fake::origin) memcpy(p,store.header,4096);
    else if (lba<Fake::origin+33) memset(p,0xff,4096);
    else memset(p,lba==Fake::origin+33?9:42,4096);
    return 0;
}
#include "Data.inc"
static void callbacks() {
    assert(!u35Port.authorized() && !u35Port.write(0,1,buf) && !u35Port.sync());
    assert(u35Transfer(&u35Disk,0,buf,1,1)==EROFS && u35Sync(&u35Disk)==EIO);
    u31Root.online=true;
    u35Inspect=1;
    assert(strstr(u35Publish(),"denied") && !registrations && !reads);
    uint32_t b=Fake::origin;
    u2Gate.rootFirst=layout.first+houji_u31::rootOffset;
    u2Gate.dataFirst=b;
    u35Port.start=b;
    assert(!u35Port.read(b-1,1,buf) && !u35Port.read(b+window-1,2,buf));
    IOLockLock(u31Lock);
    assert(u35Port.read(b+window-1,1,buf) && reads==1 && buf[0]==42);
    IOLockUnlock(u31Lock);
    assert(u2Gate.expected==Closed && !u2Gate.target);
    auto test=[&](uint32_t lba,uint8_t op,int lun,int n,int dir) {
        u2Gate.target=lba;
        u2Gate.expected=DataPage;
        bool ok=submit(lba,op,lun,n,dir);
        assert(u2Gate.expected==Closed && !submit(lba,op,lun,n,dir));
        return ok;
    };
    assert(test(b,0x28,0,1,2) && !test(b-1,0x28,0,1,2) && !test(b+window,0x28,0,1,2));
    assert(!test(b,0x28,1,1,2) && !test(b,0x28,0,2,2) && !test(b,0x28,0,1,1));
    for (int op=0;op<=255;++op)
        if (op!=0x28) assert(!test(b,op,0,1,2));
    ++u2Gate.dataFirst;
    assert(!test(b+1,0x28,0,1,2));
    u2Gate.dataFirst=b;
    store.reset();
    memset(&u35Port.pins,7,sizeof(u35Port.pins));
    memcpy(u35Port.pins.seed,store.id,32);
    assert(!u35Disk.open(Intent::Publish,layout,u35Port,store.id,bits,sizeof(bits),bounce));
    assert(reads==1 && !registrations);
    u35Disk=Disk<NativeData>{};
    IOLockLock(u31Lock);
    assert(u35Disk.open(Intent::Inspect,layout,u35Port,store.id,u35Bits,sizeof(u35Bits),u35Scratch));
    IOLockUnlock(u31Lock);
    assert(!u35Disk.writable() && reads==34 && !u35Sync(&u35Disk));
    assert(u35Transfer(&u35Disk,4095,buf,2,0)==0 && buf[0]==9 && buf[1]==42);
    assert(u35Transfer(&u35Disk,length-2,buf,2,0)==0 && buf[0]==42 && reads==37);
    assert(u35Transfer(&u35Disk,length-2,buf,3,0)==EINVAL && reads==37);
    assert(u35Transfer(&u35Disk,512,buf,512,1)==EROFS && reads==37);
    assert(u35Transfer(nullptr,0,buf,1,0)==ENXIO && !registrations);
    gHost.poisoned=true;
    assert(!u35Port.read(b,1,buf) && reads==37 && u35Transfer(&u35Disk,0,buf,1,0)==EIO);
    assert(!gCacheReadOnly && u31Root.failed && !mutex && houji35_data_mode==2);
    puts("U35 production callbacks + final gate: closed on unpinned media, single READ10, RO and poison OK");
}
