"""Compile generated XNU transfer adapter with synthetic DMA, memdev and identity."""
from pathlib import Path
import tempfile
import subprocess
import sys
import re
here=Path(__file__).parent
q=Path(sys.argv[1])
t=(here/'test.cpp').read_text()
prefix,fixture=t.split('int main()')
setup=fixture[:fixture.index('assert(admit(m,pin))')]
adapter=(q/'Bind.inc').read_text()
assert 'mdevlookup(4)' in adapter and 'ops) mdev[devid].mdFlags |= mdRO' in (q/'memdev.c').read_text()
assert 'static const volatile houji_u31::Pins u31Manifest = {};' in adapter
assert 'mdevadd_ops(4,' in adapter and 'if (write) return EROFS;' in adapter
# Substitute only the sealed manifest and dependencies outside the actual adapter.
adapter=adapter.replace('static const volatile houji_u31::Pins u31Manifest = {};','static houji_u31::Pins u31Manifest;')
host="""
using namespace houji_u2;
using IOLock=int;
using IOReturn=int;
struct mdev_ops {
    int (*transfer)(void*,uint64_t,void*,size_t,int);
    int (*synchronize)(void*);
};
static bool busy=false,gCacheReadOnly=true;
static struct {bool ready,poisoned;} gHost={true,false};
static Gate u2Gate;
static Metadata &u2Media=m;
static const mdev_ops *device;
static int lockDepth;
static int IOLockAllocMock;
static IOLock *IOLockAlloc(){return &IOLockAllocMock;}
static void IOLockLock(IOLock *){assert(++lockDepth==1);}
static void IOLockUnlock(IOLock *){assert(--lockDepth==0);}
static dev_t mdevlookup(int id){assert(id==4);return busy?0:(dev_t)-1;}
static dev_t mdevadd_ops(int id,uint64_t size,const mdev_ops* ops,void *){
    assert(id==4 && size==length && !busy);
    device=ops;
    busy=true;
    return 4;
}
static bool cacheDmaObserved(){return true;}
static const int kIOReturnSuccess=0;
static unsigned transactions;
static int hostRead4k(unsigned lun,uint32_t lba,unsigned blocks,uint8_t* p){
    assert(!lun && blocks==1);
    memset(frame,0,sizeof(frame));
    frame[0]=1;frame[1]=0x40;be(frame+12,4096);frame[16]=0x28;
    be(frame+18,lba);frame[24]=1;
    assert(u2Gate.take(frame,2,4096));
    ++transactions;
    memset(p,lba&255,4096);
    if(transactions<=2){
        assert(lba==u2Gate.rootFirst+(transactions==1?0:pages-1));
        memcpy(p+(transactions==1?1024:3072),scratch,512);
    }
    if(transactions==7)gHost.poisoned=true;
    return 0;
}
"""
cases="""
    assert(!admit(m,u31Manifest));
    u31Publish();
    assert(!device && !transactions);
    be(scratch,0x48580005);
    be(scratch+4,256);
    be(scratch+40,pageBytes);
    be(scratch+44,pages);
    usbCacheSha256(scratch,512,pin.volume);
    u31Manifest=pin;
    busy=true;
    u31Publish();
    assert(!device && !transactions);
    busy=false;
    u31Publish();
    assert(device && transactions==2);
    u31Publish();
    assert(transactions==2);
    assert(device->transfer(nullptr,0,dst,1,1)==EROFS && transactions==2);
    assert(device->transfer(nullptr,length-1,dst,2,0)==EINVAL && transactions==2);
    assert(!device->transfer(nullptr,(1ULL<<32)-1,dst,8194,0));
    assert(transactions==6 && dst[0]==255 && dst[8193]==2);
    assert(device->transfer(nullptr,0,dst,1,0)==EIO && transactions==7);
    assert(device->transfer(nullptr,1,dst,1,0)==EIO && transactions==7);
    assert(!gCacheReadOnly && !lockDepth && !device->synchronize(nullptr));
    puts("PASS adapter empty pins, collision, registration, duplicate, RO, DMA quarantine, lock");
}
"""
with tempfile.TemporaryDirectory() as name:
    cpp=Path(name)/'bridge.cpp'
    cpp.write_text(prefix+host+adapter+'\nint main()'+setup+cases)
    exe=cpp.with_suffix('.test')
    subprocess.run(['clang++','-std=c++17','-Wall','-Werror','-Wno-unused-variable',
                    '-Wno-unused-function','-I',str(q),str(cpp),'-lcrypto','-o',str(exe)],check=True)
    subprocess.run([exe],check=True)
