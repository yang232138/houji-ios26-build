#include <cassert>
#include <cstdint>
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <openssl/sha.h>
static int usbCacheSha256(const void* p,size_t n,unsigned char* b){
    return SHA256(static_cast<const unsigned char*>(p),n,b)?0:1;
}
#include "HoujiGptCheck.h"
#include "U1Range.h"
#include "U2Discovery.h"
#include "RootWindow.h"
using namespace houji_u31;
static Metadata m;
static uint8_t frame[32],scratch[4096],dst[9000];
static void be(uint8_t *p, uint32_t n) {
    for(int j=3;j>=0;--j,n>>=8)p[j]=uint8_t(n);
}
static void le(uint8_t *p, uint32_t n) {
    for(int j=0;j<4;++j,n>>=8)p[j]=uint8_t(n);
}
int main(){
    Pins pin={};
    assert(!admit(m,pin));
    pin.first=44650240;
    pin.userdataEnd=pin.first-1;
    pin.type[0]=12;
    pin.guid[0]=7;
    m.unixnu=1;
    m.start=2260480;
    m.count=pin.first-m.start;
    auto *e=m.entries;
    e[0]=12;
    e[16]=7;
    for(unsigned i=0;i<6;i++)e[56+i*2]="unixnu"[i];
    le(e+32,pin.first);
    le(e+40,pin.first+partSize-1);
    usbCacheSha256(m.header,pageBytes,pin.primary);
    usbCacheSha256(m.backup,pageBytes,pin.peer);
    usbCacheSha256(m.entries,tableBytes,pin.entries);
    assert(admit(m,pin));
    m.backup[1]^=1;
    assert(!admit(m,pin));
    m.backup[1]^=1;
    pin.guid[0]++;
    assert(!admit(m,pin));
    pin.guid[0]--;
    pin.first-=256;
    assert(!admit(m,pin));
    pin.first+=256;
    pin.first++;
    assert(!admit(m,pin));
    uint8_t h[512]={};
    be(h,0x48580005);be(h+4,256);be(h+40,4096);be(h+44,pages);
    assert(volume(h));
    h[1]='+';
    assert(!volume(h));
    const unsigned base=44650240+rootOffset;
    Gate gate={};
    frame[0]=1;frame[1]=64;frame[16]=0x28;frame[24]=1;
    be(frame+12,4096);
    be(frame+18,base);
    gate.expected=RootPage;
    assert(!gate.take(frame,2,4096));
    gate.rootFirst=base;
    gate.target=base;
    for(unsigned i=0;i<6;++i){
        gate.expected=RootPage;
        frame[2]=i==1;
        frame[16]=i==2?0x2a:0x28;
        be(frame+18,i==3?base-1:i==4?base+pages:i==5?1:base);
        assert(gate.take(frame,2,4096)==(i==0));
        assert(!gate.take(frame,2,4096));
    }
    Reader r{base,false,true};
    unsigned calls=0;
    auto fetch=[&](uint32_t page,uint8_t *buf){
        ++calls;
        memset(buf,page&255,4096);
        return true;
    };
    assert(r.read(0,dst,1,1,scratch,fetch)==EROFS && !calls);
    assert(r.read(length-1,dst,2,0,scratch,fetch)==EINVAL && !calls);
    assert(r.read(UINT64_MAX,dst,1,0,scratch,fetch)==EINVAL && !calls);
    assert(!r.read((1ULL<<32)-1,dst,8194,0,scratch,fetch) && calls==4);
    assert(dst[0]==255 && dst[1]==0 && dst[4097]==1 && dst[8193]==2);
    assert(!r.read(length-1,dst,1,0,scratch,fetch) && dst[0]==255);
    assert(r.read(0,dst,1,0,scratch,[](unsigned,uint8_t*){return false;})==EIO);
    assert(r.read(0,dst,1,0,scratch,fetch)==EIO && calls==5);
    puts("PASS root identity/peer/window/CDB/4GiB/unaligned/multipage/RO/poison");
}
