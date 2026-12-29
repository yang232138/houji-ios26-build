// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <stdint.h>
#include <cstring>
#include <cstdio>
#include <cassert>
#include <cstdlib>
#include <cerrno>
#include <openssl/sha.h>
#include <initializer_list>
#include "HoujiGptCheck.h"
#include "U1Range.h"
#include "U2Discovery.h"
using namespace houji_u2;

static Gate u2Gate;
static unsigned char frame[32], primary[4096], entries[8192], mirror[4096], copyTable[8192];
static bool readFails;
static void be(uint8_t *p, uint32_t v) {
    for (int i = 3; i >= 0; --i, v >>= 8) p[i] = uint8_t(v);
}
static void form(unsigned lba, unsigned count) {
    memset(frame, 0, 32);
    frame[0] = 1;
    frame[1] = 0x40;
    frame[16] = 0x28;
    be(frame+12, count*4096);
    be(frame+18, lba);
    frame[24] = uint8_t(count);
}
static bool admit(Request req, unsigned dir, uint32_t bytes) {
    Gate g{req,last-4};
    bool ok = g.take(frame, dir, bytes);
    assert(!g.take(frame,dir,bytes));
    return ok;
}

static void checkCommands() {
    uint8_t candidate[32] = {1};
    candidate[2]=0xd0;
    candidate[16]=0x1b;
    candidate[20]=0x10;
    for (unsigned value=0; value<256; ++value) {
        Gate g = {};
        assert(!g.take(candidate,0,0));
        assert(!g.authorize(value,false));
        assert(g.authorize(value,true) == (value==0x33));
    }
    Gate invalid = {};
    assert(!invalid.authorize(0x10000033,true));
    for (unsigned bit=0; bit<256; ++bit) {
        Gate g = {};
        assert(g.authorize(0x33,true));
        candidate[bit/8] ^= uint8_t(1U << (bit%8));
        assert(!g.take(candidate,0,0));
        candidate[bit/8] ^= uint8_t(1U << (bit%8));
        assert(!g.take(candidate,0,0) && !g.authorize(0x33,true));
    }
    for (unsigned i=0; i<256; ++i) {
        for (unsigned pos : {2U,16U,20U}) {
            Gate g = {};
            assert(g.authorize(0x33,true));
            auto backup = candidate[pos];
            candidate[pos]=uint8_t(i);
            assert(g.take(candidate,0,0) == (i==backup));
            candidate[pos]=backup;
            assert(!g.take(candidate,0,0) && !g.authorize(0x33,true));
        }
    }
    for(unsigned dir : {0U,1U,2U}) {
        Gate gate = {};
        assert(gate.authorize(0x33,true));
        assert(!gate.take(candidate,dir,4096) && !gate.armed);
    }
    assert(!geometry(last,512) && !geometry(UINT32_MAX,4096) && geometry(last,4096));
    for (unsigned i = 0; i < 256; ++i) {
        form(1,1);
        frame[16] = uint8_t(i);
        assert(admit(Primary,2,4096) == (i == 0x28));
        assert(!admit(Primary,1,4096));
        assert(!admit(Closed,2,4096));
        memset(frame,0,32);
        frame[0] = 1;
        frame[16] = uint8_t(i);
        assert(admit(UnitReady,0,0) == (i == 0));
        frame[1] = 0x40;
        frame[15] = 8;
        assert(admit(Capacity,2,8) == (i == 0x25));
    }
    for (uint32_t lba: {0U,1U,2U,3U,6U,2260480U,61427706U,last-5,last-4,last-1,last,UINT32_MAX}) {
        for (unsigned n = 1; n <= 33; ++n) {
            form(lba,n);
            assert(admit(Primary,2,n*4096) == (lba == 1 && n == 1));
            assert(admit(Entries,2,n*4096) == (lba == 2 && n == 2));
            assert(admit(Mirror,2,n*4096) == (lba == last && n == 1));
            assert(admit(Copy,2,n*4096) == (lba == last-4 && n == 2));
        }
    }
    form(2,2);
    for (unsigned i=0; i<32; ++i)
        for (unsigned b=0; b<8; ++b) {
            frame[i] ^= uint8_t(1U << b);
            assert(!admit(Entries,2,8192));
            frame[i] ^= uint8_t(1U << b);
        }
    memset(frame,0,32);
    frame[3]=1;
    assert(admit(NopOut,0,0));
    frame[0]=0x16;
    frame[5]=1;
    frame[12]=3;
    frame[13]=2;
    assert(admit(PowerRead,0,0));
    for (unsigned i=0; i<256; ++i) {
        frame[12]=uint8_t(i);
        assert(admit(PowerRead,0,0)==(i==3));
    }
    puts("PASS final command gate incl. 256 opcodes, 256 query selectors, mutated UPIUs and forbidden LBAs");
}

static void le(uint8_t *p,uint32_t v) { for (unsigned i=0;i<4;++i) p[i]=uint8_t(v>>(i*8)); }
static void seal(uint8_t *h, const uint8_t *t) {
    le(h+88, houjiCrc32(t,8192));
    le(h+16, houjiCrc32(h,92,true));
}
static void makeHeader(uint8_t *p, bool backup) {
    memcpy(p,"EFI PART",8);
    le(p+8,65536);
    le(p+12,92);
    le(p+24,backup ? last : 1);
    le(p+32,backup ? 1 : last);
    le(p+40,6);
    le(p+48,last-5);
    p[56]=4;
    le(p+72,backup ? last-4 : 2);
    le(p+80,64);
    le(p+84,128);
    seal(p,entries);
}
static void fill(unsigned i,const char *name,uint32_t start,uint32_t end) {
    auto *e=entries+i*128;
    e[0]=1;
    e[16]=uint8_t(i+1);
    le(e+32,start);
    le(e+40,end);
    for(unsigned j=0;name[j];++j) e[56+2*j]=name[j];
}
static void simulate(bool expect) {
    static Metadata m;
    memcpy(m.header,primary,4096);
    memcpy(m.entries,entries,8192);
    memcpy(m.backup,mirror,4096);
    memcpy(m.copy,copyTable,8192);
    assert(m.inspect()==expect);
    if (expect) assert(m.start==2260480 && m.count==61427706-2260480+1 && !m.unixnu);
}
static void layout() {
    fill(31,"super",6,2260479);
    fill(32,"userdata",2260480,61427706);
    memcpy(copyTable,entries,8192);
    makeHeader(primary,false);
    makeHeader(mirror,true);
    simulate(true);
    for(unsigned i: {12U,16U,20U,24U,32U,40U,48U,56U,72U,80U,84U,88U}) {
        mirror[i]^=1;
        simulate(false);
        mirror[i]^=1;
    }
    copyTable[7]^=1;
    simulate(false);
    copyTable[7]^=1;
    fill(33,"userdata",61427707,61427800);
    makeHeader(primary,false);
    makeHeader(mirror,true);
    memcpy(copyTable,entries,8192);
    simulate(false);
    fill(34,"invalid",20,30);
    memset(entries+33*128,0,128);
    makeHeader(primary,false);
    makeHeader(mirror,true);
    memcpy(copyTable,entries,8192);
    simulate(false);
    memset(entries+34*128,0,128);
    makeHeader(primary,false);
    makeHeader(mirror,true);
    memcpy(copyTable,entries,8192);
    puts("PASS metadata mirror CRC, bounds, overlap and duplicate userdata");
}
