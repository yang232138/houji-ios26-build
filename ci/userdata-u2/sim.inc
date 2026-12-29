// SPDX-License-Identifier: BSD-2-Clause-Patent
// Simulate registers, responses and disk contents. Include the emitted submit,
// DMA quarantine, QUERY, SCSI, READ(10), bring-up and discovery code verbatim.
#include <ctime>
#include <string>
#include <cstdio>
#include "U22Power.h"
#include "HoujiReadPolicy.h"
#include "TransferPoll.h"
using IOReturn = int;
constexpr int kIOReturnNotReady=-2, kIOReturnSuccess=0, kIOReturnError=1,
    kIOReturnNotPermitted=3, kIOReturnIOError=4, kIOReturnBadArgument=5,
    kIOReturnBusy=6, kIOReturnTimeout=7, kDataOffset=8192, kUcdOffset=4096,
    kRspOffset=512, kPrdtOffset=1024, kDataMax=131072, NSEC_PER_MSEC=1000000,
    kMicrosecondScale=1000;
alignas(4096) static uint8_t memory[kDataOffset+kDataMax];
static struct {
    bool ready, poisoned;
    int lock;
    uint8_t *virt;
    unsigned hc;
    uint64_t phys;
} gHost{false,false,0,memory,1,4096};
static PowerSample u22Power;
static struct {struct {bool attached;} stream;} gCacheDma;
struct Stats {
    const char *stage = "ready";
    uint32_t ocs, scsi, sense, protocol, residual, polls, hce, hcs, doorbell, interrupt;
    uint32_t gfsr, fsr, cap, version, power, result, response, command, type, lun, opcode;
    uint32_t dbSeen, isSeen, lba;
};
static Stats gRootDiagnostic;
static bool gCacheReadOnly=true;
static unsigned operations, wakes, queries, readyCommands, rings, polls;
static std::string usbLog;
static const char *fault;
static bool inject(const char *name) {return !strcmp(fault,name);}
static bool cacheDmaObserved() {return !(queries && inject("dma-lost"));}
static unsigned read32(unsigned, unsigned off) {
    switch (off) {
        case 0x50: return 4096;
        case 0x60: case 0x34: return 1;
        case 0x30: return inject("hcs") ? 0 : 0x10f;
        case 0x58: return wakes && inject("dma-stuck");
        default: return 0;
    }
}
static uint64_t mach_absolute_time(){static uint64_t n;return ++n;}
static void IODelay(unsigned){}
static void nativeStage(const char *stage){gRootDiagnostic.stage = stage;}
static void cacheCivac(void *,size_t) {assert(!gHost.poisoned);}
static void cacheInvalidate(void *,size_t) {assert(!gHost.poisoned);}
static IOReturn recordTransport(IOReturn rc,unsigned ocs){
    gRootDiagnostic.ocs=ocs;
    gRootDiagnostic.result=rc;
    return rc;
}
static void hostWrite(unsigned reg, unsigned value)
{
    assert(value==1 && (reg==0x20 || reg==0x58));
    if(reg==0x20)return;
    assert(!gHost.poisoned && u2Gate.expected==Closed);
    ++rings;
    polls=0;
    const uint8_t *cmd=memory+kUcdOffset;
    uint8_t *rsp=memory+kUcdOffset+kRspOffset;
    auto *data=memory+kDataOffset;
    uint32_t ocs=0;
    rsp[0]=cmd[0]+0x20;
    rsp[2]=cmd[2];
    rsp[3]=cmd[3];
    if (cmd[0]==0x16) {
        ++queries;
        rsp[5]=1;
        memcpy(rsp+12,cmd+12,4);
        rsp[23]=queries==1 ? (inject("already") ? 0x11 : inject("sleep") ? 0x22 :
                 inject("unknown") ? 0xee : 0x33) : inject("still") ? 0x33 : 0x11;
        if(inject("bad-query") || (queries==2 && inject("bad-post"))) rsp[13]^=1;
        if(inject("bad-wire")) rsp[20]=0x80;
        if(inject("query-rc")) rsp[6]=0xf6;
        if(inject("bad-tag")) rsp[3]=7;
        if(inject("status")) rsp[7]=1;
        if(inject("wrong-order")) {rsp[20]=0x11; rsp[23]=0;}
    } else if(cmd[0]) {
        assert(cmd[0]==1);
        const uint8_t *cdb=cmd+16;
        if (cdb[0]==0x1b) {
            assert(++wakes==1 && queries==1 && !readyCommands);
            assert(cmd[2]==0xd0 && cdb[4]==0x10 && !cmd[1] && !big32(cmd+12));
            if(inject("ocs")) ocs=5;
            if(inject("bad-lun"))rsp[2]=0;
            if(inject("residual"))rsp[15]=1;
            if(inject("malformed-sense")){rsp[11]=3;rsp[33]=50;}
            if(inject("descriptor")) {
                rsp[7]=2;
                rsp[11]=10;
                rsp[33]=8;
                rsp[34]=0x72;
                rsp[35]=6;
                rsp[36]=0x29;
            }
            if(inject("wake-ua") || inject("scsi")) {
                rsp[7]=2;
                rsp[11]=20;
                rsp[33]=18;
                rsp[34]=0x70;
                rsp[36]=inject("wake-ua")?6:5;
                rsp[46]=0x29;
            }
        } else {
            assert(!cmd[2] && u22Power.active());
            if(!cdb[0]) {
                if(inject("tur-hardware")) {
                    rsp[7]=2;
                    rsp[11]=20;
                    rsp[33]=18;
                    rsp[34]=0x70;
                    rsp[36]=4;
                    rsp[46]=0x44;
                }
                if(++readyCommands==1 && inject("tur-ua")) {
                    rsp[7]=2;
                    rsp[11]=20;
                    rsp[33]=18;
                    rsp[34]=0x70;
                    rsp[36]=6;
                    rsp[46]=0x29;
                }
            } else if(cdb[0]==0x25){
                assert(readyCommands);
                ++operations;
                be(data,last);
                be(data+4,inject("foreign")?512:4096);
            } else {
                assert(cdb[0]==0x28);
                ++operations;
                uint32_t lba=big32(cdb+2);
                const uint8_t *src=lba==1?primary:lba==2?entries:lba==last?mirror:copyTable;
                memcpy(data,src,cdb[8]*4096);
                if(operations==6 && inject("unstable"))data[350]^=1;
                if(lba==last && inject("timeout"))return;
            }
        }
    }
    if (wakes && inject("dma-stuck"))return;
    memcpy(memory+8,&ocs,4);
}
struct HardwareTransferPort {
    uint64_t deadline;
    uint32_t doorbell(){return read32(1,0x58);}
    uint32_t interrupt(){return 0;}
    uint32_t completedOcs(){uint32_t v;memcpy(&v,memory+8,4);return v;}
    bool expired(){return ++polls>=3;}
    void delay(){}
};
static void clock_interval_to_deadline(int,int,uint64_t *out){ *out=1; }
static void IOSleep(int) {}
static void IOLockLock(int) {}
static void IOLockUnlock(int) {}
static uint32_t loadBe32(const uint8_t *p) {return big32(p);}
static void putBe32(uint8_t *p,uint32_t n) {be(p,n);}
namespace {
#include "U23State.inc"
#include "GeneratedCommands.inc"
#include "U23Restore.inc"
static bool hostBringUp(const char **why) {
    if (inject("handoff")) { *why="handoff"; return false; }
    gCacheDma.stream.attached=true;
    // GENERATED BRINGUP
}

static void PE_parse_boot_argn(const char *name, void *out, size_t bytes) {
    assert(bytes==4);
    unsigned n = !strcmp(name,"cpus") || !strcmp(name,"houji_u2");
    if (!strcmp(name,"houji_u2_run")) n = 0x2468;
    memcpy(out,&n,4);
}
struct houji_usb_cache_diag { unsigned slot, bank, ufs_slot, ufs_bank; };
struct houji_usb_cache_transport { uint64_t deadline; };
constexpr unsigned HOUJI_UFS_SID=0x60;
static int houji_usb_cache_start(){return 0;}
static void houji_usb_cache_diag_read(struct houji_usb_cache_diag *d){ d->slot=2; d->bank=6; }
static int houji_usb_cache_wait_ready(struct houji_usb_cache_transport *,unsigned seconds) {
    assert(seconds<=6);
    return inject("absent") ? -2 : 0;
}
static int houji_usb_cache_failed(){ return !strcmp(fault,"absent"); }
static int houji_usb_cache_transmit(struct houji_usb_cache_transport *,const void *p,size_t n,size_t *actual){
    if (inject("usb-off") && queries) return -1;
    *actual=n;
    usbLog.append(static_cast<const char *>(p),n);
    return 0;
}
static int usbCacheSha256(const void *p,size_t bytes,uint8_t *digest) {
    return SHA256(static_cast<const unsigned char *>(p),bytes,digest) ? 0 : -1;
}
// Synthetic entries have a different GUID and CRC. Real driver uses the full stock policy.
static const char *fixtureStock(const uint8_t *, const uint8_t *) {
    return !strcmp(fault,"identity") ? "fixture" : nullptr;
}
} // namespace
#include "U2Harness.inc"
int main(int argc, char **argv)
{
    assert(argc==2);
    fault=argv[1];
    checkCommands();
    layout();
    u2Discover();
    assert(wakes <= 1);
    if (inject("dma-stuck")) {
        assert(gHost.poisoned && !gHost.ready && polls==3);
        unsigned before=rings;
        uint8_t *held=gHost.virt + kUcdOffset;
        held[0]=9;
        assert(!hostClearUcd() && held[0]==9 && rings==before);
    }
    printf("WAKE=%u TUR=%u QUERY=%u\n",wakes,readyCommands,queries);
    assert(!gCacheReadOnly && u2Gate.expected==Closed);
    printf("%s\nCOMMANDS=%u\n",usbLog.c_str(),operations);
}
