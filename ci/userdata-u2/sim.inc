// SPDX-License-Identifier: BSD-2-Clause-Patent
// Mock transport, scheduler and CDC. The kernel discovery/control logic is shared.
#include <cstdint>
#include <cassert>
#include <ctime>
#include <string>
#include <cstdio>

using IOReturn = int;
constexpr int kIOReturnNotReady = -2, kIOReturnSuccess = 0, kDataOffset = 8192, NSEC_PER_MSEC = 1000000;
static uint8_t memory[16384];
struct Host {
    bool ready, poisoned;
    int lock;
    uint8_t *virt;
};
#include "U22Power.h"
static PowerSample u22Power;
static void u22ReportPower(unsigned);
static uint64_t mach_absolute_time() { static uint64_t t; return ++t; }
static Host gHost{false,false,0,memory};
static struct {struct {bool attached;} stream;} gCacheDma;
struct Stats {
    const char *stage = "ready";
    uint32_t ocs, scsi, sense, protocol, residual, polls, hce, hcs, doorbell, interrupt;
    uint32_t gfsr, fsr, cap, version, power, result;
};
static Stats gRootDiagnostic;
static bool gCacheReadOnly = true;
static unsigned operations;
static std::string usbLog;
static const char *fault;
static bool cacheDmaObserved(){return true;}
static bool hostBringUp(const char **why) {
    if (!strcmp(fault,"handoff")) { *why = "handoff"; return false; }
    assert(u2Gate.expected == Closed);
    uint8_t bootstrap[32] = {};
    bootstrap[3] = 1;
    u2Gate.expected = NopOut;
    assert(u2Gate.take(bootstrap, 0, 0));
    bootstrap[0] = 0x16;
    bootstrap[5] = 1;
    bootstrap[12] = 3;
    bootstrap[13] = 2;
    // U2's hardware stop: the NOP permit was consumed. A query needs its own.
    assert(!u2Gate.take(bootstrap, 0, 0));
    u2Gate.expected = PowerRead;
    assert(u2Gate.take(bootstrap, 0, 0));
    u22Power.attempted = u22Power.returned = u22Power.accepted = true;
    memcpy(u22Power.request, bootstrap+12, 4);
    auto *rsp = u22Power.response;
    rsp[0]=0x36; rsp[3]=1; rsp[5]=1;
    memcpy(rsp+12, bootstrap+12, 4);
    rsp[23] = !strcmp(fault,"sleep") ? 0x22 : 0x11;
    if (!u22Power.active()) { *why="inactive power mode"; return false; }
    u22Power.tur = true;
    u22Power.tries = 2;
    memset(bootstrap, 0, sizeof(bootstrap));
    bootstrap[0] = 1;
    for (unsigned i = 0; i != 2; ++i) {
        assert(!u2Gate.take(bootstrap, 0, 0));
        u2Gate.expected = UnitReady;
        assert(u2Gate.take(bootstrap, 0, 0));
    }
    assert(u2Gate.expected == Closed);
    puts("PASS: one-shot NOP, denied stale grant, QUERY, TUR, bounded TUR retry");
    gHost.ready = gCacheDma.stream.attached = true;
    return true;
}
static void clock_interval_to_deadline(int,int,uint64_t *out){ *out=1; }
static void IOSleep(int) {}
static void IOLockLock(int) {}
static void IOLockUnlock(int) {}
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
    return strcmp(fault,"absent") ? 0 : -2;
}
static int houji_usb_cache_failed(){ return !strcmp(fault,"absent"); }
static int houji_usb_cache_transmit(struct houji_usb_cache_transport *,const void *p,size_t n,size_t *actual){
    *actual=n;
    usbLog.append(static_cast<const char *>(p),n);
    return 0;
}
static int usbCacheSha256(const void *p,size_t bytes,uint8_t *digest) {
    return SHA256(static_cast<const unsigned char *>(p),bytes,digest) ? 0 : -1;
}
static uint32_t loadBe32(const uint8_t *p){return ((uint32_t)p[0]<<24) | ((uint32_t)p[1]<<16) | ((uint32_t)p[2]<<8) | p[3];}
static IOReturn hostScsi(uint8_t lun,const uint8_t *cdb,unsigned length,bool in,uint32_t size,
                         uint32_t,uint32_t *status) {
    ++operations;
    assert(!lun && length==10 && in && size==8);
    memset(frame,0,32);
    frame[0]=1;
    frame[1]=0x40;
    frame[15]=8;
    memcpy(frame+16,cdb,length);
    assert(u2Gate.take(frame,2,size));
    *status=0;
    be(memory+kDataOffset,last);
    be(memory+kDataOffset+4,!strcmp(fault,"foreign") ? 512 : 4096);
    return 0;
}
static int hostRead4k(uint8_t lun,uint32_t lba,uint32_t blocks,void *out){
    ++operations;
    form(lba,blocks);
    assert(!lun && u2Gate.take(frame,2,blocks*4096));
    if (lba==last && !strcmp(fault,"timeout")) return ETIMEDOUT;
    const uint8_t *data = lba==1 ? primary : lba==2 ? entries : lba==last ? mirror : copyTable;
    memcpy(out,data,blocks*4096);
    if (operations==6 && !strcmp(fault,"unstable")) static_cast<uint8_t *>(out)[350]^=1;
    return 0;
}
// Synthetic entries have a different GUID and CRC. Real driver uses the full stock policy.
static const char *fixtureStock(const uint8_t *, const uint8_t *) {
    return !strcmp(fault,"identity") ? "fixture" : nullptr;
}
#include "U2Harness.inc"
int main(int argc, char **argv)
{
    assert(argc==2);
    fault=argv[1];
    checkCommands();
    layout();
    u2Discover();
    assert(!gCacheReadOnly && u2Gate.expected==Closed);
    printf("%s\nCOMMANDS=%u\n",usbLog.c_str(),operations);
}
