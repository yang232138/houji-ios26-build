// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "U22Power.h"
using IOReturn = int;
constexpr int kIOReturnSuccess=0, kIOReturnError=1, kIOReturnNotReady=2,
              kIOReturnBadArgument=3, kIOReturnIOError=4;
constexpr int kUcdOffset=0, kRspOffset=512;
static uint8_t buffer[1024], reply[32];
static struct { uint8_t *virt; bool ready, poisoned; int hc; } gHost;
static struct { uint32_t result, ocs, protocol, power, scsi; } gRootDiagnostic;
static PowerSample u22Power;
static int failure, turCount, submits;
static uint32_t read32(int, unsigned) { return 0; }
static void nativeStage(const char *) {}
static void IODelay(unsigned) {}
static bool hostClearUcd() { memset(buffer,0,sizeof(buffer)); return failure != 1; }
static IOReturn recordTransport(int rc, unsigned) { return rc; }
static IOReturn hostSubmit(unsigned dir,unsigned bytes,unsigned,uint32_t *ocs) {
    ++submits;
    assert(u2Gate.take(buffer,dir,bytes));
    if (failure==2) return kIOReturnIOError;
    *ocs=failure==3 ? 4U : 0U;
    memcpy(buffer+kRspOffset,reply,32);
    memcpy(u22Power.response,reply,sizeof(u22Power.response));
    u22Power.returned=true;
    return *ocs ? kIOReturnIOError : kIOReturnSuccess;
}
static IOReturn hostScsi(int lun, const uint8_t *cmd, int n, bool input, int size,
                         unsigned, uint32_t *status) {
    assert(!lun && n==6 && !input && !size && empty(cmd,6));
    uint8_t packet[32]={1};
    assert(u2Gate.take(packet,0,0));
    *status = ++turCount == 1 ? 2 : 0;
    memset(buffer,0,sizeof(buffer));
    return *status ? kIOReturnNotReady : kIOReturnSuccess;
}
// GENERATED
static void run(bool allow, int fault=0) {
    failure=fault;
    submits=turCount=0;
    u22Power = {};
    gHost = {buffer,false,false,0};
    gRootDiagnostic = {};
    const char *why = nullptr;
    assert(bringUp(&why)==allow);
    assert(gHost.ready==allow && turCount==(allow?2:0));
    assert(u2Gate.expected==Closed && submits==(fault==1?0:1));
    assert(u22Power.returned==(fault!=1 && fault!=2));
    assert(u22Power.active()==allow);
    if (u22Power.returned) assert(!memcmp(reply,u22Power.response,24));
    if (!allow) assert(why && *why);
}
int main() {
    // QUERY RESPONSE UPIU. Successful READ ATTRIBUTE: IDN 2, tag 1, dword 5.
    const uint8_t wire[32]={0x36,0,0,1, 0,1,0,0, 0,0,0,0, 3,2,0,0,
                            0,0,0,0, 0,0,0,0x11};
    memcpy(reply,wire,sizeof(reply));
    for (unsigned state=0; state<256; ++state) {
        reply[23]=uint8_t(state);
        run(state==0x11);
    }
    for (int i : {0,2,3,6,8,10,11,12,13,14,15,20,21,22}) {
        memcpy(reply,wire,sizeof(reply));
        reply[i]^=1;
        run(false);
    }
    memcpy(reply,wire,sizeof(reply));
    reply[20]=0x11; reply[23]=0;
    run(false);
    assert(u22Power.value()==0x11000000);
    memcpy(reply,wire,sizeof(reply));
    run(false,1);
    run(false,2);
    run(false,3);
    run(true);
    puts("PASS generated QUERY and TUR: 256 states, echo, header, BE32, failures, DMA reuse");
}
