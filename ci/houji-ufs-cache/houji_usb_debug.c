/* Experimental houji CDC ACM console. Opt-in: houji_usb=1.
 * Reuses ABL's PHY/clocks; never changes GCC, SMMU, PMIC or storage.
 * DWC3 register/endpoint protocol: Linux drivers/usb/dwc3, reference0073.
 * USB can read the RAM console ring and issue four bounded queries only.
 * All controller memory is permanent: a timeout never frees DMA memory.
 */
#if defined(ARM64_BOARD_CONFIG_SWEET)
#include <sys/param.h>
#include <sys/systm.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <kern/thread_call.h>
#include <mach/thread_act.h>
#include <kern/sched_prim.h>
#include <machine/machine_routines.h>
#include <arm/caches_internal.h>
#include <vm/pmap.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>
#include <pexpert/pexpert.h>
#include <pexpert/device_tree.h>
#include "houji_usb_protocol.h"
#include "houji_ram_upload.h"
#include <machine/atomic.h>
#include <IOKit/IOLocks.h>
#include "../../iokit/Kernel/houji-ufs-root/HoujiUsbDmaSession.h"
#include "../../iokit/Kernel/houji-ufs-root/HoujiUsbCacheTransport.h"

extern vm_offset_t ml_io_map(vm_offset_t, vm_size_t);
extern ppnum_t pmap_find_phys(pmap_t, addr64_t);
extern unsigned houji_debug_copy(uint64_t *, char *, unsigned);
extern uint64_t houji_debug_total(void);
extern uint64_t houji_debug_dropped(void);
void houji_usb_debug_start(void);

#define GCTL 0xc110
#define GEVNTADRLO 0xc400
#define GEVNTADRHI 0xc404
#define GEVNTSIZ 0xc408
#define GEVNTCOUNT 0xc40c
#define DCFG 0xc700
#define DCTL 0xc704
#define DEVTEN 0xc708
#define DSTS 0xc70c
#define DALEPENA 0xc720
#define EPBASE(n) (0xc800+16*(n))
#define RUN (1u<<31)
#define RESET (1u<<30)
#define HALTED (1u<<22)
#define ACTIVE (1u<<10)
#define FORCE_REMOVE (1u<<11)
#define SET_CONFIG 1
#define SET_RESOURCE 2
#define STALL 4
#define CLEAR_STALL 5
#define START 6
#define END 8
#define START_CONFIG 9
#define T_NORMAL (1u<<4)
#define T_SETUP (2u<<4)
#define T_STATUS2 (3u<<4)
#define T_STATUS3 (4u<<4)
#define T_DATA (5u<<4)
#define HWO 1u
#define TRB_FLAGS (HWO|2u|(1u<<10)|(1u<<11))
#define EVENTS 0
#define EVENT_SIZE 4096
/* Separate cache lines: hardware never shares a dirty CPU-owned TRB line. */
#define SETUP 0x1200
#define DATA 0x1300
#define NOTIFY 0x1500
#define RX 0x4000
#define TX 0x2000
#define RX_SIZE 65536
#define TX_SIZE 2048
#define DMA_SIZE 0x20000
_Static_assert(RX+RX_SIZE<=DMA_SIZE,"USB RX exceeds DMA allocation");
_Static_assert(RX_SIZE % 512u == 0, "USB RX must cover whole high-speed bulk packets");
_Static_assert(TX+TX_SIZE<=RX,"USB RX/TX overlap");
_Static_assert((RX&63)==0,"USB RX cache alignment");
static const unsigned trb_off[6]={0x1000,0x1040,0x1080,0x10c0,0x1100,0x1140};
static const char *const usb_strings[]={NULL,"Houji Lab","Xiaomi 14 XNU Debug","HOUJIDBG001"};
static struct {
    vm_offset_t regs, dma, smmu, tables;
    uint64_t pa, table_pa, device_dma, cursor, tx_bytes, rx_bytes;
    uint32_t pos, events, setups, mps;
    unsigned resource[6], requested[6];
    bool busy[6], failed, configured, dtr, notify;
    enum { SETUP_PHASE, DATA_PHASE, WAIT2, WAIT3, STATUS_PHASE } phase;
    bool data_in, set_line;
    uint8_t coding[7];
    char command[64];
    unsigned command_n;
    bool command_overflow;
    int sleep_channel;
    bool cache_mode;
    IOLock *cache_lock;
    int cache_event;
    volatile bool cache_wait_done;
    volatile int cache_wait_error;
    volatile unsigned cache_wait_kind, cache_wait_length;
    unsigned cache_rx_offset, cache_rx_available;
} u;

static HoujiUfsHandoff gUsbUfsHandoff;
static HoujiUsbLease gUsbLease;
static HoujiUsbLeaseSnapshot gUsbLeaseSnapshot;
static HoujiUsbDmaPlatform gUsbPlatform;
static HoujiUsbDmaSession gUsbSession;
static HoujiUsbDmaMemory gUsbMemory;
static vm_offset_t gUsbGcc;
static int gUsbCacheStage = -1, gUsbCacheLeaseResult = -1;
static int gUsbCacheLayoutResult = -1, gUsbCacheAttachResult = -1;
static int gUsbCachePickFailure = -1;
static unsigned gUsbCacheSlot, gUsbCacheBank, gUsbCacheUfsSlot, gUsbCacheUfsBank;
static unsigned gUsbCacheFreeSlots, gUsbCacheUsedBanks, gUsbCacheCleanBanks;
static uint32_t gUsbCacheId0, gUsbCacheId1, gUsbCacheId2, gUsbCacheScr0;
static uint64_t gUsbCacheDmaPa, gUsbCacheTablePa;

/* Only the USB polling thread writes event history. The first failure from
 * either thread takes a bounded copy and publishes it to the replay callbacks. */
enum { UsbEventHistory = 8 };
static uint32_t gUsbEvents[UsbEventHistory], gUsbEventSequence;
static struct {
    uint32_t cmd, cmd_ep, cmd_reg, trb_ep, trb_size, trb_control;
    uint32_t setup_request, setup_arguments;
} gUsbEndpointTrace;
static unsigned gUsbFailureState;
static struct {
    char reason[80];
    uint32_t event_words[UsbEventHistory], event_total, event_bytes, event_position;
    uint32_t dctl, dsts, dcfg, dalepena;
    unsigned stage, phase, mps, setups, configured, dtr, waiter, busy;
    uint32_t cmd, cmd_ep, cmd_reg, trb_ep, trb_size, trb_control, setup_request, setup_arguments;
} gUsbFirstFailure;


/* The root owner must bind before USB startup. No default RAM object exists. */
static struct hru_receiver upload;
static bool upload_mode,upload_binding_closed,upload_done_sent;
static uint8_t upload_ack[HRU_RESPONSE_MAX];
static unsigned upload_ack_length;
static uint64_t upload_deadline;
static int _Atomic upload_public_result;
static int upload_emit(void *context __unused,const uint8_t *frame,unsigned n)
{
    if (upload_ack_length || n>sizeof(upload_ack)) return -1;
    memcpy(upload_ack,frame,n);upload_ack_length=n;return 0;
}
static void upload_publish(void)
{
    int value=upload.phase==HRU_COMPLETE?1:upload.phase==HRU_FAILED?-1:0;
    os_atomic_store(&upload_public_result,value,release);
}
int houji_ram_upload_bind(const struct hru_target *target)
{
    if (upload_binding_closed || !target) return -1;
    struct hru_target owned=*target;
    owned.emit=upload_emit;
    return hru_bind(&upload,&owned);
}
int houji_ram_upload_result(void)
{
    return os_atomic_load(&upload_public_result,acquire);
}
static void upload_timeout_after(unsigned seconds)
{
    clock_interval_to_deadline(seconds,NSEC_PER_SEC,&upload_deadline);
}
static void upload_feed(const uint8_t *p,unsigned n)
{
    uint32_t before=upload.next_sequence;
    hru_feed(&upload,p,n);
    if (upload.next_sequence!=before) upload_timeout_after(upload.phase==HRU_VERIFYING?600:30);
    upload_publish();
}

static uint32_t read_reg(vm_offset_t base,unsigned off)
{
    uint32_t v=*(volatile uint32_t *)(base+off);
    __asm__ volatile("dmb oshld" ::: "memory");
    return v;
}
static uint32_t rd(unsigned off) { return read_reg(u.regs,off); }
static void wr(unsigned off,uint32_t v)
{
    *(volatile uint32_t *)(u.regs+off)=v;
    __asm__ volatile("dsb sy" ::: "memory");
}
static void sync_dma(unsigned off,unsigned size)
{
    flush_dcache64((addr64_t)(u.pa+off),size,TRUE);
    __asm__ volatile("dsb sy" ::: "memory");
}

static void replay_usb_first_failure(thread_call_param_t first __unused, thread_call_param_t second __unused)
{
    if (os_atomic_load(&gUsbFailureState, acquire) != 2) return;
    const __typeof__(gUsbFirstFailure) *saved = &gUsbFirstFailure;
    printf("HOUJI USB: stopped: %s [first failure replay]\n", saved->reason);
    printf("HOUJI USB FIRST: stage=%u phase=%u configured=%u dtr=%u mps=%u setup_count=%u wait=%u busy=%02x\n",
           saved->stage, saved->phase, saved->configured, saved->dtr, saved->mps, saved->setups,
           saved->waiter, saved->busy);
    printf("HOUJI USB DWC3: dctl=%08x dsts=%08x dcfg=%08x ena=%08x event_bytes=%u position=%u events=%u\n",
           saved->dctl, saved->dsts, saved->dcfg, saved->dalepena, saved->event_bytes,
           saved->event_position, saved->event_total);
    printf("HOUJI USB EVENTS: %08x %08x %08x %08x %08x %08x %08x %08x\n",
           saved->event_words[0], saved->event_words[1], saved->event_words[2], saved->event_words[3],
           saved->event_words[4], saved->event_words[5], saved->event_words[6], saved->event_words[7]);
    printf("HOUJI USB EP: cmd_ep=%u cmd=%08x reg=%08x trb_ep=%u size=%08x ctrl=%08x setup=%08x/%08x\n",
           saved->cmd_ep, saved->cmd, saved->cmd_reg, saved->trb_ep, saved->trb_size,
           saved->trb_control, saved->setup_request, saved->setup_arguments);
}

static void save_usb_first_failure(const char *why)
{
    if (gUsbCacheStage < 8 || !os_atomic_cmpxchg(&gUsbFailureState, 0, 1, relaxed)) return;
    __typeof__(gUsbFirstFailure) *saved = &gUsbFirstFailure;
    strlcpy(saved->reason, why, sizeof(saved->reason));
    saved->stage = (unsigned)gUsbCacheStage;
    saved->dctl = rd(DCTL);
    saved->dsts = rd(DSTS);
    saved->dcfg = rd(DCFG);
    saved->dalepena = rd(DALEPENA);
    saved->event_bytes = rd(GEVNTCOUNT) & 0xffffu;
    saved->event_position = u.pos;
    saved->event_total = os_atomic_load(&gUsbEventSequence, acquire);
    uint32_t first = saved->event_total > UsbEventHistory ? saved->event_total - UsbEventHistory : 0;
    for (uint32_t i = first; i < saved->event_total; ++i) {
        saved->event_words[i - first] = os_atomic_load(&gUsbEvents[i % UsbEventHistory], relaxed);
    }
    saved->phase = u.phase;
    saved->mps = u.mps;
    saved->setups = u.setups;
    saved->configured = u.configured;
    saved->dtr = u.dtr;
    saved->waiter = u.cache_wait_kind;
    for (unsigned ep = 0; ep < 6; ++ep) saved->busy |= (unsigned)u.busy[ep] << ep;
    saved->cmd_ep = gUsbEndpointTrace.cmd_ep;
    saved->cmd = gUsbEndpointTrace.cmd;
    saved->cmd_reg = gUsbEndpointTrace.cmd_reg;
    saved->trb_ep = gUsbEndpointTrace.trb_ep;
    saved->trb_size = gUsbEndpointTrace.trb_size;
    saved->trb_control = gUsbEndpointTrace.trb_control;
    saved->setup_request = gUsbEndpointTrace.setup_request;
    saved->setup_arguments = gUsbEndpointTrace.setup_arguments;
    os_atomic_store(&gUsbFailureState, 2, release);

    uint64_t deadline;
    clock_interval_to_deadline(20, NSEC_PER_SEC, &deadline);
    thread_call_func_delayed(replay_usb_first_failure, NULL, deadline);
    clock_interval_to_deadline(70, NSEC_PER_SEC, &deadline);
    thread_call_func_delayed(replay_usb_first_failure, &gUsbFailureState, deadline);
}

static void fail(const char *why)
{
    save_usb_first_failure(why);
    if (!u.failed) printf("HOUJI USB: stopped: %s; permanent DMA retained\n",why);
    u.failed=true;
    if (u.cache_mode && u.cache_lock) {
        u.cache_wait_error=1;
        u.cache_wait_done=true;
        IOLockWakeup(u.cache_lock,&u.cache_event,false);
    }
    if (upload_mode && upload.phase!=HRU_COMPLETE) {
        hru_abort(&upload,HRU_E_TRANSPORT);upload_publish();
    }
}
static int epcmd(unsigned ep,unsigned cmd,uint32_t p0,uint32_t p1,uint32_t p2)
{
    if (u.failed || ep>=6) return -1;
    gUsbEndpointTrace.cmd_ep = ep;
    gUsbEndpointTrace.cmd = cmd;
    wr(EPBASE(ep)+8,p0); wr(EPBASE(ep)+4,p1); wr(EPBASE(ep),p2);
    wr(EPBASE(ep)+12,cmd|ACTIVE);
    for (unsigned n=0;n<1000;n++) {
        uint32_t v=rd(EPBASE(ep)+12);
        gUsbEndpointTrace.cmd_reg = v;
        if (!(v&ACTIVE)) {
            if ((v>>12)&15) { fail("endpoint command status"); return -1; }
            if ((cmd&15)==START) u.resource[ep]=(v>>16)&0x7f;
            return 0;
        }
        delay(1);
    }
    fail("endpoint command timeout"); return -1;
}
static void transfer(unsigned ep,unsigned buf,unsigned length,unsigned kind)
{
    if (u.failed) return;
    if (ep>=6 || u.busy[ep] || buf>DMA_SIZE || length>DMA_SIZE-buf) {
        fail("transfer ownership/bounds"); return;
    }
    unsigned off=trb_off[ep];
    uint64_t p=u.device_dma+buf,t=u.device_dma+off;
    volatile uint32_t *trb=(volatile uint32_t *)(u.dma+off);
    trb[0]=(uint32_t)p; trb[1]=(uint32_t)(p>>32);
    trb[2]=length; trb[3]=kind|TRB_FLAGS;
    u.requested[ep]=length;
    if (length) sync_dma(buf,length);
    sync_dma(off,16);
    u.busy[ep]=true;
    (void)epcmd(ep,START,(uint32_t)(t>>32),(uint32_t)t,0);
}
static int complete(unsigned ep)
{
    gUsbEndpointTrace.trb_ep = ep;
    gUsbEndpointTrace.trb_size = 0;
    gUsbEndpointTrace.trb_control = 0;
    if (ep>=6 || !u.busy[ep]) { fail("unexpected completion"); return -1; }
    sync_dma(trb_off[ep],16);
    volatile uint32_t *t=(volatile uint32_t *)(u.dma+trb_off[ep]);
    const uint32_t size = t[2], control = t[3];
    gUsbEndpointTrace.trb_size = size;
    gUsbEndpointTrace.trb_control = control;
    unsigned left=size&0xffffff;
    if ((control&HWO) || (size>>28) || left>u.requested[ep]) {
        fail("invalid DMA completion"); return -1;
    }
    u.busy[ep]=false;
    return (int)(u.requested[ep]-left);
}
static void setup_arm(void)
{
    u.phase=SETUP_PHASE;
    transfer(0,SETUP,8,T_SETUP);
}
static void stall(void)
{
    (void)epcmd(0,STALL,0,0,0);
    setup_arm();
}
static void receive_arm(void) { transfer(2,RX,RX_SIZE,T_NORMAL); }
static void stop_data(void)
{
    for (unsigned ep=2;ep<6;ep++) {
        if (u.busy[ep]) {
            if (!u.resource[ep] || epcmd(ep,END|FORCE_REMOVE|(u.resource[ep]<<16),0,0,0)) return;
            u.busy[ep]=false;
        }
    }
    wr(DALEPENA,3);
    u.configured=false; u.dtr=false; u.notify=false;
}
static void configure(void)
{
    if (u.configured || u.failed) return;
    if (epcmd(0,START_CONFIG|(2u<<16),0,0,0) ||
        epcmd(2,SET_CONFIG,(2u<<1)|(u.mps<<3),(1u<<8)|(2u<<25),0) ||
        epcmd(2,SET_RESOURCE,1,0,0) ||
        epcmd(3,SET_CONFIG,(2u<<1)|(u.mps<<3)|(1u<<17),(1u<<8)|(3u<<25),0) ||
        epcmd(3,SET_RESOURCE,1,0,0) ||
        epcmd(5,SET_CONFIG,(3u<<1)|(16u<<3)|(2u<<17),(1u<<8)|(8u<<16)|(5u<<25),0) ||
        epcmd(5,SET_RESOURCE,1,0,0)) return;
    wr(DALEPENA,3|(1u<<2)|(1u<<3)|(1u<<5));
    u.configured=true;
    if (u.cache_mode) {
        if (u.cache_lock) IOLockWakeup(u.cache_lock,&u.cache_event,false);
        printf("HOUJI USB CACHE: CDC serial configured, bulk MPS %u\n",u.mps);
    } else {
        receive_arm();
    }
    printf("HOUJI USB: CDC ACM configured, bulk MPS %u\n",u.mps);
}
static unsigned string_desc(unsigned index,uint8_t *data)
{
    if (!index) { data[0]=4;data[1]=3;data[2]=9;data[3]=4; return 4; }
    if (index>=sizeof(usb_strings)/sizeof(usb_strings[0])) return 0;
    unsigned n=2;
    for (const char *s=usb_strings[index];*s && n<126;s++) { data[n++]=(uint8_t)*s;data[n++]=0; }
    data[0]=(uint8_t)n;data[1]=3;return n;
}
static void handle_setup(void)
{
    sync_dma(SETUP,8);
    const uint8_t *s=(const uint8_t *)(u.dma+SETUP);
    uint8_t *data=(uint8_t *)(u.dma+DATA);
    uint16_t value=(uint16_t)(s[2]|(s[3]<<8)),index=(uint16_t)(s[4]|(s[5]<<8)),length=(uint16_t)(s[6]|(s[7]<<8));
    gUsbEndpointTrace.setup_request = ((uint32_t)s[0] << 24) | ((uint32_t)s[1] << 16) | value;
    gUsbEndpointTrace.setup_arguments = ((uint32_t)index << 16) | length;
    unsigned n=0;
    int kind=vusb_request(s[0],s[1],value,index,length);
    u.data_in=(s[0]&0x80)!=0;u.set_line=false;
    if (u.setups++<40) printf("HOUJI USB: setup %02x %02x %04x %04x len%u\n",s[0],s[1],value,index,length);
    switch (kind) {
    case VUSB_DESC:
        switch (value>>8) {
        case 1: if (value&255) break;memcpy(data,vusb_device,sizeof(vusb_device));n=sizeof(vusb_device);break;
        case 2: case 7:
            if (value&255) break;
            memcpy(data,vusb_config,sizeof(vusb_config));n=sizeof(vusb_config);
            data[1]=(uint8_t)(value>>8);
            /* Configuration and other-speed configuration have opposite MPS. */
            for (unsigned i=0;i<n;i+=data[i]) if (data[i+1]==5 && (data[i+3]&3)==2) {
                unsigned m=(value>>8)==7?(u.mps==512?64:512):u.mps;
                data[i+4]=(uint8_t)m;data[i+5]=(uint8_t)(m>>8);
            }
            break;
        case 3:n=string_desc(value&255,data);break;
        case 6:if (!(value&255)) { memcpy(data,vusb_qualifier,sizeof(vusb_qualifier));n=sizeof(vusb_qualifier); }break;
        default:break;
        }
        if (!n) { stall();return; }break;
    case VUSB_ADDRESS:wr(DCFG,(rd(DCFG)&~(127u<<3))|((uint32_t)value<<3));break;
    case VUSB_CONFIG:
        /* Reconfiguration while transfers are live is stopped, never recycled
         * before a controller reset drains stale completion events. */
        if (!value && u.configured) { fail("host deconfigured; reboot to reconnect"); return; }
        if (value) configure();break;
    case VUSB_GET_CONFIG:data[0]=u.configured?1:0;n=1;break;
    case VUSB_STATUS:data[0]=data[1]=0;n=2;break;
    case VUSB_INTERFACE:break;
    case VUSB_GET_INTERFACE:data[0]=0;n=1;break;
    case VUSB_SET_LINE:u.set_line=true;break;
    case VUSB_GET_LINE:memcpy(data,u.coding,7);n=7;break;
    case VUSB_CONTROL:
        if (u.configured) {
            bool old=u.dtr;u.dtr=(value&1)!=0;u.notify=true;
            if (u.cache_mode && u.cache_lock) IOLockWakeup(u.cache_lock,&u.cache_event,false);
            if (!u.dtr && upload_mode && upload.phase!=HRU_COMPLETE) {
                hru_abort(&upload,HRU_E_TRANSPORT);upload_publish();
            }
            if (u.dtr && !old) printf("HOUJI USB: debug connected; help/status/ping/replay (read only)\n");
        }break;
    case VUSB_BREAK:break;
    case VUSB_CLEAR_HALT:
        /* Active transfer replay cannot be made safe by CLEARSTALL alone. */
        if (u.busy[(index&15)*2+((index>>7)&1)]) { fail("clear-halt on active endpoint");return; }
        (void)epcmd((index&15)*2+((index>>7)&1),CLEAR_STALL,0,0,0);break;
    default:stall();return;
    }
    if (u.failed) return;
    if (!length) { u.phase=WAIT2;return; }
    u.phase=DATA_PHASE;
    if (u.data_in) transfer(1,DATA,n<length?n:length,T_DATA);
    else if (u.set_line) transfer(0,DATA,64,T_DATA);
    else stall();
}
static void command_line(void)
{
    u.command[u.command_n]=0;
    if (u.command_overflow) printf("HOUJI DEBUG: command too long\n");
    else if (!strcmp(u.command,"upload")) {
        if (upload.phase!=HRU_BEGIN_WAIT || upload.ready_sent) {
            printf("HOUJI UPLOAD: unavailable; no fresh RAM target bound\n");
        } else {
            upload_mode=true;upload_timeout_after(30);
            (void)hru_ready(&upload);upload_publish();
        }
    }
    else if (!strcmp(u.command,"ping")) printf("HOUJI DEBUG: pong HOUJIDBG001\n");
    else if (!strcmp(u.command,"status"))
        printf("HOUJI DEBUG: HOUJIDBG001 events=%u tx=%llu rx=%llu log=%llu dropped=%llu\n",
            u.events,u.tx_bytes,u.rx_bytes,houji_debug_total(),houji_debug_dropped());
    else if (!strcmp(u.command,"replay")) {
        u.cursor=0;printf("HOUJI DEBUG: replay retained RAM log\n");
    } else if (u.command_n) printf("HOUJI DEBUG: commands help status ping replay; queries only\n");
    u.command_n=0;u.command_overflow=false;
}
static void receive_done(unsigned length)
{
    sync_dma(RX,RX_SIZE);u.rx_bytes+=length;
    const uint8_t *p=(const uint8_t *)(u.dma+RX);
    for (unsigned i=0;i<length;i++) {
        if (upload_mode) { upload_feed(p+i,length-i);break; }
        if (p[i]=='\r' || p[i]=='\n') command_line();
        else if (p[i]>=32 && p[i]<=126) {
            if (u.command_n<sizeof(u.command)-1) u.command[u.command_n++]=(char)p[i];
            else u.command_overflow=true;
        }
    }
    if (!upload_mode || upload.phase==HRU_BEGIN_WAIT || upload.phase==HRU_RECEIVING) receive_arm();
}
static void transmit(void)
{
    if (!u.configured || !u.dtr || u.failed) return;
    if (u.notify && !u.busy[5]) {
        const uint8_t msg[10]={0xa1,0x20,0,0,0,0,2,0,3,0};
        memcpy((void *)(u.dma+NOTIFY),msg,sizeof(msg));u.notify=false;
        transfer(5,NOTIFY,sizeof(msg),T_NORMAL);
    }
    if (u.cache_mode) return;
    if (u.busy[3]) return;
    if (upload_mode) {
        if (upload_ack_length) {
            unsigned n=upload_ack_length;
            upload_done_sent=upload_ack[5]==HRU_DONE;
            memcpy((void *)(u.dma+TX),upload_ack,n);upload_ack_length=0;
            transfer(3,TX,n,T_NORMAL);u.tx_bytes+=n;
        }
        return; /* Text never interleaves with binary protocol responses. */
    }
    unsigned n=houji_debug_copy(&u.cursor,(char *)(u.dma+TX),TX_SIZE);
    /* Serial stream must have a short packet, with no padding/invented bytes. */
    if (n && !(n%u.mps)) { n--;u.cursor--; }
    if (n) { transfer(3,TX,n,T_NORMAL);u.tx_bytes+=n; }
}
static void event(uint32_t e)
{
    if (e&1) {
        if ((e&0xfe)!=0) { fail("unexpected device event format");return; }
        unsigned type=(e>>8)&15;
        if (type==1) {
            if (u.configured) { stop_data();fail("bus reset after configuration; reboot to reconnect");return; }
            wr(DCFG,rd(DCFG)&~(127u<<3));printf("HOUJI USB: bus reset\n");
        } else if (type==2) {
            unsigned speed=rd(DSTS)&7;
            if (speed!=0 && speed!=1 && speed!=3) { fail("unexpected non-USB2 speed");return; }
            u.mps=speed==0?512:64;
            (void)epcmd(0,SET_CONFIG,(64u<<3)|(2u<<30),(1u<<8)|(1u<<10),0);
            (void)epcmd(1,SET_CONFIG,(64u<<3)|(2u<<30),(1u<<8)|(1u<<10)|(1u<<25),0);
            printf("HOUJI USB: connected speed=%u\n",speed);
        } else if (!type && u.configured) fail("cable disconnect; reboot to reconnect");
        else if (type==9 || type==11) fail("controller/event overflow");
        return;
    }
    unsigned ep=(e>>1)&31,type=(e>>6)&15,status=(e>>12)&15;
    if (type==1) {
        int n=complete(ep);if (n<0) return;
        if (status&1) { fail("USB transfer bus error");return; }
        /* Cache mode owns bulk OUT and IN. EP0 still runs the CDC setup/status
         * state machine, and EP5 completes the CDC notification as before. */
        if (u.cache_mode && (ep==2 || ep==3)) {
            const unsigned want = ep==2 ? 2u : 1u;
            if (u.cache_wait_kind!=want) { fail("unexpected cache transfer completion");return; }
            IOLockLock(u.cache_lock);
            u.cache_wait_length=(unsigned)n;
            u.cache_wait_error=0;
            u.cache_wait_done=true;
            IOLockWakeup(u.cache_lock,&u.cache_event,false);
            IOLockUnlock(u.cache_lock);
            return;
        }
        if (ep==2) { receive_done((unsigned)n);return; }
        if (ep==3 && upload_mode && upload.phase==HRU_COMPLETE && upload_done_sent && !upload_ack_length) {
            upload_mode=false;receive_arm();
            printf("HOUJI UPLOAD: RAM readback verified; text console resumed\n");
        }
        if (ep>1) return;
        switch (u.phase) {
        case SETUP_PHASE:if (ep!=0 || n!=8) fail("setup length");else handle_setup();break;
        case DATA_PHASE:
            if (u.set_line) {
                if (ep!=0 || n!=7) { fail("line coding length");break; }
                sync_dma(DATA,64);memcpy(u.coding,(void *)(u.dma+DATA),7);
            }
            u.phase=WAIT3;break;
        case STATUS_PHASE:setup_arm();break;
        default:fail("control completion order");break;
        }
    } else if (ep<=1 && type==3 && status==2 && (u.phase==WAIT2 || u.phase==WAIT3)) {
        unsigned direction=u.phase==WAIT2?1:(u.data_in?0:1);
        if (ep!=direction) { fail("control status direction");return; }
        unsigned kind=u.phase==WAIT3?T_STATUS3:T_STATUS2;
        u.phase=STATUS_PHASE;transfer(ep,DATA,0,kind);
    }
}
static void usb_thread(void *arg __unused,wait_result_t result __unused)
{
    while (!u.failed) {
        unsigned count=rd(GEVNTCOUNT)&0xffff;
        if (count>EVENT_SIZE || (count&3)) { fail("event ring size/alignment");break; }
        if (count) {
            sync_dma(EVENTS,EVENT_SIZE);
            for (unsigned i=0;i<count && !u.failed;i+=4) {
                uint32_t e=*(volatile uint32_t *)(u.dma+u.pos);
                uint32_t sequence = os_atomic_load(&gUsbEventSequence, relaxed);
                os_atomic_store(&gUsbEvents[sequence % UsbEventHistory], e, relaxed);
                os_atomic_store(&gUsbEventSequence, sequence + 1, release);
                u.pos=(u.pos+4)%EVENT_SIZE;u.events++;
                event(e);
            }
            wr(GEVNTCOUNT,count);
        }
        if (upload_mode && upload.phase!=HRU_COMPLETE && upload.phase!=HRU_FAILED) {
            if (mach_absolute_time()>upload_deadline) {
                hru_abort(&upload,HRU_E_TRANSPORT);
            } else if (upload.phase==HRU_VERIFYING) {
                /* END never re-arms OUT; this DMA window is now CPU-owned. */
                if (u.busy[2]) hru_abort(&upload,HRU_E_STATE);
                else hru_verify_step(&upload,(uint8_t *)(u.dma+RX),RX_SIZE);
            }
            upload_publish();
        }
        transmit();
        uint64_t deadline;clock_interval_to_deadline(1,NSEC_PER_MSEC,&deadline);
        (void)assert_wait_deadline(&u.sleep_channel,THREAD_UNINT,deadline);
        thread_block(THREAD_CONTINUE_NULL);
    }
    wr(DEVTEN,0);wr(DCTL,rd(DCTL)&~RUN);
    thread_terminate(current_thread());
}
/* Require the exact known nonsecure SMMU layout and a unique identity route.
 * Never create mappings or weaken isolation just to make debug USB work. */
static bool identity(void)
{
    vm_offset_t s=u.smmu;
    printf("HOUJI USB: SMMU id0=%08x id1=%08x id2=%08x scr0=%08x\n",
        read_reg(s,0x20),read_reg(s,0x24),read_reg(s,0x28),read_reg(s,0));
    if (!huc_layout(read_reg(s,0x20),read_reg(s,0x24),read_reg(s,0x28))) return false;
    unsigned matches=0;uint32_t route=0;
    for (unsigned i=0;i<107;i++) if (vusb_stream_match(read_reg(s,0x800+4*i))) {
        matches++;route=read_reg(s,0xc00+4*i);
    }
    if (matches!=1) { printf("HOUJI USB: SID40 matches %u\n",matches);return false; }
    unsigned cb=route&255;uint32_t cbar=0,sctlr=1;
    if (((route>>16)&3)==0) {
        if (cb>=71) return false;
        cbar=read_reg(s,0x1000+4*cb);sctlr=read_reg(s,0x80000+0x1000*cb);
    }
    printf("HOUJI USB: SID40 route=%08x cbar=%08x sctlr=%08x\n",route,cbar,sctlr);
    return huc_route(route,cbar,sctlr,((route>>16)&3)==0?read_reg(s,0x1800+4*cb):0)!=0;
}
void houji_usb_debug_start(void)
{
    static bool attempted;
    int enabled=0;PE_parse_boot_argn("houji_usb",&enabled,sizeof(enabled));
    if ((enabled!=1 && enabled!=2) || attempted) return;
    attempted=true;u.mps=512;u.coding[0]=0;u.coding[1]=0xc2;u.coding[2]=1;u.coding[6]=8;
    printf("HOUJI USB: CDC ACM candidate001, RAM log and read-only commands\n");
    DTEntry root;
    void const *compatible=NULL,*target=NULL;
    unsigned compatible_n=0,target_n=0;
    if (SecureDTLookupEntry(NULL,"/",&root)!=kSuccess ||
        SecureDTGetProperty(root,"compatible",&compatible,&compatible_n)!=kSuccess ||
        SecureDTGetProperty(root,"target-type",&target,&target_n)!=kSuccess ||
        !huc_board(compatible,compatible_n,target,target_n)) {
        printf("HOUJI USB: houji/SM8650 ADT guard refused; no MMIO mapped\n");return;
    }
    int test_target=0;
    PE_parse_boot_argn("houji_upload_test",&test_target,sizeof(test_target));
    if (enabled==1 && test_target==1) {
        extern void houji_ram_upload_bind_test_target(void);
        houji_ram_upload_bind_test_target();
    }
    upload_binding_closed=true;
    vm_offset_t gcc=ml_io_map(0x139000,0x1000);
    if (!gcc) return;
    uint32_t power=read_reg(gcc,4),master=read_reg(gcc,0x18),cfg=read_reg(gcc,0x88),aggre=read_reg(gcc,0x8c);
    printf("HOUJI USB: GCC power=%08x master=%08x cfg=%08x aggre=%08x\n",power,master,cfg,aggre);
    if (!(power&(1u<<31)) || ((master|cfg|aggre)&(1u<<31))) {
        printf("HOUJI USB: clocks/power unavailable; controller untouched\n");return;
    }
    u.regs=ml_io_map(0xa600000,0xe000);u.smmu=ml_io_map(0x15000000,0x100000);
    if (!u.regs || !u.smmu) return;
    uint32_t id=rd(0xc120),hw=rd(0xc140);unsigned width=hw>>24;
    printf("HOUJI USB: id=%08x hwparams0=%08x awidth=%u gctl=%08x dctl=%08x dsts=%08x\n",
        id,hw,width,rd(GCTL),rd(DCTL),rd(DSTS));
    if ((id>>16)!=0x5533 && (id>>16)!=0x3331) return;
    if (((rd(GCTL)>>12)&3)!=2 || !identity()) {
        printf("HOUJI USB: device mode/identity guard refused; controller untouched\n");return;
    }
    if (width<36 || width>64) { printf("HOUJI USB: DMA address width guard refused\n");return; }
    if (enabled==2) {
        printf("HOUJI USB: read-only preflight passed; no DMA allocation or controller writes\n");return;
    }
    if (kmem_alloc_contig(kernel_map,&u.dma,DMA_SIZE,0x3fff,0,0,
        KMA_DATA|KMA_ZERO|KMA_PERMANENT,VM_KERN_MEMORY_IOKIT)!=KERN_SUCCESS) return;
    ppnum_t pn=pmap_find_phys(kernel_pmap,(addr64_t)u.dma);
    if (!pn) return;
    u.pa=ptoa_64(pn);
    u.device_dma=u.pa;
    if (!vusb_dma_allowed(u.pa,DMA_SIZE,width)) { printf("HOUJI USB: owned DMA width/range guard refused\n");return; }
    for (unsigned off=0;off<DMA_SIZE;off+=PAGE_SIZE) {
        ppnum_t page=pmap_find_phys(kernel_pmap,(addr64_t)(u.dma+off));
        if (!page || ptoa_64(page)!=u.pa+off) return;
    }
    vm_offset_t qs=ml_io_map(0xa6f8800,0x100);
    if (!qs) return;
    /* First stop any old device DMA; soft reset must finish before replacing
     * descriptors. PHY configuration and global bus settings remain from ABL. */
    wr(DEVTEN,0);wr(DCTL,rd(DCTL)&~RUN);
    unsigned i;
    for (i=0;i<500 && !(rd(DSTS)&HALTED);i++) delay(1000);
    if (!(rd(DSTS)&HALTED)) { fail("controller halt timeout");return; }
    wr(DCTL,RESET);
    for (i=0;i<500 && (rd(DCTL)&RESET);i++) delay(1000);
    if (rd(DCTL)&RESET) { fail("controller reset timeout");return; }
    sync_dma(0,DMA_SIZE);
    wr(GEVNTADRLO,(uint32_t)u.device_dma);wr(GEVNTADRHI,(uint32_t)(u.device_dma>>32));
    if (rd(GEVNTADRHI)!=(uint32_t)(u.device_dma>>32)) { fail("event address readback");return; }
    wr(GEVNTSIZ,(1u<<31)|EVENT_SIZE);wr(GEVNTCOUNT,rd(GEVNTCOUNT)&0xffff);
    wr(DCFG,rd(DCFG)&~(7u|(127u<<3))); /* high speed only */
    if (epcmd(0,START_CONFIG,0,0,0) ||
        epcmd(0,SET_CONFIG,64u<<3,(1u<<8)|(1u<<10),0) || epcmd(0,SET_RESOURCE,1,0,0) ||
        epcmd(1,SET_CONFIG,64u<<3,(1u<<8)|(1u<<10)|(1u<<25),0) || epcmd(1,SET_RESOURCE,1,0,0)) return;
    wr(DALEPENA,3);setup_arm();if (u.failed) return;
    uint32_t hs=read_reg(qs,0x10),ss=read_reg(qs,0x30);
    *(volatile uint32_t *)(qs+0x10)=hs|(1u<<20)|(1u<<28);
    *(volatile uint32_t *)(qs+0x30)=ss|(1u<<24);
    __asm__ volatile("dsb sy" ::: "memory");
    wr(DEVTEN,7|(1u<<9)|(1u<<11));wr(DCTL,rd(DCTL)|RUN);
    for (i=0;i<500 && (rd(DSTS)&HALTED);i++) delay(1000);
    if (rd(DSTS)&HALTED) { fail("controller run timeout");return; }
    thread_t thread;
    if (kernel_thread_start(usb_thread,NULL,&thread)!=KERN_SUCCESS) { fail("poll thread creation");wr(DCTL,rd(DCTL)&~RUN);return; }
    thread_deallocate(thread);
    printf("HOUJI USB: owned RAM base=%lx bytes=%lx; mode=%d\n",gPhysBase,gPhysSize,enabled);
    printf("HOUJI USB: running; DMA=%llx; CDC serial HOUJIDBG001; awaiting enumeration\n",u.pa);
    int hold=0;
    PE_parse_boot_argn("houji_usb_hold",&hold,sizeof(hold));
    if (hold==1) {
        static int hold_channel;
        printf("HOUJI USB: diagnostic hold before root selection; reset to leave\n");
        for (;;) {
            uint64_t deadline;
            clock_interval_to_deadline(1000,NSEC_PER_MSEC,&deadline);
            (void)assert_wait_deadline(&hold_channel,THREAD_UNINT,deadline);
            thread_block(THREAD_CONTINUE_NULL);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Read-only 23G90 cache transport. The USB master gets its own SID 0x40    */
/* SMMU slot/bank and a bounded I/O virtual window; the existing UFS route   */
/* and context bank are never modified.                                      */
/* ------------------------------------------------------------------------- */

static uint32_t usb_cache_read_register(void *base, unsigned offset)
{
    return read_reg((vm_offset_t)base, offset);
}

static int usb_cache_smmu_read32(void *cookie, size_t offset, uint32_t *value)
{
    if (!value || (offset & 3u) || offset > HOUJI_UFS_SMMU_BYTES - 4u) return -1;
    *value = read_reg((vm_offset_t)cookie, (unsigned)offset);
    return 0;
}

static int usb_cache_smmu_read64(void *cookie, size_t offset, uint64_t *value)
{
    if (!value || (offset & 7u) || offset > HOUJI_UFS_SMMU_BYTES - 8u) return -1;
    const uint32_t low = read_reg((vm_offset_t)cookie, (unsigned)offset);
    const uint32_t high = read_reg((vm_offset_t)cookie, (unsigned)offset + 4);
    *value = (uint64_t)low | ((uint64_t)high << 32);
    return 0;
}

static int usb_cache_smmu_write32(void *cookie, size_t offset, uint32_t value)
{
    if ((offset & 3u) || offset > HOUJI_UFS_SMMU_BYTES - 4u) return -1;
    *(volatile uint32_t *)((vm_offset_t)cookie + offset) = value;
    __asm__ volatile("dsb sy" ::: "memory");
    return 0;
}

static int usb_cache_smmu_write64(void *cookie, size_t offset, uint64_t value)
{
    if ((offset & 7u) || offset > HOUJI_UFS_SMMU_BYTES - 8u) return -1;
    *(volatile uint32_t *)((vm_offset_t)cookie + offset) = (uint32_t)value;
    *(volatile uint32_t *)((vm_offset_t)cookie + offset + 4) = (uint32_t)(value >> 32);
    __asm__ volatile("dsb sy" ::: "memory");
    return 0;
}

static int usb_cache_smmu_barrier(void *cookie __unused)
{
    __asm__ volatile("dsb sy" ::: "memory");
    return 0;
}

static int usb_cache_read_descriptor(void *cookie __unused, uint64_t physical, uint64_t *value)
{
    const uint64_t bytes = (uint64_t)HoujiUsbTablePages * HoujiUsbDmaPage;
    if (!value || (physical & 7u) || physical < u.table_pa ||
        physical - u.table_pa > bytes - sizeof(*value)) return -1;
    *value = ((const uint64_t *)(uintptr_t)u.tables)[(physical - u.table_pa) / sizeof(*value)];
    return 0;
}

static int usb_cache_clean_tables(void *cookie __unused, uint64_t *tables, size_t bytes)
{
    if (!tables || bytes == 0 || bytes > (size_t)HoujiUsbTablePages * HoujiUsbDmaPage) return -1;
    flush_dcache64((addr64_t)(uintptr_t)tables, (unsigned)bytes, FALSE);
    __asm__ volatile("dsb sy" ::: "memory");
    return 0;
}

static int usb_cache_still_quiesced(void *cookie __unused, const HoujiUsbLease *lease)
{
    HoujiUsbLeaseSnapshot snapshot;
    if (!lease || !gUsbGcc || !u.regs || !u.smmu) return 0;
    return houjiUsbLeaseCheck(lease, &gUsbUfsHandoff, usb_cache_read_register,
        (void *)gUsbGcc, (void *)(u.regs + 0xc000), (void *)u.smmu, &snapshot) == HoujiUsbLeaseReady;
}

static bool usb_cache_alloc_contig(vm_offset_t *virtual_address, uint64_t *physical,
                                   size_t bytes, vm_offset_t mask, const char *what)
{
    vm_offset_t va = 0;
    if (kmem_alloc_contig(kernel_map, &va, bytes, mask, 0, 0,
        KMA_DATA | KMA_ZERO | KMA_PERMANENT, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS || !va) {
        printf("HOUJI USB CACHE: %s allocation failed\n", what);
        return false;
    }
    ppnum_t pn = pmap_find_phys(kernel_pmap, (addr64_t)va);
    if (!pn) { printf("HOUJI USB CACHE: %s physical lookup failed\n", what); return false; }
    const uint64_t pa = ptoa_64(pn);
    for (size_t off = 0; off < bytes; off += PAGE_SIZE) {
        ppnum_t page = pmap_find_phys(kernel_pmap, (addr64_t)(va + off));
        if (!page || ptoa_64(page) != pa + off) {
            printf("HOUJI USB CACHE: %s not physically contiguous\n", what);
            return false;
        }
    }
    *virtual_address = va;
    *physical = pa;
    return true;
}

static bool usb_cache_pick_lease(void)
{
    const vm_offset_t s = u.smmu;
    const uint32_t id0 = read_reg(s, 0x20), id1 = read_reg(s, 0x24);
    const uint32_t id2 = read_reg(s, 0x28), scr0 = read_reg(s, 0);
    gUsbCacheId0 = id0; gUsbCacheId1 = id1;
    gUsbCacheId2 = id2; gUsbCacheScr0 = scr0;
    gUsbCacheUfsSlot = gUsbUfsHandoff.slot;
    gUsbCacheUfsBank = gUsbUfsHandoff.bank;
    if (id0 != gUsbUfsHandoff.id0 || id1 != gUsbUfsHandoff.id1 ||
        id2 != gUsbUfsHandoff.id2 || scr0 != gUsbUfsHandoff.scr0 || (id1 >> 31)) {
        gUsbCachePickFailure = 1;
        printf("HOUJI USB CACHE: SMMU identity changed id0=%08x id1=%08x id2=%08x scr0=%08x\n",
               id0, id1, id2, scr0);
        return false;
    }
    const unsigned groups = id0 & 0xffu, banks = id1 & 0xffu;
    const unsigned stage2 = (id1 >> 16) & 0xffu;
    const unsigned pages = 1u << (((id1 >> 28) & 7u) + 1u);
    const unsigned exids = (id0 >> 8) & 1u;
    if (!groups || groups > 128u || !banks || banks > 128u || stage2 >= banks ||
        (pages + banks) * 4096u > HOUJI_UFS_SMMU_BYTES) {
        gUsbCachePickFailure = 2;
        printf("HOUJI USB CACHE: SMMU geometry refused groups=%u banks=%u\n", groups, banks);
        return false;
    }
    bool used[128];
    for (unsigned i = 0; i < 128; ++i) used[i] = false;
    unsigned slot = groups;
    for (unsigned i = 0; i < groups; ++i) {
        const uint32_t smr = read_reg(s, 0x800 + 4 * i);
        const uint32_t s2cr = read_reg(s, 0xc00 + 4 * i);
        const unsigned valid = exids ? ((s2cr >> 10) & 1u) : (smr >> 31);
        const uint32_t mask = (smr >> 16) & (exids ? 0xffffu : 0x7fffu);
        if (valid && !((smr ^ HoujiUsbSid) & 0xffffu & ~mask)) {
            gUsbCachePickFailure = 3;
            printf("HOUJI USB CACHE: SID40 already routed at slot=%u\n", i);
            return false;
        }
        if (valid && !(s2cr & 0x30000u)) {
            const unsigned stream_bank = s2cr & 0xffu;
            if (stream_bank >= banks) {
                gUsbCachePickFailure = 2;
                printf("HOUJI USB CACHE: live stream bank refused slot=%u bank=%u\n", i, stream_bank);
                return false;
            }
            used[stream_bank] = true;
        }
        if (i != gUsbUfsHandoff.slot && !valid && s2cr == 0x20000u) {
            ++gUsbCacheFreeSlots;
            if (slot == groups) slot = i;
        }
    }
    for (unsigned i = 0; i < 128u; ++i) if (used[i]) ++gUsbCacheUsedBanks;
    if (slot == groups) {
        gUsbCachePickFailure = 4;
        printf("HOUJI USB CACHE: no free SID slot\n");
        return false;
    }
    unsigned bank = banks;
    if (banks >= 2) {
        /* QcomDwc3 smmuIdentity(): the last bank is the shared bypass bank;
         * take the highest remaining bank no live stream uses and whose
         * SCTLR.M is clear.  Program rewrites all context fields and FSR. */
        for (unsigned b = banks - 1; b > stage2;) {
            --b;
            if (b < stage2) break;
            if (b == gUsbUfsHandoff.bank || used[b]) continue;
            if (read_reg(s, (pages + b) * 4096u) & 1u) continue;
            ++gUsbCacheCleanBanks;
            if (bank == banks) bank = b;
        }
    }
    if (bank == banks) {
        gUsbCachePickFailure = 5;
        printf("HOUJI USB CACHE: no clean SMMU bank\n");
        return false;
    }
    gUsbCachePickFailure = 0;
    gUsbLease.version = HoujiUsbLeaseVersion;
    gUsbLease.sid = HoujiUsbSid;
    gUsbLease.slot = slot;
    gUsbLease.bank = bank;
    gUsbCacheSlot = slot;
    gUsbCacheBank = bank;
    const enum HoujiUsbLeaseResult result = houjiUsbLeaseCheck(&gUsbLease, &gUsbUfsHandoff,
        usb_cache_read_register, (void *)gUsbGcc, (void *)(u.regs + 0xc000), (void *)s,
        &gUsbLeaseSnapshot);
    gUsbCacheLeaseResult = (int)result;
    printf("HOUJI USB CACHE: lease slot=%u bank=%u result=%d\n", slot, bank, (int)result);
    return result == HoujiUsbLeaseReady;
}

static int usb_cache_wait_locked(const struct houji_usb_cache_transport *transport)
{
    while (!u.cache_wait_done && !u.failed) {
        const uint64_t now = mach_absolute_time();
        if (!transport || now >= transport->deadline) return -2;
        uint64_t slice;
        clock_interval_to_deadline(50, NSEC_PER_MSEC, &slice);
        if (slice > transport->deadline) slice = transport->deadline;
        (void)IOLockSleepDeadline(u.cache_lock, &u.cache_event, slice, THREAD_UNINT);
    }
    return (u.failed || u.cache_wait_error || !u.cache_wait_done) ? -1 : 0;
}

static int usb_cache_observe(void)
{
    if (houjiUsbDmaObserve(&gUsbPlatform, &gUsbSession) != ArmSmmu4KSuccess) {
        fail("SMMU stream or context observation failed");
        return -1;
    }
    return 0;
}

int houji_usb_cache_start(void)
{
    static bool attempted;
    int enabled = 0;
    PE_parse_boot_argn("houji_usb_cache", &enabled, sizeof(enabled));
    if (enabled != 1 || attempted) return -1;
    attempted = true;
    if (u.regs || u.smmu || u.dma) return -1;
    gUsbCacheStage = 1;
    u.mps = 512;
    u.coding[0] = 0; u.coding[1] = 0xc2; u.coding[2] = 1; u.coding[6] = 8;
    printf("HOUJI USB CACHE: SID40 independent SMMU attempt\n");

    DTEntry root;
    void const *compatible = NULL;
    unsigned compatible_n = 0;
    if (SecureDTLookupEntry(NULL, "/", &root) != kSuccess ||
        SecureDTGetProperty(root, "compatible", &compatible, &compatible_n) != kSuccess ||
        !huc_token((const char *)compatible, compatible_n, "xiaomi,houji") ||
        !huc_token((const char *)compatible, compatible_n, "qcom,sm8650")) {
        printf("HOUJI USB CACHE: houji/SM8650 ADT guard refused\n");
        return -1;
    }
    gUsbCacheStage = 2;
    DTEntry chosen;
    const void *property = NULL;
    unsigned bytes = 0;
    if (SecureDTLookupEntry(NULL, "/chosen", &chosen) != kSuccess ||
        SecureDTGetProperty(chosen, HOUJI_UFS_HANDOFF_PROPERTY, &property, &bytes) != kSuccess ||
        bytes != sizeof(gUsbUfsHandoff)) {
        printf("HOUJI USB CACHE: UEFI UFS handoff missing\n");
        return -1;
    }
    memcpy(&gUsbUfsHandoff, property, sizeof(gUsbUfsHandoff));
    if (gUsbUfsHandoff.version != HOUJI_UFS_HANDOFF_VERSION ||
        gUsbUfsHandoff.result != HoujiUfsReleased || gUsbUfsHandoff.sid != HOUJI_UFS_SID) {
        printf("HOUJI USB CACHE: UEFI UFS handoff not released\n");
        return -1;
    }
    gUsbCacheStage = 3;
    gUsbGcc = ml_io_map(0x139000, 0x1000);
    u.regs = ml_io_map(0xa600000, 0xe000);
    u.smmu = ml_io_map(0x15000000, HOUJI_UFS_SMMU_BYTES);
    if (!gUsbGcc || !u.regs || !u.smmu) {
        printf("HOUJI USB CACHE: MMIO mapping failed\n");
        return -1;
    }
    const uint32_t power = read_reg(gUsbGcc, 4), master = read_reg(gUsbGcc, 0x18);
    const uint32_t config = read_reg(gUsbGcc, 0x88), aggregate = read_reg(gUsbGcc, 0x8c);
    printf("HOUJI USB CACHE: GCC power=%08x master=%08x cfg=%08x aggre=%08x\n",
           power, master, config, aggregate);
    if (!(power & (1u << 31)) || ((master | config | aggregate) & (1u << 31))) {
        printf("HOUJI USB CACHE: clock or power gate refused\n");
        return -1;
    }
    gUsbCacheStage = 4;
    const uint32_t id = rd(0xc120), hw = rd(0xc140);
    const unsigned width = hw >> 24;
    printf("HOUJI USB CACHE: DWC3 id=%08x hw=%08x awidth=%u gctl=%08x dctl=%08x dsts=%08x\n",
           id, hw, width, rd(GCTL), rd(DCTL), rd(DSTS));
    if ((id >> 16) != 0x5533 && (id >> 16) != 0x3331) return -1;
    if (((rd(GCTL) >> 12) & 3) != 2) {
        printf("HOUJI USB CACHE: DWC3 not in device role\n");
        return -1;
    }
    if (width < 36 || width > 64) {
        printf("HOUJI USB CACHE: DWC3 DMA width refused\n");
        return -1;
    }
    if (!(rd(DSTS) & HALTED)) {
        wr(DEVTEN, 0);
        wr(DCTL, rd(DCTL) & ~RUN);
        for (unsigned n = 0; n < 500 && !(rd(DSTS) & HALTED); n++) delay(1000);
    }
    if (!(rd(DSTS) & HALTED)) {
        printf("HOUJI USB CACHE: DWC3 halt refused\n");
        return -1;
    }
    gUsbCacheStage = 5;
    if (rd(GEVNTCOUNT) & 0xffff) wr(GEVNTCOUNT, rd(GEVNTCOUNT) & 0xffff);
    if (!usb_cache_pick_lease()) return -1;
    gUsbCacheStage = 6;

    if (!usb_cache_alloc_contig(&u.tables, &u.table_pa,
            (size_t)HoujiUsbTablePages * HoujiUsbDmaPage, 0xfff, "SMMU table") ||
        !usb_cache_alloc_contig(&u.dma, &u.pa, DMA_SIZE, 0x3fff, "DWC3 DMA")) return -1;
    gUsbCacheDmaPa = u.pa;
    gUsbCacheTablePa = u.table_pa;
    gUsbCacheStage = 7;
    u.device_dma = UINT64_C(0x10000000);
    if (!vusb_dma_allowed(u.pa, DMA_SIZE, width)) {
        printf("HOUJI USB CACHE: owned DMA width/range guard refused\n");
        return -1;
    }
    ArmSmmu4KConfig table_config;
    ArmSmmu4KRange ranges[HoujiUsbDmaRangeCount];
    gUsbCacheLayoutResult = (int)houjiUsbDmaLayout(gPhysBase, gPhysSize, u.pa, u.device_dma,
                                                   u.table_pa, &table_config, ranges);
    if (gUsbCacheLayoutResult != (int)ArmSmmu4KSuccess) {
        printf("HOUJI USB CACHE: SMMU layout refused ram=%lx bytes=%lx dma=%llx table=%llx\n",
               gPhysBase, gPhysSize, u.pa, u.table_pa);
        return -1;
    }
    gUsbCacheStage = 8;
    gUsbMemory.ram_base = gPhysBase;
    gUsbMemory.ram_bytes = gPhysSize;
    gUsbMemory.dma_phys = u.pa;
    gUsbMemory.iova = u.device_dma;
    gUsbMemory.table_phys = u.table_pa;
    gUsbMemory.tables = (uint64_t *)(uintptr_t)u.tables;
    gUsbMemory.asid = gUsbLease.bank;
    memset(&gUsbPlatform, 0, sizeof(gUsbPlatform));
    gUsbPlatform.registers.cookie = (void *)u.smmu;
    gUsbPlatform.registers.register_bytes = HOUJI_UFS_SMMU_BYTES;
    gUsbPlatform.registers.read32 = usb_cache_smmu_read32;
    gUsbPlatform.registers.read64 = usb_cache_smmu_read64;
    gUsbPlatform.registers.write32 = usb_cache_smmu_write32;
    gUsbPlatform.registers.write64 = usb_cache_smmu_write64;
    gUsbPlatform.registers.barrier = usb_cache_smmu_barrier;
    gUsbPlatform.descriptors.read_descriptor = usb_cache_read_descriptor;
    gUsbPlatform.still_quiesced = usb_cache_still_quiesced;
    gUsbPlatform.clean_tables = usb_cache_clean_tables;
    memset(&gUsbSession, 0, sizeof(gUsbSession));
    const ArmSmmu4KStatus attach = houjiUsbDmaAttach(&gUsbPlatform, &gUsbLease,
        &gUsbLeaseSnapshot, &gUsbMemory, &gUsbSession);
    gUsbCacheAttachResult = (int)attach;
    if (attach != ArmSmmu4KSuccess) {
        printf("HOUJI USB CACHE: SMMU attach failed code=%u\n", (unsigned)attach);
        return -1;
    }
    gUsbCacheStage = 9;
    printf("HOUJI USB CACHE: SID40 slot=%u bank=%u translated DMA active iova=%llx dma=%llx\n",
           gUsbLease.slot, gUsbLease.bank, u.device_dma, u.pa);
    if (houjiUsbDmaObserve(&gUsbPlatform, &gUsbSession) != ArmSmmu4KSuccess) {
        printf("HOUJI USB CACHE: SMMU observation after attach failed\n");
        return -1;
    }
    gUsbCacheStage = 10;
    u.cache_lock = IOLockAlloc();
    if (!u.cache_lock) {
        printf("HOUJI USB CACHE: wait lock allocation failed\n");
        return -1;
    }
    u.cache_mode = true;
    gUsbCacheStage = 11;

    vm_offset_t qs = ml_io_map(0xa6f8800, 0x100);
    if (!qs) return -1;
    wr(DEVTEN, 0); wr(DCTL, rd(DCTL) & ~RUN);
    unsigned i;
    for (i = 0; i < 500 && !(rd(DSTS) & HALTED); i++) delay(1000);
    if (!(rd(DSTS) & HALTED)) { fail("controller halt timeout"); return -1; }
    wr(DCTL, RESET);
    for (i = 0; i < 500 && (rd(DCTL) & RESET); i++) delay(1000);
    if (rd(DCTL) & RESET) { fail("controller reset timeout"); return -1; }
    gUsbCacheStage = 12;
    /* QcomDwc3 XDCI_CONTROLLER_RESET(): force device role, keep the eUSB2
     * PHY clock out of suspend, and apply the same post-reset quirk. */
    wr(GCTL, (rd(GCTL) & ~(3u << 12)) | (2u << 12));
    wr(0xc200, rd(0xc200) & ~((1u << 6) | (1u << 8)));
    wr(0xc2c0, rd(0xc2c0) & ~(1u << 17));
    sync_dma(0, DMA_SIZE);
    wr(GEVNTADRLO, (uint32_t)u.device_dma);
    wr(GEVNTADRHI, (uint32_t)(u.device_dma >> 32));
    if (rd(GEVNTADRHI) != (uint32_t)(u.device_dma >> 32)) {
        fail("event address readback"); return -1;
    }
    wr(GEVNTSIZ, (1u << 31) | EVENT_SIZE);
    wr(GEVNTCOUNT, rd(GEVNTCOUNT) & 0xffff);
    wr(DCFG, rd(DCFG) & ~(7u | (127u << 3)));
    if (epcmd(0, START_CONFIG, 0, 0, 0) ||
        epcmd(0, SET_CONFIG, 64u << 3, (1u << 8) | (1u << 10), 0) ||
        epcmd(0, SET_RESOURCE, 1, 0, 0) ||
        epcmd(1, SET_CONFIG, 64u << 3, (1u << 8) | (1u << 10) | (1u << 25), 0) ||
        epcmd(1, SET_RESOURCE, 1, 0, 0)) return -1;
    wr(DALEPENA, 3); setup_arm();
    if (u.failed) return -1;
    gUsbCacheStage = 13;
    uint32_t hs = read_reg(qs, 0x10), ss = read_reg(qs, 0x30);
    *(volatile uint32_t *)(qs + 0x10) = hs | (1u << 20) | (1u << 28);
    *(volatile uint32_t *)(qs + 0x30) = ss | (1u << 24);
    __asm__ volatile("dsb sy" ::: "memory");
    wr(DEVTEN, 7 | (1u << 9) | (1u << 11));
    wr(DCTL, rd(DCTL) | RUN);
    for (i = 0; i < 500 && (rd(DSTS) & HALTED); i++) delay(1000);
    if (rd(DSTS) & HALTED) { fail("controller run timeout"); return -1; }
    thread_t thread;
    if (kernel_thread_start(usb_thread, NULL, &thread) != KERN_SUCCESS) {
        fail("poll thread creation"); wr(DCTL, rd(DCTL) & ~RUN); return -1;
    }
    thread_deallocate(thread);
    gUsbCacheStage = 14;
    printf("HOUJI USB CACHE: DWC3 running iova=%llx dma=%llx; CDC serial HOUJIDBG001\n",
           u.device_dma, u.pa);
    return 0;
}

void houji_usb_cache_diag_read(struct houji_usb_cache_diag *diag)
{
    if (!diag) return;
    diag->stage = gUsbCacheStage;
    diag->pick_failure = gUsbCachePickFailure;
    diag->lease_result = gUsbCacheLeaseResult;
    diag->layout_result = gUsbCacheLayoutResult;
    diag->attach_result = gUsbCacheAttachResult;
    diag->slot = gUsbCacheSlot;
    diag->bank = gUsbCacheBank;
    diag->ufs_slot = gUsbCacheUfsSlot;
    diag->ufs_bank = gUsbCacheUfsBank;
    diag->free_slots = gUsbCacheFreeSlots;
    diag->used_banks = gUsbCacheUsedBanks;
    diag->clean_banks = gUsbCacheCleanBanks;
    diag->id0 = gUsbCacheId0;
    diag->id1 = gUsbCacheId1;
    diag->id2 = gUsbCacheId2;
    diag->scr0 = gUsbCacheScr0;
    diag->dma = gUsbCacheDmaPa;
    diag->tables = gUsbCacheTablePa;
}

int houji_usb_cache_wait_ready(struct houji_usb_cache_transport *transport, unsigned seconds)
{
    if (!transport || !u.cache_lock || !u.cache_mode) return -1;
    clock_interval_to_deadline(seconds, NSEC_PER_SEC, &transport->deadline);
    IOLockLock(u.cache_lock);
    while (!(u.configured && u.dtr) && !u.failed) {
        const uint64_t now = mach_absolute_time();
        if (now >= transport->deadline) {
            IOLockUnlock(u.cache_lock);
            return -2;
        }
        uint64_t slice;
        clock_interval_to_deadline(100, NSEC_PER_MSEC, &slice);
        if (slice > transport->deadline) slice = transport->deadline;
        (void)IOLockSleepDeadline(u.cache_lock, &u.cache_event, slice, THREAD_UNINT);
    }
    const bool ready = u.configured && u.dtr && !u.failed;
    IOLockUnlock(u.cache_lock);
    return ready ? 0 : -1;
}

int houji_usb_cache_transmit(struct houji_usb_cache_transport *transport,
                             const void *data, size_t length, size_t *actual)
{
    if (actual) *actual = 0;
    if (!transport || !data || !length || length > TX_SIZE || !u.cache_lock || u.failed) return -1;
    IOLockLock(u.cache_lock);
    if (u.failed || u.cache_wait_kind || u.busy[3]) { IOLockUnlock(u.cache_lock); return -1; }
    if (usb_cache_observe() != 0) { IOLockUnlock(u.cache_lock); return -1; }
    u.cache_wait_kind = 1;
    u.cache_wait_done = false;
    u.cache_wait_error = 0;
    u.cache_wait_length = 0;
    memcpy((void *)(u.dma + TX), data, length);
    transfer(3, TX, (unsigned)length, T_NORMAL);
    int result = usb_cache_wait_locked(transport);
    if (result == 0 && (u.cache_wait_length != length || usb_cache_observe() != 0)) {
        if (u.cache_wait_length != length) fail("short USB TX completion");
        result = -1;
    }
    if (result == 0 && actual) *actual = u.cache_wait_length;
    u.cache_wait_kind = 0;
    IOLockUnlock(u.cache_lock);
    return result;
}

int houji_usb_cache_receive(struct houji_usb_cache_transport *transport,
                            void *data, size_t length, size_t *actual)
{
    if (actual) *actual = 0;
    if (!transport || !data || !length || !u.cache_lock || u.failed) return -1;
    if (length > RX_SIZE) length = RX_SIZE;
    IOLockLock(u.cache_lock);
    if (u.failed || u.cache_wait_kind || u.busy[2]) { IOLockUnlock(u.cache_lock); return -1; }
    if (usb_cache_observe() != 0) { IOLockUnlock(u.cache_lock); return -1; }
    if (u.cache_rx_available) {
        const size_t bytes = length < u.cache_rx_available ? length : u.cache_rx_available;
        memcpy(data, (const void *)(u.dma + RX + u.cache_rx_offset), bytes);
        u.cache_rx_offset += (unsigned)bytes;
        u.cache_rx_available -= (unsigned)bytes;
        if (actual) *actual = bytes;
        IOLockUnlock(u.cache_lock);
        return 0;
    }
    /* DWC3 OUT descriptors span whole USB packets, even when the wire
     * parser asks for only a 24-byte HCS1 header. Retain any surplus in the
     * same bounded, private buffer until the parser consumes it. */
    const unsigned packet = u.mps;
    if (packet != 64 && packet != 512) { IOLockUnlock(u.cache_lock); return -1; }
    const unsigned posted = ((unsigned)length + packet - 1) & ~(packet - 1);
    static bool reported_bulk_out;
    if (posted != length && !reported_bulk_out) {
        reported_bulk_out = true;
        printf("HOUJI USB BULK OUT: requested=%u posted=%u MPS=%u\n",
               (unsigned)length, posted, packet);
    }
    u.cache_wait_kind = 2;
    u.cache_wait_done = false;
    u.cache_wait_error = 0;
    u.cache_wait_length = 0;
    transfer(2, RX, posted, T_NORMAL);
    int result = usb_cache_wait_locked(transport);
    if (result == 0 && (u.cache_wait_length > posted || usb_cache_observe() != 0)) {
        if (u.cache_wait_length > posted) fail("USB RX length overflow");
        result = -1;
    }
    if (result == 0) {
        const unsigned received = u.cache_wait_length;
        const size_t bytes = length < received ? length : received;
        sync_dma(RX, posted);
        memcpy(data, (const void *)(u.dma + RX), bytes);
        u.cache_rx_offset = (unsigned)bytes;
        u.cache_rx_available = received - (unsigned)bytes;
        if (actual) *actual = bytes;
    }
    u.cache_wait_kind = 0;
    IOLockUnlock(u.cache_lock);
    return result;
}

int houji_usb_cache_failed(void)
{
    return u.failed ? 1 : 0;
}
#endif
