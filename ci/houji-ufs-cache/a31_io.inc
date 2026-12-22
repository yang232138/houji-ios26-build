/* Included by HoujiUsbCache.h only in the explicit experimental profile. */
extern "C" int a31_register_resource(dev_t,const struct mdev_ops*,const struct mdev_ops*,void*,unsigned*);
static constexpr size_t unit31=262144;
static constexpr uint64_t bytes31=32*unit31;
static struct houji_cache_usb_wire rwire31;
static const struct houji_cache_manifest rmanifest31={bytes31,unit31,32,a31Pins};
static struct {
    void *q[2][2];
    unsigned n[2], burst;
    bool busy,ready,attempted;
    thread_t owner;
    int error[2];
    dev_t bound;
    const struct mdev_ops *dyld;
    uint8_t *resource;
    uint32_t index;
} arb31;

static void fail31(int err)
{
    arb31.error[0]=arb31.error[1]=err;
    gUsbCachePermanentFailed=true;
    gUsbCacheWire.failed=rwire31.failed=1;
    gUsbCacheWire.active=rwire31.active=0;
    gUsbCacheWire.ack_pending=rwire31.ack_pending=0;
    gUsbCacheLoadedIndex=arb31.index=UINT32_MAX;
    IOLockWakeup(gUsbCacheIOLock,&arb31,false);
}

/* Caller holds no transport lock while parked. Two FIFO admission slots per
 * volume, plus a bounded upstream FIFO of stack-resident callers. Only the
 * selected head owns the wire. No heap or pageable work on this path. */
struct Wait41 { Wait41 *next; };
static struct {
    Wait41 *head, *tail;
    unsigned count;
} parked41[2];
static const unsigned limit41=64;
static void promote41(unsigned v)
{
    auto &p=parked41[v];
    while (p.head && arb31.n[v]<2) {
        auto w=p.head;
        p.head=w->next;
        if (!p.head) p.tail=nullptr;
        --p.count;
        arb31.q[v][arb31.n[v]++]=w;
    }
}
static void depart41(unsigned v,Wait41 *w)
{
    auto &n=arb31.n[v];
    auto &q=arb31.q[v];
    for (unsigned i=0;i<n;i++) if (q[i]==w) {
        if (i+1<n) q[i]=q[i+1];
        q[--n]=nullptr;
        promote41(v);
        return;
    }
    auto &p=parked41[v];
    Wait41 *prev=nullptr;
    for (auto cur=p.head;cur;prev=cur,cur=cur->next) if (cur==w) {
        if (prev) prev->next=cur->next; else p.head=cur->next;
        if (p.tail==cur) p.tail=prev;
        --p.count;
        return;
    }
}
static int enter31(unsigned v)
{
    const unsigned s=v?S_RQ:S_DQ;
    a32_inc(s+Q_REQ);
    if (!a41_sleepable()) {
        a32_inc(s+Q_REJECT);
        a32_set(s+Q_ERRNO,EDEADLK);
        return EDEADLK;
    }
    auto l=gUsbCacheIOLock;
    uint64_t until;
    clock_interval_to_deadline(60,NSEC_PER_SEC,&until);
    Wait41 w={nullptr};
    IOLockLock(l);
    auto &p=parked41[v];
    const unsigned depth=arb31.n[v]+p.count;
    int error=arb31.error[v];
    if (!error && !arb31.ready) error=ENXIO;
    if (!error && arb31.busy && arb31.owner==current_thread()) error=EDEADLK;
    if (!error && depth>=limit41) {
        a32_inc(S_QFULL);
        a32_inc(s+Q_FULL);
        error=EBUSY;
    }
    if (error) {
        a32_inc(s+Q_REJECT);
        a32_set(s+Q_ERRNO,(uint32_t)error);
        IOLockUnlock(l);
        return error;
    }
    a32_inc(s+Q_ENQ);
    if (depth>=2) a32_inc(s+Q_PRESSURE);
    if (depth+1>__atomic_load_n(&a32_words[s+Q_PEAK],__ATOMIC_RELAXED))
        a32_set(s+Q_PEAK,depth+1);
    if (p.tail) p.tail->next=&w; else p.head=&w;
    p.tail=&w;
    ++p.count;
    a32_set(s+Q_DEPTH,depth+1);
    promote41(v);
    bool waited=false;
    uint64_t wait_start=0;
    for (;;) {
        if (arb31.error[v]) { error=arb31.error[v]; break; }
        if (mach_absolute_time()>=until) { a32_inc(S_TIMEOUT); error=ETIMEDOUT; break; }
        const unsigned pick=arb31.n[0] && (!arb31.n[1] || arb31.burst<3) ? 0 : 1;
        if (!arb31.busy && v==pick && arb31.q[v][0]==&w) {
            if (houji_usb_cache_failed()) { error=EIO; fail31(error); break; }
            arb31.busy=true;
            arb31.owner=current_thread();
            a32_inc(s+Q_GRANT);
            a32_inc(v?S_RGRANT:S_DGRANT);
            arb31.burst=v ? 0 : (arb31.burst<3?arb31.burst+1:3);
            break;
        }
        /* A mapped UPL may be held. Only session cancellation and the
         * original absolute deadline terminate a non-interruptible wait. */
        if (!waited) {
            waited=true;
            wait_start=mach_absolute_time();
            a32_inc(S_WAIT);
            a32_inc(s+Q_WAIT);
        }
        IOLockSleepDeadline(l,&arb31,until,THREAD_UNINT);
    }
    depart41(v,&w);
    a32_inc(s+Q_DEQ);
    a32_set(s+Q_DEPTH,arb31.n[v]+p.count);
    if (waited) {
        uint64_t ns=0;
        absolutetime_to_nanoseconds(mach_absolute_time()-wait_start,&ns);
        a41_add_us(s+Q_US,ns);
    }
    if (error) {
        a32_inc(s+Q_REJECT);
        a32_set(s+Q_ERRNO,(uint32_t)error);
        if (error==ETIMEDOUT) a32_inc(s+Q_TIMEOUT);
        IOLockWakeup(l,&arb31,false);
    }
    IOLockUnlock(l);
    return error;
}

static int block31(unsigned v,uint64_t offset,uint8_t *out,size_t bytes,SHA256_CTX *full)
{
    int err=enter31(v);
    if (err) return err;
    auto *wire=v?&rwire31:&gUsbCacheWire;
    auto *manifest=v?&rmanifest31:&gUsbCacheManifest;
    uint8_t *buffer=v?arb31.resource:gUsbCacheChunk;
    uint32_t &cached=v?arb31.index:gUsbCacheLoadedIndex;
    const uint32_t index=(uint32_t)(offset/unit31);
    if (cached!=index) {
        cached=UINT32_MAX; // private, inaccessible until successful ACK
        usbCacheSetDeadline(v?5:60);
        const houji_cache_io io={houji_cache_usb_read,usbCacheSha256,nullptr,
                                  houji_cache_usb_within_deadline,wire};
        size_t verified=0;
        auto result=houji_cache_verify_chunk(manifest,&io,index,buffer,unit31,&verified);
        if (result!=HOUJI_CACHE_OK || verified!=unit31 ||
            houji_cache_usb_ack_verified(wire,(uint64_t)index*unit31,verified)) {
            err=mach_absolute_time()>=gUsbCacheTransport.deadline?ETIMEDOUT:EIO;
            a32_inc(err==ETIMEDOUT?S_TIMEOUT:S_BAD);
        } else cached=index;
    }
    if (houji_usb_cache_failed()) err=EIO;
    if (!err) {
        if (full) SHA256_Update(full,buffer,unit31);
        else {
            memcpy(out,buffer+offset%unit31,bytes);
            a32_inc(v?S_RREAD:S_DREAD);
        }
    }
    IOLockLock(gUsbCacheIOLock);
    if (err) {
        if (v && rwire31.source_error && !houji_usb_cache_failed()) arb31.error[1]=err;
        else fail31(err);
    }
    const unsigned q=v?S_RQ:S_DQ;
    if (!err) {
        a41_add32(q+Q_BYTES,(uint32_t)bytes);
        if (__atomic_load_n(&a32_words[S_DEVICE],__ATOMIC_ACQUIRE)==3 &&
            !__atomic_load_n(&a32_words[q+Q_FIRST_READ],__ATOMIC_ACQUIRE)) {
            uint64_t ns=0;
            absolutetime_to_nanoseconds(mach_absolute_time(),&ns);
            a32_set(q+Q_FIRST_READ,(uint32_t)(ns/1000000));
        }
        a32_inc(q+Q_DONE);
    }
    else {
        a32_set(q+Q_ERRNO,(uint32_t)err);
        a32_inc(q+Q_FAILED);
        if (err==ETIMEDOUT) a32_inc(q+Q_TIMEOUT);
    }
    arb31.owner=nullptr;
    arb31.busy=false;
    IOLockWakeup(gUsbCacheIOLock,&arb31,false);
    IOLockUnlock(gUsbCacheIOLock);
    return err;
}

static int nativeUsbCacheTransfer(void *ctx,uint64_t offset,void *data,size_t bytes,int write)
{
    if (write) return EROFS;
    if (!gUsbCacheWitnessPassed || !gUsbCacheIOLock || (ctx && ctx!=&arb31)) return ENXIO;
    const unsigned v=ctx?1:0;
    const uint64_t capacity=v?bytes31:HOUJI_USB_CACHE_BYTES;
    if ((!data && bytes) || offset>capacity || bytes>capacity-offset) return EINVAL;
    auto out=static_cast<uint8_t*>(data);
    size_t done=0;
    while(done<bytes) {
        size_t n=unit31-offset%unit31;
        if(n>bytes-done) n=bytes-done;
        int err=block31(v,offset,out+done,n,nullptr);
        if(err) {
            if(done) memset(out,0,done);
            return err;
        }
        offset+=n;
        done+=n;
    }
    return 0;
}

static int sync31(void *) { return EROFS; }
static void prepare31(thread_call_param_t,thread_call_param_t)
{
    static const mdev_ops ops={nativeUsbCacheTransfer,sync31};
    IOLockLock(gUsbCacheIOLock);
    if (arb31.attempted || arb31.error[0]) { IOLockUnlock(gUsbCacheIOLock); return; }
    arb31.attempted=true;
    IOLockUnlock(gUsbCacheIOLock);
    arb31.resource=static_cast<uint8_t*>(IOMalloc(unit31));
    int e=arb31.resource?0:ENOMEM;
    SHA256_CTX full;
    uint8_t digest[32];
    SHA256_Init(&full);
    a32_set(S_PHASE,3);
    for(unsigned i=0;i<32 && !e;i++) {
        e=block31(1,i*unit31,nullptr,unit31,&full);
        if(!e) a32_set(S_HASH,i+1);
    }
    SHA256_Final(digest,&full);
    if (!e && !a31_equal(digest,a31Id[1],32)) e=EIO;
    if (!e) {
        a32_set(S_PHASE,4);
        e=enter31(1);
        if (!e) {
            unsigned number=0;
            e=a31_register_resource(arb31.bound,arb31.dyld,&ops,&arb31,&number);
            if (!e) { a32_set(S_DEVICE,number); a32_set(S_PHASE,5); }
            IOLockLock(gUsbCacheIOLock);
            a32_inc(S_RQ+(e?Q_FAILED:Q_DONE));
            arb31.owner=nullptr;
            arb31.busy=false;
            IOLockWakeup(gUsbCacheIOLock,&arb31,false);
            IOLockUnlock(gUsbCacheIOLock);
        }
    }
    if(e) {
        a32_set(S_REGERR,(uint32_t)e);
        IOLockLock(gUsbCacheIOLock);
        if(!arb31.error[1]) arb31.error[1]=e;
        auto buf=arb31.resource;
        arb31.resource=nullptr;
        arb31.index=UINT32_MAX;
        IOLockUnlock(gUsbCacheIOLock);
        if(buf) IOFree(buf,unit31);
    }
    IOLog("A31 resource preparation errno=%d\n",e);
}
static void a31_init(dev_t bound,const mdev_ops *ops)
{
    rwire31=gUsbCacheWire;
    rwire31.volume_bytes=bytes31;
    rwire31.role=1;
    rwire31.last_id=0;
    arb31.index=UINT32_MAX;
    arb31.bound=bound;
    arb31.dyld=ops;
    arb31.ready=true;
    uint64_t when;
    clock_interval_to_deadline(1,NSEC_PER_SEC,&when);
    thread_call_func_delayed(prepare31,nullptr,when);
}
