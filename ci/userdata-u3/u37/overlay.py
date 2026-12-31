"""U3.7 overlay: immutable sparse seed, super_ext neighbor pins and CDC fix.

Apply after U2.3, U3.5 and U3.6. ``u`` is the XNU
iokit/Kernel/houji-ufs-root directory. The host-only check can pass a flat
staging directory; the kernel build passes ``xnu`` explicitly so the USB
source and transport header must exist and are patched fail-closed.
"""
from pathlib import Path
from shutil import copyfile
import sys

here = Path(__file__).resolve().parent


def edit(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise ValueError((path.name, old))
    path.write_text(text.replace(old, new))


SEED_FILES = ('RootWindow.h', 'Data.inc', 'SeedProvider.h', 'SparseDisk.h',
              'SeedDisk.h', 'EarlyLog.h')


def apply_seed(u):
    for name in SEED_FILES:
        copyfile(here / name, u / name)


def apply_cdc_transport(usb, transport):
    edit(transport,
         '/* Synchronous bounded bulk transfers through the verified DMA window. */',
         '''/* U3.7 host application handshake on CDC bulk OUT (HOUJI37-CDC-READY\\n).
 * Returns 1 only after that exact handshake, 0 before it and -1 on failure. */
int houji_usb_cache_host_ready(void);
/* Synchronous bounded bulk transfers through the verified DMA window. */''')
    edit(usb,
         '    unsigned cache_rx_offset, cache_rx_available;\n} u;',
         '''    unsigned cache_rx_offset, cache_rx_available;
    bool cache_host_ready, cache_hello_armed;
    uint8_t cache_hello[128];
    unsigned cache_hello_n;
} u;''')
    edit(usb,
         '''    if (u.cache_mode) {
        if (u.cache_lock) IOLockWakeup(u.cache_lock,&u.cache_event,false);
        printf("HOUJI USB CACHE: CDC serial configured, bulk MPS %u\\n",u.mps);
    } else {''',
         '''    if (u.cache_mode) {
        if (u.cache_lock) IOLockWakeup(u.cache_lock,&u.cache_event,false);
        /* U3.7: one asynchronous bulk OUT waits for the host application's
         * explicit handshake. It is re-armed until the exact magic arrives. */
        u.cache_host_ready=false; u.cache_hello_armed=true; u.cache_hello_n=0;
        transfer(2,RX,64u,T_NORMAL);
        printf("HOUJI USB CACHE: CDC serial configured, bulk MPS %u\\n",u.mps);
    } else {''')
    edit(usb,
         '''        if (u.cache_mode && (ep==2 || ep==3)) {
            const unsigned want = ep==2 ? 2u : 1u;
            if (u.cache_wait_kind!=want) { fail("unexpected cache transfer completion");return; }''',
         '''        if (u.cache_mode && (ep==2 || ep==3)) {
            if (ep==2 && u.cache_hello_armed && !u.cache_wait_kind) {
                static const uint8_t hello[]="HOUJI37-CDC-READY\\n";
                sync_dma(RX,64u);
                const uint8_t *in=(const uint8_t *)(u.dma+RX);
                if ((unsigned)n + u.cache_hello_n > sizeof(u.cache_hello)) u.cache_hello_n=0;
                memcpy(u.cache_hello+u.cache_hello_n,in,(unsigned)n);
                u.cache_hello_n+=(unsigned)n;
                bool matched=false;
                for (unsigned i=0;i+sizeof(hello)-1<=u.cache_hello_n && !matched;++i)
                    matched=!memcmp(u.cache_hello+i,hello,sizeof(hello)-1);
                if (matched) {
                    IOLockLock(u.cache_lock);
                    u.cache_host_ready=true; u.cache_hello_armed=false; u.cache_hello_n=0;
                    IOLockWakeup(u.cache_lock,&u.cache_event,false);
                    IOLockUnlock(u.cache_lock);
                    printf("HOUJI USB CACHE: host handshake accepted\\n");
                } else {
                    if (u.cache_hello_n>sizeof(hello)-2) {
                        memmove(u.cache_hello,u.cache_hello+u.cache_hello_n-(sizeof(hello)-1),sizeof(hello)-1);
                        u.cache_hello_n=sizeof(hello)-1;
                    }
                    transfer(2,RX,64u,T_NORMAL);
                }
                return;
            }
            const unsigned want = ep==2 ? 2u : 1u;
            if (u.cache_wait_kind!=want) { fail("unexpected cache transfer completion");return; }''')
    edit(usb,
         '    if (u.failed || u.cache_wait_kind || u.busy[3]) { IOLockUnlock(u.cache_lock); return -1; }',
         '    if (u.failed || u.cache_wait_kind || u.busy[3] || !u.cache_host_ready) { IOLockUnlock(u.cache_lock); return -1; }')
    edit(usb,
         '    if (u.failed || u.cache_wait_kind || u.busy[2]) { IOLockUnlock(u.cache_lock); return -1; }',
         '    if (u.failed || u.cache_wait_kind || u.busy[2] || !u.cache_host_ready) { IOLockUnlock(u.cache_lock); return -1; }')
    edit(usb,
         'int houji_usb_cache_failed(void)\n{',
         '''int houji_usb_cache_host_ready(void)
{
    if (!u.cache_mode || !u.cache_lock) return 0;
    IOLockLock(u.cache_lock);
    const int ready = u.failed ? -1 : (u.cache_host_ready ? 1 : 0);
    IOLockUnlock(u.cache_lock);
    return ready;
}

int houji_usb_cache_failed(void)
{''')


def apply_cdc_probe(u):
    edit(u / 'HoujiUfsRead.cpp',
         '#include "Window35.hpp"\n',
         '#include "Window35.hpp"\n#include "EarlyLog.h"\n#include "SeedProvider.h"\n')
    probe = u / 'U2Probe.inc'
    edit(probe,
         'static unsigned u2Serial;\n',
         '''static unsigned u2Serial;
static IOLock *u2EarlyLock;
static uint8_t u2EarlyStorage[houji37::earlyLogCapacity];
static houji37::EarlyLog u2Early = {};
static volatile bool u2LogAborted;
''')
    edit(probe,
         'static unsigned u22TxMask; // completed CDC IN transfers, indexed by original sequence',
         'static unsigned u22TxMask; // accepted into the early log (not host receipt)')
    edit(probe,
         '''    size_t actual = 0;
    struct houji_usb_cache_transport port = {};
    clock_interval_to_deadline(450, NSEC_PER_MSEC, &port.deadline);
    u23UsbBegin = mach_absolute_time();
    u23UsbOk = !houji_usb_cache_failed() &&
               houji_usb_cache_transmit(&port, u2Line, size_t(len), &actual) == 0 &&
               actual == size_t(len);
    u23UsbEnd = mach_absolute_time();
    if (u23UsbOk && u2Serial <= 32) u22TxMask |= 1U << (u2Serial - 1);
}''',
         '''    bool queued = false;
    if (u2EarlyLock) {
        IOLockLock(u2EarlyLock);
        queued = houji37::earlyLogAppend(&u2Early, u2Line, (uint32_t)len);
        IOLockUnlock(u2EarlyLock);
    }
    u23UsbBegin = u23UsbEnd = mach_absolute_time();
    u23UsbOk = queued && !houji_usb_cache_failed();
    if (u23UsbOk && u2Serial <= 32) u22TxMask |= 1U << (u2Serial - 1);
}
static uint64_t u2EarlyHead(void)
{
    IOLockLock(u2EarlyLock);
    const uint64_t head = u2Early.head;
    IOLockUnlock(u2EarlyLock);
    return head;
}
static bool u2EarlyWaitSent(uint64_t target, unsigned seconds)
{
    struct houji_usb_cache_transport port = {};
    clock_interval_to_deadline(seconds, NSEC_PER_SEC, &port.deadline);
    while (mach_absolute_time() < port.deadline) {
        if (houji_usb_cache_failed() || !u23UsbOk || u2LogAborted) return false;
        IOLockLock(u2EarlyLock);
        const bool sent = u2Early.tail >= target && !u2Early.overflowed;
        IOLockUnlock(u2EarlyLock);
        if (sent) return true;
        IOSleep(10);
    }
    return false;
}
static void u2LogThread(void *arg __unused, wait_result_t result __unused)
{
    static uint8_t chunk[2048];
    for (;;) {
        if (u2LogAborted) break;
        const int ready = houji_usb_cache_host_ready();
        if (ready < 0) break;
        if (ready == 0) { IOSleep(10); continue; }
        uint32_t n = 0;
        IOLockLock(u2EarlyLock);
        n = houji37::earlyLogPeek(&u2Early, chunk, sizeof chunk);
        IOLockUnlock(u2EarlyLock);
        if (!n) { IOSleep(5); continue; }
        struct houji_usb_cache_transport port = {};
        clock_interval_to_deadline(600, NSEC_PER_SEC, &port.deadline);
        size_t actual = 0;
        const int rc = houji_usb_cache_transmit(&port, chunk, n, &actual);
        if (rc != 0 || actual != n) break;
        IOLockLock(u2EarlyLock);
        houji37::earlyLogConsume(&u2Early, n);
        IOLockUnlock(u2EarlyLock);
    }
    u2LogAborted = true;
    thread_terminate(current_thread());
}''')
    edit(probe,
         '''    const int usb = houji_usb_cache_start();
    struct houji_usb_cache_diag diag = {};
    houji_usb_cache_diag_read(&diag);
    if (usb != 0 || diag.slot == diag.ufs_slot || diag.bank == diag.ufs_bank) return;
''',
         '''    const int usb = houji_usb_cache_start();
    struct houji_usb_cache_diag diag = {};
    houji_usb_cache_diag_read(&diag);
    if (usb != 0 || diag.slot == diag.ufs_slot || diag.bank == diag.ufs_bank) return;
    u2EarlyLock = IOLockAlloc();
    if (!u2EarlyLock) return;
    houji37::earlyLogInit(&u2Early, u2EarlyStorage, sizeof u2EarlyStorage);
    thread_t u2LogThreadRef;
    if (kernel_thread_start(u2LogThread, nullptr, &u2LogThreadRef) != KERN_SUCCESS) return;
    thread_deallocate(u2LogThreadRef);
''')
    edit(probe,
         '''    u2Emit(line);
    if (!u23UsbOk || u2Serial != 1) return;
    u2Emit("clock unit=abstime transfer=doorbell-to-observation tx=CDC-IN-begin-to-completion");
    if (!u23UsbOk) return;
    gCacheReadOnly = true;''',
         '''    u2Emit(line);
    if (!u23UsbOk || u2Serial != 1) return;
    u2Emit("clock unit=abstime transfer=doorbell-to-observation tx=CDC-IN-begin-to-completion");
    if (!u23UsbOk) return;
    // A host application handshake and the completed CDC IN for frames 0..1
    // remain mandatory before gCacheReadOnly opens any UFS capability.
    if (!u2EarlyWaitSent(u2EarlyHead(), 15)) { u2LogAborted = true; return; }
    gCacheReadOnly = true;''')


def apply(u, xnu=None):
    u = Path(u)
    apply_seed(u)
    if xnu is not None:
        usb = Path(xnu) / 'bsd/dev/houji_usb_debug.c'
        transport = u / 'HoujiUsbCacheTransport.h'
        if not usb.is_file() or not transport.is_file():
            raise FileNotFoundError((str(usb), str(transport)))
        apply_cdc_transport(usb, transport)
    else:
        usb = u / 'houji_usb_debug.c'
        transport = u / 'HoujiUsbCacheTransport.h'
        if usb.is_file() and transport.is_file():
            apply_cdc_transport(usb, transport)
    apply_cdc_probe(u)


if __name__ == '__main__':
    root = Path(sys.argv[1])
    xnu = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    apply(root / 'iokit/Kernel/houji-ufs-root', xnu)
