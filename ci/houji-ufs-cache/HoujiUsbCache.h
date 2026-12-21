/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* USB SID 0x40 read-only 23G90 cache: manifest-verified 256 KiB chunks. */
#ifndef HOUJI_USB_CACHE_H
#define HOUJI_USB_CACHE_H
#define A31_DUAL 1
#include "a32_status.h"
#include <kern/thread_call.h>
#include "HoujiUsbCacheTransport.h"
#include "HoujiUsbDmaSession.h"
#include "houji-cache-stream.h"
#include "houji-cache-usb-wire.h"
#include "HoujiUsbCacheManifest.h"
#include "houji-cache-usb-witness.h"
#include "houji-cache-stream.c"
#include "houji-cache-usb-wire.c"

static struct houji_usb_cache_transport gUsbCacheTransport;
static struct houji_cache_usb_wire gUsbCacheWire;
static uint8_t gUsbCacheChunk[262144];
static uint8_t gUsbCacheDigests[HOUJI_USB_CACHE_CHUNK_COUNT][32];
static struct houji_cache_manifest gUsbCacheManifest;
static bool gUsbCacheDigestsReady;
static IOLock *gUsbCacheIOLock;
static uint32_t gUsbCacheLoadedIndex = 0xffffffffu;
static bool gUsbCacheWitnessPassed;
static bool gUsbCachePermanentFailed;
static char gUsbCacheDiagLog[1024];
static size_t gUsbCacheDiagLength;
static_assert(sizeof(houjiUsbCacheDigestHex) ==
              (size_t)HOUJI_USB_CACHE_CHUNK_COUNT * 64u + 1u, "USB cache digest table length");

static void usbCacheDiagRecord(const char *format, ...)
{
    const size_t remaining = sizeof(gUsbCacheDiagLog) - gUsbCacheDiagLength;
    if (remaining <= 1) return;
    char *line = gUsbCacheDiagLog + gUsbCacheDiagLength;
    va_list args;
    va_start(args, format);
    const int written = vsnprintf(line, remaining, format, args);
    va_end(args);
    if (written <= 0 || (size_t)written >= remaining) {
        *line = '\0';
        return;
    }
    gUsbCacheDiagLength += (size_t)written;
}

static void replayUsbCacheDiag(thread_call_param_t, thread_call_param_t)
{
    IOLog("HOUJI USB CACHE SNAPSHOT: saved during XNU bring-up\n%s", gUsbCacheDiagLog);
}

static void scheduleUsbCacheDiag(void)
{
    uint64_t deadline;
    clock_interval_to_deadline(20, NSEC_PER_SEC, &deadline);
    thread_call_func_delayed(replayUsbCacheDiag, nullptr, deadline);
}

static unsigned usbCacheHexNibble(char value)
{
    if (value >= '0' && value <= '9') return (unsigned)(value - '0');
    if (value >= 'a' && value <= 'f') return (unsigned)(value - 'a' + 10);
    return 16u;
}

static bool usbCacheInitDigests(void)
{
    if (gUsbCacheDigestsReady) return true;
    for (size_t index = 0; index < HOUJI_USB_CACHE_CHUNK_COUNT; ++index) {
        for (size_t byte = 0; byte < 32; ++byte) {
            const unsigned high = usbCacheHexNibble(houjiUsbCacheDigestHex[index * 64u + byte * 2u]);
            const unsigned low = usbCacheHexNibble(houjiUsbCacheDigestHex[index * 64u + byte * 2u + 1u]);
            if (high > 15u || low > 15u) return false;
            gUsbCacheDigests[index][byte] = (uint8_t)((high << 4) | low);
        }
    }
    gUsbCacheManifest.bytes = HOUJI_USB_CACHE_BYTES;
    gUsbCacheManifest.chunk_bytes = HOUJI_USB_CACHE_CHUNK_BYTES;
    gUsbCacheManifest.digest_count = HOUJI_USB_CACHE_CHUNK_COUNT;
    gUsbCacheManifest.digests = gUsbCacheDigests;
    gUsbCacheDigestsReady = true;
    return true;
}

static int usbCacheSha256(const void *data, size_t bytes, unsigned char digest[32])
{
    SHA256_CTX context;
    SHA256_Init(&context);
    SHA256_Update(&context, data, bytes);
    SHA256_Final(digest, &context);
    return 0;
}

static int usbCacheWithinDeadline(void *context)
{
    const struct houji_usb_cache_transport *transport =
        static_cast<const struct houji_usb_cache_transport *>(context);
    return transport && !houji_usb_cache_failed() &&
           mach_absolute_time() < transport->deadline;
}

static int usbCacheWireTransmit(void *transport, const void *data, size_t length, size_t *actual)
{
    return houji_usb_cache_transmit(
        static_cast<struct houji_usb_cache_transport *>(transport), data, length, actual);
}

static int usbCacheWireReceive(void *transport, void *data, size_t length, size_t *actual)
{
    return houji_usb_cache_receive(
        static_cast<struct houji_usb_cache_transport *>(transport), data, length, actual);
}

static void usbCacheSetDeadline(unsigned seconds)
{
    clock_interval_to_deadline(seconds, NSEC_PER_SEC, &gUsbCacheTransport.deadline);
}

static void usbCacheInitWire(void)
{
    if (gUsbCacheWire.transport) return;
    gUsbCacheWire.transport = &gUsbCacheTransport;
    gUsbCacheWire.transmit = usbCacheWireTransmit;
    gUsbCacheWire.receive = usbCacheWireReceive;
    gUsbCacheWire.within_deadline = usbCacheWithinDeadline;
    gUsbCacheWire.volume_bytes = HOUJI_USB_CACHE_BYTES;
}

static void usbCacheReport(uint64_t offset, size_t verified, enum houji_cache_result result)
{
    if (offset == 0) {
        const struct houji_cache_usb_read_report &read = gUsbCacheWire.first_read;
        static const char firstReadFormat[] =
            "HOUJI USB FIRST READ: id=%u HCR1=%u rc=%d HCS1=%u rc=%d valid=%d DATA=%u rc=%d\n";
        const size_t start = gUsbCacheDiagLength;
        usbCacheDiagRecord(firstReadFormat, read.id, (unsigned)read.request.bytes, read.request.result,
                           (unsigned)read.header.bytes, read.header.result, read.header_valid,
                           (unsigned)read.data.bytes, read.data.result);
        IOLog("%s", gUsbCacheDiagLog + start);
    }
    if (result == HOUJI_CACHE_OK) {
        IOLog("HOUJI USB CACHE: witness offset=%llu bytes=%u SHA256 PASS\n",
              (unsigned long long)offset, (unsigned)verified);
    } else {
        IOLog("HOUJI USB CACHE: witness offset=%llu bytes=%u result=%u FAIL\n",
              (unsigned long long)offset, (unsigned)verified, (unsigned)result);
    }
}

#ifdef A31_DUAL
#include "a31_io.inc"
#else
static int usbCacheFetchChunk(size_t index)
{
    if (!gUsbCacheDigestsReady || index >= HOUJI_USB_CACHE_CHUNK_COUNT) return -1;
    if (gUsbCacheLoadedIndex == index) return 0;
    if (gUsbCachePermanentFailed) return -1;
    usbCacheInitWire();
    usbCacheSetDeadline(60);
    const uint64_t offset = (uint64_t)index * 262144u;
    size_t actual = 0;
    if (houji_cache_usb_read(&gUsbCacheWire, offset, gUsbCacheChunk, 262144u, &actual) != 0 ||
        actual != 262144u) {
        gUsbCachePermanentFailed = true;
        IOLog("HOUJI USB CACHE: USB read failed index=%u offset=%llu\n",
              (unsigned)index, (unsigned long long)offset);
        return -1;
    }
    uint8_t digest[32];
    usbCacheSha256(gUsbCacheChunk, 262144u, digest);
    if (memcmp(digest, gUsbCacheDigests[index], sizeof(digest)) != 0) {
        gUsbCachePermanentFailed = true;
        IOLog("HOUJI USB CACHE: SHA256 mismatch index=%u offset=%llu\n",
              (unsigned)index, (unsigned long long)offset);
        return -1;
    }
    if (houji_cache_usb_ack_verified(&gUsbCacheWire, offset, 262144u) != 0) {
        gUsbCachePermanentFailed = true;
        IOLog("HOUJI USB CACHE: verify acknowledgement failed index=%u\n", (unsigned)index);
        return -1;
    }
    gUsbCacheLoadedIndex = (uint32_t)index;
    if (index == 0 || index == 16385u || (index % 1024u) == 0) {
        IOLog("HOUJI USB CACHE: chunk index=%u offset=%llu SHA256 PASS ack sent\n",
              (unsigned)index, (unsigned long long)offset);
    }
    return 0;
}

static int nativeUsbCacheTransfer(void *context __unused, uint64_t offset, void *data,
                                  size_t bytes, int write)
{
    if (write) return EROFS;
    if (!gUsbCacheWitnessPassed || !gUsbCacheIOLock) return ENXIO;
    if (!data && bytes) return EINVAL;
    if (offset > HOUJI_USB_CACHE_BYTES || bytes > HOUJI_USB_CACHE_BYTES - offset) return EINVAL;
    IOLockLock(gUsbCacheIOLock);
    int error = 0;
    uint8_t *out = static_cast<uint8_t *>(data);
    while (bytes) {
        const size_t index = (size_t)(offset / 262144u);
        const size_t within = (size_t)(offset % 262144u);
        if (gUsbCacheLoadedIndex != index && usbCacheFetchChunk(index) != 0) {
            error = EIO;
            break;
        }
        size_t amount = 262144u - within;
        if (amount > bytes) amount = bytes;
        memcpy(out, gUsbCacheChunk + within, amount);
        out += amount;
        offset += amount;
        bytes -= amount;
    }
    IOLockUnlock(gUsbCacheIOLock);
    return error;
}

#endif
static int nativeUsbCacheSynchronize(void *context __unused)
{
    return EROFS;
}

static bool startHoujiUsbCache(void)
{
#ifdef A31_DUAL
    if (gUsbCachePermanentFailed) return false;
#endif
    if (gUsbCacheWitnessPassed) return true;
    if (gUsbCachePermanentFailed) return false;
    gUsbCacheIOLock = IOLockAlloc();
    if (!gUsbCacheIOLock) {
        IOLog("HOUJI USB CACHE: cache lock allocation failed\n");
        return false;
    }
    if (!usbCacheInitDigests()) {
        IOLog("HOUJI USB CACHE: embedded digest table invalid\n");
        return false;
    }
    usbCacheInitWire();
    const int startResult = houji_usb_cache_start();
    struct houji_usb_cache_diag diag;
    houji_usb_cache_diag_read(&diag);
    usbCacheDiagRecord("HOUJI USB CACHE DIAG: start=%d stage=%d pick=%d lease=%d layout=%d attach=%d slot=%u bank=%u dma=%llx tbl=%llx\n",
        startResult, diag.stage, diag.pick_failure, diag.lease_result, diag.layout_result,
        diag.attach_result, diag.slot, diag.bank,
        (unsigned long long)diag.dma, (unsigned long long)diag.tables);
    usbCacheDiagRecord("HOUJI USB CACHE SCAN: ufs_slot=%u ufs_bank=%u free_slots=%u used_banks=%u clean_banks=%u id0=%08x id1=%08x id2=%08x scr0=%08x\n",
        diag.ufs_slot, diag.ufs_bank, diag.free_slots, diag.used_banks, diag.clean_banks,
        diag.id0, diag.id1, diag.id2, diag.scr0);
    scheduleUsbCacheDiag();
    if (startResult != 0) {
        gUsbCachePermanentFailed = true;
        IOLog("HOUJI USB CACHE: SMMU/DWC3 start refused\n");
        return false;
    }
    const int ready = houji_usb_cache_wait_ready(&gUsbCacheTransport, 45);
    usbCacheDiagRecord("HOUJI USB CACHE WAIT: ready=%d failed=%d\n", ready, houji_usb_cache_failed());
    scheduleUsbCacheDiag();
    if (ready != 0) {
        gUsbCachePermanentFailed = true;
        IOLog("HOUJI USB CACHE: no CDC host before deadline failed=%d\n",
              houji_usb_cache_failed());
        return false;
    }
    IOLog("HOUJI USB CACHE: host CDC serial ready; starting witness\n");
    usbCacheSetDeadline(90);
#ifdef A31_DUAL
    uint8_t nonce[16];
    a32_random(nonce);
    if (a31_begin(&gUsbCacheWire,nonce)) {
        gUsbCachePermanentFailed=true;
        return false;
    }
    a32_set(S_PHASE,1);
#endif
    const enum houji_cache_result witness = houji_cache_usb_witness(&gUsbCacheManifest,
        &gUsbCacheWire, usbCacheSha256, gUsbCacheChunk, sizeof(gUsbCacheChunk), usbCacheReport);
    usbCacheDiagRecord("HOUJI USB CACHE WITNESS: result=%u failed=%d\n",
                       (unsigned)witness, houji_usb_cache_failed());
    scheduleUsbCacheDiag();
    if (witness != HOUJI_CACHE_OK) {
        gUsbCachePermanentFailed = true;
        IOLog("HOUJI USB CACHE: witness failed result=%u\n", (unsigned)witness);
        return false;
    }
    gUsbCacheLoadedIndex = (uint32_t)(((UINT64_C(1) << 32) + 262144u) / 262144u);
    static const struct mdev_ops usbCacheOps = {nativeUsbCacheTransfer, nativeUsbCacheSynchronize};
    dev_t bound=mdevadd_ops(2, HOUJI_USB_CACHE_BYTES, &usbCacheOps, nullptr);
    if (bound == (dev_t)-1) {
        gUsbCachePermanentFailed = true;
        IOLog("HOUJI USB CACHE: md2 registration failed\n");
        return false;
    }
#ifdef A31_DUAL
    a32_set(S_PHASE,2);
    a31_init(bound,&usbCacheOps);
    a32_sample_start();
#endif
    gUsbCacheWitnessPassed = true;
    usbCacheDiagRecord("HOUJI USB CACHE MD2: registered=1\n");
    scheduleUsbCacheDiag();
    IOLog("HOUJI USB CACHE: md2 bound to verified read-only HFSX USB volume bytes=%llu\n",
          (unsigned long long)UINT64_C(5284823040));
    return true;
}
#endif
