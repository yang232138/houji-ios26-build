#ifndef HOUJI_CACHE_USB_WIRE_H
#define HOUJI_CACHE_USB_WIRE_H

#include <stddef.h>
#include <stdint.h>

/* The caller serializes requests and supplies a bounded byte stream. A stream
 * failure invalidates this session; reopen and reset the transport to retry. */
struct houji_cache_usb_wire {
    void *transport;
    int (*transmit)(void *, const void *, size_t, size_t *);
    int (*receive)(void *, void *, size_t, size_t *);
    int (*within_deadline)(void *);
    uint64_t volume_bytes;
    uint32_t last_id;
    int failed;
    uint64_t last_offset;
    int ack_pending;
};

/* Adapter for houji_cache_io.read. The existing manifest verifier authenticates
 * the returned bytes before they can become block device data. */
int houji_cache_usb_read(void *, uint64_t, void *, size_t, size_t *);
int houji_cache_usb_within_deadline(void *);
/* Only the caller which has authenticated the complete received block may
 * acknowledge it. The reply ID belongs to the immediately preceding read. */
int houji_cache_usb_ack_verified(struct houji_cache_usb_wire *, uint64_t, size_t);

#endif
