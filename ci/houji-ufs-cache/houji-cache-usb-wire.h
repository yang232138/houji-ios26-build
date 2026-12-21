#ifndef HOUJI_CACHE_USB_WIRE_H
#define HOUJI_CACHE_USB_WIRE_H

#include <stddef.h>
#include <stdint.h>

enum houji_cache_usb_transfer_status {
    HOUJI_USB_TRANSFER_OK,
    HOUJI_USB_TRANSFER_NOT_STARTED,
    HOUJI_USB_TRANSFER_DEADLINE = -2,
    HOUJI_USB_TRANSFER_NO_BYTES = -3,
    HOUJI_USB_TRANSFER_INVALID_COUNT = -4,
};

struct houji_cache_usb_transfer_report {
    size_t bytes;
    int result;
};

struct houji_cache_usb_read_report {
    uint32_t id;
    struct houji_cache_usb_transfer_report request;
    struct houji_cache_usb_transfer_report header;
    struct houji_cache_usb_transfer_report data;
    int header_valid;
};

/* The caller serializes requests and supplies a bounded byte stream. A stream
 * failure invalidates this session; reopen and reset the transport to retry. */
struct houji_cache_usb_wire {
#ifdef A31_DUAL
    uint8_t session[32];
    unsigned role, active, source_error;
#endif
    void *transport;
    int (*transmit)(void *, const void *, size_t, size_t *);
    int (*receive)(void *, void *, size_t, size_t *);
    int (*within_deadline)(void *);
    uint64_t volume_bytes;
    uint32_t last_id;
    int failed;
    uint64_t last_offset;
    int ack_pending;
    struct houji_cache_usb_read_report first_read;
};

/* Adapter for houji_cache_io.read. The existing manifest verifier authenticates
 * the returned bytes before they can become block device data. */
#ifdef A31_DUAL
int a31_begin(struct houji_cache_usb_wire *,const uint8_t [16]);
#endif
int houji_cache_usb_read(void *, uint64_t, void *, size_t, size_t *);
int houji_cache_usb_within_deadline(void *);
/* Only the caller which has authenticated the complete received block may
 * acknowledge it. The reply ID belongs to the immediately preceding read. */
int houji_cache_usb_ack_verified(struct houji_cache_usb_wire *, uint64_t, size_t);

#endif
