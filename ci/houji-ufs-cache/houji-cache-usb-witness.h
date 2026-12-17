#ifndef HOUJI_CACHE_USB_WITNESS_H
#define HOUJI_CACHE_USB_WITNESS_H

#include "houji-cache-stream.h"
#include "houji-cache-usb-wire.h"

/* The transport owner calls this only after XNU has attached and observed an
 * isolated route. scratch is private CPU memory, never a USB DMA destination.
 * report runs after each attempt; success means an authenticated block read. */
static inline enum houji_cache_result
houji_cache_usb_witness(const struct houji_cache_manifest *stock, struct houji_cache_usb_wire *wire,
    int (*sha256)(const void *, size_t, unsigned char [32]), void *scratch, size_t scratch_bytes,
    void (*report)(uint64_t, size_t, enum houji_cache_result))
{
    if (!stock || !wire || !sha256 || !scratch || !report || stock->bytes != wire->volume_bytes ||
        stock->chunk_bytes != 256 * 1024 || scratch_bytes < stock->chunk_bytes) {
        return HOUJI_CACHE_LIMIT;
    }
    const uint64_t offsets[] = {0, (UINT64_C(1) << 32) + stock->chunk_bytes};
    const struct houji_cache_io io = {houji_cache_usb_read, sha256, NULL, houji_cache_usb_within_deadline, wire};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        size_t verified;
        enum houji_cache_result result = houji_cache_verify_chunk(stock, &io,
            (size_t)(offsets[i] / stock->chunk_bytes), scratch, scratch_bytes, &verified);
        if (result == HOUJI_CACHE_OK && houji_cache_usb_ack_verified(wire, offsets[i], verified) != 0) {
            result = HOUJI_CACHE_READ;
        }
        report(offsets[i], verified, result);
        if (result != HOUJI_CACHE_OK) return result;
    }
    return HOUJI_CACHE_OK;
}

#endif
