/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef HOUJI_USB_CACHE_TRANSPORT_H
#define HOUJI_USB_CACHE_TRANSPORT_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* deadline is an absolute mach_absolute_time() value. */
struct houji_usb_cache_transport {
    uint64_t deadline;
};

struct houji_usb_cache_diag {
    int stage, pick_failure, lease_result, layout_result, attach_result;
    unsigned slot, bank, ufs_slot, ufs_bank;
    unsigned free_slots, used_banks, clean_banks;
    uint32_t id0, id1, id2, scr0;
    uint64_t dma, tables;
};

/* Attach the independent SID 0x40 SMMU context and start the DWC3 device. */
int houji_usb_cache_start(void);
void houji_usb_cache_diag_read(struct houji_usb_cache_diag *diag);
/* Wait for CDC enumeration and an opened host port before the deadline. */
int houji_usb_cache_wait_ready(struct houji_usb_cache_transport *transport, unsigned seconds);
/* Synchronous bounded bulk transfers through the verified DMA window. */
int houji_usb_cache_transmit(struct houji_usb_cache_transport *transport,
                             const void *data, size_t length, size_t *actual);
int houji_usb_cache_receive(struct houji_usb_cache_transport *transport,
                            void *data, size_t length, size_t *actual);
int houji_usb_cache_failed(void);

#ifdef __cplusplus
}
#endif
#endif
