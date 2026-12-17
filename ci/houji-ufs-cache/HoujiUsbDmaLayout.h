/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef HOUJI_USB_DMA_LAYOUT_H
#define HOUJI_USB_DMA_LAYOUT_H
#include "ArmSmmu4K.h"

enum {
    HoujiUsbDmaBytes = 0x20000,
    HoujiUsbDmaPage = 4096,
    HoujiUsbDmaTx = 0x2000,
    HoujiUsbDmaRx = 0x4000,
    HoujiUsbDmaRxBytes = 0x10000,
    HoujiUsbDmaRangeCount = 3,
    HoujiUsbTablePages = 8,
};

static inline int houjiUsbPhysicalRange(uint64_t base, uint64_t bytes, uint64_t address, uint64_t length)
{
    return bytes && bytes - 1 <= UINT64_MAX - base && address >= base &&
           address - base <= bytes && length <= bytes - (address - base);
}

/* physical_* come from actual XNU allocations. The same window and disjoint
 * allocations must remain owned until reset. TX is device-readable only. */
static inline ArmSmmu4KStatus
houjiUsbDmaLayout(uint64_t ram, uint64_t ram_bytes, uint64_t physical_dma, uint64_t device_iova,
                  uint64_t physical_tables, ArmSmmu4KConfig *config, ArmSmmu4KRange *ranges)
{
    const uint64_t table_bytes = HoujiUsbTablePages * HoujiUsbDmaPage;
    if (!config || !ranges || ((physical_dma | device_iova | physical_tables) & (HoujiUsbDmaPage - 1)) ||
        !device_iova || device_iova > (UINT64_C(1) << 32) - HoujiUsbDmaBytes ||
        physical_dma > (UINT64_C(1) << 32) - HoujiUsbDmaBytes ||
        physical_tables > (UINT64_C(1) << 32) - table_bytes ||
        !houjiUsbPhysicalRange(ram, ram_bytes, physical_dma, HoujiUsbDmaBytes) ||
        !houjiUsbPhysicalRange(ram, ram_bytes, physical_tables, table_bytes) ||
        (physical_dma < physical_tables + table_bytes && physical_tables < physical_dma + HoujiUsbDmaBytes)) {
        return ArmSmmu4KBadRange;
    }
    const unsigned rw = ArmSmmu4KRead | ArmSmmu4KWrite;
    const ArmSmmu4KRange control = {device_iova, physical_dma, HoujiUsbDmaTx, rw, 1, 3};
    const ArmSmmu4KRange tx = {device_iova + HoujiUsbDmaTx, physical_dma + HoujiUsbDmaTx,
                              HoujiUsbDmaPage, ArmSmmu4KRead, 1, 3};
    const ArmSmmu4KRange rx = {device_iova + HoujiUsbDmaRx, physical_dma + HoujiUsbDmaRx,
                              HoujiUsbDmaRxBytes, rw, 1, 3};
    const ArmSmmu4KConfig input = {32, 32, physical_tables,
                                  (HoujiUsbDmaTx + HoujiUsbDmaPage + HoujiUsbDmaRxBytes) / HoujiUsbDmaPage};
    ranges[0] = control;
    ranges[1] = tx;
    ranges[2] = rx;
    *config = input;
    return ArmSmmu4KSuccess;
}

#endif
