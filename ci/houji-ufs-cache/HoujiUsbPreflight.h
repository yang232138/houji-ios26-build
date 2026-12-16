/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* SM8650 houji DWC3 observation, after the UFS SMMU layout is qualified. */
#include <kern/clock.h>
#include <kern/thread_call.h>
#include <stdarg.h>

static char gUsbPreflightLog[512];
static size_t gUsbPreflightLength;

static void recordUsbPreflight(const char *format, ...)
{
    const size_t remaining = sizeof(gUsbPreflightLog) - gUsbPreflightLength;
    if (remaining <= 1) return;
    char *line = gUsbPreflightLog + gUsbPreflightLength;
    va_list args;
    va_start(args, format);
    const int written = vsnprintf(line, remaining, format, args);
    va_end(args);
    if (written <= 0 || static_cast<size_t>(written) >= remaining) {
        *line = '\0';
        return;
    }
    gUsbPreflightLength += static_cast<size_t>(written);
    IOLog("%s", line);
}

static void collectHoujiUsbPreflight()
{
    OSSharedPtr<IOMemoryMap> clocksMap;
    const uintptr_t clocks = mapPhys(0x139000, 0x1000, clocksMap);
    if (!clocks) {
        recordUsbPreflight("HOUJI USB PREFLIGHT: GCC map unavailable\n");
        return;
    }
    const uint32_t power = read32(clocks, 0x04);
    const uint32_t master = read32(clocks, 0x18);
    const uint32_t config = read32(clocks, 0x88);
    const uint32_t aggregate = read32(clocks, 0x8c);
    recordUsbPreflight("HOUJI USB PREFLIGHT: GCC power=%08x master=%08x cfg=%08x aggre=%08x\n",
          power, master, config, aggregate);

    // Report USB SID 0x40 without treating an inherited route as authorization to DMA.
    const uintptr_t smmu = gHost.smmu;
    const unsigned slots = read32(smmu, 0x20) & 0xff;
    unsigned matches = 0, matchingSlot = 0;
    uint32_t route = 0;
    for (unsigned slot = 0; slot < slots; ++slot) {
        const uint32_t smr = read32(smmu, 0x800 + 4 * slot);
        const uint32_t mask = (smr >> 16) & 0x7fff;
        if ((smr >> 31) && !((smr ^ 0x40) & ~mask & 0xffff)) {
            ++matches;
            matchingSlot = slot;
            route = read32(smmu, 0xc00 + 4 * slot);
        }
    }
    if (matches == 1) {
        recordUsbPreflight("HOUJI USB PREFLIGHT: SID40 slot=%u S2CR=%08x\n", matchingSlot, route);
    } else {
        recordUsbPreflight("HOUJI USB PREFLIGHT: SID40 matches=%u\n", matches);
    }

    constexpr uint32_t bit31 = 1U << 31;
    if (!(power & bit31) || ((master | config | aggregate) & bit31)) {
        recordUsbPreflight("HOUJI USB PREFLIGHT: clock or power gate blocked DWC3 access\n");
        return;
    }
    OSSharedPtr<IOMemoryMap> controllerMap;
    const uintptr_t controller = mapPhys(0xa60c000, 0x1000, controllerMap);
    if (!controller) {
        recordUsbPreflight("HOUJI USB PREFLIGHT: DWC3 map unavailable\n");
        return;
    }
    const uint32_t id = read32(controller, 0x120);
    if ((id >> 16) != 0x5533 && (id >> 16) != 0x3331) {
        recordUsbPreflight("HOUJI USB PREFLIGHT: unexpected DWC3 ID=%08x\n", id);
        return;
    }
    const uint32_t gctl = read32(controller, 0x110);
    recordUsbPreflight("HOUJI USB PREFLIGHT: DWC3 id=%08x role=%u gctl=%08x dctl=%08x dsts=%08x\n",
          id, (gctl >> 12) & 3, gctl, read32(controller, 0x704), read32(controller, 0x70c));
}

static void replayHoujiUsbPreflight(thread_call_param_t, thread_call_param_t)
{
    IOLog("HOUJI USB SNAPSHOT: saved at XNU bring-up\n%s", gUsbPreflightLog);
}

static void reportHoujiUsbPreflight()
{
    collectHoujiUsbPreflight();
    uint64_t deadline;
    clock_interval_to_deadline(20, NSEC_PER_SEC, &deadline);
    thread_call_func_delayed(replayHoujiUsbPreflight, nullptr, deadline);
}
