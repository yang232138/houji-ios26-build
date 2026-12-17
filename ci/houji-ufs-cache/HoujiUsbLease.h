/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef HOUJI_USB_LEASE_H
#define HOUJI_USB_LEASE_H
#include "HoujiUfsHandoff.h"

enum {
    HoujiUsbSid = 0x40,
    HoujiUsbGccPage = 0x139000,
    HoujiUsbControllerPage = 0xa60c000,
    HoujiUsbLeaseVersion = 0x48555331,
};

enum HoujiUsbLeaseResult {
    HoujiUsbLeaseMissing, HoujiUsbLeaseReady, HoujiUsbClockOff, HoujiUsbWrongRole,
    HoujiUsbRunning, HoujiUsbGlobalPolicy, HoujiUsbStreamConflict,
    HoujiUsbBankConflict, HoujiUsbResourcesDirty,
};

/* The caller supplies a platform-owned pair from this boot. A zeroed or
 * disabled register bank cannot establish ownership on its own. */
typedef struct {
    uint32_t version, sid, slot, bank;
} HoujiUsbLease;

typedef struct {
    uint32_t version, result, slot, bank;
    uint32_t power, master, config, aggregate;
    uint32_t controller_id, gctl, dctl, dsts;
    uint32_t event_lo, event_hi, event_size, event_count;
    uint32_t id0, id1, id2, scr0, smr, s2cr, sctlr, cbar, cba2r;
    uint32_t ttbr0lo, ttbr0hi, ttbr1lo, ttbr1hi;
} HoujiUsbLeaseSnapshot;

static inline enum HoujiUsbLeaseResult
houjiUsbReadLeaseRegisters(const HoujiUsbLease *lease, const HoujiUfsHandoff *ufs,
                   HoujiUfsReadRegister read, void *gcc, void *dwc3, void *smmu,
                   HoujiUsbLeaseSnapshot *out)
{
    out->version = HoujiUsbLeaseVersion;
    if (!lease || lease->version != HoujiUsbLeaseVersion || lease->sid != HoujiUsbSid ||
        !ufs || ufs->version != HOUJI_UFS_HANDOFF_VERSION || ufs->result != HoujiUfsReleased ||
        ufs->sid != HOUJI_UFS_SID || lease->slot == ufs->slot || lease->bank == ufs->bank || !read) {
        return HoujiUsbLeaseMissing;
    }
    out->slot = lease->slot;
    out->bank = lease->bank;
    out->power = read(gcc, 0x04);
    out->master = read(gcc, 0x18);
    out->config = read(gcc, 0x88);
    out->aggregate = read(gcc, 0x8c);
    const uint32_t clock_off = UINT32_C(1) << 31;
    if (!(out->power & clock_off) || ((out->master | out->config | out->aggregate) & clock_off)) {
        return HoujiUsbClockOff;
    }
    out->controller_id = read(dwc3, 0x120);
    out->gctl = read(dwc3, 0x110);
    const uint32_t id = out->controller_id >> 16;
    if ((id != 0x5533 && id != 0x3331) || ((out->gctl >> 12) & 3) != 2) {
        return HoujiUsbWrongRole;
    }
    out->dctl = read(dwc3, 0x704);
    out->dsts = read(dwc3, 0x70c);
    out->event_count = read(dwc3, 0x40c);
    if ((out->dctl & (3u << 30)) || !(out->dsts & (1u << 22)) || (out->event_count & 0xffffu)) {
        return HoujiUsbRunning;
    }
    out->event_lo = read(dwc3, 0x400);
    out->event_hi = read(dwc3, 0x404);
    out->event_size = read(dwc3, 0x408);

    out->id0 = read(smmu, 0x20);
    out->id1 = read(smmu, 0x24);
    out->id2 = read(smmu, 0x28);
    out->scr0 = read(smmu, 0);
    const unsigned groups = out->id0 & 255u;
    const unsigned banks = out->id1 & 255u;
    const unsigned stage2 = (out->id1 >> 16) & 255u;
    const unsigned pages = 1u << (((out->id1 >> 28) & 7u) + 1u);
    const unsigned exids = (out->id0 >> 8) & 1u;
    const uint32_t sidmask = exids ? 0xffffu : (1u << ((out->id0 >> 9) & 15u)) - 1u;
    if (out->id0 != ufs->id0 || out->id1 != ufs->id1 || out->id2 != ufs->id2 ||
        out->scr0 != ufs->scr0 || !groups || groups > 128 || banks > 128 || stage2 >= banks ||
        (out->id1 >> 31) || (pages + banks) * 4096u > HOUJI_UFS_SMMU_BYTES ||
        !(out->id0 & (1u << 27)) || !(out->id0 & (1u << 30)) || !(out->id2 & (1u << 12)) ||
        lease->slot >= groups || ufs->slot >= groups || lease->bank < stage2 || lease->bank >= banks ||
        ufs->bank < stage2 || ufs->bank >= banks || (HoujiUsbSid & ~sidmask) ||
        (out->scr0 & 0x407u) != 0x406u || ((out->scr0 >> 3) & 1u) != exids || read(smmu, 0x48)) {
        return HoujiUsbGlobalPolicy;
    }
    for (unsigned slot = 0; slot < groups; ++slot) {
        const uint32_t smr = read(smmu, 0x800 + 4 * slot);
        const uint32_t s2cr = read(smmu, 0xc00 + 4 * slot);
        const unsigned valid = exids ? (s2cr >> 10) & 1u : smr >> 31;
        const uint32_t mask = (smr >> 16) & (exids ? 0xffffu : 0x7fffu);
        if (valid && !((smr ^ HoujiUsbSid) & sidmask & ~mask)) return HoujiUsbStreamConflict;
        if (valid && !(s2cr & 0x30000u) && (s2cr & 255u) == lease->bank) return HoujiUsbBankConflict;
        if (slot == lease->slot) {
            out->smr = smr;
            out->s2cr = s2cr;
            if (valid || s2cr != 0x20000u) return HoujiUsbResourcesDirty;
        }
    }
    const unsigned context = (pages + lease->bank) * 4096u;
    out->sctlr = read(smmu, context);
    out->cbar = read(smmu, 0x1000 + 4 * lease->bank);
    out->cba2r = read(smmu, 0x1800 + 4 * lease->bank);
    out->ttbr0lo = read(smmu, context + 0x20);
    out->ttbr0hi = read(smmu, context + 0x24);
    out->ttbr1lo = read(smmu, context + 0x28);
    out->ttbr1hi = read(smmu, context + 0x2c);
    /* Match the UEFI UFS handoff's spare-bank rule: no live stream may use
     * this bank, CBAR/CBA2R are clear, no fault is pending, and SCTLR.M is 0.
     * A disabled bank can retain stale TTBRs from an earlier firmware stage;
     * they are inert while M=0 and are rewritten before this context enables. */
    if ((out->sctlr & 1u) || out->cbar || out->cba2r || read(smmu, context + 0x58))
        return HoujiUsbResourcesDirty;
    return HoujiUsbLeaseReady;
}

static inline enum HoujiUsbLeaseResult
houjiUsbLeaseCheck(const HoujiUsbLease *lease, const HoujiUfsHandoff *ufs,
                   HoujiUfsReadRegister read, void *gcc, void *dwc3, void *smmu,
                   HoujiUsbLeaseSnapshot *out)
{
    if (!out) return HoujiUsbLeaseMissing;
#ifdef __cplusplus
    const HoujiUsbLeaseSnapshot empty = {};
#else
    const HoujiUsbLeaseSnapshot empty = {0};
#endif
    *out = empty;
    const enum HoujiUsbLeaseResult result = houjiUsbReadLeaseRegisters(lease, ufs, read, gcc, dwc3, smmu, out);
    out->result = result;
    return result;
}

#endif
