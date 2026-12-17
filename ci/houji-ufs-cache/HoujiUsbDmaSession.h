/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef HOUJI_USB_DMA_SESSION_H
#define HOUJI_USB_DMA_SESSION_H
#include "ArmSmmu4KAudit.h"
#include "ArmSmmu4KStreams.h"
#include "HoujiUsbDmaLayout.h"
#include "HoujiUsbLease.h"

typedef struct {
    void *platform;
    ArmSmmu4KIo registers;
    ArmSmmu4KTableIo descriptors;
    /* Platform owns the lease, serializes MMIO, and has a fault handler before
     * attach. This callback checks the post-EBS handoff against live hardware. */
    int (*still_quiesced)(void *, const HoujiUsbLease *);
    int (*clean_tables)(void *, uint64_t *, size_t);
} HoujiUsbDmaPlatform;

typedef struct {
    ArmSmmu4KConfig table_config;
    ArmSmmu4KResult image;
    ArmSmmu4KContextConfig context;
    ArmSmmu4KStreamState stream;
    ArmSmmu4KRange ranges[HoujiUsbDmaRangeCount];
    unsigned attempted;
} HoujiUsbDmaSession;

typedef struct {
    uint64_t ram_base, ram_bytes, dma_phys, iova, table_phys;
    uint64_t *tables;
    unsigned asid;
} HoujiUsbDmaMemory;

/* An initialized, exclusive lease must come from the platform's same-boot
 * handoff. Keep the table and DMA allocations pinned until the next reset
 * on every result after calling the programmer, including partial failures. */
static inline ArmSmmu4KStatus
houjiUsbDmaAttach(const HoujiUsbDmaPlatform *platform, const HoujiUsbLease *lease,
                  const HoujiUsbLeaseSnapshot *handoff, const HoujiUsbDmaMemory *memory,
                  HoujiUsbDmaSession *session)
{
    if (!platform || !lease || !handoff || !memory || !session || !memory->tables ||
        !platform->still_quiesced || !platform->clean_tables || !platform->registers.read32 ||
        !platform->registers.read64 || !platform->registers.write32 || !platform->registers.write64 ||
        !platform->registers.barrier || !platform->descriptors.read_descriptor ||
        lease->version != HoujiUsbLeaseVersion || lease->sid != HoujiUsbSid ||
        handoff->version != HoujiUsbLeaseVersion || handoff->result != HoujiUsbLeaseReady ||
        handoff->slot != lease->slot || handoff->bank != lease->bank || memory->asid > 255 ||
        session->attempted || !platform->still_quiesced(platform->platform, lease)) {
        return ArmSmmu4KStateMismatch;
    }
    session->attempted = 1;
    ArmSmmu4KStatus code = houjiUsbDmaLayout(memory->ram_base, memory->ram_bytes, memory->dma_phys,
        memory->iova, memory->table_phys, &session->table_config, session->ranges);
    if (code != ArmSmmu4KSuccess) return code;
    code = ArmSmmu4KBuild(&session->table_config, session->ranges, HoujiUsbDmaRangeCount,
                          memory->tables, HoujiUsbTablePages, &session->image);
    if (code != ArmSmmu4KSuccess) return code;

    const ArmSmmu4KContextConfig context = {&session->table_config, NULL, &session->image, NULL,
        handoff->id0, handoff->id2, memory->asid, 0, 0, 0, 1};
    session->context = context;
    unsigned char visited[HoujiUsbTablePages];
    const ArmSmmu4KAuditRegion region = {session->ranges, HoujiUsbDmaRangeCount, HoujiUsbTablePages,
        HoujiUsbTablePages * 512, visited, sizeof(visited)};
    const ArmSmmu4KAuditConfig audit = {platform->descriptors, &region, NULL};
    const ArmSmmu4KStream route = {lease->slot, HoujiUsbSid};
    ArmSmmu4KAuditResult table_result;
    ArmSmmu4KStreamResult stream_result;
    ArmSmmu4KProgramResult program_result;
    code = ArmSmmu4KAuditDeclaredContext(&session->context, &audit, &table_result);
    if (code != ArmSmmu4KSuccess) return code;
    if (platform->clean_tables(platform->platform, memory->tables, session->image.table_pages * HoujiUsbDmaPage) ||
        !platform->still_quiesced(platform->platform, lease)) return ArmSmmu4KStateMismatch;
    code = ArmSmmu4KCheckFaultedStreams(&platform->registers, &route, 1, lease->bank, &stream_result);
    if (code != ArmSmmu4KSuccess) return code;
    code = ArmSmmu4KProgramDisabledContext(&platform->registers, lease->bank, &session->context,
                                          10000, &program_result);
    if (code != ArmSmmu4KSuccess) return code;
    code = ArmSmmu4KObserveAuditedContext(&platform->registers, lease->bank, &session->context, &audit, &table_result);
    if (code != ArmSmmu4KSuccess) return code;
    return ArmSmmu4KAttachStreams(&platform->registers, &session->stream, &route, 1, lease->bank,
                                 &session->context, &stream_result);
}

/* Call before handing descriptors to DWC3 and during bounded polling. */
static inline ArmSmmu4KStatus
houjiUsbDmaObserve(const HoujiUsbDmaPlatform *platform, const HoujiUsbDmaSession *session)
{
    if (!platform || !session) return ArmSmmu4KArgument;
    ArmSmmu4KStreamResult result;
    return ArmSmmu4KObserveStreams(&platform->registers, &session->stream, &session->context, &result);
}

/* Call after DWC3 has halted, or to block further DMA when halt could not be
 * confirmed. No result permits freeing the blocks before reset. */
static inline ArmSmmu4KStatus
houjiUsbDmaFault(const HoujiUsbDmaPlatform *platform, HoujiUsbDmaSession *session)
{
    if (!platform || !session) return ArmSmmu4KArgument;
    ArmSmmu4KStreamResult result;
    return ArmSmmu4KFaultStreams(&platform->registers, &session->stream, &result);
}

#endif
