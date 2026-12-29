// SPDX-License-Identifier: BSD-2-Clause-Patent
// Reuse the pinned houji command builder, Device WLUN and settling interval.
// The one boot-local permit is consumed at the final UPIU check, before DB.
static bool u23Query(unsigned index, const char **why)
{
    auto &sample = u22Power;
    memset(&sample, 0, sizeof(sample));
    sample.attempted = true;
    sample.ocs = 15;
    uint32_t value = 0;
    nativeStage(index ? "active recheck" : "power mode query");
    u2Gate.expected = houji_u2::PowerRead;
    const IOReturn rc = hostQueryRead (0x03, 0x02, &value);
    u2Gate.expected = houji_u2::Closed;
    sample.rc = uint32_t(rc);
    sample.protocol = sample.returned ? gRootDiagnostic.protocol : 0;
    sample.hcs = read32(gHost.hc, 0x30);
    sample.interrupt = read32(gHost.hc, 0x20);
    sample.ahit = read32(gHost.hc, 0x18);
    sample.accepted = rc == kIOReturnSuccess && sample.returned && sample.ocs == 0 &&
                      value == sample.value() && !sample.protocol;
    gRootDiagnostic.result = sample.rc;
    gRootDiagnostic.power = value;
    u23History[index] = sample;
    if (sample.accepted) return true;
    *why = index ? "active recheck" : "power mode query";
    return false;
}

static bool u23Restore(const char **why)
{
    using namespace houji_u2;
    if (!u23Query(0, why)) return false;
    if (u22Power.active()) return true;
    *why = "inactive power mode";
    gRootDiagnostic.result = uint32_t(kIOReturnNotReady);
    if (u22Power.value() != 0x33U) return false;
    if (!u23ArmEvidence() || !u2Gate.authorize(u22Power.value(), u23Owned())) {
        *why = "active interlock";
        return false;
    }
    nativeStage("device active");
    const uint8_t ssu[6] = {0x1b, 0, 0, 0, 0x10, 0};
    uint32_t scsi = 0xffff;
    const IOReturn rc = hostScsi(0xd0, ssu, sizeof(ssu), false, 0, 500000, &scsi);
    u2Gate.expected = Closed;
    u2Gate.armed = false;
    u23Wake.rc = uint32_t(rc);
    u23Wake.finish = mach_absolute_time();
    u23Wake.unsafe = gHost.poisoned;
    gRootDiagnostic.result = uint32_t(rc);
    if (rc != kIOReturnSuccess || scsi || gHost.poisoned || !u23Wake.completed) {
        *why = "device active";
        return false;
    }
    IODelay(50000);
    if (!u23Query(1, why)) return false;
    if (!u22Power.active()) {
        *why = "active unconfirmed";
        gRootDiagnostic.result = uint32_t(kIOReturnNotReady);
        return false;
    }
    return true;
}
