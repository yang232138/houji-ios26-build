struct TransferSample {
    uint64_t finish;
    uint32_t ocs, protocol, scsi, sense, rc;
    uint8_t lun, cdb[6], raw[478];
    unsigned length;
    uint32_t response, db, irq;
    uint64_t submitted, finished;
    bool sent, completed, unsafe;
};
static houji_u2::PowerSample u23History[2];
static TransferSample u23Wake, u23Io;
static bool u23UsbOk, u23PreSent;

static uint64_t u23UsbBegin, u23UsbEnd;

static bool u23ArmEvidence();
static void u23Ready(unsigned attempt, IOReturn rc);
static bool u23UsbLive();
static bool u23Transient()
{
    const auto &t = u23Io;
    if (gHost.poisoned || !t.completed || t.ocs || t.protocol || t.response || t.scsi != 2 || !t.length)
        return false;
    // A TUR may consume Unit Attention or signal becoming ready.
    return (t.sense >> 16) == 6 || t.sense == 0x020401;
}
static bool u23Owned()
{
    return u23UsbOk && u23UsbLive() && !gHost.poisoned && gHost.hc &&
           gCacheDma.stream.attached && cacheDmaObserved() &&
           (read32(gHost.hc, 0x34) & 1) && (read32(gHost.hc,0x30) & 0xf) == 0xf &&
           (read32(gHost.hc,0x60) & 1) && !read32(gHost.hc,0x58) &&
           read32(gHost.hc,0x50) == uint32_t(gHost.phys) &&
           read32(gHost.hc,0x54) == uint32_t(gHost.phys >> 32) &&
           !(read32(gHost.hc,0x20) & kUfsFatalStatus);
}
