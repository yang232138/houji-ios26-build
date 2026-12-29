// SPDX-License-Identifier: BSD-2-Clause-Patent
// Discovery only: no RAM cache, VFS publication, request server or persistent log.
namespace {
using namespace houji_u2;
static Metadata u2Media;
static uint8_t u2Repeat[pageBytes];
static unsigned u2Run;
static char u2Line[384];
static unsigned u2Serial;
static unsigned u22TxMask; // completed CDC IN transfers, indexed by original sequence
static unsigned u22Io;
static unsigned u22Replay;
static uint64_t u22Finished;
static void u2Emit(const char *message)
{
    char body[340];
    int n = snprintf(body, sizeof(body), "U2 %08x %u %s", u2Run, u2Serial++, message);
    if (n <= 0 || size_t(n) >= sizeof(body)) { u23UsbOk = false; return; }
    int len = snprintf(u2Line, sizeof(u2Line), "\n%s *%08x\n", body,
                       houjiCrc32(reinterpret_cast<const uint8_t *>(body), unsigned(n)));
    if (len <= 0 || size_t(len) >= sizeof(u2Line)) { u23UsbOk = false; return; }
    size_t actual = 0;
    struct houji_usb_cache_transport port = {};
    clock_interval_to_deadline(450, NSEC_PER_MSEC, &port.deadline);
    u23UsbBegin = mach_absolute_time();
    u23UsbOk = !houji_usb_cache_failed() &&
               houji_usb_cache_transmit(&port, u2Line, size_t(len), &actual) == 0 &&
               actual == size_t(len);
    u23UsbEnd = mach_absolute_time();
    if (u23UsbOk && u2Serial <= 32) u22TxMask |= 1U << (u2Serial - 1);
}
// One immutable snapshot per boot. IO replay never reads DMA or MMIO.
static void u22ReportPower(unsigned replay)
{
    const auto &p = u23History[0];
    if (!p.attempted) return;
    char body[332];
    // raw is the last four bytes of rsp, the first 24 response bytes in wire order.
    snprintf(body, sizeof(body),
        "power copy=%u op=03 idn=02 index=0 selector=0 req=%08x dma=%u "
        "rsp=%08x%08x%08x%08x%08x%08x result=%02x raw=%02x%02x%02x%02x "
        "be=%08x low=%02x require=%02x accepted=%u active=%u rc=%x deny=%x ocs=%x proto=%x "
        "hcs=%x is=%x ahit=%x tur=%u trc=%x scsi=%x",
        replay, big32(p.request), unsigned(p.returned),
        big32(p.response), big32(p.response+4), big32(p.response+8),
        big32(p.response+12), big32(p.response+16), p.value(),
        unsigned(p.response[6]), unsigned(p.response[20]), unsigned(p.response[21]),
        unsigned(p.response[22]), unsigned(p.response[23]), p.value(), p.value() & 255U,
        deviceActive, unsigned(p.accepted), unsigned(p.active()), p.rc,
        p.accepted && !p.active() ? uint32_t(kIOReturnNotReady) : 0U, p.ocs,
        p.protocol, p.hcs, p.interrupt, p.ahit, p.tries, p.turRc, p.scsi);
    u2Emit(body);
}
static void u2Receipt(const char *phase, uint32_t rc)
{
    const auto &d = gRootDiagnostic;
    if (!u22Replay) {
        ++u22Io;
        u22Finished = mach_absolute_time();
    }
    char body[328];
    snprintf(body, sizeof(body),
        "io phase=%s err=%x ocs=%x scsi=%x sense=%x protocol=%u residual=%u polls=%u "
        "hce=%x hcs=%x db=%x is=%x smmu=%x/%x revoked=%u event=%u copy=%u tick=%llx tx=%x",
        phase, rc, d.ocs, d.scsi, d.sense, d.protocol, d.residual, d.polls,
        d.hce, d.hcs, d.doorbell, d.interrupt, d.gfsr, d.fsr, unsigned(gHost.poisoned),
        u22Io, u22Replay, (unsigned long long)u22Finished, u22TxMask);
    u2Emit(body);
}
static bool u23UsbLive()
{
    return !houji_usb_cache_failed();
}

static bool u23ArmEvidence()
{
    // A completed CDC IN is mandatory. No permit is armed during this wait.
    u22ReportPower(0);
    u23PreSent = u23UsbOk;
    if (u23UsbOk && u23Owned())
        u2Emit("permit source=33 handoff=1 owner=1 smmu=1 nop=1 grant=closed");
    return u23UsbOk && u23UsbLive();
}

static void u23Sense(const TransferSample &t, unsigned event)
{
    static const char hex[] = "0123456789abcdef";
    char line[264];
    for (unsigned off = 0; off < t.length; off += 96) {
        int n = snprintf(line, sizeof(line), "sense event=%u offset=%u size=%u data=",
                         event, off, t.length);
        if (n <= 0 || unsigned(n) > sizeof(line)-193) return;
        for (unsigned i=off; i<t.length && i<off+96; ++i) {
            line[n++] = hex[t.raw[i] >> 4];
            line[n++] = hex[t.raw[i] & 15];
        }
        line[n] = 0;
        u2Emit(line);
    }
}

static void u23ReportWake(unsigned replay)
{
    const auto &w = u23Wake;
    const auto &after = u23History[1];
    if (!u23History[0].attempted) return;
    char line[332];
    snprintf(line, sizeof(line),
        "wake issued=%u copy=%u spent=%u closed=%u armed=%u lun=%x cdb=%08x%04x "
        "rc=%x done=%u ocs=%x resp=%x status=%x sense=%06x len=%u proto=%x "
        "begin=%llx finish=%llx timeout=%u retained=%u db=%x is=%x "
        "post=%u value=%08x rc2=%x ocs2=%x active=%u",
        unsigned(w.sent), replay, unsigned(u2Gate.spent),
        unsigned(u2Gate.expected==Closed), unsigned(u2Gate.armed), unsigned(w.lun),
        big32(w.cdb), unsigned(w.cdb[4])*256U+unsigned(w.cdb[5]),
        w.rc, unsigned(w.completed), w.ocs, w.response, w.scsi, w.sense, w.length, w.protocol,
        (unsigned long long)w.submitted, (unsigned long long)w.finished,
        unsigned(w.rc==uint32_t(kIOReturnTimeout)), unsigned(w.unsafe), w.db, w.irq,
        unsigned(after.accepted), after.value(), after.rc, after.ocs,
        unsigned(u23History[0].active() || after.active()));
    u2Emit(line);
    if (w.length) u23Sense(w,0);
}

static void u23Ready(unsigned attempt, IOReturn rc)
{
    auto &p = u22Power;
    p.tur = true;
    p.tries = attempt;
    p.turRc = uint32_t(rc);
    p.scsi = u23Io.scsi;
    if (rc) {
        u2Receipt("tur",uint32_t(rc));
        u23Sense(u23Io,u22Io);
    }
}

static bool u2Fetch(Request request, const char *phase, uint32_t lba, uint32_t pages, void *dst)
{
    u2Gate.expected = request;
    const unsigned prior = u2Serial;
    const bool live = u23UsbOk;
    if (!live || !cacheDmaObserved() || gHost.poisoned) {
        u2Gate.expected = Closed;
        u2Receipt(phase, uint32_t(kIOReturnNotReady));
        return false;
    }
    const uint64_t begin = u23UsbBegin, finish = u23UsbEnd;
    const IOReturn rc = hostRead4k(0, lba, pages, dst);
    u2Gate.expected = Closed;
    u2Receipt(phase, uint32_t(rc));
    const auto &io = u23Io;
    char event[248];
    snprintf(event, sizeof(event),
        "read phase=%s lba=%u pages=%u submitted=%u done=%u begin=%llx finish=%llx "
        "usbseq=%u txok=%u txstart=%llx txend=%llx released=%u",
        phase, lba, pages, unsigned(io.sent), unsigned(io.completed),
        (unsigned long long)io.submitted, (unsigned long long)io.finished,
        prior-1, unsigned(live), (unsigned long long)begin, (unsigned long long)finish,
        unsigned(io.completed && !gHost.poisoned));
    u2Emit(event);
    if (rc) u23Sense(io, u22Io);
    return rc == kIOReturnSuccess;
}
static void u2Hash(const char *name, const uint8_t *p, size_t bytes)
{
    static const char hex[] = "0123456789abcdef";
    unsigned char digest[32];
    char ascii[65], line[136];
    usbCacheSha256(p, bytes, digest);
    for (unsigned i = 0; i < 32; ++i) {
        ascii[2*i] = hex[digest[i] >> 4];
        ascii[2*i + 1] = hex[digest[i] & 15];
    }
    ascii[64] = 0;
    snprintf(line, sizeof(line), "hash region=%s bytes=%u sha256=%s", name, unsigned(bytes), ascii);
    u2Emit(line);
}

static const char *u2Probe()
{
    const char *why = "bringup";
    u2Gate.expected = Closed;
    const bool ok = hostBringUp(&why);
    if (!u23PreSent) u22ReportPower(0);
    u23ReportWake(0);
    if (u23History[1].attempted) {
        const auto &v = u23History[1];
        char post[162];
        snprintf(post, sizeof(post), "post dma=%u header=%08x result=%x echo=%08x raw=%08x proto=%x hcs=%x",
                 unsigned(v.returned), big32(v.response), unsigned(v.response[6]),
                 big32(v.response+12), v.value(), v.protocol, v.hcs);
        u2Emit(post);
    }
    if (!ok) {
        u2Gate.expected = Closed;
        u2Receipt(why, gRootDiagnostic.result);
        return "transport";
    }
    u2Gate.expected = Closed;
    const auto &d = gRootDiagnostic;
    char line[260];
    snprintf(line, sizeof(line),
        "controller cap=%x ver=%x hce=%x hcs=%x power=%x ready=%u dma=%u observe=%u",
        d.cap, d.version, d.hce, d.hcs, d.power, unsigned(gHost.ready),
        unsigned(gCacheDma.stream.attached), unsigned(cacheDmaObserved()));
    u2Emit(line);
    if (!gHost.ready || gHost.poisoned || !cacheDmaObserved()) return "ownership";

    u2Receipt("tur", u22Power.turRc);
    const uint8_t capacity[10] = {0x25};
    uint32_t scsi = 0xffff;
    IOLockLock(gHost.lock);
    u2Gate.expected = Capacity;
    IOReturn rc = hostScsi(0, capacity, sizeof(capacity), true, 8, 500000, &scsi);
    u2Gate.expected = Closed;
    uint32_t maxLba = 0, bytes = 0;
    if (rc == kIOReturnSuccess && !scsi) {
        maxLba = loadBe32(gHost.virt + kDataOffset);
        bytes = loadBe32(gHost.virt + kDataOffset + 4);
    }
    IOLockUnlock(gHost.lock);
    u2Receipt("capacity10", uint32_t(rc));
    if (rc) u23Sense(u23Io, u22Io);
    if (rc != kIOReturnSuccess || scsi) return "capacity10";
    snprintf(line, sizeof(line), "capacity lun=0 last=%u block=%u", maxLba, bytes);
    u2Emit(line);
    if (!geometry(maxLba, bytes)) return "geometry";

    Metadata &m = u2Media;
    if (!u2Fetch(Primary, "primary", 1, 1, m.header)) return "primary-io";
    snprintf(line, sizeof(line), "primary peer=%llu count=%u width=%u crc=%08x array=%08x",
             (unsigned long long)houjiLe64(m.header+32), houjiLe32(m.header+80),
             houjiLe32(m.header+84), houjiLe32(m.header+16), houjiLe32(m.header+88));
    u2Emit(line);
    if (!Metadata::headerValid(m.header, false)) return "primary-header";
    if (!u2Fetch(Entries, "entries", 2, 2, m.entries)) return "primary-table-io";
    // The frozen board identity is authoritative only after live discovery.
    if (houjiStockGptError(m.header, m.entries)) return "stock-identity";
    if (!u2Fetch(Mirror, "backup", maxLba, 1, m.backup)) return "backup-io";
    if (!m.peer()) return "backup-header";
    u2Gate.table = uint32_t(houjiLe64(m.backup + 72));
    if (!u2Fetch(Copy, "mirror", u2Gate.table, 2, m.copy)) return "mirror-io";
    if (!m.inspect()) return "table-pair";
    snprintf(line, sizeof(line), "gpt verified=1 backup_table=%u backup_crc=%08x userdata=%llu blocks=%llu unixnu=%u",
             u2Gate.table, houjiLe32(m.backup + 16), (unsigned long long)m.start,
             (unsigned long long)m.count, m.unixnu);
    u2Emit(line);
    u2Hash("both-tables", m.entries, tableBytes);
    u2Hash("primary", m.header, pageBytes);
    u2Hash("backup", m.backup, pageBytes);
    if (!u2Fetch(Repeat, "repeat", 1, 1, u2Repeat)) return "repeat-io";
    u2Hash("repeat", u2Repeat, pageBytes);
    if (memcmp(u2Repeat, m.header, pageBytes) || !cacheDmaObserved()) return "unstable";
    return "pass";
}

static void u2Discover()
{
    int mode = 0, native = 0, service = 0, logging = 0, cpus = 0;
    PE_parse_boot_argn("houji_u2", &mode, sizeof(mode));
    PE_parse_boot_argn("houji_u2_run", &u2Run, sizeof(u2Run));
    PE_parse_boot_argn("houji_native_root", &native, sizeof(native));
    PE_parse_boot_argn("houji_usb_cache", &service, sizeof(service));
    PE_parse_boot_argn("houji_ufs_log", &logging, sizeof(logging));
    PE_parse_boot_argn("cpus", &cpus, sizeof(cpus));
    bool admitted = gCacheReadOnly && mode == 1 && u2Run && !native && !service &&
        !logging && cpus == 1;
    gCacheReadOnly = false;
    if (!admitted) return;
    const int usb = houji_usb_cache_start();
    struct houji_usb_cache_diag diag = {};
    houji_usb_cache_diag_read(&diag);
    if (usb != 0 || diag.slot == diag.ufs_slot || diag.bank == diag.ufs_bank) return;
    // This wait is for enumeration only. The host never supplies an input frame.
    struct houji_usb_cache_transport port = {};
    (void)houji_usb_cache_wait_ready(&port, 6);
    char line[152];
    snprintf(line, sizeof(line), "start handoff=released sid=%x slot=%u bank=%u usb_slot=%u usb_bank=%u",
             unsigned(HOUJI_UFS_SID), diag.ufs_slot, diag.ufs_bank, diag.slot, diag.bank);
    u2Emit(line);
    if (!u23UsbOk || u2Serial != 1) return;
    u2Emit("clock unit=abstime transfer=doorbell-to-observation tx=CDC-IN-begin-to-completion");
    if (!u23UsbOk) return;
    gCacheReadOnly = true;
    const char *result = u2Probe();
    u2Gate.expected = Closed;
    gCacheReadOnly = false;
    snprintf(line, sizeof(line), "end status=%s", result);
    u2Emit(line);
    // A short, bounded replay after discovery allows a late CDC open. Never
    // retry an I/O, reset the controller or release an uncertain DMA buffer.
    for (unsigned i = 0; i < 5 && !houji_usb_cache_failed(); ++i) {
        IOSleep(1000);
        u22Replay = i + 1;
        u22ReportPower(u22Replay);
        u23ReportWake(u22Replay);
        u2Receipt(gRootDiagnostic.stage, gRootDiagnostic.result);
        u2Emit(line);
    }
}
} // namespace
