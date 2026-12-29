"""Install the U2-only read path after the frozen A32 overlay, before XNU build."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
U1 = HERE.parent / "userdata-u1"
sys.path.insert(0, str(U1))
from stage import once


def apply_overlay(ufs, usb, boot):
    originals = {path.name: path for path in (
        ufs / "HoujiUfsRead.cpp", ufs / "RootCommands.h", ufs / "HoujiGptCheck.h",
        ufs / "HoujiReadPolicy.h", ufs / "HoujiStockGpt.h", usb, U1 / "HoujiU1.h")}
    pins = json.loads((HERE / "frozen.json").read_text())
    for name, src in originals.items():
        if sha256(src.read_text().encode()).hexdigest() != pins[name]:
            raise ValueError("U2 input drift: " + name)
    policy = (U1 / "HoujiU1.h").read_text()
    interval = policy[policy.index("struct Range {"):policy.index("struct Policy {")]
    shared = "namespace houji_u1 {\n" + interval + "}\n"
    (ufs / "U1Range.h").write_text(shared)
    for name in ("U2Discovery.h", "U22Power.h", "U23State.inc", "U23Restore.inc", "U2Probe.inc"):
        (ufs / name).write_text((HERE / name).read_text())

    src = originals["HoujiUfsRead.cpp"]
    root = src.read_text()
    root = once(root, '#include "HoujiGptCheck.h"', '')
    root = once(root, '#include "RootCommands.h"', '''#include "HoujiGptCheck.h"
#include "U1Range.h"
#include "U2Discovery.h"
static houji_u2::Gate u2Gate;
#include "RootCommands.h"''')
    # Arm one grant per real UPIU. Never carry the NOP grant across bring-up.
    for grant, command in (
        ("NopOut", "hostNop ()"),
        ("PowerRead", "hostQueryRead (0x03, 0x02, &power)"),
        ("UnitReady", "hostScsi (0, tur, 6, false, 0, 200000, &scsi)"),
    ):
        anchor = "if (" + command
        root = once(root, anchor, "u2Gate.expected = houji_u2::" + grant + ";\n    " + anchor)
    # Preserve the board power path with an exact one-shot permit.
    left = root.index('  uint32_t power = 0;')
    right = root.index('  nativeStage("LUN ready");', left)
    root = root[:left] + """  if (!u23Restore(why)) {
    gHost.ready = false;
    return false;
  }
""" + root[right:]
    root = once(root, "static houji_u2::Gate u2Gate;", """static houji_u2::Gate u2Gate;
static houji_u2::PowerSample u22Power;
#include "U23State.inc" """.rstrip())
    root = once(root, '#include "RootCommands.h"', '#include "RootCommands.h"\n#include "U23Restore.inc"')
    root = once(root, "if (hostScsi (0, tur, 6, false, 0, 200000, &scsi) == kIOReturnSuccess) {",
                """const IOReturn rc = hostScsi(0, tur, 6, false, 0, 200000, &scsi);
    u2Gate.expected = houji_u2::Closed;
    gRootDiagnostic.result = uint32_t(rc);
    u23Ready(attempt+1, rc);
    if (rc == kIOReturnSuccess) {""")
    root = once(root, "if (gHost.poisoned) break;", """if (gHost.poisoned || !u23Transient()) break;""")
    attach = 'extern "C" void houji_ufs_root_attach(void) {'
    root = once(root, attach, '#include "U2Probe.inc"\n' + attach)
    anchor = '  attempted = true;\n  const char *why = "unknown UFS preflight failure";'
    root = once(root, anchor, '''  attempted = true;
  int trial = 0;
  PE_parse_boot_argn("houji_u2", &trial, sizeof(trial));
  if (trial) {
    u2Discover();
    return;
  }
  const char *why = "unknown UFS preflight failure";''')

    # No legacy grant can reach the doorbell in the discovery kernel.
    cmd = originals["RootCommands.h"]
    old = cmd.read_text()
    condition = next(line for line in old.splitlines() if "!houjiUfsReadCommandAllowed(" in line)
    packet = condition.split("(", 1)[1].split(",", 1)[0]
    changed = once(old, condition, f"      !u2Gate.take({packet}, direction, dataBytes))")
    # Keep the baseline zero-data checker for NOP and Query transport setup.
    changed = once(changed, "      !u2Gate.take(", f"""      (!dataBytes && !houjiUfsReadCommandAllowed({packet},32,direction,dataBytes)) ||
      !u2Gate.take(""")
    root = once(root, '#include "U2Discovery.h"', '#include "U2Discovery.h"\n#include "U22Power.h"')
    changed = once(changed, "  gRootDiagnostic.response = loadBe32", """  if (u22Power.attempted && gRootDiagnostic.type == 0x16) {
    memcpy(u22Power.response, gHost.virt + kUcdOffset + kRspOffset, sizeof(u22Power.response));
    u22Power.returned = true;
  }
  gRootDiagnostic.response = loadBe32""")
    changed = once(changed, "  IOReturn status = hostSubmit (0, 0, 200000, &ocs);",
                   """  memcpy(u22Power.request, ucd + 12, sizeof(u22Power.request));
  IOReturn status = hostSubmit (0, 0, 200000, &ocs);
  u22Power.ocs = ocs;""")
    src.write_text(root)
    # Capture diagnostic data only after the production completion fence.
    changed = once(changed, "  *ocs = 15;", """  *ocs = 15;
  const bool activating = u2Gate.expected == houji_u2::DeviceActiveOnce;
  auto &io = activating ? u23Wake : u23Io;
  if (activating && u23Wake.sent) {
    u2Gate.expected = houji_u2::Closed;
    u2Gate.armed = false;
    return kIOReturnNotPermitted;
  }
  io = {};
  io.ocs = 15;
  io.scsi = 0xffff;
  io.finish = 0;
  if (activating && (!u23Owned() || !u22Power.accepted ||
                     u22Power.value() != 0x33)) {
    u2Gate.expected = houji_u2::Closed;
    u2Gate.armed = false;
    return kIOReturnNotPermitted;
  }""")
    changed = once(changed, "  hostWrite (0x58, 1);", """  io.submitted = mach_absolute_time();
  if (activating) {
    io.lun = gHost.virt[kUcdOffset+2];
    memcpy(io.cdb, gHost.virt+kUcdOffset+16, 6);
  }
  io.sent = true;
  hostWrite (0x58, 1);""")
    changed = once(changed, "  gRootDiagnostic.polls = state.polls;", """  io.finished = mach_absolute_time();
  io.ocs = state.ocs;
  io.db = state.doorbellSeen;
  io.irq = state.interruptSeen;
  gRootDiagnostic.polls = state.polls;""")
    changed = once(changed,"  cacheInvalidate (gHost.virt, kDataOffset + dataBytes);",
        """  io.completed = true;
  cacheInvalidate (gHost.virt, kDataOffset + dataBytes);""")
    changed = once(changed, "  gRootDiagnostic.protocol = reason;", """  if (u23Wake.sent && !u23Wake.finish) u23Wake.protocol = reason;
  else u23Io.protocol = reason;
  gRootDiagnostic.protocol = reason;""")
    # SCSI status/sense are copied before another command can clear the UCD.
    changed = once(changed, "  *scsiStatus = (uint32_t (rsp[6])", """  auto &sample = lun == 0xd0 ? u23Wake : u23Io;
  sample.response = rsp[6];
  sample.scsi = rsp[7];
  *scsiStatus = (uint32_t (rsp[6])""")
    changed = once(changed, "    const uint8_t *sense = rsp + 34;",
                   """    const uint8_t *sense = rsp + 34;
    sample.length = senseLength;
    if (senseLength) memcpy(sample.raw, sense, senseLength);""")
    changed = once(changed,"  if (!*scsiStatus &&", """  sample.sense = gRootDiagnostic.sense;
  if (!*scsiStatus &&""")
    changed = once(changed, "  if (rsp[10] || rsp[11]) return hostProtocolError (4);\n  if (rsp[12]",
        """  if (rsp[1] || rsp[4] || rsp[5] != 1 || rsp[7] || rsp[9] ||
      rsp[10] || rsp[11] || !houji_u2::empty(rsp+16,4)) return hostProtocolError (4);
  if (rsp[12]""")
    # Never reuse stale QUERY completion bytes on a second command.
    changed = once(changed, "  if (gHost.poisoned) return false;",
                   '  if (gHost.poisoned || !cacheDmaObserved()) {\n    gHost.poisoned = true;\n    gHost.ready = false;\n    return false;\n  }')
    cmd.write_text(changed)

    # CDC can use the existing isolated USB lease without starting the block peer.
    source = usb.read_text()
    arg = 'PE_parse_boot_argn("houji_usb_cache", &enabled, sizeof(enabled));'
    source = once(source, arg, arg.replace("houji_usb_cache", "houji_u2"))
    usb.write_text(source)

    bsd = boot.read_text() if boot.is_file() else (
        (boot / "iokit/bsddev/IOKitBSDInit.cpp").read_text() +
        (boot / "bsd/vfs/vfs_subr.c").read_text())
    if 'houji_ufs_root_attach();' not in bsd:
        raise ValueError("RAM root hook not present")
    if 'houji_ufs_cache_readonly' not in bsd:
        raise ValueError("RAM root boot argument absent")
    if 'houji_usb_cache_receive(' in (ufs/'U2Probe.inc').read_text():
        raise ValueError("unexpected host RX")
    if re.search(r'0x1b, 0, 0, 0, 0x10', root):
        raise ValueError("unexpected wake path")
    one_shot = (HERE / 'U23Restore.inc').read_text()
    if one_shot.count('hostScsi(0xd0,') != 1 or 'hostScsiDir' in one_shot:
        raise ValueError("U2.3 command count drift")
    print("U2.3: gated runtime Active, TX-only CDC, LUN0 GPT metadata only")


if __name__ == "__main__":
    xnu = Path(sys.argv[1])
    apply_overlay(xnu / "iokit/Kernel/houji-ufs-root", xnu / "bsd/dev/houji_usb_debug.c",
                  xnu)
