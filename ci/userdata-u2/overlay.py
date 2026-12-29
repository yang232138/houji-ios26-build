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
    for name in ("U2Discovery.h", "U22Power.h", "U2Probe.inc"):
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
    # Fail closed on a non-active device. U2 does not issue a START STOP command.
    start = root.index('    nativeStage("device wake");')
    end = root.index('  nativeStage("LUN ready");', start)
    root = root[:start] + root[end:]
    # Snapshot a completed QUERY before TUR can zero or reuse its UCD.
    # No DMA access on timeout, ownership loss or local submission refusal.
    root = once(root, "static houji_u2::Gate u2Gate;", """static houji_u2::Gate u2Gate;
static houji_u2::PowerSample u22Power;
static void u22ReportPower(unsigned replay);""")
    left = root.index('  uint32_t power = 0;')
    right = root.index('  nativeStage("LUN ready");', left)
    root = root[:left] + '''  uint32_t power = 0;
  nativeStage("power mode query");
  auto &sample = u22Power;
  sample.attempted = true;
  gRootDiagnostic.scsi = 0xffff;
  sample.ocs = 15;
  u2Gate.expected = houji_u2::PowerRead;
  const IOReturn query = hostQueryRead (0x03, 0x02, &power);
  u2Gate.expected = houji_u2::Closed;
  sample.rc = uint32_t(query);
  sample.protocol = sample.returned ? gRootDiagnostic.protocol : 0;
  sample.hcs = read32(gHost.hc, 0x30);
  sample.interrupt = read32(gHost.hc, 0x20);
  sample.ahit = read32(gHost.hc, 0x18);
  sample.accepted = query == kIOReturnSuccess;
  gRootDiagnostic.result = sample.rc;
  gRootDiagnostic.power = power;
  if (!sample.active()) {
    if (sample.accepted) gRootDiagnostic.result = uint32_t(kIOReturnNotReady);
    *why = sample.accepted ? "inactive power mode" : "power mode query";
    gHost.ready = false;
    return false;
  }
''' + root[right:]
    root = once(root, "if (hostScsi (0, tur, 6, false, 0, 200000, &scsi) == kIOReturnSuccess) {",
                """const IOReturn rc = hostScsi (0, tur, 6, false, 0, 200000, &scsi);
    u2Gate.expected = houji_u2::Closed;
    sample.tur = true;
    sample.turRc = uint32_t(rc);
    sample.scsi = scsi;
    sample.tries = attempt + 1;
    gRootDiagnostic.result = sample.turRc;
    if (rc == kIOReturnSuccess) {""")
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
    print("U2: dedicated discovery profile, TX-only CDC, GPT metadata only")


if __name__ == "__main__":
    xnu = Path(sys.argv[1])
    apply_overlay(xnu / "iokit/Kernel/houji-ufs-root", xnu / "bsd/dev/houji_usb_debug.c",
                  xnu)
