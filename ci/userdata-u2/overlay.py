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
    for name in ("U2Discovery.h", "U2Probe.inc"):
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
    root = root[:start] + '''    *why = "inactive power mode";
    gHost.ready = false;
    return false;
  }
''' + root[end:]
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
    src.write_text(root)

    # No legacy grant can reach the doorbell in the discovery kernel.
    cmd = originals["RootCommands.h"]
    old = cmd.read_text()
    condition = next(line for line in old.splitlines() if "!houjiUfsReadCommandAllowed(" in line)
    packet = condition.split("(", 1)[1].split(",", 1)[0]
    changed = once(old, condition, f"      !u2Gate.take({packet}, direction, dataBytes))")
    # Keep the baseline zero-data checker for NOP and Query transport setup.
    changed = once(changed, "      !u2Gate.take(", f"""      (!dataBytes && !houjiUfsReadCommandAllowed({packet},32,direction,dataBytes)) ||
      !u2Gate.take(""")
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
