"""Strict U3.5 overlay. Apply to the real U3.1 translation unit, not the GPT dump variant."""
from pathlib import Path
from shutil import copyfile
import sys

here=Path(__file__).resolve().parent

def edit(path,old,new):
    text=path.read_text()
    if text.count(old)!=1:
        raise ValueError((path.name,old))
    path.write_text(text.replace(old,new))

def apply(u,md,kern):
    copyfile(here/'Window35.hpp',u/'Window35.hpp')
    copyfile(here/'Data.inc',u/'Data.inc')
    ref=u/'ramblock_ref'
    ref.mkdir(exist_ok=True)
    overlay=ref/'PersistOverlay.h'
    copyfile(here.parent/'u34/ramblock_ref/PersistOverlay.h',overlay)
    # Use caller storage instead of a 4 KiB arm64 kernel stack frame.
    edit(overlay,'#include <string.h>','#ifdef KERNEL\n#include <libkern/libkern.h>\n#else\n#include <string.h>\n#endif')
    edit(overlay,'uint8_t block[kBlock];\n    if (!pages','uint8_t *block = ops.scratch();\n    if (!pages')
    gate=u/'U2Discovery.h'
    edit(gate,'Repeat, RootPage };','Repeat, RootPage, DataPage };')
    edit(gate,'uint32_t rootFirst = 0, target = 0;', 'uint32_t rootFirst = 0, target = 0, dataFirst = 0;')
    edit(gate,'        if (op == RootPage)','''        if (op == DataPage)
            return rootFirst >= 2260480 + 6291712 && (rootFirst-6291712)%256 == 0 &&
                uint64_t(rootFirst)-6291712+16777216 <= 61427707 &&
                uint64_t(dataFirst)==uint64_t(rootFirst)-6291712+15466496 &&
                cdb[8]==1 && lba==target && lba>=dataFirst && lba-dataFirst<1048609;
        if (op == RootPage)''')
    src=u/'HoujiUfsRead.cpp'
    edit(src,'namespace {','''#include <libkern/c++/OSNumber.h>
#include "Window35.hpp"
extern "C" {
extern int houji35_data_mode, houji35_data_rdev;
extern char houji35_data_device[9];
}
namespace {''')
    edit(src,'  int trial = 0;', '''  if (PE_parse_boot_argn("houji_u35",&u35Inspect,sizeof(u35Inspect))) {
    houji35_data_mode=2;
    if (u35Inspect!=1) return;
  }
  int trial = 0;''')
    pre=u/'U2Probe.inc'
    edit(pre,'static int u31Mode;', 'static int u31Mode;\n#include "Data.inc"')
    edit(pre,'        if (u31Root.online) {','''        if (u31Root.online) {
            if (u35Inspect==1) {
                u2Emit(result);
                result=u35Publish();
            }''')
    edit(md,'if (devid == 4 && ops)', 'if ((devid == 4 || devid == 5) && ops)')
    edit(md,'if (devid == 3 && ops != NULL)', 'if ((devid == 3 || devid == 4 || devid == 5) && ops != NULL)')
    # OIDs exist even if discovery has never run. No mode=1 producer in this build.
    anchor='SYSCTL_STRING(_kern, KERN_OSTYPE, ostype,'
    edit(kern,anchor,'''int houji35_data_mode = 0;
int houji35_data_rdev = -1;
char houji35_data_device[9] = "";
SYSCTL_INT(_kern, OID_AUTO, houji34_data_mode, CTLFLAG_RD | CTLFLAG_LOCKED,
    &houji35_data_mode, 0, "Data legacy=0, denied=2");
SYSCTL_INT(_kern, OID_AUTO, houji35_data_rdev, CTLFLAG_RD | CTLFLAG_LOCKED,
    &houji35_data_rdev, 0, "Data block dev_t");
SYSCTL_STRING(_kern, OID_AUTO, houji34_data_device, CTLFLAG_RD | CTLFLAG_LOCKED,
    houji35_data_device, sizeof(houji35_data_device), "Registered block device");

'''+anchor)

if __name__=='__main__':
    root=Path(sys.argv[1])
    apply(root/'iokit/Kernel/houji-ufs-root',root/'bsd/dev/memdev.c',root/'bsd/kern/kern_sysctl.c')
