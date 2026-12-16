"""Provide the public build inputs for the standalone storage test."""

import hashlib
import sys
import urllib.request
from pathlib import Path

xnu = Path(sys.argv[1])
ufs = xnu / "iokit/Kernel/houji-ufs-root"

# The public linux-firmware GMU image is byte-for-byte the pinned build input.
# The command-processor firmware is excluded and cannot be used in this build.
revision = "07b822cc556d2053838a0687b62d1dca15cad9b6"
url = f"https://gitlab.com/kernel-firmware/linux-firmware/-/raw/{revision}/qcom/gmu_gen70900.bin"
with urllib.request.urlopen(url, timeout=35) as response:
    gmu = response.read(78589)
if len(gmu) != 78588 or hashlib.sha256(gmu).hexdigest() != (
    "9685f62c42543befcaee68d25355e16bf55cdb0d573bddcc9f6633f59eec3f72"
):
    raise SystemExit("Public GMU firmware hash mismatch")
output = ["static const unsigned char gHoujiGmuFirmwareImage[] = {"]
for offset in range(0, len(gmu), 16):
    output.append("  " + ", ".join(f"0x{byte:02x}" for byte in gmu[offset:offset + 16]) + ",")
output.append("};")
(ufs / "HoujiGmuFirmwareImage.h").write_text("\n".join(output) + "\n")

probe = ufs / "HoujiGpuFullHostProbe.inc"
source = probe.read_text()
include = '#include "HoujiCpFirmwareImages.h"\n'
if source.count(include) != 1:
    raise SystemExit("Unexpected GPU firmware include")
start = source.index("static void houjiGpuFullHostProbeOnce(void){")
end = source.rindex("\n#endif")
probe.write_text(source[:start].replace(include, "") + source[end:])

# Embedded second RAM disk support from the existing RAM Data kernel.
bsd_init = xnu / "iokit/bsddev/IOKitBSDInit.cpp"
source = bsd_init.read_text()
if '"RAMDisk1"' not in source:
    ramdisk = source.index('regEntry->getProperty("RAMDisk")')
    release = source.index("\t\t\tregEntry->release();", ramdisk)
    if "mdevadd(-1, ml_static_ptovirt(ramdParms[0])" not in source[ramdisk:release]:
        raise SystemExit("Could not identify the existing RAM disk registration")
    second = """\t\t\t/* Optional writable RAM Data disk. */
\t\t\tdata = (OSData *)regEntry->getProperty("RAMDisk1");
\t\t\tif (data && data->getLength() >= 2 * sizeof(uintptr_t)) {
\t\t\t\tuintptr_t *ramdParms = (uintptr_t *)data->getBytesNoCopy();
\t\t\t\tif (ramdParms[1] <= (((uint64_t)UINT_MAX) << 12)) {
\t\t\t\t\t(void)mdevadd(-1, ml_static_ptovirt(ramdParms[0]) >> 12,
\t\t\t\t\t    (unsigned int)(ramdParms[1] >> 12), 0);
\t\t\t\t}
\t\t\t}
"""
    bsd_init.write_text(source[:release] + second + source[release:])
