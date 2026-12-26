"""Stage an offline overlay from frozen source files. Never modify the inputs."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def once(source, anchor, replacement):
    if source.count(anchor) != 1:
        raise ValueError(f"anchor changed: {anchor}")
    return source.replace(anchor, replacement)


def stage(qualified, upstream, dest):
    pins = json.loads((HERE / "inputs.json").read_text())
    files = {}
    for name, digest in pins.items():
        base = upstream if name in ("HoujiGptCheck.h", "HoujiReadPolicy.h") else qualified
        source = (base / name).read_text(encoding="utf-8")
        if hashlib.sha256(source.encode()).hexdigest() != digest:
            raise ValueError(f"wrong baseline: {name}")
        files[name] = source
    for name in ("HoujiU1.h", "U1Bind.inc"):
        files[name] = (HERE / name).read_text(encoding="utf-8")
    root = files["HoujiUfsRead.cpp"]
    cmd = files["RootCommands.h"]
    # Preserve the old allowlist for the original A4 path. The U1 submission
    # gate replaces it only for the explicitly selected, mutually exclusive mode.
    policy = "houjiUfsReadCommandAllowed(gHost.virt+kUcdOffset,32,direction,dataBytes)"
    cmd = once(cmd, '#include "HoujiReadPolicy.h"', '')
    cmd = once(cmd, policy, """(u1Mode ?
        u1Reader.permits(gHost.virt+kUcdOffset, direction, dataBytes) :
        %s)""" % policy)
    files["RootCommands.h"] = cmd
    root = once(root, '#include "HoujiGptCheck.h"', '')
    hook = '#include "RootCommands.h"'
    root = once(root, hook, '''#include "HoujiGptCheck.h"
#include "HoujiReadPolicy.h"
static bool u1Read(uint32_t, uint32_t, void *);
static bool hashMatches(const uint8_t *p, size_t n, const uint8_t *expected)
{
    SHA256_CTX context;
    uint8_t digest[32];
    SHA256_Init(&context);
    SHA256_Update(&context, p, n);
    SHA256_Final(digest, &context);
    return !memcmp(digest, expected, sizeof(digest));
}
#include "HoujiU1.h"
static houji_u1::Reader u1Reader;
static bool u1Mode;
''' + hook + '''
static bool u1Read(uint32_t lba, uint32_t count, void *dst)
{
    return hostRead4k(0, lba, count, dst) == kIOReturnSuccess;
}''')
    root = once(root, "  gCacheReadOnly = cache == 1;", '''  int u1 = 0, usb = 0;
  PE_parse_boot_argn("houji_userdata_u1", &u1, sizeof(u1));
  PE_parse_boot_argn("houji_usb_cache", &usb, sizeof(usb));
  if (u1) {
    u1Mode = u1 == 1 && cpus == 1 && !native && !cache && !logging && !usb;
    gCacheReadOnly = u1Mode;
    return;
  }
  gCacheReadOnly = cache == 1;''')
    attach = 'extern "C" void houji_ufs_root_attach(void) {\n  initializeNativeFlags();'
    root = once(root, attach, '#include "U1Bind.inc"\n' + attach +
                '\n  if (u1Mode) { u1Attach(); return; }')
    files["HoujiUfsRead.cpp"] = root
    md = files["memdev.c"]
    publish = "mdev[devid].mdFlags |= mdInited;"
    md = once(md, publish, """if (ops != NULL && (devid == 4 || devid == 5)) {
        mdev[devid].mdFlags |= mdRO;
    }
    """ + publish)
    files["memdev.c"] = once(md, "case DKIOCISWRITABLE:\n\t\t*f = 1;",
        "case DKIOCISWRITABLE:\n\t\t*f = !(mdev[devid].mdFlags & mdRO);")

    dest.mkdir(exist_ok=False)
    for name, source in files.items():
        with (dest / name).open("x", encoding="utf-8", newline="\n") as f:
            f.write(source)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for arg in ("qualified", "upstream", "dest"):
        parser.add_argument(arg, type=Path)
    stage(**vars(parser.parse_args()))
