"""Minimal U3.6 overlay: add LBA 0 PMBR read and full GPT export after U3.5."""
from pathlib import Path
import hashlib
import sys

here = Path(__file__).resolve().parent
export = here.parent / 'U311Export.inc'
EXPORT_SHA256 = 'b67c65bf26d2779176cde6367556d1fe828d4effd3c0fc76d0ee7bc7b60b1918'


def edit(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise ValueError((path.name, old))
    path.write_text(text.replace(old, new))


def apply(u):
    data = export.read_bytes().replace(b'\r\n', b'\n')
    if hashlib.sha256(data).hexdigest() != EXPORT_SHA256:
        raise ValueError('U311Export.inc digest')
    policy = u / 'U2Discovery.h'
    edit(policy, 'Repeat, RootPage, DataPage };',
         'Repeat, RootPage, DataPage, Protective };')
    anchor = 'const uint32_t lba = big32(cdb + 2);'
    edit(policy, anchor,
         anchor + '\n        if (op == Protective) return !lba && cdb[8] == 1;')
    probe = u / 'U2Probe.inc'
    edit(probe, 'static const char *u2Probe()',
         '#include "U311Export.inc"\nstatic const char *u2Probe()')
    # GPT discovery is closed here; the only additional LBA is the PMBR at 0.
    edit(probe, '    return "pass";', '''    if (!u23UsbOk || gHost.poisoned || !cacheDmaObserved()) return "pmbr-pre";
    u2Gate.expected = Protective;
    IOReturn pmbr = hostRead4k(0,0,1,u2Repeat);
    u2Gate.expected = Closed;
    if (pmbr || gHost.poisoned || !cacheDmaObserved()) return "pmbr-io";
    return "pass";''')
    edit(probe, '    // A short, bounded replay', '''    if (!strcmp(result,"pass")) u311Export();
    // A short, bounded replay''')
    (u / 'U311Export.inc').write_bytes(data)


if __name__ == '__main__':
    apply(Path(sys.argv[1]) / 'iokit/Kernel/houji-ufs-root')
