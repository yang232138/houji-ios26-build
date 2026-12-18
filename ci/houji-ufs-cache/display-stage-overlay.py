"""Add a diagnostic-only, read-only snapshot to the linked houji display path."""
from pathlib import Path
import sys


def replace_once(text, original, replacement):
    if text.count(original) != 1:
        raise ValueError(f'Expected exactly one source anchor: {original[:100]!r}')
    return text.replace(original, replacement, 1)


root = Path(sys.argv[1])
surface_path = root / 'iokit/Kernel/MiniIOSurface.cpp'
exit_path = root / 'bsd/kern/kern_exit.c'
surface = surface_path.read_text()
exit_source = exit_path.read_text()

counter_code = '''// Houji display qualification: scalars only, no buffer contents or addresses.
static uint32_t houjiSurfacePublished;
static uint32_t houjiSurfaceClients;
static uint32_t houjiSurfaceCreateAttempts;
static uint32_t houjiSurfaceCreates;
static uint32_t houjiSurfaceBackboardCreates;
static uint32_t houjiSurfaceSpringBoardCreates;

extern "C" unsigned houji_surface_stage_snapshot(char *out, unsigned capacity)
{
    if (!out || !capacity) return 0;
    int n = snprintf(out, capacity, "IOSURFACE published=%u clients=%u attempts=%u creates=%u backboard=%u springboard=%u\\n",
        __atomic_load_n(&houjiSurfacePublished, __ATOMIC_ACQUIRE),
        __atomic_load_n(&houjiSurfaceClients, __ATOMIC_RELAXED),
        __atomic_load_n(&houjiSurfaceCreateAttempts, __ATOMIC_RELAXED),
        __atomic_load_n(&houjiSurfaceCreates, __ATOMIC_RELAXED),
        __atomic_load_n(&houjiSurfaceBackboardCreates, __ATOMIC_RELAXED),
        __atomic_load_n(&houjiSurfaceSpringBoardCreates, __ATOMIC_RELAXED));
    return n > 0 ? ((unsigned)n < capacity ? (unsigned)n : capacity - 1) : 0;
}

'''
root_class = 'class IOCoreSurfaceRoot : public IOService'
surface = replace_once(surface, root_class, counter_code + root_class)
surface = replace_once(surface, '\tsetName("IOCoreSurfaceRoot");\n\tregisterService();\n\treturn true;',
    '\tsetName("IOCoreSurfaceRoot");\n\tregisterService();\n'
    '\t__atomic_store_n(&houjiSurfacePublished, 1U, __ATOMIC_RELEASE);\n\treturn true;')
surface = replace_once(surface, '\t\tfTraps[i].object = this;\n\t}\n\treturn true;',
    '\t\tfTraps[i].object = this;\n\t}\n'
    '\t__atomic_fetch_add(&houjiSurfaceClients, 1U, __ATOMIC_RELAXED);\n\treturn true;')
surface = replace_once(surface, 'IOSurfaceRootUserClient::methodCreate(IOExternalMethodArguments * args)\n{\n',
    'IOSurfaceRootUserClient::methodCreate(IOExternalMethodArguments * args)\n{\n'
    '\t__atomic_fetch_add(&houjiSurfaceCreateAttempts, 1U, __ATOMIC_RELAXED);\n')
surface = replace_once(surface, '\tmapped_at = mach_absolute_time() - mapped_at;\n\tOSAddAtomic64',
    '''\tmapped_at = mach_absolute_time() - mapped_at;
    if (ret == kIOReturnSuccess) {
        __atomic_fetch_add(&houjiSurfaceCreates, 1U, __ATOMIC_RELAXED);
        char name[32] = {};
        proc_selfname(name, sizeof(name));
        if (strcmp(name, "backboardd") == 0)
            __atomic_fetch_add(&houjiSurfaceBackboardCreates, 1U, __ATOMIC_RELAXED);
        if (strcmp(name, "SpringBoard") == 0)
            __atomic_fetch_add(&houjiSurfaceSpringBoardCreates, 1U, __ATOMIC_RELAXED);
    }
\tOSAddAtomic64''')

handler = '''// Read-only display counters for the houji temporary-boot diagnostics.
extern unsigned houji_framebuffer_snapshot(char *, unsigned);
extern unsigned houji_surface_stage_snapshot(char *, unsigned);

static int
sysctl_houji_display_stage(struct sysctl_oid *oidp __unused,
    void *arg1 __unused, int arg2 __unused, struct sysctl_req *req)
{
    if (req->newptr != 0) return EPERM;
    char result[768] = {0};
    unsigned used = houji_framebuffer_snapshot(result, sizeof(result));
    if (!used || used >= sizeof(result) - 1) return EOVERFLOW;
    unsigned extra = houji_surface_stage_snapshot(result + used, sizeof(result) - used);
    if (!extra || extra >= sizeof(result) - used - 1) return EOVERFLOW;
    return SYSCTL_OUT(req, result, used + extra + 1);
}

SYSCTL_PROC(_kern, OID_AUTO, houji_display_stage,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, 0, 0,
    sysctl_houji_display_stage, "A", "Read-only houji display qualification counters");

'''
anchor = 'static int initproc_spawned = 0;'
exit_source = replace_once(exit_source, anchor, handler + anchor)
surface_path.write_text(surface)
exit_path.write_text(exit_source)
print('PASS: display-stage diagnostics attached to existing IOSurface and framebuffer paths')
