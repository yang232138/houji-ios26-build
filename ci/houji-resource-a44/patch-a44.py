"""A4.4 helper: report existing kernel SIGABRT stacks from kmsgbuf.

Run with stage-lsd1 temporary dir as argv[1].  Starts from the exact A4.3
helper/headers, keeps the early lifecycle watches and silent md3 mount, and
replaces only the late-life text report with bounded userabort stacks.
"""
from pathlib import Path
import sys

T = Path(sys.argv[1]) / 'work'
ROOT = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
A43 = ROOT / 'work/a43'

source = T / 'houji-ram-data-init2.c'
source.write_text((A43 / 'houji-ram-data-init2.a43.c').read_text())
for name in ('houji-latelife-observer.h', 'houji-userstate-observer.h'):
    (T / name).write_bytes((A43 / 'final_generated' / name).read_bytes())

s = source.read_text()
start = s.index('#if defined(HOUJI_A43_LIFE_TRIAL)\nenum { A43LogCapacity = 1')
end = s.index('static int observe_ufs_cache(char **envp)\n', start)

block = r'''#if defined(HOUJI_A43_LIFE_TRIAL)
enum { A44MaxFrames = 24, A44ReportFrames = 12 };
struct a44_abort_stack {
    int pid;
    uint32_t slide;
    unsigned nframes;
    unsigned long long frames[A44MaxFrames];
};
static struct a44_abort_stack g_a44_lsd, g_a44_um;
static unsigned g_a44_log_bytes, g_a44_abort_total;
static unsigned g_a44_lsd_lines, g_a44_um_lines, g_a44_trap_lines;
static char g_a44_trap_line[180];

static bool
a44_hex_value(const char **pp, unsigned long long *value)
{
    const char *p = *pp;
    unsigned long long v = 0;
    unsigned digits = 0;
    for (;;) {
        unsigned d;
        if (*p >= '0' && *p <= '9') d = (unsigned)(*p - '0');
        else if (*p >= 'a' && *p <= 'f') d = (unsigned)(*p - 'a') + 10;
        else if (*p >= 'A' && *p <= 'F') d = (unsigned)(*p - 'A') + 10;
        else break;
        v = (v << 4) | d;
        ++p;
        ++digits;
        if (digits >= 16) break;
    }
    *pp = p;
    if (!digits) return false;
    *value = v;
    return true;
}

static void
a44_store_abort(char *line, bool um)
{
    struct a44_abort_stack *dst = um ? &g_a44_um : &g_a44_lsd;
    ++g_a44_abort_total;
    if (um) ++g_a44_um_lines;
    else ++g_a44_lsd_lines;
    if (dst->pid != 0) return;                 /* first observed stack per service */
    const char *p = strstr(line, "userabort: ");
    if (p == NULL) return;
    const char *name = um ? "usermanagerd[" : "lsd[";
    if (strstr(p, name) == NULL) return;
    while (*p && *p != '[') ++p;
    if (*p != '[') return;
    ++p;
    int pid = 0;
    unsigned digits = 0;
    while (*p >= '0' && *p <= '9') { pid = pid * 10 + (*p - '0'); ++p; ++digits; }
    if (!digits || pid <= 0) return;
    uint32_t slide = 0;
    const char *sp = strstr(line, "shared cache slide 0x");
    if (sp != NULL) {
        sp += 21;
        unsigned long long sv = 0;
        if (a44_hex_value(&sp, &sv)) slide = (uint32_t)sv;
    }
    unsigned n = 0;
    const char *cf = strstr(line, "called from:");
    if (cf != NULL) {
        p = cf + 12;
        while (*p && n < A44MaxFrames) {
            while (*p == ' ') ++p;
            if (p[0] != '0' || p[1] != 'x') break;
            p += 2;
            unsigned long long v = 0;
            if (!a44_hex_value(&p, &v)) break;
            dst->frames[n++] = v;
        }
    }
    dst->pid = pid;
    dst->slide = slide;
    dst->nframes = n;
}

static void
a43_capture_log(void)
{
    static char log[256 * 1024];
    const int length = proc_kmsgbuf(log, sizeof(log));
    if (length <= 0 || (size_t)length > sizeof(log)) return;
    log[length - 1] = '\0';
    g_a44_log_bytes = (unsigned)length;
    for (char *line = log; *line;) {
        char *end = line;
        while (*end && *end != '\n') ++end;
        const bool more = *end == '\n';
        if (more) *end = '\0';
        if (strstr(line, "userabort: lsd[") != NULL)
            a44_store_abort(line, false);
        else if (strstr(line, "userabort: usermanagerd[") != NULL)
            a44_store_abort(line, true);
        if (strstr(line, "usertrap: lsd[") != NULL ||
            strstr(line, "usertrap: usermanagerd[") != NULL) {
            ++g_a44_trap_lines;
            if (g_a44_trap_line[0] == '\0') snprintf(g_a44_trap_line, sizeof(g_a44_trap_line), "%.150s", line);
        }
        if (!more) break;
        line = end + 1;
    }
}

static void
a44_send_stack(char label, const struct a44_abort_stack *s)
{
    char out[180];
    snprintf(out, sizeof(out), "U1 %c,%d,%x,%u", label, s->pid, s->slide, s->nframes);
    HoujiCacheStatus(out);
    if (s->pid <= 0 || s->nframes == 0) return;
    unsigned n = s->nframes < A44ReportFrames ? s->nframes : A44ReportFrames;
    unsigned i = 0;
    while (i < n) {
        size_t used = (size_t)snprintf(out, sizeof(out), "U2 %c,%d", label, s->pid);
        const size_t before = i;
        while (i < n) {
            char item[24];
            const int need = snprintf(item, sizeof(item), ",%llx", s->frames[i]);
            if (need < 0 || (size_t)need >= sizeof(item)) break;
            if (used + (size_t)need >= sizeof(out)) break;
            snprintf(out + used, sizeof(out) - used, "%s", item);
            used += (size_t)need;
            ++i;
        }
        HoujiCacheStatus(out);
        if (i == before) { HoujiCacheStatus("U2 overflow"); return; }
    }
}

/* Replaces the A4.3 event-detail report.  Q5/S0 from fd_report already give
 * the lifecycle state; the new U records are the higher-value crash context. */
static void
a43_report_life(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state)
{
    char out[180];
    (void)life;
    (void)state;
    snprintf(out, sizeof(out), "U0 %u,%u,%u,%u,%u", g_a44_log_bytes,
             g_a44_lsd_lines, g_a44_um_lines, g_a44_abort_total, g_a44_trap_lines);
    HoujiCacheStatus(out);
    a44_send_stack('l', &g_a44_lsd);
    a44_send_stack('u', &g_a44_um);
    if (g_a44_trap_lines != 0) {
        snprintf(out, sizeof(out), "U4 %s", g_a44_trap_line);
        HoujiCacheStatus(out);
    }
}
#endif

'''
source.write_text(s[:start] + block + s[end:])
print('A44_PATCHED', source.stat().st_size)
