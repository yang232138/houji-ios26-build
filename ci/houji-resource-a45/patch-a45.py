"""A4.5 helper: early+late kmsg snapshots, 64-slot lifecycle, bounded text.

Run with the stage-lsd1 temporary dir as argv[1]. Starts from A4.4 final
source/headers and replaces only the A4.4 userabort block plus its two call
sites; the late-life capacity is raised 12 -> 64.
"""
from pathlib import Path
import sys

T = Path(sys.argv[1]) / 'work'
ROOT = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
A44 = ROOT / 'work/a44'

source = T / 'houji-ram-data-init2.c'
source.write_text((A44 / 'houji-ram-data-init2.a44.c').read_text())
for name in ('houji-latelife-observer.h', 'houji-userstate-observer.h'):
    (T / name).write_bytes((A44 / 'final_generated' / name).read_bytes())

life = T / 'houji-latelife-observer.h'
ls = life.read_text()
old_cap = 'enum { HoujiLateLifeCapacity = 12 };'
assert ls.count(old_cap) == 1
life.write_text(ls.replace(old_cap, 'enum { HoujiLateLifeCapacity = 64 };'))

s = source.read_text()
start = s.index('#if defined(HOUJI_A43_LIFE_TRIAL)\nenum { A44MaxFrames = 24')
end = s.index('static int observe_ufs_cache(char **envp)\n', start)

block = r'''#if defined(HOUJI_A43_LIFE_TRIAL)
extern void *memcpy(void *, const void *, size_t);
extern void *memset(void *, int, size_t);
extern size_t strlen(const char *);
enum { A44MaxFrames = 24, A44ReportFrames = 24,
       A45MaxTexts = 6, A45TextChars = 520, A45WireBudget = 540 };
struct a44_abort_stack {
    int pid;
    uint32_t slide;
    unsigned nframes;
    unsigned long long frames[A44MaxFrames];
};
struct a45_snapshot {
    unsigned log_bytes, lsd_lines, um_lines, abort_total, trap_lines;
    unsigned exception_log_seen, text_count;
    struct a44_abort_stack lsd, um;
    char trap_line[180];
    char texts[A45MaxTexts][A45TextChars];
};
static struct a45_snapshot g_a45_early, g_a45_late;
static unsigned g_a45_sent;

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

static bool
a45_ci_has(const char *line, const char *needle)
{
    size_t nl = 0;
    while (needle[nl]) ++nl;
    if (!nl) return false;
    for (; *line; ++line) {
        size_t i = 0;
        while (i < nl) {
            char a = line[i], b = needle[i];
            if (!a) break;
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
            ++i;
        }
        if (i == nl) return true;
    }
    return false;
}

static int
a45_text_score(const char *line)
{
    if (strstr(line, "userabort_str: lsd[") != NULL) return 1200;
    if (strstr(line, "userabort_str:") != NULL) return 1100;
    if (strstr(line, "userabort_saved: lsd[") != NULL) return 900;
    if (strstr(line, "userabort_saved:") != NULL) return 850;
    if (strstr(line, "userabort_detail:") != NULL) return 800;
    if (strstr(line, "userabort:") != NULL) return 700; /* unknown service name */
    if (strstr(line, "usertrap:") != NULL) return 0;
    if (strstr(line, "triggered unnest of range") != NULL) return 0;
    int score = 0;
    if (a45_ci_has(line, "invalid_persona")) score += 900;
    if (a45_ci_has(line, "persona") &&
        (a45_ci_has(line, "fail") || a45_ci_has(line, "error"))) score += 500;
    if (a45_ci_has(line, "container") &&
        (a45_ci_has(line, "fail") || a45_ci_has(line, "error") ||
         a45_ci_has(line, "invalid"))) score += 450;
    if (a45_ci_has(line, "containermanagerd")) score += 300;
    if (a45_ci_has(line, "failed to") || a45_ci_has(line, "failure")) score += 200;
    if (a45_ci_has(line, "error")) score += 100;
    if (a45_ci_has(line, "lsd[") || a45_ci_has(line, "usermanagerd[")) score += 100;
    return score;
}

static void
a45_consider_text(struct a45_snapshot *s, const char *line)
{
    const char *clean = line;
    const char *sep = strstr(line, "]: ");
    if (sep != NULL) clean = sep + 3;
    if (!*clean) return;
    const int score = a45_text_score(clean);
    if (score <= 0) return;
    char candidate[A45TextChars];
    snprintf(candidate, sizeof(candidate), "%s", clean);
    for (unsigned i = 0; i < s->text_count; ++i)
        if (strcmp(s->texts[i], candidate) == 0) return;
    unsigned pos;
    if (s->text_count < A45MaxTexts) {
        pos = s->text_count++;
    } else {
        pos = 0;
        int low = a45_text_score(s->texts[0]);
        for (unsigned i = 1; i < s->text_count; ++i) {
            const int sc = a45_text_score(s->texts[i]);
            if (sc < low) { low = sc; pos = i; }
        }
        if (score <= low) return;
    }
    snprintf(s->texts[pos], sizeof(s->texts[pos]), "%s", candidate);
    while (pos > 0 &&
           a45_text_score(s->texts[pos]) > a45_text_score(s->texts[pos - 1])) {
        char tmp[A45TextChars];
        memcpy(tmp, s->texts[pos - 1], sizeof(tmp));
        memcpy(s->texts[pos - 1], s->texts[pos], sizeof(tmp));
        memcpy(s->texts[pos], tmp, sizeof(tmp));
        --pos;
    }
}

static void
a44_store_abort(struct a45_snapshot *s, char *line, bool um)
{
    struct a44_abort_stack *dst = um ? &s->um : &s->lsd;
    ++s->abort_total;
    if (um) ++s->um_lines;
    else ++s->lsd_lines;
    if (dst->pid != 0) return;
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
a45_capture_log(struct a45_snapshot *dst)
{
    static char log[256 * 1024];
    memset(dst, 0, sizeof(*dst));
    const int length = proc_kmsgbuf(log, sizeof(log));
    if (length <= 0 || (size_t)length > sizeof(log)) return;
    log[length - 1] = '\0';
    dst->log_bytes = (unsigned)length;
    dst->exception_log_seen =
        strstr(log, "Logging all exceptions where pid < exception_log_max_pid (") != NULL;
    for (char *line = log; *line;) {
        char *end = line;
        while (*end && *end != '\n') ++end;
        const bool more = *end == '\n';
        if (more) *end = '\0';
        if (strstr(line, "userabort: lsd[") != NULL) {
            a44_store_abort(dst, line, false);
        } else if (strstr(line, "userabort: usermanagerd[") != NULL) {
            a44_store_abort(dst, line, true);
        } else if (strstr(line, "usertrap: lsd[") != NULL ||
                   strstr(line, "usertrap: usermanagerd[") != NULL) {
            ++dst->trap_lines;
            if (dst->trap_line[0] == '\0')
                snprintf(dst->trap_line, sizeof(dst->trap_line), "%.150s", line);
        } else {
            a45_consider_text(dst, line);
        }
        if (!more) break;
        line = end + 1;
    }
}

static void
a45_emit(const char *out)
{
    HoujiCacheStatus(out);
    g_a45_sent += (unsigned)strlen(out);
}

static void
a45_send_stack(char phase, char label, const struct a44_abort_stack *s, unsigned limit)
{
    char out[180];
    snprintf(out, sizeof(out), "V1%c %c,%d,%x,%u", phase, label, s->pid, s->slide, s->nframes);
    a45_emit(out);
    if (s->pid <= 0 || s->nframes == 0 || limit == 0) return;
    unsigned n = s->nframes < limit ? s->nframes : limit;
    unsigned i = 0;
    while (i < n) {
        size_t used = (size_t)snprintf(out, sizeof(out), "V2%c %c,%d", phase, label, s->pid);
        const unsigned before = i;
        while (i < n) {
            char item[24];
            const unsigned long long v = s->frames[i] & 0xfffffffffULL;
            const int need = snprintf(item, sizeof(item), ",%llx", v);
            if (need < 0 || (size_t)need >= sizeof(item)) break;
            if (used + (size_t)need >= sizeof(out)) break;
            snprintf(out + used, sizeof(out) - used, "%s", item);
            used += (size_t)need;
            ++i;
        }
        a45_emit(out);
        if (i == before) { a45_emit("V2 overflow"); return; }
    }
}

static bool
a45_send_text(char phase, unsigned tag, const char *line)
{
    const size_t n = strlen(line);
    size_t off = 0;
    char out[180];
    while (off < n) {
        const int prefix = snprintf(out, sizeof(out), "T%c%u ", phase, tag);
        if (prefix <= 0 || (size_t)prefix + 1 >= sizeof(out)) return false;
        const unsigned avail = g_a45_sent < A45WireBudget ?
            A45WireBudget - g_a45_sent : 0;
        if (avail <= (unsigned)prefix) return false;
        size_t chunk = n - off;
        if (chunk > sizeof(out) - 1 - (size_t)prefix)
            chunk = sizeof(out) - 1 - (size_t)prefix;
        if (chunk > (size_t)avail - (size_t)prefix)
            chunk = (size_t)avail - (size_t)prefix;
        if (chunk == 0) return false;
        memcpy(out + prefix, line + off, chunk);
        out[prefix + chunk] = '\0';
        a45_emit(out);
        off += chunk;
    }
    return off == n;
}

struct a45_text_ref { const char *text; int score; char phase; unsigned idx; };

static void
a43_report_life(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state)
{
    char out[180];
    (void)life; (void)state;
    g_a45_sent = 0;
    snprintf(out, sizeof(out),
             "V0 %u,%u,%u,%u,%u,%u;%u,%u,%u,%u,%u,%u",
             g_a45_early.log_bytes, g_a45_early.lsd_lines, g_a45_early.um_lines,
             g_a45_early.abort_total, g_a45_early.trap_lines,
             g_a45_early.exception_log_seen,
             g_a45_late.log_bytes, g_a45_late.lsd_lines, g_a45_late.um_lines,
             g_a45_late.abort_total, g_a45_late.trap_lines,
             g_a45_late.exception_log_seen);
    a45_emit(out);
    if (g_a45_early.um.pid > 0 && g_a45_early.um.nframes > 0)
        a45_send_stack('E', 'u', &g_a45_early.um, A44ReportFrames);
    else if (g_a45_late.um.pid > 0 && g_a45_late.um.nframes > 0)
        a45_send_stack('L', 'u', &g_a45_late.um, A44ReportFrames);

    struct a45_text_ref refs[A45MaxTexts * 2];
    unsigned nr = 0;
    for (unsigned i = 0; i < g_a45_early.text_count; ++i) {
        refs[nr].text = g_a45_early.texts[i];
        refs[nr].score = a45_text_score(refs[nr].text);
        refs[nr].phase = 'E'; refs[nr].idx = nr; ++nr;
    }
    for (unsigned i = 0; i < g_a45_late.text_count; ++i) {
        refs[nr].text = g_a45_late.texts[i];
        refs[nr].score = a45_text_score(refs[nr].text);
        refs[nr].phase = 'L'; refs[nr].idx = nr; ++nr;
    }
    for (unsigned i = 0; i < nr; ++i) {
        unsigned best = i;
        for (unsigned j = i + 1; j < nr; ++j)
            if (refs[j].score > refs[best].score) best = j;
        if (best != i) {
            struct a45_text_ref tmp = refs[i]; refs[i] = refs[best]; refs[best] = tmp;
        }
    }
    for (unsigned i = 0; i < nr; ++i) {
        if (i > 0 && strcmp(refs[i].text, refs[i - 1].text) == 0) continue;
        if (!a45_send_text(refs[i].phase, refs[i].idx, refs[i].text)) break;
    }
}
#endif

'''
s = s[:start] + block + s[end:]

needle = '    observe_userstate(&userstate);\n'
assert s.count(needle) == 1
s = s.replace(needle, needle + '''#if defined(HOUJI_A43_LIFE_TRIAL)
    a45_capture_log(&g_a45_early);
#endif
''')
needle = '    a43_capture_log();\n'
assert s.count(needle) == 1
s = s.replace(needle, '    a45_capture_log(&g_a45_late);\n')
source.write_text(s)
print('A45_PATCHED', source.stat().st_size)
