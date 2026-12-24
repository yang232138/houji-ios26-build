"""A4.6 helper: prioritize and independently budget the two critical errors.

Input is the A4.5 helper source.  The A4.5 kernel's diagnostic block omitted the
original trailing newline, so userabort_detail is embedded at the end of the
userabort header line.  This patch captures that detail explicitly, keeps
separate critical slots for lsd/usermanagerd, sends them before ordinary
reports using per-process budgets, and emits no generic System/TE text.
"""
from pathlib import Path
import sys

ROOT = Path(r'D:\Codex\2026-12-18\14-houji-sm8650-ios-26-6')
OUT = ROOT / 'work/a46'
src = (ROOT / 'work/a45/houji-ram-data-init2.a45.c').read_text()

def rep(old, new, count=1):
    global src
    assert src.count(old) == count, (src.count(old), old[:180], new[:120])
    src = src.replace(old, new)

# 1. Dedicated buffers/records and independent per-service budgets.
rep('''enum { A44MaxFrames = 24, A44ReportFrames = 24,
       A45MaxTexts = 6, A45TextChars = 520, A45WireBudget = 540 };''',
'''enum { A44MaxFrames = 24, A44ReportFrames = 24,
       A45MaxTexts = 6, A45TextChars = 520, A45WireBudget = 540,
       A46DetailChars = 160, A46SavedChars = 128, A46StrChars = 384,
       A46LsdBudget = 780, A46UmBudget = 780 };''')
rep('''    unsigned exception_log_seen, text_count;
    struct a44_abort_stack lsd, um;
    char trap_line[180];
    char texts[A45MaxTexts][A45TextChars];
};''',
'''    unsigned exception_log_seen, text_count;
    struct a44_abort_stack lsd, um;
    char trap_line[180];
    char lsd_detail[A46DetailChars];
    char lsd_saved[A46SavedChars];
    char lsd_str[A46StrChars];
    char um_detail[A46DetailChars];
    char um_saved[A46SavedChars];
    char um_str[A46StrChars];
    char texts[A45MaxTexts][A45TextChars];
};''')
rep('''static struct a45_snapshot g_a45_early, g_a45_late;
static unsigned g_a45_sent;''',
'''static struct a45_snapshot g_a45_early, g_a45_late;
static unsigned g_a45_sent;
static unsigned g_a46_sent_lsd, g_a46_sent_um;''')

# 2. Explicitly capture the three critical records, including detail glued to
# the A4.5 userabort header because the old overlay removed its trailing newline.
marker = 'static void\na45_capture_log(struct a45_snapshot *dst)\n'
assert src.count(marker) == 1
capture_helpers = r'''static void
a46_store_critical(struct a45_snapshot *s, const char *line)
{
    const char *p;
    p = strstr(line, "userabort_detail:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_detail[0] == '\0')
                snprintf(s->lsd_detail, sizeof(s->lsd_detail), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_detail[0] == '\0')
                snprintf(s->um_detail, sizeof(s->um_detail), "%s", p);
        }
    }
    p = strstr(line, "userabort_saved:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_saved[0] == '\0')
                snprintf(s->lsd_saved, sizeof(s->lsd_saved), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_saved[0] == '\0')
                snprintf(s->um_saved, sizeof(s->um_saved), "%s", p);
        }
    }
    p = strstr(line, "userabort_str:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_str[0] == '\0')
                snprintf(s->lsd_str, sizeof(s->lsd_str), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_str[0] == '\0')
                snprintf(s->um_str, sizeof(s->um_str), "%s", p);
        }
    }
}

'''
src = src.replace(marker, capture_helpers + marker)
rep('''        } else {
            a45_consider_text(dst, line);
        }
        if (!more) break;''',
'''        } else {
            a45_consider_text(dst, line);
        }
        a46_store_critical(dst, line);
        if (!more) break;''')

# 3. Replace old shared-budget T text/handler with A4.6 critical reporting.
start_marker = 'static bool\na45_send_text(char phase, unsigned tag, const char *line)\n'
end_marker = '#endif\n\nstatic int observe_ufs_cache(char **envp)\n'
start = src.index(start_marker)
end = src.index(end_marker, start)
new_report = r'''static void
a46_add_stat(char *out, size_t cap, unsigned *used, const char *tag, const char *path)
{
    struct stat st;
    const int rc = lstat(path, &st);
    int n;
    if (rc == 0) {
        n = snprintf(out, cap, "R0 %s r=0 sz=%lld mode=%o uid=%u gid=%u",
                     tag, (long long)st.st_size, (unsigned)(st.st_mode & 07777),
                     (unsigned)st.st_uid, (unsigned)st.st_gid);
    } else {
        n = snprintf(out, cap, "R0 %s r=%d", tag, rc);
    }
    if (n > 0 && (size_t)n < cap) {
        a45_emit(out);
        *used += (unsigned)n;
    }
}

static const char *
a46_slot(const struct a45_snapshot *s, char svc, char kind)
{
    if (svc == 'l') {
        if (kind == 'd') return s->lsd_detail;
        if (kind == 'x') return s->lsd_saved;
        if (kind == 'r') return s->lsd_str;
    } else {
        if (kind == 'd') return s->um_detail;
        if (kind == 'x') return s->um_saved;
        if (kind == 'r') return s->um_str;
    }
    return NULL;
}

/* A tagged critical text record with an explicit full length and offset.
 * The tag is K<phase><service><kind>; kind d=detail, x=saved slots, r=str.
 * The per-service permit is inclusive of the chunk wire prefixes. */
static bool
a46_send_field(char phase, char svc, char kind, const char *text)
{
    if (text == NULL || *text == '\0') return false;
    unsigned *used = svc == 'l' ? &g_a46_sent_lsd : &g_a46_sent_um;
    const unsigned cap = svc == 'l' ? A46LsdBudget : A46UmBudget;
    const unsigned total = (unsigned)strlen(text);
    unsigned off = 0;
    char out[180];
    while (off < total) {
        char prefix[48];
        const int pn = snprintf(prefix, sizeof(prefix), "K%c%c%c %u,%u ",
                                phase, svc, kind, total, off);
        if (pn <= 0 || pn >= (int)sizeof(prefix) || *used + (unsigned)pn + 1 > cap)
            return false;
        size_t chunk = total - off;
        size_t room = sizeof(out) - 1 - (size_t)pn;
        if (chunk > room) chunk = room;
        if (chunk > (size_t)(cap - *used - (unsigned)pn))
            chunk = (size_t)(cap - *used - (unsigned)pn);
        if (chunk == 0) return false;
        memcpy(out, prefix, (size_t)pn);
        memcpy(out + pn, text + off, chunk);
        out[pn + chunk] = '\0';
        a45_emit(out);
        *used += (unsigned)pn + (unsigned)chunk;
        off += (unsigned)chunk;
    }
    return off == total;
}

static void
a46_send_service_fields(char svc)
{
    static const char kinds[] = "rdx"; /* error string, detail, saved slots */
    for (unsigned k = 0; k < 3; ++k) {
        const char *early = a46_slot(&g_a45_early, svc, kinds[k]);
        const char *late = a46_slot(&g_a45_late, svc, kinds[k]);
        if (early[0] != '\0') {
            (void)a46_send_field('E', svc, kinds[k], early);
            if (late[0] != '\0' && strcmp(early, late) != 0)
                (void)a46_send_field('L', svc, kinds[k], late);
        } else if (late[0] != '\0') {
            (void)a46_send_field('L', svc, kinds[k], late);
        }
    }
}

static void
a43_report_life(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state)
{
    char out[240];
    (void)life; (void)state;
    g_a46_sent_lsd = g_a46_sent_um = 0;
    g_a45_sent = 0;

    /* Compact C0 is sent before the payload.  Per phase: lsd lengths and
     * user-manager lengths, in d/x/r order. */
    snprintf(out, sizeof(out),
             "C0 E:l%u/%u/%u:u%u/%u/%u;L:l%u/%u/%u:u%u/%u/%u",
             (unsigned)strlen(g_a45_early.lsd_detail),
             (unsigned)strlen(g_a45_early.lsd_saved),
             (unsigned)strlen(g_a45_early.lsd_str),
             (unsigned)strlen(g_a45_early.um_detail),
             (unsigned)strlen(g_a45_early.um_saved),
             (unsigned)strlen(g_a45_early.um_str),
             (unsigned)strlen(g_a45_late.lsd_detail),
             (unsigned)strlen(g_a45_late.lsd_saved),
             (unsigned)strlen(g_a45_late.lsd_str),
             (unsigned)strlen(g_a45_late.um_detail),
             (unsigned)strlen(g_a45_late.um_saved),
             (unsigned)strlen(g_a45_late.um_str));
    a45_emit(out);

    snprintf(out, sizeof(out),
             "V0 %u,%u,%u,%u,%u,%u;%u,%u,%u,%u,%u,%u",
             g_a45_early.log_bytes, g_a45_early.lsd_lines, g_a45_early.um_lines,
             g_a45_early.abort_total, g_a45_early.trap_lines,
             g_a45_early.exception_log_seen,
             g_a45_late.log_bytes, g_a45_late.lsd_lines, g_a45_late.um_lines,
             g_a45_late.abort_total, g_a45_late.trap_lines,
             g_a45_late.exception_log_seen);
    a45_emit(out);

    a46_send_service_fields('l');
    a46_send_service_fields('u');

    if (g_a45_early.lsd.pid > 0 && g_a45_early.lsd.nframes > 0)
        a45_send_stack('E', 'l', &g_a45_early.lsd, A44ReportFrames);
    else if (g_a45_late.lsd.pid > 0 && g_a45_late.lsd.nframes > 0)
        a45_send_stack('L', 'l', &g_a45_late.lsd, A44ReportFrames);
    if (g_a45_early.um.pid > 0 && g_a45_early.um.nframes > 0)
        a45_send_stack('E', 'u', &g_a45_early.um, A44ReportFrames);
    else if (g_a45_late.um.pid > 0 && g_a45_late.um.nframes > 0)
        a45_send_stack('L', 'u', &g_a45_late.um, A44ReportFrames);

    unsigned rused = 0;
    a46_add_stat(out, sizeof(out), &rused, "pk", "/private/var/keybags/persona.kb");
    a46_add_stat(out, sizeof(out), &rused, "uk", "/private/var/keybags/usersession.kb");
    a46_add_stat(out, sizeof(out), &rused, "kd", "/private/var/keybags");
    a46_add_stat(out, sizeof(out), &rused, "ud", "/private/var/mobile/Library/UserManagement");
}
'''
src = src[:start] + new_report + src[end:]

# 4. Send the critical report immediately after the late kmsg capture, before
# resource samples/fd_report can consume the remaining guest runtime.  Remove
# the former post-fd_report call.
rep('''    a45_capture_log(&g_a45_late);
#endif''',
'''    a45_capture_log(&g_a45_late);
    a43_report_life(&late_life, &userstate);
#endif''')
rep('''#if defined(HOUJI_A43_LIFE_TRIAL)
    /* Keep the reliable W/D/S0 stream first and thaw the stock tasks before
     * the extra records.  The compact lifecycle records are deferred only
     * until after fd_report (A4.1 finished it near 268s). */
    a43_report_life(&late_life, &userstate);
#endif
    return 0;''',
'''#if defined(HOUJI_A43_LIFE_TRIAL)
    /* A4.6 critical records were already sent immediately after capture. */
#endif
    return 0;''')

OUT.mkdir(parents=True, exist_ok=True)
outfile = OUT / 'houji-ram-data-init2.a46.c'
outfile.write_text(src)
print('A46_PATCHED', outfile.stat().st_size)
