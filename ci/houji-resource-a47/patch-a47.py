"""A4.7 helper: prioritized early summary, W-first scheduling, session evidence."""
from pathlib import Path
ROOT = Path(r'D:\Codex\2026-12-18\14-houji-sm8650-ios-26-6')
OUT = ROOT / 'work/a47'
src = (ROOT / 'work/a46/houji-ram-data-init2.a46.c').read_text()
def rep(old,new,count=1):
    global src
    assert src.count(old)==count,(src.count(old),old[:160],new[:100])
    src=src.replace(old,new)

# constants / per-phase buffers
rep('''enum { A44MaxFrames = 24, A44ReportFrames = 24,
       A45MaxTexts = 6, A45TextChars = 520, A45WireBudget = 540,
       A46DetailChars = 160, A46SavedChars = 128, A46StrChars = 384,
       A46LsdBudget = 780, A46UmBudget = 780 };''',
'''enum { A44MaxFrames = 24, A44ReportFrames = 24,
       A45MaxTexts = 6, A45TextChars = 520, A45WireBudget = 540,
       A46DetailChars = 160, A46SavedChars = 128, A46StrChars = 384,
       A46LsdBudget = 1000, A46UmBudget = 500,
       A47GregsChars = 160, A47RawChars = 220, A47HeapChars = 240,
       A47SessionChars = 512, A47UstacksChars = 4096,
       A47SessionBudget = 600, A47UstacksBudget = 1200 };''')
rep('''    char um_detail[A46DetailChars];
    char um_saved[A46SavedChars];
    char um_str[A46StrChars];
    char texts[A45MaxTexts][A45TextChars];''',
'''    char um_detail[A46DetailChars];
    char um_saved[A46SavedChars];
    char um_str[A46StrChars];
    char lsd_gregs[A47GregsChars];
    char lsd_raw[A47RawChars];
    char lsd_heap[A47HeapChars];
    char um_gregs[A47GregsChars];
    char um_raw[A47RawChars];
    char um_heap[A47HeapChars];
    char session_text[A47SessionChars];
    char ustacks[A47UstacksChars];
    char texts[A45MaxTexts][A45TextChars];''')
rep('''static unsigned g_a45_sent;
static unsigned g_a46_sent_lsd, g_a46_sent_um;''',
'''static unsigned g_a45_sent;
static unsigned g_a46_sent_lsd, g_a46_sent_um;
static unsigned g_a47_session_sent, g_a47_ustacks_sent;''')

# Add evidence capture before a45_capture_log.
marker='static void\na45_capture_log(struct a45_snapshot *dst)\n'
assert src.count(marker)==1
evidence=r'''static void
a47_append_line(char *dst, size_t cap, const char *line)
{
    const size_t used = strlen(dst);
    if (used + 2 >= cap) return;
    size_t n = strlen(line);
    if (used + n + 1 >= cap) n = cap - used - 2;
    memcpy(dst + used, line, n);
    dst[used + n] = '\n';
    dst[used + n + 1] = '\0';
}

static void
a47_store_evidence(struct a45_snapshot *s, const char *line)
{
    const char *p = strstr(line, "userabort_gregs:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_gregs[0] == '\0') snprintf(s->lsd_gregs, sizeof(s->lsd_gregs), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_gregs[0] == '\0') snprintf(s->um_gregs, sizeof(s->um_gregs), "%s", p);
        }
    }
    p = strstr(line, "userabort_raw:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_raw[0] == '\0') snprintf(s->lsd_raw, sizeof(s->lsd_raw), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_raw[0] == '\0') snprintf(s->um_raw, sizeof(s->um_raw), "%s", p);
        }
    }
    p = strstr(line, "userabort_heap:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_heap[0] == '\0') snprintf(s->lsd_heap, sizeof(s->lsd_heap), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_heap[0] == '\0') snprintf(s->um_heap, sizeof(s->um_heap), "%s", p);
        }
    }
    if (strstr(line, "USERMANAGERD SESSION SETUP DONE") != NULL ||
        strstr(line, "Loaded persona manifest") != NULL) {
        a47_append_line(s->session_text, sizeof(s->session_text), line);
    }
    if (strstr(line, "ustacks:") != NULL) {
        a47_append_line(s->ustacks, sizeof(s->ustacks), line);
    }
}

'''
src=src.replace(marker,evidence+marker)
rep('''        a46_store_critical(dst, line);
        if (!more) break;''',
'''        a46_store_critical(dst, line);
        a47_store_evidence(dst, line);
        if (!more) break;''')

# Add new slot kinds.
rep('''    if (svc == 'l') {
        if (kind == 'd') return s->lsd_detail;
        if (kind == 'x') return s->lsd_saved;
        if (kind == 'r') return s->lsd_str;
    } else {
        if (kind == 'd') return s->um_detail;
        if (kind == 'x') return s->um_saved;
        if (kind == 'r') return s->um_str;
    }''',
'''    if (svc == 'l') {
        if (kind == 'd') return s->lsd_detail;
        if (kind == 'x') return s->lsd_saved;
        if (kind == 'r') return s->lsd_str;
        if (kind == 'g') return s->lsd_gregs;
        if (kind == 'w') return s->lsd_raw;
        if (kind == 'h') return s->lsd_heap;
    } else {
        if (kind == 'd') return s->um_detail;
        if (kind == 'x') return s->um_saved;
        if (kind == 'r') return s->um_str;
        if (kind == 'g') return s->um_gregs;
        if (kind == 'w') return s->um_raw;
        if (kind == 'h') return s->um_heap;
    }''')
rep('''    static const char kinds[] = "rdx"; /* error string, detail, saved slots */''',
    '''    static const char kinds[] = "rhwgdx"; /* string, heap preview, raw hex, gregs, detail, saved */''')
rep('''    for (unsigned k = 0; k < 3; ++k) {''','''    for (unsigned k = 0; k < sizeof(kinds) - 1; ++k) {''')

# Replace the A4.6 report function with early summary + late report.
start_marker='static void\na43_report_life(const struct houji_late_life *life,\n'
assert src.count(start_marker)==1
sidx=src.index(start_marker)
eidx=src.index('#endif\n\nstatic int observe_ufs_cache',sidx)
new_report=r'''static bool
a47_summary_for(const struct a45_snapshot *s, char phase, char svc, char *out, size_t cap)
{
    const char *d = a46_slot(s, svc, 'd');
    if (d == NULL || *d == '\0') return false;
    const char *p = strstr(d, "pc=0x");
    if (p == NULL) return false;
    unsigned long long pc=0, lr=0, sp=0, x19=0, x20=0, x21=0, x22=0, x23=0, x24=0;
    if (sscanf(p, "pc=0x%llx lr=0x%llx sp=0x%llx", &pc, &lr, &sp) != 3) return false;
    const char *v = a46_slot(s, svc, 'x');
    if (v != NULL) {
        p = strstr(v, "x20=0x");
        if (p != NULL) (void)sscanf(p, "x20=0x%llx x19=0x%llx", &x20, &x19);
    }
    v = a46_slot(s, svc, 'g');
    if (v != NULL) {
        p = strstr(v, "x21=0x");
        if (p != NULL) (void)sscanf(p, "x21=0x%llx x22=0x%llx x23=0x%llx x24=0x%llx",
                                   &x21, &x22, &x23, &x24);
    }
    const int pid = svc == 'l' ? s->lsd.pid : s->um.pid;
    const unsigned slide = svc == 'l' ? s->lsd.slide : s->um.slide;
    unsigned flags = 0;
    if (a46_slot(s, svc, 'r')[0] != '\0') flags |= 1;
    if (a46_slot(s, svc, 'w')[0] != '\0') flags |= 2;
    if (a46_slot(s, svc, 'h')[0] != '\0') flags |= 4;
    if (a46_slot(s, svc, 'g')[0] != '\0') flags |= 8;
    snprintf(out, cap, "S1 %c,%c,%d,%x,%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx,%u",
             phase, svc, pid, slide, pc, lr, sp, x19, x20, x21, x22, x23, x24, flags);
    return true;
}

static bool
a47_send_payload(const char *tag, const char *text, unsigned *used, unsigned cap)
{
    if (text == NULL || *text == '\0') return false;
    const unsigned total = (unsigned)strlen(text);
    unsigned off = 0;
    while (off < total) {
        char prefix[48], out[180];
        const int pn = snprintf(prefix, sizeof(prefix), "Q%s %u,%u ", tag, total, off);
        if (pn <= 0 || pn >= (int)sizeof(prefix) || *used + (unsigned)pn + 1 > cap) return false;
        size_t chunk = total - off;
        const size_t room = sizeof(out) - 1 - (size_t)pn;
        if (chunk > room) chunk = room;
        if (chunk > (size_t)(cap - *used - (unsigned)pn)) chunk = cap - *used - (unsigned)pn;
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
a43_report_life(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state)
{
    char out[240];
    (void)life; (void)state;
    g_a46_sent_lsd = g_a46_sent_um = 0;
    g_a45_sent = 0;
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
    if (a47_summary_for(&g_a45_late, 'L', 'l', out, sizeof(out)) ||
        a47_summary_for(&g_a45_early, 'E', 'l', out, sizeof(out))) {
        a45_emit(out);
    }
    if (a47_summary_for(&g_a45_late, 'L', 'u', out, sizeof(out)) ||
        a47_summary_for(&g_a45_early, 'E', 'u', out, sizeof(out))) {
        a45_emit(out);
    }
}

static void
a47_report_post(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state)
{
    (void)life; (void)state;
    char out[240];
    g_a46_sent_lsd = g_a46_sent_um = 0;
    g_a47_session_sent = g_a47_ustacks_sent = 0;
    a46_send_service_fields('l');
    a46_send_service_fields('u');
    const char *session = g_a45_late.session_text[0] != '\0' ?
        g_a45_late.session_text : g_a45_early.session_text;
    const char *ustacks = g_a45_late.ustacks[0] != '\0' ?
        g_a45_late.ustacks : g_a45_early.ustacks;
    (void)a47_send_payload("SS", session, &g_a47_session_sent, A47SessionBudget);
    (void)a47_send_payload("US", ustacks, &g_a47_ustacks_sent, A47UstacksBudget);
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
src=src[:sidx]+new_report+src[eidx:]

# Call post report after fd_report (W/R0 ordering).
old='''    fd_report(&late_life, &late_base, display, late_display, &userstate, &late_resources);
    HoujiCacheThawAll();
#if defined(HOUJI_A43_LIFE_TRIAL)
    /* A4.6 critical records were already sent immediately after capture. */
#endif
    return 0;'''
new='''    fd_report(&late_life, &late_base, display, late_display, &userstate, &late_resources);
    HoujiCacheThawAll();
#if defined(HOUJI_A43_LIFE_TRIAL)
    a47_report_post(&late_life, &userstate);
#endif
    return 0;'''
rep(old,new)

OUT.mkdir(parents=True,exist_ok=True)
out=OUT/'houji-ram-data-init2.a47.c'
out.write_text(src)
print('A47_PATCHED',out.stat().st_size)
