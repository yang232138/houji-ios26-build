"""A4.8 helper: early-save poller, compact summaries, CM tracking and SF stack probes."""
from pathlib import Path

ROOT = Path(r'D:\Codex\2026-12-18\14-houji-sm8650-ios-26-6')
OUT = ROOT / 'work/a48'
src = (ROOT / 'work/a47/houji-ram-data-init2.a47.c').read_text()

def rep(old, new, count=1):
    global src
    assert src.count(old) == count, (src.count(old), old[:200], new[:160])
    src = src.replace(old, new)

rep('#include "houji-ram-data-abi.h"\n#include <stdbool.h>\n',
    '#include "houji-ram-data-abi.h"\n#include <stdbool.h>\n\n'
    'extern unsigned int bootstrap_port;\n'
    'extern int bootstrap_look_up(unsigned int, const char *, unsigned int *);\n')

# The A4.8 header extensions are guarded by this feature switch so the
# untouched A4.7 code path is still in the source for comparison.
rep('#define HOUJI_A43_LIFE_TRIAL 1\nstatic void observe_resource_mount(void);\n',
'''#define HOUJI_A43_LIFE_TRIAL 1
#define HOUJI_A48_COMPACT 1
static void observe_resource_mount(void);
static void a48_poll_kmsg(void);

enum { A48SbEvents = 4, A48SbFrames = 24, A48SbCtx = 8, A48SbCtxChars = 192,
       A48UstacksChars = 4096, A48SessionChars = 2048, A48CmLogChars = 4096 };
struct a48_sb_event {
    unsigned kind;              /* 1=userabort/SIGABRT, 2=usertrap exception */
    int pid;
    uint32_t slide;
    unsigned nframes;
    unsigned long long frames[A48SbFrames];
    char detail[256];
    char saved[160];
    char gregs[200];
    char raw[256];
    char heap[300];
    char str[512];
    char trap[512];
    unsigned nctx;
    char ctx[A48SbCtx][A48SbCtxChars];
};
static struct a48_sb_event g_a48_sb[A48SbEvents];
static unsigned g_a48_sb_count;
static char g_a48_ustacks[A48UstacksChars];
static unsigned g_a48_ustacks_len;
static char g_a48_session[A48SessionChars];
static unsigned g_a48_session_len;
static char g_a48_cm_log[A48CmLogChars];
static unsigned g_a48_cm_len;
static unsigned g_a48_poll_count;
static int g_a48_mach[6];
static bool g_a48_mach_probed;
''')

poll_code = r'''
static struct a48_sb_event *
a48_sb_find(int pid)
{
    for (unsigned i = 0; i < g_a48_sb_count; ++i)
        if (g_a48_sb[i].pid == pid) return &g_a48_sb[i];
    return NULL;
}

static struct a48_sb_event *
a48_sb_slot(int pid)
{
    struct a48_sb_event *e = a48_sb_find(pid);
    if (e != NULL) return e;
    if (g_a48_sb_count >= A48SbEvents) return NULL;
    e = &g_a48_sb[g_a48_sb_count++];
    memset(e, 0, sizeof(*e));
    e->pid = pid;
    return e;
}

static int
a48_marker_pid(const char *line, const char *marker)
{
    const char *p = strstr(line, marker);
    if (p == NULL) return 0;
    p += strlen(marker);
    int value = 0, digits = 0;
    while (*p >= '0' && *p <= '9') {
        value = value * 10 + (*p - '0');
        ++digits; ++p;
    }
    return digits ? value : 0;
}

static unsigned long long
a48_hex_after(const char *line, const char *key)
{
    const char *p = strstr(line, key);
    unsigned long long value = 0;
    if (p != NULL) (void)sscanf(p + strlen(key), "%llx", &value);
    return value;
}

static void
a48_sb_parse_abort(struct a48_sb_event *e, const char *line)
{
    const unsigned long long slide = a48_hex_after(line, "shared cache slide 0x");
    if (slide != 0) e->slide = (uint32_t)slide;
    const char *p = strstr(line, "called from:");
    if (p == NULL) return;
    p += strlen("called from:");
    unsigned n = 0;
    while (*p && n < A48SbFrames) {
        while (*p == ' ' || *p == '\t') ++p;
        if (p[0] != '0' || p[1] != 'x') break;
        p += 2;
        const char *q = p;
        unsigned long long value = 0;
        if (!a44_hex_value(&q, &value)) break;
        e->frames[n++] = value;
        p = q;
    }
    if (n > e->nframes) e->nframes = n;
}

static void
a48_sb_ctx(struct a48_sb_event *e, char ring[][A48SbCtxChars],
           unsigned ring_pos, unsigned ring_count)
{
    e->nctx = 0;
    const unsigned oldest = (ring_pos + A48SbCtx - (ring_count % A48SbCtx)) % A48SbCtx;
    for (unsigned i = 0; i < ring_count && e->nctx < A48SbCtx; ++i) {
        const unsigned at = (oldest + i) % A48SbCtx;
        snprintf(e->ctx[e->nctx], sizeof(e->ctx[e->nctx]), "%s", ring[at]);
        ++e->nctx;
    }
}

static void
a48_append_unique(char *dst, unsigned *used, unsigned cap, const char *line)
{
    if (*used >= cap || strstr(dst, line) != NULL) return;
    size_t n = strlen(line);
    if (*used + n + 2 > cap) n = cap - *used - 2;
    if (n == 0) return;
    memcpy(dst + *used, line, n);
    dst[*used + n] = '\n';
    dst[*used + n + 1] = '\0';
    *used += (unsigned)n + 1;
}

static struct a48_sb_event *
a48_sb_from_marker(const char *line, const char *marker, bool abort_kind)
{
    const int pid = a48_marker_pid(line, marker);
    if (pid <= 0) return NULL;
    struct a48_sb_event *e = a48_sb_find(pid);
    if (e == NULL) e = a48_sb_slot(pid);
    if (e != NULL && abort_kind && e->kind == 0) e->kind = 1;
    return e;
}

static void
a48_poll_kmsg(void)
{
    static char log[256 * 1024];
    char ring[A48SbCtx][A48SbCtxChars];
    unsigned ring_pos = 0, ring_count = 0;
    const int length = proc_kmsgbuf(log, sizeof(log));
    ++g_a48_poll_count;
    if (length <= 0 || (size_t)length > sizeof(log)) return;
    log[length - 1] = '\0';
    for (char *line = log; *line;) {
        char *end = line;
        while (*end && *end != '\n') ++end;
        const bool more = *end == '\n';
        if (more) *end = '\0';
        if (strstr(line, "userabort: SpringBoard[") != NULL) {
            const int pid = a48_marker_pid(line, "userabort: SpringBoard[");
            if (pid > 0) {
                bool fresh = false;
                struct a48_sb_event *e = a48_sb_find(pid);
                if (e == NULL) { e = a48_sb_slot(pid); fresh = true; }
                if (e != NULL) {
                    e->kind = 1;
                    if (fresh) a48_sb_ctx(e, ring, ring_pos, ring_count);
                    a48_sb_parse_abort(e, line);
                }
            }
        } else if (strstr(line, "usertrap: SpringBoard[") != NULL) {
            const int pid = a48_marker_pid(line, "usertrap: SpringBoard[");
            if (pid > 0) {
                bool fresh = false;
                struct a48_sb_event *e = a48_sb_find(pid);
                if (e == NULL) { e = a48_sb_slot(pid); fresh = true; }
                if (e != NULL) {
                    if (e->kind == 0) e->kind = 2;
                    if (fresh) a48_sb_ctx(e, ring, ring_pos, ring_count);
                    if (e->trap[0] == '\0')
                        snprintf(e->trap, sizeof(e->trap), "%s", line);
                }
            }
        }
        const char *marker = "userabort_detail: SpringBoard[";
        struct a48_sb_event *e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->detail[0] == '\0')
            snprintf(e->detail, sizeof(e->detail), "%s", line);
        marker = "userabort_saved: SpringBoard[";
        e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->saved[0] == '\0')
            snprintf(e->saved, sizeof(e->saved), "%s", line);
        marker = "userabort_gregs: SpringBoard[";
        e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->gregs[0] == '\0')
            snprintf(e->gregs, sizeof(e->gregs), "%s", line);
        marker = "userabort_raw: SpringBoard[";
        e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->raw[0] == '\0')
            snprintf(e->raw, sizeof(e->raw), "%s", line);
        marker = "userabort_heap: SpringBoard[";
        e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->heap[0] == '\0')
            snprintf(e->heap, sizeof(e->heap), "%s", line);
        marker = "userabort_str: SpringBoard[";
        e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->str[0] == '\0')
            snprintf(e->str, sizeof(e->str), "%s", line);

        if (strstr(line, "ustacks:") != NULL)
            a48_append_unique(g_a48_ustacks, &g_a48_ustacks_len,
                              A48UstacksChars, line);
        if (strstr(line, "containermanager") != NULL)
            a48_append_unique(g_a48_cm_log, &g_a48_cm_len,
                              A48CmLogChars, line);
        if (strstr(line, "SESSION SETUP DONE") != NULL ||
            strstr(line, "Loaded persona manifest") != NULL ||
            strstr(line, "USERMANAGERD SESSION") != NULL ||
            strstr(line, "UserSession") != NULL) {
            a48_append_unique(g_a48_session, &g_a48_session_len,
                              A48SessionChars, line);
        }

        snprintf(ring[ring_pos], sizeof(ring[ring_pos]), "%s", line);
        ring_pos = (ring_pos + 1) % A48SbCtx;
        if (ring_count < A48SbCtx) ++ring_count;
        if (!more) break;
        line = end + 1;
    }
}

'''
anchor = 'static void\na45_capture_log(struct a45_snapshot *dst)\n'
assert src.count(anchor) == 1
src = src.replace(anchor, poll_code + anchor)

report_code = r'''
static void
a48_probe_mach(void)
{
    static const char *names[6] = {
        "com.apple.containermanagerd", "com.apple.containermanagerd.system",
        "com.apple.lsd.xpc", "com.apple.lsd.mapdb", "com.apple.lsd.open",
        "com.apple.mobile.usermanagerd.xpc"
    };
    if (g_a48_mach_probed) return;
    g_a48_mach_probed = true;
    for (unsigned i = 0; i < 6; ++i) {
        unsigned int port = 0;
        g_a48_mach[i] = bootstrap_look_up(bootstrap_port, names[i], &port);
    }
}

static unsigned
a48_state_code(const struct houji_late_life *life,
               const struct houji_userstate_snapshot *state, unsigned i)
{
    const unsigned ever = (state->service[i].seen || life->seen_polls[i]) ? 1U : 0U;
    if (!ever) return 0;
    if (life->current[i] > 0) return 1;
    if (state->service[i].exits + life->late_exits[i] > 0) return 2;
    return 3;
}

static unsigned long long
a48_first_ms(const struct houji_late_life *life,
             const struct houji_userstate_snapshot *state,
             const struct preftrace_timebase *base, unsigned i)
{
    unsigned long long first = 0, last = 0;
    if (state->service[i].first_seen_tick)
        first = preftrace_millis(state->service[i].first_seen_tick, base);
    if (life->seen_polls[i]) {
        if (!first) first = life->first_seen_ms[i];
    } else if (state->service[i].last_seen_tick) {
        last = preftrace_millis(state->service[i].last_seen_tick, base);
    }
    if (!first) first = last;
    return first;
}

static unsigned long long
a48_last_ms(const struct houji_late_life *life,
            const struct houji_userstate_snapshot *state,
            const struct preftrace_timebase *base, unsigned i)
{
    if (life->seen_polls[i]) return life->last_seen_ms[i];
    if (state->service[i].last_seen_tick)
        return preftrace_millis(state->service[i].last_seen_tick, base);
    return 0;
}

static size_t
a48_append_state(char *out, size_t cap, size_t used, unsigned i, bool with_times,
                 const struct houji_late_life *life,
                 const struct houji_userstate_snapshot *state,
                 const struct preftrace_timebase *base)
{
    static const char labels[] = "brusclmn";
    const unsigned code = a48_state_code(life, state, i);
    const unsigned chg = state->service[i].changes + life->late_changes[i];
    const unsigned exits = state->service[i].exits + life->late_exits[i];
    int n;
    if (with_times)
        n = snprintf(out + used, cap - used, "|%c%u,%d,%llu,%llu,%u,%u",
                     labels[i], code, life->current[i],
                     a48_first_ms(life, state, base, i) / 1000,
                     a48_last_ms(life, state, base, i) / 1000, chg, exits);
    else
        n = snprintf(out + used, cap - used, "|%c%u,%d,%u,%u",
                     labels[i], code, life->current[i], chg, exits);
    if (n > 0 && used + (size_t)n < cap) return used + (size_t)n;
    return used;
}

static const char *
a48_line_end(const char *p)
{
    while (*p && *p != '\n') ++p;
    return p;
}

static unsigned
a48_parse_ustack_values(const char *line, unsigned long long *v, unsigned maxn)
{
    const char *t = strstr(line, "thread ");
    if (t == NULL) return 0;
    const char *p = strstr(t, ": 0x");
    if (p == NULL) return 0;
    p += 2;
    unsigned n = 0;
    while (n < maxn && p[0] == '0' && p[1] == 'x') {
        p += 2;
        const char *q = p;
        unsigned long long value = 0;
        if (!a44_hex_value(&q, &value)) break;
        v[n++] = value;
        p = q;
        while (*p == ' ') ++p;
    }
    return n;
}

static void
a48_build_ustacks_summary(char *out, size_t cap)
{
    static const char *names[2] = { "usermanagerd", "lsd" };
    static const char labels[2] = { 'u', 'l' };
    size_t used = (size_t)snprintf(out, cap, "U2");
    for (unsigned which = 0; which < 2; ++which) {
        char needle[64];
        snprintf(needle, sizeof(needle), "ustacks: %s[", names[which]);
        const char *h = strstr(g_a48_ustacks, needle);
        if (h == NULL) {
            const int n = snprintf(out + used, cap - used, ";%c,-", labels[which]);
            if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
            continue;
        }
        int pid = 0;
        (void)sscanf(h + strlen(needle), "%d", &pid);
        const unsigned long long slide = a48_hex_after(h, "shared cache slide 0x");
        const char *end = a48_line_end(h);
        unsigned nv = 0;
        unsigned long long values[24];
        if (*end == '\n') nv = a48_parse_ustack_values(end + 1, values, 24);
        int n = snprintf(out + used, cap - used, ";%c,%d,%llx,%u",
                         labels[which], pid, slide, nv);
        if (n <= 0 || used + (size_t)n >= cap) continue;
        used += (size_t)n;
        for (unsigned j = 0; j < nv && j < 6; ++j) {
            n = snprintf(out + used, cap - used, ",%llx",
                         values[j] & 0xfffffffffULL);
            if (n <= 0 || used + (size_t)n >= cap) break;
            used += (size_t)n;
        }
    }
}

static void
a48_build_sb_extra(char *out, size_t cap)
{
    if (g_a48_sb_count == 0 || cap < 32) return;
    const struct a48_sb_event *e = &g_a48_sb[0];
    size_t used = 0;
    int n = snprintf(out, cap, "SBX %u,%d,%x,%u,%llx",
                     e->kind, e->pid, e->slide, e->nframes,
                     e->nframes ? e->frames[0] & 0xfffffffffULL : 0);
    if (n <= 0 || (size_t)n >= cap) return;
    used = (size_t)n;
    for (unsigned i = 1; i < e->nframes; ++i) {
        n = snprintf(out + used, cap - used, ",%llx", e->frames[i] & 0xfffffffffULL);
        if (n <= 0 || used + (size_t)n >= cap) break;
        used += (size_t)n;
    }
    if (e->str[0] != '\0') {
        n = snprintf(out + used, cap - used, "|%s", e->str);
        if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
    }
    if (e->detail[0] != '\0') {
        n = snprintf(out + used, cap - used, "|%s", e->detail);
        if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
    }
    if (e->gregs[0] != '\0') {
        n = snprintf(out + used, cap - used, "|%s", e->gregs);
        if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
    }
    if (e->saved[0] != '\0') {
        n = snprintf(out + used, cap - used, "|%s", e->saved);
        if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
    }
    for (unsigned i = 0; i < e->nctx; ++i) {
        n = snprintf(out + used, cap - used, "|C%s", e->ctx[i]);
        if (n <= 0 || used + (size_t)n >= cap) break;
        used += (size_t)n;
    }
}

static void
a48_send_compact_stats(void)
{
    static const char *paths[4] = {
        "/private/var/keybags/persona.kb", "/private/var/keybags/usersession.kb",
        "/private/var/keybags", "/private/var/mobile/Library/UserManagement"
    };
    static const char *tags[4] = { "pk", "uk", "kd", "ud" };
    char out[240];
    size_t used = (size_t)snprintf(out, sizeof(out), "R1");
    for (unsigned i = 0; i < 4; ++i) {
        struct stat st;
        int n;
        if (lstat(paths[i], &st) == 0)
            n = snprintf(out + used, sizeof(out) - used, "|%s=0:%lld:%o:%u:%u",
                         tags[i], (long long)st.st_size,
                         (unsigned)(st.st_mode & 07777),
                         (unsigned)st.st_uid, (unsigned)st.st_gid);
        else
            n = snprintf(out + used, sizeof(out) - used, "|%s=-1", tags[i]);
        if (n < 0 || used + (size_t)n >= sizeof(out)) break;
        used += (size_t)n;
    }
    a45_emit(out);
}

static void
a48_emit_bounded(const char *tag, const char *text)
{
    if (strlen(text) <= 179) {
        a45_emit(text);
    } else {
        unsigned used = 0;
        (void)a47_send_payload(tag, text, &used, 1700);
    }
}

static void
a43_report_life(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state,
                const struct preftrace_timebase *base)
{
    static const unsigned selected[] = { 2, 3, 5, 6, 7 };
    static const unsigned simple[] = { 0, 1 };
    static const char labels[] = "brusclmn";
    char out[2048];
    size_t used;
    int n;
    g_a46_sent_lsd = g_a46_sent_um = 0;
    g_a45_sent = 0;
    a48_poll_kmsg();
    a48_probe_mach();
    n = snprintf(out, sizeof(out), "Z0 %llu,%llu,%u,%u,%u,%u",
                 life->begin_ms, life->end_ms, life->polls, life->queue_errors,
                 life->count, life->dropped);
    if (n <= 0 || (size_t)n >= sizeof(out)) return;
    used = (size_t)n;
    for (unsigned j = 0; j < sizeof(selected)/sizeof(selected[0]); ++j)
        used = a48_append_state(out, sizeof(out), used, selected[j], false,
                                life, state, base);
    n = snprintf(out + used, sizeof(out) - used,
                 "|a%u,%u|g%u,%u|x%u,%u,%u,%u,%u|k%d,%d,%d,%d,%d,%d",
                 g_a45_early.abort_total, g_a45_late.abort_total,
                 g_a45_early.log_bytes, g_a45_late.log_bytes,
                 g_a48_sb_count, g_a48_session_len > 0, g_a48_ustacks_len > 0,
                 g_a48_cm_len > 0, g_a48_poll_count,
                 g_a48_mach[0], g_a48_mach[1], g_a48_mach[2],
                 g_a48_mach[3], g_a48_mach[4], g_a48_mach[5]);
    if (n > 0 && used + (size_t)n < sizeof(out)) used += (size_t)n;
    a48_emit_bounded("Z0", out);

    used = (size_t)snprintf(out, sizeof(out), "Z1");
    for (unsigned j = 0; j < sizeof(simple)/sizeof(simple[0]); ++j)
        used = a48_append_state(out, sizeof(out), used, simple[j], false,
                                life, state, base);
    unsigned exit_events = 0, sb_changes = 0;
    for (unsigned i = 0; i < life->count; ++i) {
        if (life->events[i].kind == 'E') ++exit_events;
        else if (life->events[i].service == 3) ++sb_changes;
    }
    n = snprintf(out + used, sizeof(out) - used, "|e%u,c%u", exit_events, sb_changes);
    if (n > 0 && used + (size_t)n < sizeof(out)) used += (size_t)n;
    for (unsigned i = 0; i < life->count; ++i) {
        const struct houji_late_event *e = &life->events[i];
        if (e->kind != 'E') continue;
        n = snprintf(out + used, sizeof(out) - used, "|E%c,%llu,%d,%x",
                     labels[e->service], e->ms, e->pid, e->data);
        if (n <= 0 || used + (size_t)n >= sizeof(out)) break;
        used += (size_t)n;
    }
    n = snprintf(out + used, sizeof(out) - used, "|l%u,%u",
                 life->launchd_mentions[6], life->launchd_mentions[7]);
    if (n > 0 && used + (size_t)n < sizeof(out)) used += (size_t)n;
    a48_emit_bounded("Z1", out);

    if (g_a48_sb_count > 0) {
        const struct a48_sb_event *e = &g_a48_sb[0];
        unsigned long long pc = 0, lr = 0, sp = 0, fp = 0;
        if (e->detail[0] != '\0') {
            pc = a48_hex_after(e->detail, "pc=0x");
            lr = a48_hex_after(e->detail, "lr=0x");
            sp = a48_hex_after(e->detail, "sp=0x");
            fp = a48_hex_after(e->detail, "fp=0x");
        }
        unsigned long long exit_ms = 0;
        unsigned data = 0;
        for (unsigned i = 0; i < life->count; ++i) {
            const struct houji_late_event *v = &life->events[i];
            if (v->kind == 'E' && v->service == 3 && v->pid == e->pid) {
                exit_ms = v->ms;
                data = v->data;
                break;
            }
        }
        if (exit_ms == 0 && fd_sb.pid == e->pid) {
            exit_ms = preftrace_millis(fd_sb.exit_tick, base);
            data = fd_sb.data;
        }
        n = snprintf(out, sizeof(out), "Z2 %u,%d,%u,%llu,%x,%u,%llx,%llx,%llx,%llx",
                     e->kind, e->pid, data, exit_ms, e->slide, e->nframes,
                     pc & 0xfffffffffULL, lr & 0xfffffffffULL,
                     sp & 0xfffffffffULL, fp & 0xfffffffffULL);
        if (n > 0 && (size_t)n < sizeof(out)) {
            used = (size_t)n;
            for (unsigned i = 0; i < e->nframes && i < 4; ++i) {
                n = snprintf(out + used, sizeof(out) - used, ",%llx",
                             e->frames[i] & 0xfffffffffULL);
                if (n <= 0 || used + (size_t)n >= sizeof(out)) break;
                used += (size_t)n;
            }
            a48_emit_bounded("Z2", out);
        }
    }
    if (a47_summary_for(&g_a45_late, 'L', 'l', out, sizeof(out)) ||
        a47_summary_for(&g_a45_early, 'E', 'l', out, sizeof(out)))
        a45_emit(out);
    if (a47_summary_for(&g_a45_late, 'L', 'u', out, sizeof(out)) ||
        a47_summary_for(&g_a45_early, 'E', 'u', out, sizeof(out)))
        a45_emit(out);
}

static void
a48_report_post(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state,
                const struct preftrace_timebase *base)
{
    char text[2048];
    unsigned used;
    (void)life; (void)state;
    (void)a46_add_stat;
    a48_poll_kmsg();
    g_a46_sent_lsd = g_a46_sent_um = 0;
    g_a47_session_sent = g_a47_ustacks_sent = 0;
    if (g_a48_ustacks_len > 0) {
        used = 0;
        a48_build_ustacks_summary(text, sizeof(text));
        (void)a47_send_payload("US", text, &used, 600);
    }
    if (preftrace_millis(mach_absolute_time(), base) < 292000 && g_a48_session_len > 0) {
        used = 0;
        (void)a47_send_payload("SS", g_a48_session, &used, 400);
    }
    if (preftrace_millis(mach_absolute_time(), base) < 296000 && g_a48_sb_count > 0) {
        used = 0;
        a48_build_sb_extra(text, sizeof(text));
        (void)a47_send_payload("SBX", text, &used, 420);
    }
    if (preftrace_millis(mach_absolute_time(), base) < 298000 && g_a48_cm_len > 0) {
        used = 0;
        (void)a47_send_payload("CM", g_a48_cm_log, &used, 280);
    }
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
    if (preftrace_millis(mach_absolute_time(), base) < 299000)
        a48_send_compact_stats();
}
'''
start = src.index('static void\na43_report_life(const struct houji_late_life *life,\n')
end = src.index('#endif\n\nstatic int observe_ufs_cache', start)
src = src[:start] + report_code + src[end:]

rep('    a43_report_life(&late_life, &userstate);',
    '    a43_report_life(&late_life, &userstate, &late_base);')
rep('    a47_report_post(&late_life, &userstate);',
    '    a48_report_post(&late_life, &userstate, &late_base);')

OUT.mkdir(exist_ok=True)
out = OUT/'houji-ram-data-init2.a48.c'
out.write_text(src)
print('A48_HELPER_STAGE1', out.stat().st_size)
