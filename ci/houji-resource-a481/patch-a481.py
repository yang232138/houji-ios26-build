#!/usr/bin/env python3
"""A4.8.1: minimal changes on top of the A4.7 verified helper."""
from pathlib import Path

ROOT = Path(r'D:\Codex\2026-12-18\14-houji-sm8650-ios-26-6')
STAGE = ROOT/'work/a481/stage-a481'

def rep(path, old, new, count=1):
    s = path.read_text()
    assert s.count(old) == count, (path.name, s.count(old), old[:120])
    path.write_text(s.replace(old, new))

# ---- SpringBoard userabort + detail parser (A4.8.1 only) ----
p = STAGE/'houji-faultdiag-parse.h'
rep(p, '''struct fd_result {
    unsigned count, bad, nframes;
    unsigned long long code0, code1, pc, lr, sp, slide, frames[4];
};''', '''struct fd_result {
    unsigned count, bad, nframes;
    unsigned long long code0, code1, pc, lr, sp, fp, slide, frames[4];
};''')
rep(p, '''static void fd_record(struct fd_result *slot, const struct fd_result *r, int valid)
{''', '''static int fd_detail_line(const char *p, const char *end, struct fd_result *r)
{
    return fd_take(&p, end, " pc=") && fd_hex(&p, end, &r->pc) &&
        fd_take(&p, end, " lr=") && fd_hex(&p, end, &r->lr) &&
        fd_take(&p, end, " sp=") && fd_hex(&p, end, &r->sp) &&
        fd_take(&p, end, " fp=") && fd_hex(&p, end, &r->fp) &&
        p == end;
}

static void fd_record(struct fd_result *slot, const struct fd_result *r, int valid)
{''')
rep(p, '''        } else if (fd_take(&p, end, "userabort: usermanagerd[") && fd_pid(&p, end, um_pid)) {
            const int valid = complete && fd_abort_line(p, end, &candidate);
            fd_record(um, &candidate, valid);
        }
''', '''        } else if (fd_take(&p, end, "userabort: usermanagerd[") && fd_pid(&p, end, um_pid)) {
            const int valid = complete && fd_abort_line(p, end, &candidate);
            fd_record(um, &candidate, valid);
        } else if (fd_take(&p, end, "userabort: SpringBoard[") && fd_pid(&p, end, sb_pid)) {
            const int valid = complete && fd_abort_line(p, end, &candidate);
            fd_record(sb, &candidate, valid);
        } else if (fd_take(&p, end, "userabort_detail: SpringBoard[") && fd_pid(&p, end, sb_pid)) {
            struct fd_result detail = {0};
            if (complete && fd_detail_line(p, end, &detail) && sb->count == 1 && !sb->bad) {
                sb->pc = detail.pc;
                sb->lr = detail.lr;
                sb->sp = detail.sp;
                sb->fp = detail.fp;
            }
        }
''')

# ---- fd_report: one compact F1 (with fp + bounded four frames), compact S0 for five services, no B0 ----
f = STAGE/'houji-faultdiag-report.h'
s = f.read_text()
start = s.index('static void fd_report(')
new_report = r'''static void fd_report(const struct houji_late_life *life, const struct preftrace_timebase *base,
                      char *early, char *late,
                      const struct houji_userstate_snapshot *state, const struct waitio_interval *last)
{
    char out[196];
    const struct fd_result *s = &fd_sb.trace;
    int n;
    const bool unique = s->count == 1 && !s->bad && fd_sb.changes <= 1 && fd_sb.exits <= 1;
    if (unique) {
        n = snprintf(out, sizeof(out),
            "F1 %d,%llx,%llx,%llx,%llx,%llx,%u",
            fd_sb.pid, s->slide, s->pc & 0xfffffffffULL, s->lr & 0xfffffffffULL,
            s->sp & 0xfffffffffULL, s->fp & 0xfffffffffULL, s->nframes);
        for (unsigned i = 0; n > 0 && i < s->nframes && i < 4; ++i) {
            const int add = snprintf(out + n, sizeof(out) - n, ",%llx",
                                     s->frames[i] & 0xfffffffffULL);
            if (add <= 0 || n + add >= (int)sizeof(out)) break;
            n += add;
        }
    } else {
        n = snprintf(out, sizeof(out), "F0 %d,%llu,%u,%d,%u,%u,%u,%u",
            fd_sb.pid, preftrace_millis(fd_sb.read_tick, base), fd_sb.attempts,
            fd_sb.error, s->count, s->bad, fd_sb.changes, fd_sb.exits);
    }
    fd_send(out, n, 170, "F0 overflow");
    if (unique && (s->code0 || s->code1)) {
        n = snprintf(out, sizeof(out), "F3 %llx,%llx", s->code0, s->code1);
        fd_send(out, n, 64, "F3 overflow");
    }
    fd_exit_line('s', &fd_sb, base);
    fd_display(early, "D1");
    fd_display(late, "D2");
    fd_exit_line('u', &fd_um, base);
    n = snprintf(out, sizeof(out), "Q5 %llu,%llu,%u,%u,%u,%u,%u,%u,%u,%u",
                 life->begin_ms, life->end_ms, life->polls, life->queue_errors,
                 life->count, life->dropped, fd_sb.attempts, fd_um.attempts, fd_sb.other, fd_um.other);
    fd_send(out, n, 64, "Q5 overflow");
    static const unsigned s0_ids[] = { 2, 3, 5, 6, 7 };
    for (unsigned k = 0; k < sizeof(s0_ids)/sizeof(s0_ids[0]); ++k) {
        const unsigned i = s0_ids[k];
        const struct houji_service_lifecycle *svc = &state->service[i];
        const unsigned early_seen = svc->seen;
        const unsigned late_seen = life->seen_polls[i];
        const unsigned ever = (early_seen || late_seen) ? 1U : 0U;
        unsigned state_code = 0;
        if (ever) {
            if (life->current[i] > 0) state_code = 1;
            else if (svc->exits + life->late_exits[i] > 0) state_code = 2;
            else state_code = 3;
        }
        unsigned long long first_ms = 0, last_ms = 0;
        if (svc->first_seen_tick) first_ms = preftrace_millis(svc->first_seen_tick, base);
        if (late_seen) {
            if (!first_ms) first_ms = life->first_seen_ms[i];
            last_ms = life->last_seen_ms[i];
        } else if (svc->last_seen_tick) {
            last_ms = preftrace_millis(svc->last_seen_tick, base);
        }
        if (!first_ms) first_ms = last_ms;
        const char label = i == 3 ? 's' : (i == 5 ? 'l' : (i == 6 ? 'm' : (i == 7 ? 'n' : 'u')));
        n = snprintf(out, sizeof(out), "S0 %c,%u,%d,%llu,%llu,%u,%u",
                     label, state_code, life->current[i], first_ms, last_ms,
                     svc->changes + life->late_changes[i],
                     svc->exits + life->late_exits[i]);
        fd_send(out, n, 64, "S0 overflow");
    }
    const struct waitio_interval *samples[] = { &state->waitio[2], last, &life->on_um_exit };
    const unsigned order[] = { 3, 0, 1, 2 };
    for (unsigned k = 0; k < 3; ++k) {
        const struct waitio_interval *v = samples[k];
        if (!v->guest_ticks) continue;
        n = snprintf(out, sizeof(out), "W%u %llu", k + 1, preftrace_millis(v->guest_ticks, base));
        for (unsigned j = 0; j < 4 && n > 0 && n < 180; ++j) {
            const unsigned id = order[j];
            const struct waitio_task_sample *a = &v->task[id];
            const struct um_wait_sample *r = &a->run;
            if (r->pid <= 0) {
                n += snprintf(out + n, sizeof(out) - n, " %s", r->pid ? "?" : "-");
                continue;
            }
            const unsigned flags = (!r->task_valid ? 1U : 0U) | (r->errors ? 2U : 0U) |
                (r->threads >= 64 ? 4U : 0U) | (a->io_error ? 8U : 0U) |
                ((life->late_changes[id] || life->late_exits[id]) ? 16U : 0U);
            const unsigned states = ((unsigned)r->running << 24) |
                ((unsigned)r->waiting << 16) | ((unsigned)r->uninterruptible << 8) |
                (unsigned)r->other;
            n += snprintf(out + n, sizeof(out) - n, " %x,%x,%x,%x,%x,%x,%llx",
                (unsigned)r->pid, flags, states, (unsigned)r->pageins,
                (unsigned)r->sent, (unsigned)r->received,
                (unsigned long long)preftrace_millis(a->io.user + a->io.system, base));
        }
        if (preftrace_millis(mach_absolute_time(), base) >= 279000 || gfx_bytes + n > 650) {
            HoujiCacheStatus("W! limit");
            break;
        }
        fd_send(out, n, 179, "W! overflow");
    }
    if (preftrace_millis(mach_absolute_time(), base) < 288000) HoujiCacheStatus("MOUNT PASS canonical");
}
'''
f.write_text(s[:start] + new_report)

# ---- helper source: H0, H1, U2 summary and revised post ----
p = STAGE/'houji-ram-data-init2.c'
s = p.read_text()
rep(p, '''    alarm(0);
#endif
#if defined(HOUJI_UFS_CACHE_TRIAL) && defined(HOUJI_STOCK_PID1_TRIAL) && !defined(HOUJI_A43_EARLY_LIFECYCLE_TRIAL)
''', '''    alarm(0);
#endif
    /* A4.8.1: independent liveness record before any optional diagnostic. */
    HoujiCacheStatus("H0 helper entered");
#if defined(HOUJI_UFS_CACHE_TRIAL) && defined(HOUJI_STOCK_PID1_TRIAL) && !defined(HOUJI_A43_EARLY_LIFECYCLE_TRIAL)
''')
s = p.read_text()
start = s.index('static void\na43_report_life')
end = s.index('#endif\n\nstatic int observe_ufs_cache', start)
new_report_functions = r'''static void
a43_report_life(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state)
{
    char out[240];
    (void)life; (void)state;
    (void)a47_send_payload;
    g_a46_sent_lsd = g_a46_sent_um = 0;
    g_a45_sent = 0;
    a45_emit("H1 report start");
    if (a47_summary_for(&g_a45_late, 'L', 'l', out, sizeof(out)) ||
        a47_summary_for(&g_a45_early, 'E', 'l', out, sizeof(out))) {
        a45_emit(out);
    }
    if (a47_summary_for(&g_a45_late, 'L', 'u', out, sizeof(out)) ||
        a47_summary_for(&g_a45_early, 'E', 'u', out, sizeof(out))) {
        a45_emit(out);
    }
}

static unsigned long long
a481_hex_after(const char *line, const char *key)
{
    const char *p = strstr(line, key);
    unsigned long long value = 0;
    if (p != NULL) (void)sscanf(p + strlen(key), "%llx", &value);
    return value;
}

static const char *
a481_line_end(const char *p)
{
    while (*p && *p != '\n') ++p;
    return p;
}

static unsigned
a481_parse_ustack_values(const char *line, unsigned long long *v, unsigned maxn)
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
a481_build_ustacks_summary(const char *text, char *out, size_t cap)
{
    static const char *names[2] = { "usermanagerd", "lsd" };
    static const char labels[2] = { 'u', 'l' };
    size_t used = (size_t)snprintf(out, cap, "U2");
    for (unsigned which = 0; which < 2; ++which) {
        char needle[64];
        snprintf(needle, sizeof(needle), "ustacks: %s[", names[which]);
        const char *h = strstr(text, needle);
        if (h == NULL) {
            const int n = snprintf(out + used, cap - used, ";%c,-", labels[which]);
            if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
            continue;
        }
        int pid = 0;
        (void)sscanf(h + strlen(needle), "%d", &pid);
        const unsigned long long slide = a481_hex_after(h, "shared cache slide 0x");
        const char *end = a481_line_end(h);
        unsigned nv = 0;
        unsigned long long values[2];
        if (*end == '\n') nv = a481_parse_ustack_values(end + 1, values, 2);
        int n = snprintf(out + used, cap - used, ";%c,%d,%llx,%u", labels[which], pid, slide, nv);
        if (n <= 0 || used + (size_t)n >= cap) continue;
        used += (size_t)n;
        for (unsigned j = 0; j < nv; ++j) {
            n = snprintf(out + used, cap - used, ",%llx", values[j] & 0xfffffffffULL);
            if (n <= 0 || used + (size_t)n >= cap) break;
            used += (size_t)n;
        }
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
    const char *ustacks = g_a45_late.ustacks[0] != '\0' ?
        g_a45_late.ustacks : g_a45_early.ustacks;
    a481_build_ustacks_summary(ustacks, out, sizeof(out));
    a45_emit(out);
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
s = s[:start] + new_report_functions + s[end:]
p.write_text(s)
print('A481_PATCHED', p.stat().st_size)
