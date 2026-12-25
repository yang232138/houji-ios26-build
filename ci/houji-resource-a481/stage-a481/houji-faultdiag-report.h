static int gfx_bytes;
/* Decode only numeric fields. The transport takes two requests per character. */
static void fd_send(const char *line, int n, int cap, const char *overflow)
{
    gfx_bytes += (n > 0 && n <= cap ? n : 16) + 2;
    HoujiCacheStatus((n > 0 && n <= cap) ? line : overflow);
}

static void fd_display(char *snapshot, const char *tag)
{
    const char *fb = strstr(snapshot, "HOUJI26 FRAMEBUFFER:");
    const char *display = strstr(snapshot, "HOUJI26 DISPLAY STARTUP:");
    const char *surface = strstr(snapshot, "IOSURFACE published=");
    unsigned long long swaps, copies, opens, clients, methods_in, methods_out;
    unsigned published, sp, sc, sa, creations, bb, sb;
    char node[16];
    if (!fb || !display || !surface ||
        sscanf(fb, "HOUJI26 FRAMEBUFFER: swaps=%llu CPU-copies=%llu", &swaps, &copies) != 2 ||
        sscanf(display, "HOUJI26 DISPLAY STARTUP: node=%15s published=%u logical=%*ux%*u open-attempts=%llu clients=%llu methods=%llx/%llx",
               node, &published, &opens, &clients, &methods_in, &methods_out) != 6 ||
        sscanf(surface, "IOSURFACE published=%u clients=%u attempts=%u creates=%u backboard=%u springboard=%u",
               &sp, &sc, &sa, &creations, &bb, &sb) != 6) {
        char err[30]; int length = snprintf(err, sizeof(err), "%s missing", tag); fd_send(err, length, 29, "D? missing");
        return;
    }
    char out[180];
    int n = snprintf(out, sizeof(out), "%s %s,%u,%llu,%llu,%llx,%llx,%u,%u,%u,%u,%u,%u,%llu,%llu",
        tag, node, published, opens, clients, methods_in, methods_out, sp, sc, sa, creations, bb, sb, swaps, copies);
    fd_send(out,n,179,"D? overflow");
}
static void fd_exit_line(char which, const struct fd_target *t, const struct preftrace_timebase *base)
{
    char out[96];
    int n = snprintf(out, sizeof(out), "X1 %c,%d,%llu,%llu,%x,%x", which, t->pid,
        preftrace_millis(t->seen_tick, base), preftrace_millis(t->exit_tick, base), t->flags, t->data);
    fd_send(out, n, 48, "X1 overflow");
}

static void fd_report(const struct houji_late_life *life, const struct preftrace_timebase *base,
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
