/* Late observation only. A busy service cannot consume another service's slot.
 * The first exit remains exact. Subsequent events contribute to counters. */
struct houji_life_totals {
    struct houji_late_event first_exit;
    unsigned exits, segv, abrt, no_status, changes, positive_matches;
    unsigned long long last_exit_ms, first_match_ms, first_loss_ms;
    int first_match_pid, loss_bsd_error, loss_path_result;
    int manifest_marker, persona_stat;
};

struct houji_life_summary {
    struct houji_life_totals service[HoujiServiceCount];
    unsigned total, active_mask;
};

/* A global ring marker has no PID attribution. Sample just once per target
 * on exit receipt. The path check reports metadata availability only. */
static void observe_exit_markers(struct houji_life_totals *totals)
{
    static char log[256 * 1024];
    struct stat info;
    errno = 0;
    if (lstat("/private/var/keybags/persona.kb", &info) != 0)
        totals->persona_stat = errno ? errno : -1;
    int bytes = proc_kmsgbuf(log, sizeof(log) - 1);
    if (bytes <= 0 || (size_t)bytes >= sizeof(log)) {
        totals->manifest_marker = -1;
        return;
    }
    log[bytes] = '\0';
    totals->manifest_marker = strstr(log, "Daemon failed to load persona manifest.") != NULL;
}

static void record_life_summary(struct houji_life_summary *summary, const struct houji_late_event *event)
{
    struct houji_life_totals *totals = &summary->service[event->service];
    summary->active_mask |= 1u << event->service;
    ++summary->total;
    if (event->kind == 'C') {
        ++totals->changes;
        if (event->next_pid > 0) {
            if (!totals->positive_matches) {
                totals->first_match_ms = event->ms;
                totals->first_match_pid = event->next_pid;
            }
            ++totals->positive_matches;
        } else if (!totals->first_loss_ms) {
            totals->first_loss_ms = event->ms;
            totals->loss_bsd_error = event->bsd_error;
            totals->loss_path_result = event->path_result;
        }
        return;
    }
    if (!totals->exits) {
        totals->first_exit = *event;
        totals->manifest_marker = -2;
        totals->persona_stat = -2;
        if (event->service == 2 || event->service == 3) observe_exit_markers(totals);
    }
    ++totals->exits;
    totals->last_exit_ms = event->ms;
    if (!(event->flags & HoujiNoteExitStatus)) ++totals->no_status;
    else if ((event->data & 0x7f) == 11) ++totals->segv;
    else if ((event->data & 0x7f) == 6) ++totals->abrt;
}

static void report_life_summary(const struct houji_life_summary *summary)
{
    const char labels[] = "brusclmn";
    char out[180];
    for (unsigned i = 0; i < HoujiServiceCount; ++i) {
        const struct houji_life_totals *t = &summary->service[i];
        if (!t->exits) continue;
        const struct houji_late_event *e = &t->first_exit;
        snprintf(out, sizeof(out), "E1 %c,%llu,%llu,%d,%08x,%08x", labels[i],
            e->previous_ms, e->ms, e->pid, e->flags, e->data);
        HoujiCacheStatus(out);
    }
    for (unsigned i = 0; i < HoujiServiceCount; ++i) {
        if (!(summary->active_mask & (1u << i))) continue;
        const struct houji_life_totals *t = &summary->service[i];
        const int n = snprintf(out, sizeof(out),
            "S1 %c,%u,%u,%u,%u,%llu,%u,%u,%llu,%d,%llu,%d,%d,%d,%d",
            labels[i], t->exits, t->segv, t->abrt, t->no_status, t->last_exit_ms,
            t->changes, t->positive_matches, t->first_match_ms, t->first_match_pid,
            t->first_loss_ms, t->loss_bsd_error, t->loss_path_result,
            t->exits ? t->manifest_marker : -2, t->exits ? t->persona_stat : -2);
        HoujiCacheStatus(n > 0 && (size_t)n < sizeof(out) ? out : "S1 overflow");
    }
}
