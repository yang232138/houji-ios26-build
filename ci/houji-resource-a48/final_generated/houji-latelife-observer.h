/* Keep the existing, permission-checked process watches through the late sample.
 * Only bounded lifecycle metadata is retained until the deferred report. */
enum { HoujiLateLifeCapacity = 64 };

struct houji_late_event {
    char kind;
    unsigned service;
    unsigned long long ms, previous_ms;
    int pid, next_pid;
    uint32_t flags, data;
    int bsd_error, parent, status, path_result;
};

#if defined(HOUJI_STOCK_LIFE_SUMMARY_TRIAL)
#include "houji-life-summary.h"
#endif

struct houji_late_life { struct waitio_interval on_um_exit;
#if defined(HOUJI_STOCK_LIFE_SUMMARY_TRIAL)
    struct houji_life_summary summary;
#else
    struct houji_late_event events[HoujiLateLifeCapacity];
    unsigned count, dropped;
#endif
    unsigned polls, queue_errors;
    unsigned seen_polls[HoujiServiceCount];
    unsigned late_changes[HoujiServiceCount], late_exits[HoujiServiceCount];
    unsigned long long first_seen_ms[HoujiServiceCount], last_seen_ms[HoujiServiceCount];
    unsigned lookup_errors[HoujiServiceCount];
    int current[HoujiServiceCount], watch_pid[HoujiServiceCount];
    int initial_watch[HoujiServiceCount], watch_error[HoujiServiceCount];
    unsigned long long begin_ms, end_ms;
    bool log_available, manifest_failure;
    unsigned launchd_mentions[HoujiServiceCount];
};

static void late_life_add(struct houji_late_life *life, const struct houji_late_event *event)
{
#if defined(HOUJI_STOCK_LIFE_SUMMARY_TRIAL)
    record_life_summary(&life->summary, event);
#else
    fd_event(event->service, event->pid, event->kind == 'E', event->flags, event->data);
    if (life->count == HoujiLateLifeCapacity) ++life->dropped;
    else life->events[life->count++] = *event;
#endif
}

static void late_life_identity(struct houji_late_event *event, const char *expected)
{
    if (event->pid <= 0) return;
    struct houji_proc_bsdshortinfo bsd = {0};
    errno = 0;
    if (proc_pidinfo(event->pid, HoujiPidShortBsdInfo, 0, &bsd, sizeof(bsd)) == (int)sizeof(bsd)) {
        event->parent = (int)bsd.ppid;
        event->status = (int)bsd.status;
    } else event->bsd_error = errno ? errno : -1;
    char path[PROC_PIDPATHINFO_MAXSIZE];
    errno = 0;
    if (proc_pidpath(event->pid, path, sizeof(path)) > 0)
        event->path_result = strcmp(path, expected) == 0 ? 1 : 2;
    else event->path_result = errno ? -errno : -1;
}

static void observe_late_life(const struct houji_userstate_snapshot *snapshot,
                              const struct preftrace_timebase *base, struct houji_late_life *life)
{
    const int queue = snapshot->lifecycle_queue;
    life->begin_ms = preftrace_millis(mach_absolute_time(), base);
    for (unsigned i = 0; i < HoujiServiceCount; ++i) {
        life->current[i] = snapshot->service[i].current_pid;
        life->watch_pid[i] = snapshot->service[i].active_watch_pid;
        life->initial_watch[i] = life->watch_pid[i];
        life->watch_error[i] = snapshot->service[i].watch_error;
    }
    unsigned long long previous_ms = life->begin_ms;
    while (base->denom && previous_ms < 230000) {
        const struct houji_timespec delay = {1, 0};
        struct houji_kevent events[16];
        int count = 0;
        if (queue >= 0) {
            count = kevent(queue, NULL, 0, events, 16, &delay);
            if (count < 0) { ++life->queue_errors; sleep(1); }
        } else sleep(1);
        const unsigned long long now = preftrace_millis(mach_absolute_time(), base);
        ++life->polls;
        for (int j = 0; j < count; ++j) {
            const uintptr_t slot = (uintptr_t)events[j].udata;
            if (!slot || slot > HoujiServiceCount) continue;
            const unsigned index = (unsigned)slot - 1;
            const int pid = (int)events[j].ident;
            if (events[j].flags & HoujiEventError) {
                life->watch_error[index] = (int)events[j].data;
                if (life->watch_pid[index] == pid) life->watch_pid[index] = 0;
                continue;
            }
            if (!(events[j].fflags & HoujiNoteExit)) continue;
            struct houji_late_event event = { .kind = 'E', .service = index, .ms = now,
                .previous_ms = previous_ms, .pid = pid, .flags = events[j].fflags,
                .data = (uint32_t)events[j].data };
            late_life_add(life, &event);
            ++life->late_exits[index];
            if (index == 2 && !life->on_um_exit.guest_ticks) sample_waitio(snapshot, &life->on_um_exit, true);
            if (life->watch_pid[index] == pid) life->watch_pid[index] = 0;
        }
        for (unsigned i = 0; i < HoujiServiceCount; ++i) {
            const int pid = find_stock_service(snapshot->service[i].path);
            if (pid < 0) { ++life->lookup_errors[i]; continue; }
            if (pid > 0) {
                ++life->seen_polls[i];
                if (!life->first_seen_ms[i]) life->first_seen_ms[i] = now;
                life->last_seen_ms[i] = now;
            }
            if (pid == life->current[i]) continue;
            struct houji_late_event event = { .kind = 'C', .service = i, .ms = now,
                .previous_ms = previous_ms, .pid = life->current[i], .next_pid = pid };
            late_life_identity(&event, snapshot->service[i].path);
            late_life_add(life, &event);
            ++life->late_changes[i];
            life->current[i] = pid;
            if (pid <= 0 || queue < 0 || pid == life->watch_pid[i]) continue;
            struct houji_kevent watch = {(uintptr_t)pid, HoujiProcessFilter,
                HoujiEventAdd | HoujiEventOneshot, HoujiNoteExit | HoujiNoteExitStatus | HoujiNoteExitDetail,
                0, (void *)(uintptr_t)(i + 1)};
            if (kevent(queue, &watch, 1, NULL, 0, NULL) < 0) life->watch_error[i] = errno;
            else { life->watch_pid[i] = pid; life->watch_error[i] = 0; }
        }
        previous_ms = now;
        a48_poll_kmsg();
    }
    fd_read(&fd_sb);
    fd_read(&fd_um);
    life->end_ms = preftrace_millis(mach_absolute_time(), base);
    if (queue >= 0) close(queue);

    /* The existing kernel log API can expose only a subset of launchd messages.
     * Record target-name mentions and the previously observed manifest error. */
    static char log[256 * 1024];
    const int length = proc_kmsgbuf(log, sizeof(log));
    if (length <= 0 || (size_t)length > sizeof(log)) return;
    log[length - 1] = '\0';
    life->log_available = true;
    life->manifest_failure = strstr(log, "Daemon failed to load persona manifest.") != NULL;
    for (char *line = log; *line;) {
        char *end = line;
        while (*end && *end != '\n') ++end;
        const bool more = *end == '\n';
        if (more) *end = '\0';
        if (strstr(line, "launchd")) {
            for (unsigned i = 0; i < HoujiServiceCount; ++i)
                if (strstr(line, snapshot->service[i].name)) ++life->launchd_mentions[i];
        }
        if (!more) break;
        line = end + 1;
    }
}

static void report_late_life(const struct houji_late_life *life,
                             const struct houji_userstate_snapshot *snapshot,
                             const struct waitio_interval *late)
{
    const char labels[] = "brusclmn";
    char out[180];
#if defined(HOUJI_STOCK_LIFE_SUMMARY_TRIAL)
    snprintf(out, sizeof(out), "Q4 %llu,%llu,%u,%u,%u,%x,%u,%u", life->begin_ms, life->end_ms,
        life->polls, life->queue_errors, life->summary.total, life->summary.active_mask,
        (unsigned)life->log_available, (unsigned)life->manifest_failure);
    HoujiCacheStatus(out);
    report_life_summary(&life->summary);
#else
    snprintf(out, sizeof(out), "Q1 %llu,%llu,%u,%u,%u,%u,%u,%u", life->begin_ms, life->end_ms,
        life->polls, life->queue_errors, life->count, life->dropped,
        (unsigned)life->log_available, (unsigned)life->manifest_failure);
    HoujiCacheStatus(out);
    /* Exit and lookup-change records precede repetitive resource counters. */
    for (unsigned i = 0; i < life->count; ++i) {
        const struct houji_late_event *e = &life->events[i];
        if (e->kind == 'E')
            snprintf(out, sizeof(out), "E1 %c,%llu,%llu,%d,%08x,%08x", labels[e->service],
                e->previous_ms, e->ms, e->pid, e->flags, e->data);
        else
            snprintf(out, sizeof(out), "C1 %c,%llu,%llu,%d,%d,%d,%d,%d,%d", labels[e->service],
                e->previous_ms, e->ms, e->pid, e->next_pid, e->bsd_error, e->parent, e->status, e->path_result);
        HoujiCacheStatus(out);
    }
#endif
    size_t used = (size_t)snprintf(out, sizeof(out), "Q2");
    for (unsigned i = 0; i < HoujiServiceCount; ++i) {
        const int n = snprintf(out + used, sizeof(out) - used, " %c,%d,%d,%d,%d,%u,%u", labels[i],
            snapshot->service[i].current_pid, life->initial_watch[i], life->current[i],
            life->watch_error[i], life->lookup_errors[i], life->launchd_mentions[i]);
        if (n < 0 || (size_t)n >= sizeof(out) - used) { HoujiCacheStatus("Q2 overflow"); return; }
        used += (size_t)n;
    }
    HoujiCacheStatus(out);
    used = (size_t)snprintf(out, sizeof(out), "Q3");
    for (unsigned i = 0; i < HoujiServiceCount; ++i) {
        const struct waitio_task_sample *s = &late->task[i];
        const struct waitio_task_sample *before = &snapshot->waitio[2].task[i];
        const bool same = !s->io_error && !before->io_error && before->io.start && before->io.start == s->io.start;
        const int n = snprintf(out + used, sizeof(out) - used, " %c,%d,%d,%d,%d,%d,%d,%u", labels[i],
            s->run.pid, s->run.threads, s->run.waiting, s->run.uninterruptible, s->run.errors,
            s->io_error, (unsigned)same);
        if (n < 0 || (size_t)n >= sizeof(out) - used) { HoujiCacheStatus("Q3 overflow"); return; }
        used += (size_t)n;
    }
    HoujiCacheStatus(out);
}
