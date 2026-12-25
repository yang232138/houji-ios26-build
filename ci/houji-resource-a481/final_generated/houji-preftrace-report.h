/* Compact versioned reports for the existing checked COM3 status channel.
 * Keep the legacy reporter as fallback if a snapshot cannot be represented. */

static void report_preftrace_display(char *snapshot, const char *tag)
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
        report_display_stage(snapshot);
        return;
    }
    char out[180];
    snprintf(out, sizeof(out), "%s %s,%u,%llu,%llu,%llx,%llx,%u,%u,%u,%u,%u,%u,%llu,%llu",
        tag, node, published, opens, clients, methods_in, methods_out, sp, sc, sa, creations, bb, sb, swaps, copies);
    HoujiCacheStatus(out);
}

static void report_preftrace_userstate(const struct houji_userstate_snapshot *snapshot)
{
    char lifecycle[180];
    size_t used = (size_t)snprintf(lifecycle, sizeof(lifecycle), "L1");
    const char labels[] = "brusclmn";
    for (unsigned i = 0; i < HoujiServiceCount; ++i) {
        const struct houji_service_lifecycle *s = &snapshot->service[i];
        if (!s->current_pid || s->current_pid != s->first_pid || s->current_pid != s->last_pid ||
            s->changes || s->watch_failures || s->watch_error || s->exits || s->query_errors ||
            !s->last_bsd_valid || s->last_bsd.status != 2 ||
            s->first_task_pid != s->current_pid || s->last_task_pid != s->current_pid) {
            report_userstate(snapshot);
            return;
        }
        const int n = snprintf(lifecycle + used, sizeof(lifecycle) - used, " %c=%d,%u,%u,%lld,%lld,%lld,%d",
            labels[i], s->current_pid, s->seen, s->watched,
            (long long)s->last_task.messages_sent - s->first_task.messages_sent,
            (long long)s->last_task.messages_received - s->first_task.messages_received,
            (long long)s->last_task.syscalls_mach - s->first_task.syscalls_mach,
            s->last_task.threadnum);
        if (n < 0 || (size_t)n >= sizeof(lifecycle) - used) {
            report_userstate(snapshot);
            return;
        }
        used += (size_t)n;
    }
    char before[4][32], after[4][32], out[180];
    if (sscanf(snapshot->before, "USERDATA t0 keybags=%31s persona=%31s prefs=%31s manager=%31s",
               before[0], before[1], before[2], before[3]) != 4 ||
        sscanf(snapshot->after, "USERDATA t90 keybags=%31s persona=%31s prefs=%31s manager=%31s",
               after[0], after[1], after[2], after[3]) != 4) {
        report_userstate(snapshot);
        return;
    }
    bool same = true;
    for (unsigned i = 0; i < 4; ++i) if (strcmp(before[i], after[i])) same = false;
    if (same) {
        snprintf(out, sizeof(out), "U1 %s,%s,%s,%s = %d,%u,%u,%u", before[0], before[1], before[2], before[3],
                 snapshot->queue_error, snapshot->queue_read_errors, (unsigned)snapshot->kernel_log_available,
                 (unsigned)snapshot->manifest_failure_logged);
        HoujiCacheStatus(out);
    } else {
        HoujiCacheStatus(snapshot->before);
        HoujiCacheStatus(snapshot->after);
        snprintf(out, sizeof(out), "W1 %d,%u,%u,%u", snapshot->queue_error, snapshot->queue_read_errors,
                 (unsigned)snapshot->kernel_log_available, (unsigned)snapshot->manifest_failure_logged);
        HoujiCacheStatus(out);
    }
    HoujiCacheStatus(lifecycle);
}

#if !defined(HOUJI_STOCK_WAITIO_TRIAL)
static void report_um_wait(const struct houji_userstate_snapshot *snapshot)
{
    char out[180];
    size_t used = (size_t)snprintf(out, sizeof(out), "M1");
    for (unsigned i = 0; i < 3; ++i) {
        const struct um_wait_sample *s = &snapshot->um_wait[i];
        const int n = snprintf(out + used, sizeof(out) - used, " %d,%d,%d,%d,%d,%d,%d,%u,%d,%d,%d",
            s->pid, s->threads, s->waiting, s->uninterruptible, s->idle, s->max_sleep, s->errors,
            (unsigned)s->task_valid, s->pageins, s->faults, s->received);
        if (n < 0 || (size_t)n >= sizeof(out) - used) {
            HoujiCacheStatus("M1 overflow");
            return;
        }
        used += (size_t)n;
    }
    HoujiCacheStatus(out);
}
#else
/* Align the guest sample clock with the first verified host status request.
 * Only public counters and bounded scalar snapshots are transmitted. */
static void report_waitio_anchor(const struct houji_userstate_snapshot *snapshot)
{
    struct preftrace_timebase base = {0};
    (void)mach_timebase_info(&base);
    uint32_t page_size = 0;
    uint64_t mem_size = 0;
    size_t sz = sizeof(page_size), ms = sizeof(mem_size);
    int geometry_error = 0;
    if (sysctlbyname("hw.pagesize", &page_size, &sz, NULL, 0) != 0 || sz != sizeof(page_size) ||
        sysctlbyname("hw.memsize", &mem_size, &ms, NULL, 0) != 0 || ms != sizeof(mem_size))
        geometry_error = errno ? errno : -1;
    char out[180];
    const unsigned long long anchor = preftrace_millis(mach_absolute_time(), &base);
    snprintf(out, sizeof(out), "A1 %llu,%llu,%llu,%llu,%u,%u,%u,%d,%d,%d,%u,%llx,%d,%u",
        preftrace_millis(snapshot->waitio[0].guest_ticks, &base),
        preftrace_millis(snapshot->waitio[1].guest_ticks, &base),
        preftrace_millis(snapshot->waitio[2].guest_ticks, &base), anchor,
        snapshot->waitio[0].available_pages, snapshot->waitio[1].available_pages, snapshot->waitio[2].available_pages,
        snapshot->waitio[0].memory_error, snapshot->waitio[1].memory_error, snapshot->waitio[2].memory_error,
        page_size, (unsigned long long)mem_size, geometry_error, (unsigned)(base.denom != 0));
    HoujiCacheStatus(out);
}

#if defined(HOUJI_STOCK_WAITLATE_TRIAL)
#if defined(HOUJI_STOCK_LATE_LIFE_TRIAL)
#include "houji-latelife-observer.h"
#else
#include "houji-waitlate-compact.h"
#endif
#else
static void report_waitio_tasks(const struct houji_userstate_snapshot *snapshot)
{
    const char labels[] = "brusclmn";
    for (unsigned i = 0; i < HoujiServiceCount; ++i) {
        char out[180];
        size_t used = (size_t)snprintf(out, sizeof(out), "I1 %c:0", labels[i]);
        uint64_t first_start = snapshot->waitio[0].task[i].io.start;
        for (unsigned j = 0; j < 3; ++j) {
            const struct waitio_task_sample *s = &snapshot->waitio[j].task[i];
            const struct um_wait_sample *r = &s->run;
            const unsigned same = first_start && !s->io_error && s->io.start == first_start;
            char sample[120];
            const int n = snprintf(sample, sizeof(sample),
                " %d,%d,%d,%d,%d,%d,%u,%d,%u,%x,%llx,%llx,%x",
                r->pid, r->threads, r->waiting, r->uninterruptible, r->idle, r->errors,
                (unsigned)r->task_valid, s->io_error, same, (unsigned)r->pageins,
                (unsigned long long)s->io.diskread, (unsigned long long)s->io.footprint, (unsigned)r->received);
            if (n < 0 || (size_t)n >= sizeof(sample)) {
                HoujiCacheStatus("I1 overflow");
                return;
            }
            if ((size_t)n >= sizeof(out) - used) {
                HoujiCacheStatus(out);
                used = (size_t)snprintf(out, sizeof(out), "I1 %c:%u", labels[i], j);
            }
            for (int k = 0; k <= n; ++k) out[used + (size_t)k] = sample[k];
            used += (size_t)n;
        }
        HoujiCacheStatus(out);
    }
}
#endif
#endif
