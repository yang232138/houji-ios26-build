"""A4.3 candidate: report the already-captured late-life events and decouple
mount diagnostics from early process observation.

Run with the stage-lsd1 temporary work directory as argv[1].
Inputs: A4.2 final generated helper source and fresh generated headers.
"""
from pathlib import Path
import sys

T = Path(sys.argv[1]) / 'work'
ROOT = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
A42 = ROOT / 'work/a42/houji-ram-data-init2.a42.c'

def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError((old[:100], text.count(old)))
    return text.replace(old, new)

# Use the complete A4.2 helper as the input; the generated dependent headers
# (lsd service slots, late-life fields) come from the same stage-lsd1 run.
source = T / 'houji-ram-data-init2.c'
source.write_text(A42.read_text())

life = T / 'houji-latelife-observer.h'
s = life.read_text()
s = replace_once(s, '    const char labels[] = "brusc";', '    const char labels[] = "bruscl";')
life.write_text(s)

user = T / 'houji-userstate-observer.h'
s = user.read_text()
old = '''    userstate_data(snapshot->before, sizeof(snapshot->before), "t0");
    userstate_sample(queue, snapshot, false);
'''
new = old + '''#if defined(HOUJI_A43_EARLY_LIFECYCLE_TRIAL)
    /* Set up the kqueue watches before the (now quiet) md3 mount.  The
     * resource mount still occurs immediately: 5s after this sample rather
     * than after the original 90s observer loop. */
    observe_resource_mount();
#endif
'''
s = replace_once(s, old, new)
user.write_text(s)

s = source.read_text()
s = replace_once(s,
    '#include <stdbool.h>\n',
    '''#include <stdbool.h>

/* A4.3 diagnostic-only controls for this candidate helper. */
#define HOUJI_A43_EARLY_LIFECYCLE_TRIAL 1
#define HOUJI_A43_QUIET_RM 1
#define HOUJI_A43_LIFE_TRIAL 1
static void observe_resource_mount(void);
''')
s = replace_once(s,
    'static void resource_status_line(const char *line) { HoujiCacheStatus(line); }',
    '''static void resource_status_line(const char *line)
{
#if defined(HOUJI_A43_QUIET_RM)
    /* Do not put ~240 one-byte md2 status reads (~46 s) in front of the
     * lifecycle observer.  A4.2 already proved mount/file semantics; A4.3
     * relies on the existing a32 vfs/resource_read counters for regression. */
    (void)line;
#else
    HoujiCacheStatus(line);
#endif
}''')
old_block = '''#if defined(HOUJI_UFS_CACHE_TRIAL) && defined(HOUJI_STOCK_PID1_TRIAL)
    observe_resource_mount();
#endif
'''
new_block = '''#if defined(HOUJI_UFS_CACHE_TRIAL) && defined(HOUJI_STOCK_PID1_TRIAL) && !defined(HOUJI_A43_EARLY_LIFECYCLE_TRIAL)
    observe_resource_mount();
#endif
'''
s = replace_once(s, old_block, new_block)

marker = 'static int observe_ufs_cache(char **envp)\n'
assert s.count(marker) == 1
added = r'''#if defined(HOUJI_A43_LIFE_TRIAL)
enum { A43LogCapacity = 1, A43LogChars = 140 };
static char g_a43_log_lines[A43LogCapacity][A43LogChars];
static unsigned g_a43_log_shown, g_a43_log_matches, g_a43_log_bytes;

/* Read-only snapshot of the just-drained kernel log.  Keep at most two short
 * lines that mention lsd or a launchd error; this is a bounded diagnostic,
 * not a kernel log stream. */
static void a43_capture_log(void)
{
    static char log[256 * 1024];
    const int length = proc_kmsgbuf(log, sizeof(log));
    if (length <= 0 || (size_t)length > sizeof(log)) return;
    log[length - 1] = '\0';
    g_a43_log_bytes = (unsigned)length;
    for (char *line = log; *line;) {
        char *end = line;
        while (*end && *end != '\n') ++end;
        const bool more = *end == '\n';
        if (more) *end = '\0';
        if (strstr(line, "lsd") != NULL ||
            (strstr(line, "launchd") != NULL &&
             (strstr(line, "failed") != NULL || strstr(line, "error") != NULL ||
              strstr(line, "spawn") != NULL || strstr(line, "exec") != NULL))) {
            ++g_a43_log_matches;
            if (g_a43_log_shown < A43LogCapacity) {
                snprintf(g_a43_log_lines[g_a43_log_shown], A43LogChars, "%.130s", line);
                ++g_a43_log_shown;
            }
        }
        if (!more) break;
        line = end + 1;
    }
}

/* Q5 already reports life->count/dropped.  These explicit records are the
 * missing output path for the already-recorded late-life kqueue events. */
static void a43_report_life(const struct houji_late_life *life,
                            const struct houji_userstate_snapshot *state)
{
    char out[180];
    const struct houji_service_lifecycle *l = &state->service[5];
    snprintf(out, sizeof(out), "L1 %llu,%llu,%u,%u,%u,%u,%u,%u",
             life->begin_ms, life->end_ms, life->polls, life->queue_errors,
             life->count, life->dropped, (unsigned)life->log_available,
             (unsigned)life->manifest_failure);
    HoujiCacheStatus(out);
    /* L0 l: early phase: first_pid,last_pid,seen,changes,exits,query_errors,
     * first_exit_pid,last_exit_pid,watch_failures,watch_error,
     * first_flags,first_data,last_flags,last_data. */
    snprintf(out, sizeof(out), "L0 l,%d,%d,%u,%u,%u,%u,%d,%d,%u,%d,%08x,%08x,%08x,%08x",
             l->first_pid, l->last_pid, l->seen, l->changes, l->exits, l->query_errors,
             l->first_exit_pid, l->exit_pid, l->watch_failures, l->watch_error,
             l->first_event_flags, l->first_event_data, l->event_flags, l->event_data);
    HoujiCacheStatus(out);
    if (l->last_bsd_valid)
        snprintf(out, sizeof(out), "L2 l,1,%u,%u,%u,%u,%u,%u,%u",
                 l->last_bsd.pid, l->last_bsd.ppid, l->last_bsd.status,
                 l->last_bsd.uid, l->last_bsd.gid, l->last_bsd.ruid, l->last_bsd.rgid);
    else
        snprintf(out, sizeof(out), "L2 l,0");
    HoujiCacheStatus(out);
    /* L3 l: current,initial_watch,late_watch,watch_error,lookup_errors,
     * launchd_mentions,seen_polls,late_changes,late_exits,first_seen,last_seen. */
    snprintf(out, sizeof(out), "L3 l,%d,%d,%d,%d,%u,%u,%u,%u,%u,%llu,%llu",
             life->current[5], life->initial_watch[5], life->watch_pid[5],
             life->watch_error[5], life->lookup_errors[5], life->launchd_mentions[5],
             life->seen_polls[5], life->late_changes[5], life->late_exits[5],
             life->first_seen_ms[5], life->last_seen_ms[5]);
    HoujiCacheStatus(out);
    const char labels[] = "bruscl";
    for (unsigned i = 0; i < life->count; ++i) {
        const struct houji_late_event *e = &life->events[i];
        if (e->service != 5) continue;
        if (e->kind == 'E')
            snprintf(out, sizeof(out), "E1 %c,%llu,%llu,%d,%08x,%08x",
                     labels[e->service], e->previous_ms, e->ms, e->pid, e->flags, e->data);
        else
            snprintf(out, sizeof(out), "C1 %c,%llu,%llu,%d,%d,%d,%d,%d,%d",
                     labels[e->service], e->previous_ms, e->ms, e->pid, e->next_pid,
                     e->bsd_error, e->parent, e->status, e->path_result);
        HoujiCacheStatus(out);
    }
    snprintf(out, sizeof(out), "G0 %u,%u,%u", g_a43_log_bytes, g_a43_log_matches, g_a43_log_shown);
    HoujiCacheStatus(out);
    for (unsigned i = 0; i < g_a43_log_shown; ++i) {
        snprintf(out, sizeof(out), "G1 %s", g_a43_log_lines[i]);
        HoujiCacheStatus(out);
    }
}
#endif

'''
s = replace_once(s, marker, added + marker)

call = '''    observe_late_life(&userstate, &late_base, &late_life);
'''
newcall = call + '''#if defined(HOUJI_A43_LIFE_TRIAL)
    a43_capture_log();
#endif
'''
s = replace_once(s, call, newcall)
fd_call = '    fd_report(&late_life, &late_base, display, late_display, &userstate, &late_resources);\n'
assert s.count(fd_call) == 1
tail = fd_call + '    HoujiCacheThawAll();\n'
assert s.count(tail) == 1
s = replace_once(s, tail, tail + '''#if defined(HOUJI_A43_LIFE_TRIAL)
    /* Keep the reliable W/D/S0 stream first and thaw the stock tasks before
     * the extra records.  The compact lifecycle records are deferred only
     * until after fd_report (A4.1 finished it near 268s). */
    a43_report_life(&late_life, &userstate);
#endif
''')
source.write_text(s)
print('A43_PATCHED', source.stat().st_size)
