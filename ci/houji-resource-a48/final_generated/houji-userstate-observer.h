/* Diagnostic-only observation using Darwin's normal libproc and kqueue APIs.
 * No task ports, process memory, bootstrap check-in, or credential contents. */

enum {
    HoujiProcessFilter = -5,
    HoujiEventAdd = 0x0001,
    HoujiEventOneshot = 0x0010,
    HoujiEventError = 0x4000,
    HoujiNoteExit = 0x80000000u,
    HoujiNoteExitStatus = 0x04000000u,
    HoujiNoteExitDetail = 0x02000000u,
    HoujiPidShortBsdInfo = 13,
    HoujiPidTaskInfo = 4,
#if defined(HOUJI_STOCK_PREFS_TRIAL)
    HoujiServiceCount = 8,
#else
    HoujiServiceCount = 4,
#endif
};

#pragma pack(push, 4)
struct houji_kevent {
    uintptr_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    intptr_t data;
    void *udata;
};
#pragma pack(pop)

struct houji_timespec { long tv_sec, tv_nsec; };
struct houji_proc_bsdshortinfo {
    uint32_t pid, ppid, pgid, status;
    char comm[16];
    uint32_t flags, uid, gid, ruid, rgid, svuid, svgid, rfu;
};

_Static_assert(sizeof(struct houji_kevent) == 32, "Darwin arm64 kevent ABI");
_Static_assert(sizeof(struct houji_proc_bsdshortinfo) == 64, "Darwin short BSD info ABI");
int kqueue(void);
int kevent(int, const struct houji_kevent *, int, struct houji_kevent *, int,
           const struct houji_timespec *);

struct houji_service_lifecycle {
    const char *name;
    const char *path;
    int first_pid, last_pid, current_pid;
    unsigned seen, changes, query_errors;
    unsigned watched, watch_failures, exits;
    int watch_error, exit_pid, first_exit_pid;
#if defined(HOUJI_STOCK_LATE_LIFE_TRIAL)
    int active_watch_pid;
#endif
    uint32_t event_flags, event_data, first_event_flags, first_event_data;
    struct houji_proc_taskinfo first_task, last_task;
    int first_task_pid, last_task_pid;
    struct houji_proc_bsdshortinfo last_bsd;
    bool last_bsd_valid;
    unsigned long long first_seen_tick, last_seen_tick;
};

#if defined(HOUJI_STOCK_PREFDIR_TRIAL)
struct houji_proc_threadinfo {
    uint64_t user_time, system_time;
    int32_t usage, policy, run_state, flags, sleep_time, curpri, priority, maxpriority;
    char name[64];
};
_Static_assert(sizeof(struct houji_proc_threadinfo) == 112, "Darwin proc_threadinfo ABI");
#endif

#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
struct um_wait_sample {
    int pid, threads, running, waiting, uninterruptible, other, idle, max_sleep, errors;
    int32_t pageins, faults, received, sent;
    bool task_valid;
};
#endif

#if defined(HOUJI_STOCK_WAITIO_TRIAL)
/* Public proc_pid_rusage v2 structure, no UUID or process memory reported. */
struct houji_rusage_v2 {
    uint8_t uuid[16];
    uint64_t user, system, idle_wakeups, interrupt_wakeups, pageins, wired, resident, footprint;
    uint64_t start, exit, child_user, child_system, child_idle, child_interrupt, child_pageins, child_elapsed;
    uint64_t diskread, diskwrite;
};
_Static_assert(sizeof(struct houji_rusage_v2) == 160, "Darwin rusage_info_v2 ABI");
_Static_assert(offsetof(struct houji_rusage_v2, diskread) == 144, "Darwin diskio ABI");
extern int proc_pid_rusage(int, int, void *);
extern uint64_t mach_absolute_time(void);
struct waitio_task_sample {
    struct um_wait_sample run;
    struct houji_rusage_v2 io;
    int io_error;
};
struct waitio_interval {
    uint64_t guest_ticks;
    uint32_t available_pages;
    int memory_error;
    struct waitio_task_sample task[HoujiServiceCount];
};
#endif

struct houji_userstate_snapshot {
    struct houji_service_lifecycle service[HoujiServiceCount];
    char before[180], after[180];
    int queue_error;
    unsigned queue_read_errors;
    bool manifest_failure_logged;
    bool kernel_log_available;
#if defined(HOUJI_STOCK_LATE_LIFE_TRIAL)
    int lifecycle_queue;
#endif
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
    struct um_wait_sample um_wait[3];
#endif
#if defined(HOUJI_STOCK_WAITIO_TRIAL)
    struct waitio_interval waitio[3];
#endif
};

static void userstate_path(char *out, size_t capacity, const char *path)
{
    struct stat info;
    if (lstat(path, &info) != 0) {
        snprintf(out, capacity, "e%d", errno);
        return;
    }
    /* Record only existence, type, numeric ownership and mode. */
    snprintf(out, capacity, "%o:%u:%u", info.st_mode, info.st_uid, info.st_gid);
}

static void userstate_data(char *out, size_t capacity, const char *stage)
{
    char keybags[32], persona[32], preferences[32], manager[32];
    userstate_path(keybags, sizeof(keybags), "/private/var/keybags");
    userstate_path(persona, sizeof(persona), "/private/var/keybags/persona.kb");
    userstate_path(preferences, sizeof(preferences), "/private/var/mobile/Library/Preferences");
    userstate_path(manager, sizeof(manager), "/private/var/mobile/Library/UserManagement");
    snprintf(out, capacity, "USERDATA %s keybags=%s persona=%s prefs=%s manager=%s",
             stage, keybags, persona, preferences, manager);
}

#include "houji-faultdiag.h"
static void userstate_events(int queue, struct houji_userstate_snapshot *snapshot)
{
    if (queue < 0) return;
    const struct houji_timespec immediate = {0, 0};
    struct houji_kevent events[16];
    const int count = kevent(queue, NULL, 0, events, 16, &immediate);
    if (count < 0) {
        ++snapshot->queue_read_errors;
        return;
    }
    for (int i = 0; i < count; ++i) {
        const uintptr_t index = (uintptr_t)events[i].udata;
        if (index == 0 || index > HoujiServiceCount) continue;
        struct houji_service_lifecycle *service = &snapshot->service[index - 1];
        if (events[i].flags & HoujiEventError) {
            ++service->watch_failures;
            service->watch_error = (int)events[i].data;
        } else if (events[i].fflags & HoujiNoteExit) {
#if defined(HOUJI_STOCK_LATE_LIFE_TRIAL)
            if (service->active_watch_pid == (int)events[i].ident) service->active_watch_pid = 0;
#endif
            ++service->exits;
            fd_event((unsigned)index - 1, (int)events[i].ident, true, events[i].fflags, (uint32_t)events[i].data);
            service->exit_pid = (int)events[i].ident;
            service->event_flags = events[i].fflags;
            service->event_data = (uint32_t)events[i].data;
            if (service->exits == 1) {
                service->first_exit_pid = service->exit_pid;
                service->first_event_flags = service->event_flags;
                service->first_event_data = service->event_data;
            }
        }
    }
}

static void userstate_sample(int queue, struct houji_userstate_snapshot *snapshot, bool final)
{
    userstate_events(queue, snapshot);
    for (unsigned index = 0; index < HoujiServiceCount; ++index) {
        struct houji_service_lifecycle *service = &snapshot->service[index];
        const int pid = find_stock_service(service->path);
        if (pid < 0) { ++service->query_errors; continue; }
        if (pid != service->current_pid && service->current_pid > 0) ++service->changes;
        const bool new_pid = pid > 0 && pid != service->current_pid;
        if (pid != service->current_pid) fd_event(index, service->current_pid, false, 0, 0);
        service->current_pid = pid;
        if (pid <= 0) continue;
        ++service->seen;
        const unsigned long long seen_tick = mach_absolute_time();
        if (!service->first_seen_tick) service->first_seen_tick = seen_tick;
        service->last_seen_tick = seen_tick;
        if (!service->first_pid) {
            service->first_pid = pid;
            if (proc_pidinfo(pid, HoujiPidTaskInfo, 0, &service->first_task,
                             sizeof(service->first_task)) == (int)sizeof(service->first_task)) {
                service->first_task_pid = pid;
            }
        }
        service->last_pid = pid;
        if (new_pid && queue >= 0) {
            struct houji_kevent event = {(uintptr_t)pid, HoujiProcessFilter,
                HoujiEventAdd | HoujiEventOneshot,
                HoujiNoteExit | HoujiNoteExitStatus | HoujiNoteExitDetail, 0,
                (void *)(uintptr_t)(index + 1)};
            if (kevent(queue, &event, 1, NULL, 0, NULL) < 0) {
                ++service->watch_failures;
                service->watch_error = errno;
            } else {
                ++service->watched;
#if defined(HOUJI_STOCK_LATE_LIFE_TRIAL)
                service->active_watch_pid = pid;
#endif
            }
        }
        if (final) {
            service->last_bsd_valid = proc_pidinfo(pid, HoujiPidShortBsdInfo, 0,
                &service->last_bsd, sizeof(service->last_bsd)) == (int)sizeof(service->last_bsd);
            if (proc_pidinfo(pid, HoujiPidTaskInfo, 0, &service->last_task,
                             sizeof(service->last_task)) == (int)sizeof(service->last_task)) {
                service->last_task_pid = pid;
            }
        }
    }
    a48_poll_kmsg();
}

#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
static void sample_um_wait(int pid, struct um_wait_sample *sample)
{
    sample->pid = pid;
    if (pid <= 0) { ++sample->errors; return; }
    struct houji_proc_taskinfo task;
    if (proc_pidinfo(pid, HoujiPidTaskInfo, 0, &task, sizeof(task)) == (int)sizeof(task)) {
        sample->task_valid = true;
        sample->pageins = task.pageins;
        sample->faults = task.faults;
        sample->received = task.messages_received; sample->sent = task.messages_sent;
    } else ++sample->errors;
    uint64_t threads[64];
    const int bytes = proc_pidinfo(pid, 6, 0, threads, sizeof(threads));
    if (bytes <= 0 || bytes > (int)sizeof(threads) || bytes % sizeof(threads[0])) {
        ++sample->errors;
        return;
    }
    sample->threads = bytes / (int)sizeof(threads[0]);
    for (int i = 0; i < sample->threads; ++i) {
        struct houji_proc_threadinfo info;
        if (proc_pidinfo(pid, 5, threads[i], &info, sizeof(info)) != (int)sizeof(info)) {
            ++sample->errors;
            continue;
        }
        if (info.run_state == 1) ++sample->running;
        else if (info.run_state == 3) ++sample->waiting;
        else if (info.run_state == 4) ++sample->uninterruptible;
        else ++sample->other;
        if (info.flags & 2) ++sample->idle;
        if (info.sleep_time > sample->max_sleep) sample->max_sleep = info.sleep_time;
    }
}
#endif

#if defined(HOUJI_STOCK_WAITIO_TRIAL)
static void sample_waitio(const struct houji_userstate_snapshot *snapshot, struct waitio_interval *interval, bool refresh)
{
    interval->guest_ticks = mach_absolute_time();
    size_t length = sizeof(interval->available_pages);
    if (sysctlbyname("kern.memorystatus_available_pages", &interval->available_pages, &length, NULL, 0) != 0)
        interval->memory_error = errno;
    else if (length != sizeof(interval->available_pages)) interval->memory_error = -1;
    for (unsigned i = 0; i < HoujiServiceCount; ++i) {
        struct waitio_task_sample *sample = &interval->task[i];
        const int pid = refresh ? find_stock_service(snapshot->service[i].path) : snapshot->service[i].current_pid;
        sample_um_wait(pid, &sample->run);
        if (pid <= 0) sample->io_error = -1;
        else if (proc_pid_rusage(pid, 2 /* RUSAGE_INFO_V2 */, &sample->io) != 0)
            sample->io_error = errno ? errno : -2;
    }
}
#endif

static void observe_userstate(struct houji_userstate_snapshot *snapshot)
{
    snapshot->service[0].name = "backboardd";
    snapshot->service[0].path = "/usr/libexec/backboardd";
    snapshot->service[1].name = "runningboardd";
    snapshot->service[1].path = "/usr/libexec/runningboardd";
    snapshot->service[2].name = "usermanagerd";
    snapshot->service[2].path = "/usr/libexec/usermanagerd";
    snapshot->service[3].name = "SpringBoard";
    snapshot->service[3].path = "/System/Library/CoreServices/SpringBoard.app/SpringBoard";
#if defined(HOUJI_STOCK_PREFS_TRIAL)
    snapshot->service[4].name = "cfprefsd";
    snapshot->service[4].path = "/usr/sbin/cfprefsd";
    snapshot->service[5].name = "lsd";
    snapshot->service[5].path = "/usr/libexec/lsd";
    snapshot->service[6].name = "containermanagerd";
    snapshot->service[6].path = "/usr/libexec/containermanagerd";
    snapshot->service[7].name = "containermanagerd_system";
    snapshot->service[7].path = "/usr/libexec/containermanagerd_system";
#endif
    const int queue = kqueue();
    if (queue < 0) snapshot->queue_error = errno;
    userstate_data(snapshot->before, sizeof(snapshot->before), "t0");
    userstate_sample(queue, snapshot, false);
#if defined(HOUJI_A43_EARLY_LIFECYCLE_TRIAL)
    /* Set up the kqueue watches before the (now quiet) md3 mount.  The
     * resource mount still occurs immediately: 5s after this sample rather
     * than after the original 90s observer loop. */
    observe_resource_mount();
#endif
    for (unsigned interval = 1; interval <= 9; ++interval) {
        unsigned remaining = 10;
        while (remaining) remaining = sleep(remaining);
        userstate_sample(queue, snapshot, interval == 9);
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
        if (interval % 3 == 0) {
#if defined(HOUJI_STOCK_WAITIO_TRIAL)
            sample_waitio(snapshot, &snapshot->waitio[interval / 3 - 1], false);
#else
            sample_um_wait(snapshot->service[2].current_pid, &snapshot->um_wait[interval / 3 - 1]);
#endif
        }
#endif
    }
    userstate_events(queue, snapshot);
#if defined(HOUJI_STOCK_LATE_LIFE_TRIAL)
    snapshot->lifecycle_queue = queue;
#else
    if (queue >= 0) close(queue);
#endif
    userstate_data(snapshot->after, sizeof(snapshot->after), "t90");
    static char log[256 * 1024];
    const int length = proc_kmsgbuf(log, sizeof(log));
    if (length > 0 && (size_t)length <= sizeof(log)) {
        log[length - 1] = '\0';
        snapshot->kernel_log_available = true;
        snapshot->manifest_failure_logged = strstr(log, "Daemon failed to load persona manifest.") != NULL;
    }
}

static void report_userstate(const struct houji_userstate_snapshot *snapshot)
{
    char status[180];
    HoujiCacheStatus(snapshot->before);
    HoujiCacheStatus(snapshot->after);
    snprintf(status, sizeof(status), "USERWATCH kqueue=%d read-errors=%u log=%u persona-fault=%u",
             snapshot->queue_error, snapshot->queue_read_errors,
             (unsigned)snapshot->kernel_log_available, (unsigned)snapshot->manifest_failure_logged);
    HoujiCacheStatus(status);
    for (unsigned index = 0; index < HoujiServiceCount; ++index) {
        const struct houji_service_lifecycle *s = &snapshot->service[index];
        const int used = snprintf(status, sizeof(status),
                 "LIFE %s first=%d last=%d now=%d seen=%u ch=%u watch=%u err=%u:%d exits=%u qerr=%u",
                 s->name, s->first_pid, s->last_pid, s->current_pid, s->seen, s->changes,
                 s->watched, s->watch_failures, s->watch_error, s->exits, s->query_errors);
        if (used > 0 && (size_t)used < sizeof(status) && s->last_bsd_valid &&
            s->last_task_pid && s->first_task_pid == s->last_task_pid) {
            snprintf(status + used, sizeof(status) - (size_t)used, " stat=%u ipc=%lld:%lld mach=%lld th=%d",
                     s->last_bsd.status,
                     (long long)s->last_task.messages_sent - s->first_task.messages_sent,
                     (long long)s->last_task.messages_received - s->first_task.messages_received,
                     (long long)s->last_task.syscalls_mach - s->first_task.syscalls_mach, s->last_task.threadnum);
        }
        HoujiCacheStatus(status);
        if (s->exits) {
            snprintf(status, sizeof(status), "UIEXIT %s first=%d:%08x:%08x last=%d:%08x:%08x",
                     s->name, s->first_exit_pid, s->first_event_flags, s->first_event_data,
                     s->exit_pid, s->event_flags, s->event_data);
            HoujiCacheStatus(status);
        }
    }
}
