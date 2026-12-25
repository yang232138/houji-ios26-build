/* Ordinary CFPreferences transaction for an isolated diagnostic domain.
 * Run only after the original display snapshot, in a fresh mobile child.
 * The probe records results and file metadata; it never reads other domains. */

#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
extern uint64_t mach_absolute_time(void);
struct preftrace_timebase { uint32_t numer, denom; };
extern int mach_timebase_info(struct preftrace_timebase *);
extern int sscanf(const char *, const char *, ...) __attribute__((format(scanf, 2, 3)));
#endif

#if !defined(HOUJI_STOCK_WAITIO_TRIAL)
extern void *dlopen(const char *, int);
extern void *dlsym(void *, const char *);
extern uid_t getuid(void);
extern uid_t geteuid(void);
extern gid_t getgid(void);
extern gid_t getegid(void);
extern int setgid(gid_t);
extern int setuid(uid_t);
extern int setgroups(int, const gid_t *);

static const char preference_file[] =
    "/private/var/mobile/Library/Preferences/org.unixnu.houji.diagnostic.prefdir20261219.plist";
static const char preference_helper[] = "/usr/appleinternal/sbin/launchd.houji-data";

#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
extern int pipe(int [2]);
extern long write(int, const void *, size_t);
extern int fcntl(int, int, ...);

struct preftrace_event { uint64_t tick; uint32_t stage; int32_t value; };
struct preftrace_run {
    int pid, status, error;
    uint64_t start, end;
    unsigned count;
    struct preftrace_event events[24];
};
static struct preftrace_run trace_writer, trace_reader;
static int trace_fd = -1;
static char trace_ring_before[256 * 1024], trace_ring_after[256 * 1024];
static bool trace_ring_before_valid, trace_ring_after_valid;

static void preftrace_mark(uint32_t stage, int32_t value)
{
    if (trace_fd < 0) return;
    const struct preftrace_event event = {mach_absolute_time(), stage, value};
    (void)write(trace_fd, &event, sizeof(event));
}

static bool preftrace_ring(char *log, size_t capacity)
{
    const int length = proc_kmsgbuf(log, (uint32_t)capacity);
    if (length <= 0 || (size_t)length > capacity) return false;
    log[length - 1] = '\0';
    return true;
}

static void preftrace_collect(struct preftrace_run *trace, int fd, int status)
{
    trace->status = status;
    trace->end = mach_absolute_time();
    size_t bytes = 0;
    while (bytes < sizeof(trace->events)) {
        const long n = read(fd, (char *)trace->events + bytes, sizeof(trace->events) - bytes);
        if (n == 0) break;
        if (n < 0) {
            if (errno != 35) trace->error = errno;
            break;
        }
        bytes += (size_t)n;
    }
    if (bytes % sizeof(trace->events[0])) trace->error = -1;
    trace->count = (unsigned)(bytes / sizeof(trace->events[0]));
    close(fd);
}
#define PREF_MARK(stage, value) preftrace_mark((stage), (value))
#else
#define PREF_MARK(stage, value) ((void)0)
#endif

static int preference_probe_main(bool writer)
{
    PREF_MARK(4, 0);
    struct statfs data;
    struct stat info;
    if (getuid() != 501 || geteuid() != 501 || getgid() != 501 || getegid() != 501 ||
        statfs("/private/var/mobile/Library/Preferences", &data) != 0 || !is_ram_data(&data) ||
        lstat("/private/var/mobile/Library/Preferences", &info) != 0 ||
        !S_ISDIR(info.st_mode) || info.st_uid != 501 || info.st_gid != 501) return 16;
    if (writer && (lstat(preference_file, &info) == 0 || errno != 2)) return 17;
    PREF_MARK(5, 0);
    alarm(12);
    PREF_MARK(6, 0);
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 2);
    PREF_MARK(7, cf != NULL);
    if (!cf) return 13;
    typedef const void *CFObject;
    CFObject (*make_string)(CFObject, const char *, uint32_t) = dlsym(cf, "CFStringCreateWithCString");
    void (*set_value)(CFObject, CFObject, CFObject, CFObject, CFObject) = dlsym(cf, "CFPreferencesSetValue");
    unsigned char (*sync)(CFObject, CFObject, CFObject) = dlsym(cf, "CFPreferencesSynchronize");
    CFObject (*copy_value)(CFObject, CFObject, CFObject, CFObject) = dlsym(cf, "CFPreferencesCopyValue");
    unsigned char (*equal)(CFObject, CFObject) = dlsym(cf, "CFEqual");
    void (*release)(CFObject) = dlsym(cf, "CFRelease");
    const CFObject *current_user = dlsym(cf, "kCFPreferencesCurrentUser");
    const CFObject *any_host = dlsym(cf, "kCFPreferencesAnyHost");
    if (!make_string || !set_value || !sync || !copy_value || !equal || !release ||
        !current_user || !any_host || !*current_user || !*any_host) return 13;
    PREF_MARK(8, 0);
    const CFObject domain = make_string(NULL, "org.unixnu.houji.diagnostic.prefdir20261219", 0x08000100);
    const CFObject key = make_string(NULL, "diagnostic-sentinel", 0x08000100);
    const CFObject sentinel = make_string(NULL, "houji-prefdir-test", 0x08000100);
    if (!domain || !key || !sentinel) return 14;
    if (writer) {
        PREF_MARK(9, 0);
        set_value(key, sentinel, domain, *current_user, *any_host);
        PREF_MARK(10, 0);
        PREF_MARK(11, 0);
        const bool saved = sync(domain, *current_user, *any_host) != 0;
        PREF_MARK(12, saved);
        return saved ? 0 : 10;
    }
    PREF_MARK(11, 0);
    const bool loaded = sync(domain, *current_user, *any_host) != 0;
    PREF_MARK(12, loaded);
    if (!loaded) return 10;
    PREF_MARK(13, 0);
    CFObject actual = copy_value(key, domain, *current_user, *any_host);
    const bool matches = actual && equal(actual, sentinel);
    PREF_MARK(14, matches);
    if (actual) release(actual);
    if (!matches) return 11;
    set_value(key, NULL, domain, *current_user, *any_host);
    PREF_MARK(15, 0);
    const bool cleaned = sync(domain, *current_user, *any_host) != 0;
    PREF_MARK(16, cleaned);
    return cleaned ? 0 : 12;
}

static int run_preference_child(bool writer)
{
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
    struct preftrace_run *trace = writer ? &trace_writer : &trace_reader;
    int fds[2];
    trace->start = mach_absolute_time();
    if (pipe(fds) != 0) {
        trace->error = errno; trace->status = -trace->error; trace->end = mach_absolute_time();
        return trace->status;
    }
    /* Nonblocking reader. The tiny stage records fit in the pipe buffer. */
    if (fcntl(fds[0], 4 /* F_SETFL */, 4 /* O_NONBLOCK */) < 0) {
        trace->error = errno;
        close(fds[0]); close(fds[1]);
        trace->status = -trace->error; trace->end = mach_absolute_time();
        return trace->status;
    }
#endif
    const int child = fork();
    if (child < 0) {
        const int error = errno;
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
        trace->error = error;
        trace->status = -error; trace->end = mach_absolute_time();
        close(fds[0]); close(fds[1]);
#endif
        return -error;
    }
    if (child == 0) {
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
        close(fds[0]);
        trace_fd = fds[1];
        PREF_MARK(1, 0);
#endif
        if (setgroups(0, NULL) || setgid(501) || setuid(501)) _exit(15);
        PREF_MARK(2, 0);
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
        char fd_arg[16];
        snprintf(fd_arg, sizeof(fd_arg), "%d", trace_fd);
        char *args[] = {(char *)preference_helper,
                        writer ? "--prefdir-write" : "--prefdir-read", fd_arg, NULL};
#else
        char *args[] = {(char *)preference_helper,
                        writer ? "--prefdir-write" : "--prefdir-read", NULL};
#endif
        char *env[] = {"HOME=/private/var/mobile", "USER=mobile", "LOGNAME=mobile",
                       "PATH=/usr/bin:/bin:/usr/sbin:/sbin", NULL};
        PREF_MARK(3, 0);
        execve(args[0], args, env);
        PREF_MARK(17, errno);
        _exit(126);
    }
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
    trace->pid = child;
    close(fds[1]);
#endif
    int status = 0;
    int outcome = -1000;
    for (unsigned attempt = 0; attempt < 14; ++attempt) {
        int result = wait4(child, &status, 1 /* WNOHANG */, NULL);
        if (result == child) { outcome = status; break; }
        if (result < 0 && errno != 4) { outcome = -errno; break; }
        sleep(1);
    }
    if (outcome == -1000) {
        (void)kill(child, 9); /* Only our own timed-out test child. */
        (void)wait4(child, &status, 0, NULL);
    }
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
    preftrace_collect(trace, fds[0], outcome);
#endif
    return outcome;
}

static void observe_preference_transaction(char *out, size_t capacity)
{
    struct houji_proc_taskinfo before = {0}, after = {0};
    const int first = find_stock_service("/usr/sbin/cfprefsd");
    const bool first_valid = first > 0 &&
        proc_pidinfo(first, HoujiPidTaskInfo, 0, &before, sizeof(before)) == (int)sizeof(before);
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
    trace_ring_before_valid = preftrace_ring(trace_ring_before, sizeof(trace_ring_before));
#endif
    const int writer = run_preference_child(true);
    char file[32];
    userstate_path(file, sizeof(file), preference_file);
    const int reader = writer == 0 ? run_preference_child(false) : -1001;
    const int last = find_stock_service("/usr/sbin/cfprefsd");
    const bool comparable = first_valid && first == last &&
        proc_pidinfo(last, HoujiPidTaskInfo, 0, &after, sizeof(after)) == (int)sizeof(after);
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
    trace_ring_after_valid = preftrace_ring(trace_ring_after, sizeof(trace_ring_after));
    snprintf(out, capacity, "P1 %d,%d,%s,%d,%d,%lld,%lld,%u", writer, reader, file, first, last,
             comparable ? (long long)after.messages_sent - before.messages_sent : 0,
             comparable ? (long long)after.messages_received - before.messages_received : 0,
             (unsigned)comparable);
#else
    snprintf(out, capacity, "PREFTEST write=%d read=%d file=%s daemon=%d:%d ipc=%lld:%lld valid=%u",
             writer, reader, file, first, last,
             comparable ? (long long)after.messages_sent - before.messages_sent : 0,
             comparable ? (long long)after.messages_received - before.messages_received : 0,
             (unsigned)comparable);
#endif
}
#endif /* !HOUJI_STOCK_WAITIO_TRIAL */

/* Public libproc thread state. Only counts are reported, without thread IDs,
 * addresses, thread names, stack data, task ports, or wait-object inspection. */
#if !defined(HOUJI_STOCK_WAITLATE_TRIAL)
static void observe_thread_states(const struct houji_userstate_snapshot *snapshot, char *out, size_t capacity)
{
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
    const char *const short_names[] = {"b", "r", "u", "s", "c"};
    size_t used = (size_t)snprintf(out, capacity, "T1");
#else
    const char *const short_names[] = {"bb", "rb", "um", "sb", "cf"};
    size_t used = (size_t)snprintf(out, capacity, "THREADS t90 r:w:u:o:e");
#endif
    for (unsigned i = 0; i < HoujiServiceCount && used < capacity; ++i) {
        unsigned counts[5] = {0};
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
        unsigned idle = 0;
        int max_sleep = 0;
#endif
        const int pid = snapshot->service[i].current_pid;
        uint64_t threads[64];
        const int bytes = pid > 0 ? proc_pidinfo(pid, 6, 0, threads, sizeof(threads)) : -1;
        if (bytes <= 0 || bytes > (int)sizeof(threads) || bytes % sizeof(threads[0])) {
            ++counts[4];
        } else {
            for (unsigned t = 0; t < (unsigned)bytes / sizeof(threads[0]); ++t) {
                struct houji_proc_threadinfo info;
                if (proc_pidinfo(pid, 5, threads[t], &info, sizeof(info)) != (int)sizeof(info)) {
                    ++counts[4];
                } else {
                    if (info.run_state == 1) ++counts[0];
                    else if (info.run_state == 3) ++counts[1];
                    else if (info.run_state == 4) ++counts[2];
                    else ++counts[3];
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
                    if (info.flags & 2) ++idle;
                    if (info.sleep_time > max_sleep) max_sleep = info.sleep_time;
#endif
                }
            }
        }
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
        const int written = snprintf(out + used, capacity - used, " %s=%u,%u,%u,%u,%u,%u,%d",
            short_names[i], counts[0], counts[1], counts[2], counts[3], counts[4], idle, max_sleep);
#else
        const int written = snprintf(out + used, capacity - used, " %s=%u:%u:%u:%u:%u",
            short_names[i], counts[0], counts[1], counts[2], counts[3], counts[4]);
#endif
        if (written < 0) break;
        used += (size_t)written;
    }
}
#endif

#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
static unsigned long long preftrace_millis(uint64_t tick, const struct preftrace_timebase *base)
{
    if (!base->denom) return 0;
    return (tick / base->denom * base->numer) / 1000000;
}

#if !defined(HOUJI_STOCK_WAITIO_TRIAL)
static void report_preftrace_run(char name, const struct preftrace_run *trace)
{
    struct preftrace_timebase base = {0};
    (void)mach_timebase_info(&base);
    char out[180];
    snprintf(out, sizeof(out), "P2 %c=%d,%d,%llu,%llu,%u,%d,%u", name, trace->pid, trace->status,
             preftrace_millis(trace->start, &base),
             preftrace_millis(trace->end >= trace->start ? trace->end - trace->start : 0, &base),
             trace->count, trace->error, (unsigned)(base.denom != 0));
    HoujiCacheStatus(out);
    for (unsigned start = 0; start < trace->count; start += 8) {
        size_t used = (size_t)snprintf(out, sizeof(out), "P3 %c", name);
        for (unsigned i = start; i < trace->count && i < start + 8 && used < sizeof(out); ++i) {
            const struct preftrace_event *event = &trace->events[i];
            const unsigned long long elapsed = preftrace_millis(
                event->tick >= trace->start ? event->tick - trace->start : 0, &base);
            const int n = snprintf(out + used, sizeof(out) - used, " %u,%llu,%d",
                                   event->stage, elapsed, event->value);
            if (n < 0 || (size_t)n >= sizeof(out) - used) break;
            used += (size_t)n;
        }
        HoujiCacheStatus(out);
    }
}

struct preftrace_faults {
    unsigned pac_total, writer, reader, other, xpc, backboard;
    unsigned long long writer_esr, reader_esr, other_esr;
    int other_pid;
};

static struct preftrace_faults preftrace_faults(const char *log, bool valid)
{
    struct preftrace_faults result = {0};
    if (!valid) return result;
    const char *line = log;
    while ((line = strstr(line, "HOUJI PAC1 p=")) != NULL) {
        int pid;
        unsigned long long esr;
        if (sscanf(line, "HOUJI PAC1 p=%d esr=%llx", &pid, &esr) == 2) {
            ++result.pac_total;
            if (pid == trace_writer.pid && pid > 0) { ++result.writer; result.writer_esr = esr; }
            else if (pid == trace_reader.pid && pid > 0) { ++result.reader; result.reader_esr = esr; }
            else { ++result.other; result.other_pid = pid; result.other_esr = esr; }
        }
        ++line;
    }
    for (line = log; (line = strstr(line, "HOUJI XPC p=")) != NULL; ++line) ++result.xpc;
    for (line = log; (line = strstr(line, "HOUJI26 BACKBOARDD FIRST FAULT")) != NULL; ++line)
        ++result.backboard;
    return result;
}

static void report_preftrace_faults(void)
{
    struct preftrace_faults before = preftrace_faults(trace_ring_before, trace_ring_before_valid);
    struct preftrace_faults after = preftrace_faults(trace_ring_after, trace_ring_after_valid);
    char out[180];
    snprintf(out, sizeof(out), "F1 %u,%u,%u,%u,%u,%u,%u,%u,%llx,%llx,%u,%u,%d,%llx,%u,%u",
        (unsigned)trace_ring_before_valid, (unsigned)trace_ring_after_valid, before.pac_total, after.pac_total,
        before.writer, after.writer, before.reader, after.reader, after.writer_esr, after.reader_esr,
        before.other, after.other, after.other_pid, after.other_esr, after.xpc, after.backboard);
    HoujiCacheStatus(out);
}
#endif /* !HOUJI_STOCK_WAITIO_TRIAL */
#endif
