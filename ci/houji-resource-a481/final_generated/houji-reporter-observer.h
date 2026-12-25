#ifndef HOUJI_REPORTER_OBSERVER_H
#define HOUJI_REPORTER_OBSERVER_H

/* ReportCrash diagnosis.  This code only reads the report tree and sends a
 * selected copy over the existing verified status-chunk transport.  The
 * allocation/data blocks used for report transport are protocol symbols, not
 * modified cache contents. */

#include <stdint.h>
#include <stddef.h>

typedef struct houji_opaque_dir DIR;
struct dirent {
    uint64_t d_ino;
    uint64_t d_seekoff;
    uint16_t d_reclen;
    uint16_t d_namlen;
    uint8_t d_type;
    char d_name[1024];
};
DIR *opendir(const char *);
struct dirent *readdir(DIR *);
int closedir(DIR *);
int chmod(const char *, mode_t);
int chown(const char *, uid_t, gid_t);
size_t strlen(const char *);
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
void *memchr(const void *, int, size_t);
char *strrchr(const char *, int);
int strncmp(const char *, const char *, size_t);

extern uint64_t mach_absolute_time(void);
extern int compress2(unsigned char *, unsigned long *, const unsigned char *, unsigned long, int);
extern unsigned long crc32(unsigned long, const unsigned char *, unsigned int);
extern int sysctl(int *, unsigned int, void *, size_t *, void *, size_t);
void HoujiCacheReportValue(unsigned);
void HoujiCacheReportEnd(void);
void HoujiCacheReportSeparator(void);

#define HOUJI_REPORTER_S_ISREG(mode) (((mode) & 0170000) == 0100000)

static unsigned reporter_prepare_report_dirs(void)
{
    static const struct {
        const char *path;
        uid_t uid;
        gid_t gid;
        mode_t mode;
    } dirs[] = {
        { "/private/var/mobile/Library/Logs", 501, 501, 0775 },
        { "/private/var/mobile/Library/Logs/CrashReporter", 501, 501, 0775 },
        { "/private/var/mobile/Library/Logs/CrashReporter/DiagnosticLogs", 501, 501, 0770 },
        { "/private/var/logs", 0, 0, 0755 },
        { "/private/var/logs/WindowServer", 501, 501, 0755 },
        { "/private/var/logs/mediaserverd", 501, 501, 0755 },
        { "/private/var/logs/hidfw-crashlogs", 501, 501, 0755 },
        { "/private/var/logs/Baseband", 0, 0, 0755 },
        { "/private/var/logs/CrashReporter", 0, 0, 0755 },
        { "/private/var/logs/DiagnosticReports", 0, 0, 0755 },
        { "/private/var/logs/AppleSupport", 0, 0, 0755 },
        { "/private/var/db/diagnostics", 272, 272, 0751 },
        { "/private/var/db/analyticsd", 0, 0, 0755 },
        { "/private/var/preferences", 0, 0, 0755 },
        { "/private/var/preferences/Logging", 0, 0, 0755 },
        { "/private/var/preferences/Logging/Processes", 0, 0, 0755 },
        { "/private/var/preferences/Logging/Subsystems", 0, 0, 0755 },
        { "/private/var/mobile/Library/Logs/DiagnosticReports", 501, 501, 0755 },
        { "/private/var/mobile/Library/Logs/AppleSupport", 501, 501, 0755 },
        { "/private/var/mobile/Library/OSAnalytics", 501, 501, 0755 },
        { "/private/var/mobile/Library/OSAnalytics/Preferences", 501, 501, 0755 },
        { "/private/var/root/Library", 0, 0, 0755 },
        { "/private/var/root/Library/Logs", 0, 0, 0755 },
        { "/private/var/root/Library/Logs/DiagnosticReports", 0, 0, 0755 },
        { "/private/var/installd", 33, 33, 0755 },
        { "/private/var/installd/Library", 33, 33, 0755 },
        { "/private/var/installd/Library/Caches", 33, 33, 0755 },
        { "/private/var/installd/Library/Caches/com.apple.containermanagerd", 33, 33, 0755 },
        { "/private/var/empty", 0, 0, 0755 },
        { "/private/var/mobile/Containers", 501, 501, 0755 },
        { "/private/var/mobile/Containers/Bundle", 501, 501, 0755 },
        { "/private/var/mobile/Containers/Data", 501, 501, 0755 },
        { "/private/var/mobile/Library/MobileContainerManager", 501, 501, 0755 },
        { "/private/var/internal", 0, 0, 0755 },
        { "/private/var/internal/Panics", 0, 0, 0755 },
        { "/private/var/containers", 0, 0, 0755 },
        { "/private/var/containers/Shared", 0, 0, 0755 },
        { "/private/var/containers/Shared/SystemGroup", 0, 0, 0755 },
        { "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.osanalytics", 0, 0, 0755 },
        { "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.osanalytics/DiagnosticReports", 0, 0, 0755 },
        { "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.installcoordinationd", 0, 0, 0755 },
    };
    unsigned errors = 0;
    for (unsigned i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        const char *p = dirs[i].path;
        if (mkdir(p, dirs[i].mode) != 0 && errno != 17) {
            ++errors;
            continue;
        }
        if (chmod(p, dirs[i].mode) != 0 || chown(p, dirs[i].uid, dirs[i].gid) != 0) ++errors;
    }
    return errors;
}

static unsigned long long reporter_now_ms(void)
{
    static struct preftrace_timebase tb;
    if (tb.denom == 0 && mach_timebase_info(&tb) != 0) return 0;
    if (tb.denom == 0) return 0;
    return (mach_absolute_time() / tb.denom * tb.numer) / 1000000ull;
}

static int reporter_ends_ips(const char *name)
{
    const size_t n = strlen(name);
    return n >= 4 && name[n-4] == '.' && name[n-3] == 'i' && name[n-2] == 'p' && name[n-1] == 's';
}

static int reporter_is_springboard(const char *path)
{
    return strstr(path, "SpringBoard") != NULL;
}

struct reporter_candidate {
    char path[1024];
    long long size;
    long long mtime;
    int springboard;
};
static unsigned g_reporter_total_files;

static void reporter_consider(struct reporter_candidate *best, const char *path,
                              long long size, long long mtime)
{
    const int sb = reporter_is_springboard(path);
    if (best->path[0] == '\0' ||
        (sb && !best->springboard) ||
        (sb == best->springboard && (mtime < best->mtime ||
                                      (mtime == best->mtime && size < best->size)))) {
        size_t i = 0;
        for (; i + 1 < sizeof(best->path) && path[i]; ++i) best->path[i] = path[i];
        best->path[i] = '\0';
        best->size = size;
        best->mtime = mtime;
        best->springboard = sb;
    }
}

static void reporter_scan(const char *dir, int depth, struct reporter_candidate *best,
                          unsigned *files, unsigned *errors)
{
    DIR *d = opendir(dir);
    if (!d) { ++*errors; return; }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        const char *n = e->d_name;
        if (n[0] == '.' && (n[1] == '\0' || (n[1] == '.' && n[2] == '\0'))) continue;
        char path[1024];
        const int nw = snprintf(path, sizeof(path), "%s/%s", dir, n);
        if (nw <= 0 || (size_t)nw >= sizeof(path)) continue;
        struct stat st;
        if (lstat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (depth < 12) reporter_scan(path, depth + 1, best, files, errors);
        } else if (HOUJI_REPORTER_S_ISREG(st.st_mode)) {
            ++g_reporter_total_files;
            if (reporter_ends_ips(n)) {
                ++*files;
                reporter_consider(best, path, (long long)st.st_size,
                                  (long long)st.st_times[2]);
            }
        }
    }
    (void)closedir(d);
}

static void reporter_scan_roots(struct reporter_candidate *best, unsigned *files, unsigned *errors)
{
    /* The Data volume is small; walk all of /private/var so reports written
     * via root's home, containers, or a future DiagnosticReports fallback are
     * not missed by an incomplete hard-coded path list. */
    reporter_scan("/private/var", 0, best, files, errors);
}

static unsigned reporter_directory_mask(void)
{
    static const char *paths[] = {
        "/private/var/mobile/Library/Logs",
        "/private/var/mobile/Library/Logs/CrashReporter",
        "/private/var/mobile/Library/Logs/CrashReporter/DiagnosticLogs",
        "/private/var/mobile/Library/Logs/DiagnosticReports",
        "/private/var/mobile/Library/OSAnalytics",
        "/private/var/mobile/Library/Logs/AppleSupport",
        "/private/var/root/Library/Logs/DiagnosticReports",
        "/private/var/logs/CrashReporter",
        "/private/var/db/diagnostics",
        "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.osanalytics/DiagnosticReports",
    };
    unsigned mask = 0;
    for (unsigned i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        struct stat st;
        if (lstat(paths[i], &st) == 0 && S_ISDIR(st.st_mode)) mask |= 1u << i;
    }
    return mask;
}

static void reporter_proc_args(int pid, unsigned *seen_server, unsigned *seen_agent)
{
    enum { KernelProcArgs2 = 49 };
    int mib[3] = { 1 /* CTL_KERN */, KernelProcArgs2, pid };
    char args[4096];
    size_t length = sizeof(args);
    if (sysctl(mib, 3, args, &length, NULL, 0) != 0) return;
    for (size_t i = 0; i + 11 <= length; ++i) {
        if (memcmp(args + i, "server-init", 11) == 0) *seen_server = 1;
        if (memcmp(args + i, "agent-init", 10) == 0) *seen_agent = 1;
    }
}

static void reporter_note_processes(unsigned *seen_reportcrash, unsigned *seen_helper,
                                    unsigned *seen_server, unsigned *seen_agent,
                                    unsigned *now_containermanager)
{
    int pids[512];
    const int bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, sizeof(pids));
    if (bytes <= 0 || (unsigned)bytes > sizeof(pids)) return;
    const unsigned count = (unsigned)bytes / sizeof(pids[0]);
    for (unsigned i = 0; i < count; ++i) {
        if (pids[i] <= 0) continue;
        char path[1024];
        if (proc_pidpath(pids[i], path, sizeof(path)) <= 0) continue;
        if (strstr(path, "ReportCrash")) *seen_reportcrash = 1;
        if (strstr(path, "containermanagerd")) *now_containermanager = 1;
        if (strstr(path, "osanalyticshelper")) {
            *seen_helper = 1;
            reporter_proc_args(pids[i], seen_server, seen_agent);
        }
    }
}

static unsigned reporter_count_occurrences(const char *buf, size_t length, const char *needle)
{
    const size_t n = strlen(needle);
    unsigned count = 0;
    for (size_t i = 0; i + n <= length; ++i)
        if (memcmp(buf + i, needle, n) == 0) ++count;
    return count;
}

static void reporter_kmsg_counts(unsigned *reportcrash, unsigned *osanalytics, unsigned *featureflags)
{
    static char log[256 * 1024];
    const int length = proc_kmsgbuf(log, sizeof(log));
    *reportcrash = *osanalytics = *featureflags = 0;
    if (length <= 0 || (unsigned)length > sizeof(log)) return;
    *reportcrash = reporter_count_occurrences(log, (size_t)length, "ReportCrash");
    *osanalytics = reporter_count_occurrences(log, (size_t)length, "osanalytics");
    *featureflags = reporter_count_occurrences(log, (size_t)length, "featureflag");
}

/* --- minimal JSON span helpers (no allocation, no external JSON library) --- */

static const char *rep_skip_ws(const char *p, const char *end)
{
    while (p < end && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) ++p;
    return p;
}

static const char *rep_skip_string(const char *p, const char *end)
{
    if (p >= end || *p != '"') return p;
    ++p;
    while (p < end) {
        if (*p == '\\') { p += 2; continue; }
        if (*p == '"') return p + 1;
        ++p;
    }
    return end;
}

static const char *rep_value_end(const char *p, const char *end)
{
    p = rep_skip_ws(p, end);
    if (p >= end) return end;
    if (*p == '"') return rep_skip_string(p, end);
    if (*p == '{' || *p == '[') {
        const char open = *p, close = open == '{' ? '}' : ']';
        int depth = 0;
        while (p < end) {
            if (*p == '"') { p = rep_skip_string(p, end); continue; }
            if (*p == open) ++depth;
            else if (*p == close) {
                if (--depth == 0) return p + 1;
            }
            ++p;
        }
        return end;
    }
    while (p < end && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\n' && *p != '\r' && *p != '\t') ++p;
    return p;
}

static const char *rep_find_key_from(const char *p, const char *end, const char *key)
{
    const size_t n = strlen(key);
    while (p < end) {
        if (*p == '"') {
            const char *after = rep_skip_string(p, end);
            if ((size_t)(after - p) == n + 2 && memcmp(p + 1, key, n) == 0) {
                const char *q = rep_skip_ws(after, end);
                if (q < end && *q == ':') return rep_skip_ws(q + 1, end);
            }
            p = after;
            continue;
        }
        ++p;
    }
    return NULL;
}

static const char *rep_find_key(const char *p, const char *end, const char *key)
{
    return rep_find_key_from(p, end, key);
}

static int rep_parse_uint(const char *p, const char *end, unsigned long long *value)
{
    p = rep_skip_ws(p, end);
    if (p >= end || *p < '0' || *p > '9') return 0;
    unsigned long long v = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        v = v * 10 + (unsigned)(*p - '0');
        ++p;
    }
    *value = v;
    return 1;
}

struct reporter_out {
    char *data;
    size_t used;
    size_t cap;
    int overflow;
};

static void reporter_add(struct reporter_out *out, const char *s, size_t n)
{
    if (out->overflow || n > out->cap - out->used) {
        out->overflow = 1;
        return;
    }
    memcpy(out->data + out->used, s, n);
    out->used += n;
}

static void reporter_adds(struct reporter_out *out, const char *s)
{
    reporter_add(out, s, strlen(s));
}

static void reporter_add_json_value(struct reporter_out *out, const char *value,
                                    const char *label)
{
    const char *start = value;
    const char *end = rep_value_end(value, value + strlen(value));
    if (!end || end <= start) return;
    size_t n = (size_t)(end - start);
    if (n > 16384) n = 16384;
    reporter_adds(out, "\n/* ");
    reporter_adds(out, label);
    reporter_adds(out, " */\n");
    reporter_add(out, start, n);
    reporter_adds(out, "\n");
}

static int reporter_add_named_value(struct reporter_out *out, const char *doc, size_t len,
                                    const char *key)
{
    const char *end = doc + len;
    const char *v = rep_find_key(doc, end, key);
    if (!v) return 0;
    const char *e = rep_value_end(v, end);
    if (e <= v || (size_t)(e - v) > 2048) return 0;
    reporter_adds(out, "\"");
    reporter_adds(out, key);
    reporter_adds(out, "\":");
    reporter_add(out, v, (size_t)(e - v));
    reporter_adds(out, "\n");
    return 1;
}

static const char *reporter_find_array_key(const char *doc, const char *end, const char *key,
                                           const char **after)
{
    const char *p = doc;
    for (;;) {
        const char *v = rep_find_key_from(p, end, key);
        if (!v) return NULL;
        const char *q = rep_skip_ws(v, end);
        if (q < end && *q == '[') {
            *after = q;
            return q;
        }
        p = v;
    }
}

static const char *reporter_array_element(const char *array_start, const char *end,
                                          unsigned long long wanted, const char **element_end)
{
    const char *p = rep_skip_ws(array_start, end);
    if (p >= end || *p != '[') return NULL;
    ++p;
    for (unsigned long long i = 0;; ++i) {
        p = rep_skip_ws(p, end);
        if (p >= end || *p == ']') return NULL;
        const char *q = rep_value_end(p, end);
        if (q <= p) return NULL;
        if (i == wanted) { *element_end = q; return p; }
        p = rep_skip_ws(q, end);
        if (p < end && *p == ',') ++p;
    }
}

static void reporter_append_image(struct reporter_out *out, const char *end,
                                  const char *used_images, unsigned long long index)
{
    const char *entry_end = NULL;
    const char *entry = reporter_array_element(used_images, end, index, &entry_end);
    if (!entry) return;
    reporter_adds(out, "\n/* usedImages[");
    char number[32];
    const int n = snprintf(number, sizeof(number), "%llu", index);
    if (n > 0) reporter_add(out, number, (size_t)n);
    reporter_adds(out, "] */\n");
    reporter_add(out, entry, (size_t)(entry_end - entry));
    reporter_adds(out, "\n");
}

static size_t reporter_build_curated(char *outmem, size_t outcap, const char *doc, size_t len,
                                     int with_images, unsigned *image_count)
{
    struct reporter_out out = { outmem, 0, outcap, 0 };
    const char *end = doc + len;
    *image_count = 0;

    const char *newline = memchr(doc, '\n', len);
    if (newline) reporter_add(&out, doc, (size_t)(newline - doc));
    reporter_adds(&out, "\n");

    static const char *metadata[] = {
        "procName", "procPath", "pid", "procLaunch", "procRole", "captureTime",
        "uptime", "osVersion", "hardwareModel", "modelCode", "buildVersion",
        "incidentId", "crashReporterKey", "coalitionName", "parentProc", "parentPid",
    };
    for (unsigned i = 0; i < sizeof(metadata) / sizeof(metadata[0]); ++i)
        (void)reporter_add_named_value(&out, doc, len, metadata[i]);

    const char *v = rep_find_key(doc, end, "exception");
    if (v) reporter_add_json_value(&out, v, "exception");
    v = rep_find_key(doc, end, "termination");
    if (v) reporter_add_json_value(&out, v, "termination");

    v = rep_find_key(doc, end, "faultingThread");
    unsigned long long faulting = 0;
    if (v && rep_parse_uint(v, end, &faulting)) {
        reporter_adds(&out, "\"faultingThread\":");
        char number[32];
        const int n = snprintf(number, sizeof(number), "%llu\n", faulting);
        if (n > 0) reporter_add(&out, number, (size_t)n);
    }

    const char *threads = NULL;
    const char *after = NULL;
    threads = reporter_find_array_key(doc, end, "threads", &after);
    const char *thread = NULL, *thread_end = NULL;
    if (threads) thread = reporter_array_element(after, end, faulting, &thread_end);
    if (!thread) {
        /* No JSON-shaped thread array: send a bounded raw window so the host
         * still gets something useful rather than silently failing. */
        reporter_adds(&out, "\n/* RAW FALLBACK */\n");
        reporter_add(&out, doc, len < 8192 ? len : 8192);
        return out.overflow ? 0 : out.used;
    }
    reporter_adds(&out, "\n/* faulting thread (decoded from threads array) */\n");
    reporter_add(&out, thread, (size_t)(thread_end - thread));
    reporter_adds(&out, "\n");

    if (with_images) {
        const char *used_images = NULL;
        const char *after_images = NULL;
        used_images = reporter_find_array_key(doc, end, "usedImages", &after_images);
        if (used_images) {
            unsigned long long seen[64];
            unsigned seen_count = 0;
            const char *scan = thread;
            while (scan < thread_end && seen_count < sizeof(seen) / sizeof(seen[0])) {
                const char *iv = rep_find_key_from(scan, thread_end, "imageIndex");
                if (!iv) break;
                unsigned long long idx = 0;
                if (!rep_parse_uint(iv, thread_end, &idx)) break;
                unsigned found = 0;
                for (unsigned i = 0; i < seen_count; ++i) if (seen[i] == idx) { found = 1; break; }
                if (!found) seen[seen_count++] = idx;
                scan = iv + 1;
            }
            reporter_adds(&out, "\n/* usedImages entries referenced by faulting-thread frames */\n");
            for (unsigned i = 0; i < seen_count; ++i)
                reporter_append_image(&out, end, used_images, seen[i]);
            *image_count = seen_count;
        }
    }
    return out.overflow ? 0 : out.used;
}

static size_t reporter_compose_candidate(char *out, size_t cap, const char *doc, size_t len,
                                         int with_images, unsigned *images)
{
    return reporter_build_curated(out, cap, doc, len, with_images, images);
}

static void reporter_add_uint(struct reporter_out *out, unsigned long long value)
{
    char tmp[32];
    const int n = snprintf(tmp, sizeof(tmp), "%llu", value);
    if (n > 0) reporter_add(out, tmp, (size_t)n);
}

__attribute__((unused))
static void reporter_list_files(const char *dir, int depth, struct reporter_out *out)
{
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        const char *n = e->d_name;
        if (n[0] == '.' && (n[1] == '\0' || (n[1] == '.' && n[2] == '\0'))) continue;
        char path[1024];
        const int nw = snprintf(path, sizeof(path), "%s/%s", dir, n);
        if (nw <= 0 || (size_t)nw >= sizeof(path)) continue;
        struct stat st;
        if (lstat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (depth < 12) reporter_list_files(path, depth + 1, out);
        } else if (HOUJI_REPORTER_S_ISREG(st.st_mode)) {
            const char *rel = path;
            if (strncmp(rel, "/private/var/", 13) == 0) rel += 13;
            reporter_adds(out, rel);
            reporter_adds(out, " ");
            reporter_add_uint(out, (unsigned long long)st.st_size);
            reporter_adds(out, "\n");
        }
    }
    (void)closedir(d);
}

__attribute__((unused))
static void reporter_append_kmsg(struct reporter_out *out)
{
    static char log[256 * 1024];
    const int length = proc_kmsgbuf(log, sizeof(log));
    if (length <= 0 || (unsigned)length > sizeof(log)) return;
    unsigned emitted = 0;
    int start = 0;
    for (int i = 0; i <= length && emitted < 20; ++i) {
        if (i != length && log[i] != '\n' && log[i] != '\0') continue;
        const int n = i - start;
        if (n > 0 &&
            (reporter_count_occurrences(log + start, (size_t)n, "ReportCrash") ||
             reporter_count_occurrences(log + start, (size_t)n, "osanalytics") ||
             reporter_count_occurrences(log + start, (size_t)n, "featureflag") ||
             reporter_count_occurrences(log + start, (size_t)n, "containermanager") ||
             reporter_count_occurrences(log + start, (size_t)n, "init_featureflags"))) {
            reporter_adds(out, "K ");
            reporter_add(out, log + start, (size_t)(n > 240 ? 240 : n));
            reporter_adds(out, "\n");
            ++emitted;
        }
        start = i + 1;
    }
}

__attribute__((unused))
static void reporter_append_logs(const char *dir, int depth, struct reporter_out *out, unsigned *emitted)
{
    if (*emitted >= 4) return;
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL && *emitted < 4) {
        const char *n = e->d_name;
        if (n[0] == '.' && (n[1] == '\0' || (n[1] == '.' && n[2] == '\0'))) continue;
        char path[1024];
        const int nw = snprintf(path, sizeof(path), "%s/%s", dir, n);
        if (nw <= 0 || (size_t)nw >= sizeof(path)) continue;
        struct stat st;
        if (lstat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (depth < 12) reporter_append_logs(path, depth + 1, out, emitted);
            continue;
        }
        if (!HOUJI_REPORTER_S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 32768) continue;
        if (!strstr(n, "log") && !strstr(n, "ReportCrash") && !strstr(n, "osanalytics")) continue;
        const int fd = open(path, 0);
        if (fd < 0) continue;
        char buf[4096];
        const long got = read(fd, buf, sizeof(buf));
        close(fd);
        if (got <= 0) continue;
        const char *rel = path;
        if (strncmp(rel, "/private/var/", 13) == 0) rel += 13;
        reporter_adds(out, "LOGFILE ");
        reporter_adds(out, rel);
        reporter_adds(out, " ");
        reporter_add_uint(out, (unsigned long long)got);
        reporter_adds(out, "\n");
        reporter_add(out, buf, (size_t)got);
        reporter_adds(out, "\n");
        ++*emitted;
    }
    (void)closedir(d);
}

__attribute__((unused))
static void reporter_append_tail(struct reporter_out *out, const char *path, const char *label)
{
    char buf[8192];
    const int fd = open(path, 0);
    if (fd < 0) {
        reporter_adds(out, "MISSING ");
        reporter_adds(out, label);
        reporter_adds(out, "\n");
        return;
    }
    const long end = lseek(fd, 0, 2 /* SEEK_END */);
    const long start = end > (long)sizeof(buf) ? end - (long)sizeof(buf) : 0;
    long got = 0;
    if (end >= 0 && lseek(fd, start, 0) >= 0) got = read(fd, buf, sizeof(buf));
    close(fd);
    if (got < 0) got = 0;
    reporter_adds(out, "--- ");
    reporter_adds(out, label);
    reporter_adds(out, " (file ");
    reporter_add_uint(out, (unsigned long long)(end < 0 ? 0 : end));
    reporter_adds(out, " bytes; tail ");
    reporter_add_uint(out, (unsigned long long)got);
    reporter_adds(out, ") ---\n");
    reporter_add(out, buf, (size_t)got);
    reporter_adds(out, "\n");
}

static int reporter_stderr_line_hit(const char *line, size_t length)
{
    static const char *keys[] = {
        "C1.", "C2.", "C3.", "C4.", "C5.", "C6.",
        "S1.", "S2.", "S3.", "S4.", "S5.", "S6.",
        "sandbox", "Sandbox", "datawriter", "back-channel", "backchannel",
        "invalidated", "report request", "report service", "XPC connection",
        "XPC error", "Failed to create", "failed to open", "No such file",
        "Timed out", "timed out", "Error while writing", "locallyCreate",
    };
    for (unsigned i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i)
        if (reporter_count_occurrences(line, length, keys[i])) return 1;
    return 0;
}

__attribute__((unused))
static void reporter_append_filtered(struct reporter_out *out, const char *path, const char *label)
{
    static char content[256 * 1024];
    const int fd = open(path, 0);
    if (fd < 0) {
        reporter_adds(out, "MISSING ");
        reporter_adds(out, label);
        reporter_adds(out, "\n");
        return;
    }
    size_t used = 0;
    while (used < sizeof(content)) {
        const long got = read(fd, content + used, sizeof(content) - used);
        if (got <= 0) break;
        used += (size_t)got;
    }
    close(fd);
    reporter_adds(out, "--- ");
    reporter_adds(out, label);
    reporter_adds(out, " filtered lines (file ");
    reporter_add_uint(out, (unsigned long long)used);
    reporter_adds(out, " bytes) ---\n");
    unsigned emitted = 0;
    size_t start = 0;
    for (size_t i = 0; i <= used; ++i) {
        if (i != used && content[i] != '\n') continue;
        const size_t n = i - start;
        if (n > 0 && reporter_stderr_line_hit(content + start, n)) {
            reporter_add(out, content + start, n > 512 ? 512 : n);
            reporter_adds(out, "\n");
            ++emitted;
        }
        start = i + 1;
        if (emitted >= 60) break;
    }
    reporter_adds(out, "matched_lines=");
    reporter_add_uint(out, emitted);
    reporter_adds(out, "\n");
}

__attribute__((unused))
static int reporter_cmarker_line(const char *line, size_t length)
{
    static const char *keys[] = {
        "C1.", "C2.", "C3.", "C4.", "C5.", "C6.",
    };
    for (unsigned i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i)
        if (reporter_count_occurrences(line, length, keys[i])) return 1;
    return 0;
}

__attribute__((unused))
static void reporter_append_cmarkers(struct reporter_out *out, const char *path, const char *label)
{
    static char content[256 * 1024];
    const int fd = open(path, 0);
    if (fd < 0) {
        reporter_adds(out, "MISSING ");
        reporter_adds(out, label);
        reporter_adds(out, "\n");
        return;
    }
    size_t used = 0;
    while (used < sizeof(content)) {
        const long got = read(fd, content + used, sizeof(content) - used);
        if (got <= 0) break;
        used += (size_t)got;
    }
    close(fd);
    reporter_adds(out, "--- ");
    reporter_adds(out, label);
    reporter_adds(out, " C-lines (file ");
    reporter_add_uint(out, (unsigned long long)used);
    reporter_adds(out, " bytes) ---\n");
    unsigned emitted = 0;
    size_t start = 0;
    for (size_t i = 0; i <= used; ++i) {
        if (i != used && content[i] != '\n') continue;
        const size_t n = i - start;
        if (n > 0 && reporter_cmarker_line(content + start, n)) {
            reporter_add(out, content + start, n > 512 ? 512 : n);
            reporter_adds(out, "\n");
            ++emitted;
        }
        start = i + 1;
        if (emitted >= 30) break;
    }
    reporter_adds(out, "matched_lines=");
    reporter_add_uint(out, emitted);
    reporter_adds(out, "\n");
}

static size_t reporter_build_diag(char *buf, size_t cap, const char *summary)
{
    struct reporter_out out = { buf, 0, cap, 0 };
    reporter_adds(&out, summary);
    reporter_adds(&out, "\nCONTAINERMANAGERD STDERR TAIL:\n");
    reporter_append_tail(&out, "/private/var/tmp/containermanagerd.err.log", "containermanagerd");
    reporter_adds(&out, "\nCONTAINERMANAGERD_SYSTEM STDERR TAIL:\n");
    reporter_append_tail(&out, "/private/var/tmp/containermanagerd.system.err.log", "containermanagerd.system");
    return out.overflow ? 0 : out.used;
}

static size_t reporter_send_compressed(const unsigned char *src, size_t len)
{
    static unsigned char compressed[180 * 1024];
    if (len == 0 || len > 250 * 1024) return 0;
    unsigned long compressed_len = sizeof(compressed);
    if (compress2(compressed, &compressed_len, src, (unsigned long)len, 9) != 0) return 0;
    const unsigned long checksum = crc32(0UL, src, (unsigned int)len);
    char header[180];
    const int n = snprintf(header, sizeof(header), "R1 comp=%lu raw=%zu crc=%08lx",
                           compressed_len, len, checksum & 0xffffffffUL);
    if (n <= 0 || n >= (int)sizeof(header)) return 0;
    HoujiCacheStatus(header);
    unsigned long bitbuf = 0;
    unsigned bits = 0;
    unsigned chunks = 0;
    unsigned last_value = 0xffffffffu;
    int truncated = 0;
    const unsigned long long deadline_ms = 287000;
    for (size_t i = 0; i < compressed_len; ++i) {
        bitbuf = (bitbuf << 8) | compressed[i];
        bits += 8;
        while (bits >= 7) {
            bits -= 7;
            const unsigned value = (unsigned)((bitbuf >> bits) & 0x7f);
            if (value == last_value) HoujiCacheReportSeparator();
            HoujiCacheReportValue(value);
            last_value = value;
            ++chunks;
            if ((chunks & 63u) == 0 && reporter_now_ms() >= deadline_ms) {
                truncated = 1;
                break;
            }
        }
        if (truncated) break;
    }
    if (!truncated && bits) {
        const unsigned value = (unsigned)((bitbuf << (7 - bits)) & 0x7f);
        if (value == last_value) HoujiCacheReportSeparator();
        HoujiCacheReportValue(value);
        last_value = value;
        ++chunks;
    }
    HoujiCacheReportEnd();
    snprintf(header, sizeof(header), "R9 sent chunks=%u bytes=%lu full=%d",
             chunks, compressed_len, truncated ? 0 : 1);
    HoujiCacheStatus(header);
    return compressed_len;
}

static int reporter_read(const char *path, char *buf, size_t cap, size_t *total)
{
    const int fd = open(path, 0);
    if (fd < 0) return 0;
    size_t used = 0;
    for (;;) {
        if (used + 1 >= cap) break;
        const long n = read(fd, buf + used, cap - 1 - used);
        if (n <= 0) break;
        used += (size_t)n;
    }
    close(fd);
    buf[used] = '\0';
    *total = used;
    return 1;
}

static void reporter_observe(void)
{
    const unsigned dir_errors = reporter_prepare_report_dirs();
    g_reporter_total_files = 0;
    const unsigned long long mount_ms = reporter_now_ms();
    unsigned long long now = mount_ms;
    while (now != 0 && now < 155000) {
        sleep(1);
        now = reporter_now_ms();
    }
    struct reporter_candidate best;
    memset(&best, 0, sizeof(best));
    unsigned files = 0, errors = 0;
    unsigned seen_reportcrash = 0, seen_helper = 0, seen_server = 0, seen_agent = 0;
    unsigned alive_reportcrash = 0, alive_helper = 0;
    unsigned seen_containermanager = 0, alive_containermanager = 0;
    for (;;) {
        best.path[0] = '\0';
        files = 0;
        errors = 0;
        g_reporter_total_files = 0;
        reporter_scan_roots(&best, &files, &errors);
        unsigned now_reportcrash = 0, now_helper = 0, now_containermanager = 0;
        reporter_note_processes(&now_reportcrash, &now_helper, &seen_server, &seen_agent,
                                &now_containermanager);
        seen_reportcrash |= now_reportcrash;
        seen_helper |= now_helper;
        alive_reportcrash = now_reportcrash;
        alive_helper = now_helper;
        seen_containermanager |= now_containermanager;
        alive_containermanager = now_containermanager;
        if (best.path[0] != '\0') {
            struct reporter_candidate again = best;
            const long long first_size = best.size;
            sleep(1);
            best.path[0] = '\0';
            files = 0;
            errors = 0;
            reporter_scan_roots(&best, &files, &errors);
            if (best.path[0] != '\0' && strcmp(best.path, again.path) == 0 &&
                best.size == first_size && best.size > 0)
                break;
        }
        now = reporter_now_ms();
        if (now == 0 || now >= 220000) break;
        sleep(1);
    }

    if (best.path[0] == '\0') {
        unsigned km_reportcrash = 0, km_osanalytics = 0, km_featureflags = 0;
        reporter_kmsg_counts(&km_reportcrash, &km_osanalytics, &km_featureflags);
        HoujiCacheFreezeAll();
        sleep(2);
        char out[180];
        snprintf(out, sizeof(out), "R4 no_report files=%u errors=%u dir_err=%u dirs=%x all=%u "
                 "seen=%u%u hs=%u%u alive=%u%u cm=%u%u km=%u,%u,%u now=%llu",
                 files, errors, dir_errors, reporter_directory_mask(), g_reporter_total_files,
                 seen_reportcrash, seen_helper, seen_server, seen_agent,
                 alive_reportcrash, alive_helper, seen_containermanager, alive_containermanager,
                 km_reportcrash, km_osanalytics, km_featureflags,
                 reporter_now_ms());
        if (reporter_now_ms() < 245000) {
            static char diag[64 * 1024];
            const size_t diag_len = reporter_build_diag(diag, sizeof(diag) - 1, out);
            if (diag_len != 0)
                (void)reporter_send_compressed((unsigned char *)diag, diag_len);
            else
                HoujiCacheStatus(out);
        } else {
            /* Late scan: leave enough of the 300 s window for the short R4. */
            HoujiCacheStatus(out);
        }
        HoujiCacheThawAll();
        return;
    }

    static char raw[256 * 1024];
    size_t got = 0;
    if (!reporter_read(best.path, raw, sizeof(raw), &got)) {
        HoujiCacheFreezeAll();
        sleep(2);
        HoujiCacheStatus("R4 open_report_failed");
        HoujiCacheThawAll();
        return;
    }

    const char *base = strrchr(best.path, '/');
    base = base ? base + 1 : best.path;
    char out[180];
    snprintf(out, sizeof(out), "R0 file=%.90s size=%lld got=%zu files=%u err=%u dirs=%x", base,
             best.size, got, files, errors + dir_errors, reporter_directory_mask());

    static char curated[180 * 1024];
    unsigned images = 0;
    size_t curated_len = reporter_compose_candidate(curated, sizeof(curated) - 1, raw, got, 1, &images);
    if (curated_len == 0)
        curated_len = reporter_compose_candidate(curated, sizeof(curated) - 1, raw, got, 0, &images);

    HoujiCacheFreezeAll();
    sleep(2);
    HoujiCacheStatus(out);
    if (curated_len != 0)
        snprintf(out, sizeof(out), "R2 curated=%zu raw=%zu images=%u now=%llu",
                 curated_len, got, images, reporter_now_ms());
    else
        snprintf(out, sizeof(out), "R2 curated_failed raw=%zu now=%llu", got, reporter_now_ms());
    HoujiCacheStatus(out);
    if (curated_len != 0) (void)reporter_send_compressed((unsigned char *)curated, curated_len);
    HoujiCacheThawAll();
}

#endif
