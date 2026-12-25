#include "houji-ram-data-abi.h"
#include <stdbool.h>

extern unsigned int bootstrap_port;
extern int bootstrap_look_up(unsigned int, const char *, unsigned int *);

/* A4.3 diagnostic-only controls for this candidate helper. */
#define HOUJI_A43_EARLY_LIFECYCLE_TRIAL 1
#define HOUJI_A43_QUIET_RM 1
#define HOUJI_A43_LIFE_TRIAL 1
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

/* XNU hfs_mount_args for an ordinary HFS+ device mount. */
struct hfs_mount_args {
    const char *device;
    uid_t uid;
    gid_t gid;
    mode_t mask;
    uint32_t encoding;
    int timezone[2];
    int flags;
    int journal_buffer_size;
    int journal_flags;
    int journal_disable;
};

/* Diagnostic-first variant of the RAM Data bootstrap.
 *
 * The first version returned 1 on the first failed check. Because this binary
 * runs as PID 1, that exit is a kernel panic, so a single device boot yielded
 * only one error line. Record the results independently so the same boot
 * captures the original launchd's behavior after the checks.
 */

static int g_pass;
static int g_total;

static const char mobile_tmp[] = "/private/var/mobile/tmp";
static const char stock_service[] = "/usr/sbin/syslogd";
static const int data_flags = MNT_NOSUID | MNT_NODEV | MNT_NOEXEC;

static int is_readonly_system(const struct statfs *root)
{
    return (root->f_flags & MNT_RDONLY) != 0 && strcmp(root->f_mntonname, "/") == 0 &&
           strcmp(root->f_fstypename, "hfs") == 0 &&
           (strcmp(root->f_mntfromname, "root_device") == 0 ||
            strcmp(root->f_mntfromname, "/dev/md0") == 0 ||
            strcmp(root->f_mntfromname, "md0") == 0);
}

static int is_ram_data(const struct statfs *data)
{
    return strcmp(data->f_mntfromname, "/dev/md1") == 0 &&
           strcmp(data->f_mntonname, "/private/var") == 0 &&
           strcmp(data->f_fstypename, "hfs") == 0 &&
           (data->f_flags & (MNT_RDONLY | data_flags)) == (unsigned int)data_flags;
}

#if defined(HOUJI_UFS_CACHE_TRIAL)
extern int houji_cache_runtime_main(int, char **);
extern int houji_cache_dyld_probe_main(void);
extern void HoujiCacheStatus(const char *);
#if defined(HOUJI_STOCK_GRAPHICS_DEEP_TRIAL)
extern void HoujiCacheFreezeAll(void);
extern void HoujiCacheThawAll(void);
#endif

static int starts_with(const char *text, const char *prefix)
{
    while (*prefix != '\0') {
        if (*text++ != *prefix++) return 0;
    }
    return 1;
}

static bool send_dyld_log(void)
{
    const int fd = open("/private/var/dyld-probe.log", 0);
    if (fd < 0) {
        HoujiCacheStatus("DYLDLOG unavailable");
        return false;
    }
    char chunk[281];
    size_t used = 0;
    while (used < sizeof(chunk) - 1) {
        const long count = read(fd, chunk + used, sizeof(chunk) - 1 - used);
        if (count <= 0) break;
        used += (size_t)count;
    }
    close(fd);
    chunk[used] = '\0';
    const bool direct_rejection = strstr(chunk, "cannot be run directly.") != NULL;
    for (size_t start = 0, segment = 0; start < used; start += 140, ++segment) {
        char line[160];
        size_t count = used - start;
        if (count > 140) count = 140;
        for (size_t i = start; i < start + count; ++i) {
            if ((unsigned char)chunk[i] < 0x20 || chunk[i] == 0x7f) chunk[i] = ' ';
        }
        snprintf(line, sizeof(line), "DLOG%zu:%.*s", segment, (int)count, chunk + start);
        HoujiCacheStatus(line);
    }
    return direct_rejection;
}

static void send_shared_region_log(int child)
{
    static char kernel_log[256 * 1024];
    int length = proc_kmsgbuf(kernel_log, sizeof(kernel_log));
    if (length <= 0) {
        HoujiCacheStatus("KLOG unavailable");
        return;
    }
    if ((size_t)length > sizeof(kernel_log)) length = (int)sizeof(kernel_log);
    kernel_log[length - 1] = '\0';
    char prefix[2][40];
    snprintf(prefix[0], sizeof(prefix[0]), "HOUJI PAC1 p=%d ", child);
    snprintf(prefix[1], sizeof(prefix[1]), "HOUJI PAC2 p=%d ", child);
    const char *pac[2] = {NULL, NULL};
    char lookup[32];
    snprintf(lookup, sizeof(lookup), ":%d]", child);
    char xpc_prefix[40];
    snprintf(xpc_prefix, sizeof(xpc_prefix), "HOUJI XPC p=%d ", child);
    unsigned xpc_records = 0;
    const char *legacy_fault = NULL;
    for (char *line = kernel_log; line != NULL && *line != '\0';) {
        char *next = strstr(line, "\n");
        if (next != NULL) *next++ = '\0';
        for (unsigned record = 0; record < 2; ++record) {
            const char *match = strstr(line, prefix[record]);
            if (match != NULL) pac[record] = match;
        }
        if (strstr(line, lookup) && strstr(line, "FATAL exception:")) {
            legacy_fault = strstr(line, "FATAL exception:");
        }
        const char *xpc = strstr(line, xpc_prefix);
        if (xpc != NULL && xpc_records < 38) {
            HoujiCacheStatus(xpc);
            ++xpc_records;
        }
        line = next;
    }
    for (unsigned record = 0; record < 2; ++record) {
        if (pac[record] != NULL) HoujiCacheStatus(pac[record]);
    }
    if (legacy_fault != NULL) HoujiCacheStatus(legacy_fault);
    if (pac[0] == NULL && pac[1] == NULL && xpc_records == 0) {
        char line[64];
        snprintf(line, sizeof(line), "PAC context unavailable pid=%d", child);
        HoujiCacheStatus(line);
    }
}

static void execute_cache_probe(const char *name, char **args, char **envp)
{
    const int child = fork();
    if (child == 0) {
        const int logfd = open("/private/var/dyld-probe.log", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (logfd < 0 || dup2(logfd, 1) < 0 || dup2(logfd, STDERR_FILENO) < 0) _exit(126);
        if (logfd > STDERR_FILENO) close(logfd);
        execve(args[0], args, envp);
        dprintf(STDERR_FILENO, "exec failed errno=%d\n", errno);
        _exit(127);
    }
    char line[96];
    if (child < 0) {
        snprintf(line, sizeof(line), "PROBE %s fork_errno=%d", name, errno);
        HoujiCacheStatus(line);
        return;
    }
    snprintf(line, sizeof(line), "PROBE %s pid=%d", name, child);
    HoujiCacheStatus(line);
    int status = 0;
    int wait_result = 0;
    (void)alarm(120);
    for (unsigned attempt = 0; attempt < 60; ++attempt) {
        wait_result = wait4(child, &status, 1 /* WNOHANG */, NULL);
        if (wait_result != 0) break;
        sleep(1);
    }
    const bool timed_out = wait_result == 0;
    if (timed_out) {
        (void)kill(child, 9);
        wait_result = wait4(child, &status, 0, NULL);
    }
    (void)alarm(0);
    snprintf(line, sizeof(line), "PROBE %s pid=%d wait=%d status=0x%x timeout=%u",
             name, child, wait_result, (unsigned)status, (unsigned)timed_out);
    HoujiCacheStatus(line);
    send_shared_region_log(child);
    if (send_dyld_log() && strcmp(name, "stock-xpcproxy") == 0) {
        HoujiCacheStatus("STOCK MAIN PASS xpcproxy direct-invocation rejection");
    }
}

static int run_dyld_probe(void)
{
    alarm(180);
    const int result = houji_cache_dyld_probe_main();
    alarm(0);
    return result;
}

#if defined(HOUJI_STOCK_PID1_TRIAL)
static int find_stock_service(const char *executable);

static void stock_pid1_status(const char *stage, char *status, size_t capacity)
{
    char path[PROC_PIDPATHINFO_MAXSIZE];
    const int path_result = proc_pidpath(1, path, sizeof(path));
    const int path_errno = path_result <= 0 ? errno : 0;
    int spawned = -1;
    size_t size = sizeof(spawned);
    const int query = sysctlbyname("kern.initproc_spawned", &spawned, &size, NULL, 0);
    const int query_errno = query ? errno : 0;
    snprintf(status, capacity, "PID1 %s path=%.52s path_err=%d ack=%d ack_err=%d",
             stage, path_result > 0 ? path : "(unknown)", path_errno,
             query == 0 && size == sizeof(spawned) ? spawned : -1, query_errno);
}

#if defined(HOUJI_STOCK_GRAPHICS_DEEP_TRIAL)
struct houji_proc_taskinfo {
    uint64_t virtual_size;
    uint64_t resident_size;
    uint64_t total_user;
    uint64_t total_system;
    uint64_t threads_user;
    uint64_t threads_system;
    int32_t policy;
    int32_t faults;
    int32_t pageins;
    int32_t cow_faults;
    int32_t messages_sent;
    int32_t messages_received;
    int32_t syscalls_mach;
    int32_t syscalls_unix;
    int32_t csw;
    int32_t threadnum;
    int32_t numrunning;
    int32_t priority;
};

static void activity_field(char *out, size_t capacity, int pid)
{
    if (pid <= 0) {
        snprintf(out, capacity, "-");
        return;
    }
    struct houji_proc_taskinfo info;
    if (proc_pidinfo(pid, 4, 0, &info, sizeof(info)) != (int)sizeof(info)) {
        snprintf(out, capacity, "%d:?", pid);
        return;
    }
    const unsigned long long cpu_ms =
        (unsigned long long)((info.total_user + info.total_system) / 1000000ULL);
    snprintf(out, capacity, "%d:%d:%llu:%d", pid, info.threadnum, cpu_ms, info.numrunning);
}
#endif

#if defined(HOUJI_STOCK_GRAPHICS_TRIAL)
static void graph_activity_status(const char *stage, char *status, size_t capacity)
{
    const int backboardd = find_stock_service("/usr/libexec/backboardd");
    const int runningboardd = find_stock_service("/usr/libexec/runningboardd");
    const int usermanagerd = find_stock_service("/usr/libexec/usermanagerd");
    const int springboard = find_stock_service("/System/Library/CoreServices/SpringBoard.app/SpringBoard");
    const int length = snprintf(status, capacity,
             "GRAPH %s children backboardd=%d runningboardd=%d usermanagerd=%d SpringBoard=%d",
             stage, backboardd, runningboardd, usermanagerd, springboard);
#if defined(HOUJI_STOCK_GRAPHICS_DEEP_TRIAL)
    if (length > 0 && (size_t)length < capacity) {
        char b[24], r[24], u[24], s[24];
        activity_field(b, sizeof(b), backboardd);
        activity_field(r, sizeof(r), runningboardd);
        activity_field(u, sizeof(u), usermanagerd);
        activity_field(s, sizeof(s), springboard);
        (void)snprintf(status + length, capacity - (size_t)length,
                       " act=%s,%s,%s,%s", b, r, u, s);
    }
#endif
}
#endif

static void report_stock_pid1(const char *stage)
{
    char status[180];
#if !defined(HOUJI_STOCK_GRAPHICS_DEEP_TRIAL)
    stock_pid1_status(stage, status, sizeof(status));
    HoujiCacheStatus(status);
    snprintf(status, sizeof(status), "PID1 %s children notifyd=%d syslogd=%d xpcproxy=%d SpringBoard=%d",
             stage, find_stock_service("/usr/sbin/notifyd"),
             find_stock_service("/usr/sbin/syslogd"),
             find_stock_service("/usr/libexec/xpcproxy"),
             find_stock_service("/System/Library/CoreServices/SpringBoard.app/SpringBoard"));
    HoujiCacheStatus(status);
#endif
#if defined(HOUJI_STOCK_GRAPHICS_TRIAL)
    graph_activity_status(stage, status, sizeof(status));
    HoujiCacheStatus(status);
#endif
}

#if defined(HOUJI_STOCK_GRAPHICS_TRIAL)
#if defined(HOUJI_STOCK_DISPLAY_STAGE_TRIAL)
#if defined(HOUJI_STOCK_USERSTATE_TRIAL)
#include "houji-userstate-observer.h"
#if defined(HOUJI_STOCK_PREFDIR_TRIAL)
#include "houji-preferences-probe.h"
#endif
#endif
static void report_display_stage(char *snapshot)
{
    for (char *line = snapshot; line && *line;) {
        char *next = strstr(line, "\n");
        if (next) *next++ = '\0';
        if (starts_with(line, "HOUJI26 FRAMEBUFFER:") ||
            starts_with(line, "HOUJI26 DISPLAY STARTUP:") ||
            starts_with(line, "IOSURFACE ") || starts_with(line, "DISPLAY QUERY ")) {
            HoujiCacheStatus(line);
        }
        line = next;
    }
}
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
#include "houji-preftrace-report.h"
#include "houji-faultdiag-report.h"
#endif
#endif
#if defined(HOUJI_STOCK_REPORTER_TRIAL)
#include "houji-reporter-observer.h"
#endif
static void report_stock_graphics_faults(void)
{
    static char log[256 * 1024];
    const int length = proc_kmsgbuf(log, sizeof(log));
    if (length <= 0 || (size_t)length > sizeof(log)) {
        HoujiCacheStatus("GRAPH kernel_log unavailable");
        return;
    }
    log[length - 1] = '\0';
    unsigned reported = 0;
    unsigned fb = 0, disp = 0, bl = 0, mini = 0;
    char last_fb[180] = "", last_disp[180] = "", last_bl[180] = "", last_mini[180] = "";
    for (char *line = log; line && *line;) {
        char *next = strstr(line, "\n");
        if (next) *next++ = '\0';
        char *message = strstr(line, "HOUJI XPC p=");
        if (!message) message = strstr(line, "HOUJI26 BACKBOARDD FIRST FAULT");
        if (!message) message = strstr(line, "HOUJI PAC1");
        if (message && reported < 10) {
            HoujiCacheStatus(message);
            ++reported;
        }
        if (strstr(line, "HOUJI26 FRAMEBUFFER:")) {
            ++fb;
            snprintf(last_fb, sizeof(last_fb), "%s", line);
        }
        if (strstr(line, "HOUJI26 DISPLAY STARTUP:")) {
            ++disp;
            snprintf(last_disp, sizeof(last_disp), "%s", line);
        }
        if (strstr(line, "HOUJI BACKLIGHT SNAPSHOT:")) {
            ++bl;
            snprintf(last_bl, sizeof(last_bl), "%s", line);
        }
        if (strstr(line, "MiniIOMobileFramebuffer:")) {
            ++mini;
            snprintf(last_mini, sizeof(last_mini), "%s", line);
        }
        line = next;
    }
    char result[160];
    snprintf(result, sizeof(result), "GRAPH kernel_log matched=%u fb=%u disp=%u bl=%u mini=%u",
             reported, fb, disp, bl, mini);
    HoujiCacheStatus(result);
#if defined(HOUJI_STOCK_GRAPHICS_DEEP_TRIAL)
    if (fb) HoujiCacheStatus(last_fb);
    if (disp) HoujiCacheStatus(last_disp);
    if (bl) HoujiCacheStatus(last_bl);
    if (mini) HoujiCacheStatus(last_mini);
#endif
}
#endif
#endif

static void report_cache_failure(const char *reason, int error)
{
    static char kernel_log[64 * 1024];
    errno = 0;
    const int length = proc_kmsgbuf(kernel_log, sizeof(kernel_log));
    const int log_error = length <= 0 ? errno : 0;
    /* Snapshot before the rest of launchd's early output, then print after it. */
    sleep(7);
    dprintf(STDERR_FILENO, "HOUJI UFS CACHE: %s errno=%d\n", reason, error);
    if (length <= 0 || (size_t)length > sizeof(kernel_log)) {
        dprintf(STDERR_FILENO, "HOUJI UFS CACHE: kernel log unavailable errno=%d\n", log_error);
        return;
    }
    kernel_log[length - 1] = '\0';
    unsigned matched = 0;
    for (char *line = kernel_log; line && *line && matched < 16;) {
        char *next = strstr(line, "\n");
        if (next != NULL) *next++ = '\0';
        char *stage = strstr(line, "HOUJI NATIVE UFS:");
        if (stage == NULL) stage = strstr(line, "HOUJI UFS CACHE:");
        if (stage != NULL) {
            dprintf(STDERR_FILENO, "HOUJI UFS KLOG: %.144s\n", stage);
            ++matched;
        }
        line = next;
    }
    if (matched == 0)
        dprintf(STDERR_FILENO, "HOUJI UFS CACHE: no UFS stages in retained kernel log\n");
}

#if defined(HOUJI_UFS_CACHE_TRIAL) && defined(HOUJI_STOCK_PID1_TRIAL)
/* A4.2: the verified resource carrier was registered as md3 but no prior
 * component ever opened or mounted it. Wait for mdInited via its disk-size
 * ioctl, then mount the fixed A1 volume at the canonical empty mount point. */
extern int ioctl(int, unsigned long, ...);
extern void HoujiCacheSha256(const uint8_t *, size_t, uint8_t[32]);
enum {
    HoujiDKIOCGETBLOCKSIZE = 0x40000000u | (4u << 16) | ('d' << 8) | 24u,
    HoujiDKIOCGETBLOCKCOUNT = 0x40000000u | (8u << 16) | ('d' << 8) | 25u
};
static void resource_status_line(const char *line)
{
#if defined(HOUJI_A43_QUIET_RM)
    /* Do not put ~240 one-byte md2 status reads (~46 s) in front of the
     * lifecycle observer.  A4.2 already proved mount/file semantics; A4.3
     * relies on the existing a32 vfs/resource_read counters for regression. */
    (void)line;
#else
    HoujiCacheStatus(line);
#endif
}
static void observe_resource_mount(void)
{
    static const char source[] = "/dev/md3";
    static const char target[] = "/Applications";
    static const char info_path[] = "/Applications/Preferences.app/Info.plist";
    static const uint8_t info_sha[32] = {
        0xa7,0xfe,0x9e,0xd1,0xaf,0x17,0x73,0x9e,0xd7,0xdb,0xc4,0x63,0x59,0xf1,0xe2,0xd5,
        0xba,0xf5,0x9e,0xad,0x95,0xbe,0xa6,0x85,0x2e,0x61,0x7e,0x46,0x54,0xfa,0x2e,0x78
    };
    const int flags = MNT_RDONLY | MNT_NOSUID | MNT_NODEV | MNT_NOEXEC;
    struct statfs rootfs, datafs, before, after;
    struct stat node;
    uint32_t blockbytes = 0;
    uint64_t blocks = 0;
    int fd = -1, ready = 0, opened = 0, last_errno = 0, rc = -1, err = 0;
    char msg[180];
    if (statfs("/", &rootfs) != 0 || statfs("/private/var", &datafs) != 0) {
        resource_status_line("RM0 statfs-root-fail");
        return;
    }
    if (lstat(target, &node) != 0 || !S_ISDIR(node.st_mode) ||
        node.st_uid != 0 || node.st_gid != 80 || (node.st_mode & 07777) != 0775) {
        snprintf(msg, sizeof(msg), "RM0 target-bad errno=%d", errno);
        resource_status_line(msg);
        return;
    }
    if (statfs(target, &before) != 0 ||
        memcmp(&before.f_fsid, &rootfs.f_fsid, sizeof(rootfs.f_fsid)) != 0) {
        resource_status_line("RM0 target-not-on-rootfs");
        return;
    }
    for (int attempt = 0; attempt < 30; ++attempt) {
        errno = 0;
        fd = open(source, 0);
        if (fd < 0) { last_errno = errno; sleep(1); continue; }
        blockbytes = 0; blocks = 0; errno = 0;
        if (ioctl(fd, HoujiDKIOCGETBLOCKSIZE, &blockbytes) == 0 &&
            ioctl(fd, HoujiDKIOCGETBLOCKCOUNT, &blocks) == 0 &&
            blockbytes == 512 && blocks == 16384) {
            opened = 1; close(fd); fd = -1; ready = 1; break;
        }
        last_errno = errno;
        close(fd); fd = -1;
        sleep(1);
    }
    if (!ready) {
        snprintf(msg, sizeof(msg), "RM1 md3-not-ready open_errno=%d blocks=%llu", last_errno, (unsigned long long)blocks);
        resource_status_line(msg);
        return;
    }
    if (lstat(source, &node) != 0 || !S_ISBLK(node.st_mode)) {
        snprintf(msg, sizeof(msg), "RM1 md3-node-bad errno=%d", errno);
        resource_status_line(msg);
        return;
    }
    snprintf(msg, sizeof(msg), "RM1 md3-ready open=%d blocks=%llu rdev=%x", opened,
             (unsigned long long)blocks, (unsigned)(node.st_rdev));
    resource_status_line(msg);
    resource_status_line("RM2 mount-request md3 to /Applications ro");
    errno = 0;
    rc = mount("hfs", target, flags,
               &(struct hfs_mount_args){.device = source, .journal_disable = 1});
    err = errno;
    snprintf(msg, sizeof(msg), "RM2 mount-ret=%d errno=%d", rc, err);
    resource_status_line(msg);
    if (rc != 0) return;
    errno = 0;
    if (statfs(target, &after) != 0) {
        snprintf(msg, sizeof(msg), "RM3 vfs-statfs-fail errno=%d", errno);
        resource_status_line(msg);
        return;
    }
    if (strcmp(after.f_mntfromname, source) != 0 ||
        strcmp(after.f_mntonname, target) != 0 ||
        strcmp(after.f_fstypename, "hfs") != 0 ||
        (after.f_flags & (unsigned)flags) != (unsigned)flags ||
        memcmp(&after.f_fsid, &rootfs.f_fsid, sizeof(rootfs.f_fsid)) == 0 ||
        memcmp(&after.f_fsid, &datafs.f_fsid, sizeof(datafs.f_fsid)) == 0) {
        snprintf(msg, sizeof(msg), "RM3 vfs-check-fail errno=%d flags=%x", errno, after.f_flags);
        resource_status_line(msg);
        return;
    }
    resource_status_line("RM3 vfs-ok dev=md3 path=/Applications ro=1 nosuid=1 nodev=1 noexec=1");
    errno = 0;
    fd = open(info_path, 0);
    if (fd < 0) {
        snprintf(msg, sizeof(msg), "RM4 file-open-fail errno=%d", errno);
        resource_status_line(msg);
        return;
    }
    uint8_t reading[4096];
    size_t used = 0;
    while (used < sizeof(reading)) {
        long got = read(fd, reading + used, sizeof(reading) - used);
        if (got <= 0) break;
        used += (size_t)got;
    }
    close(fd);
    uint8_t digest[32];
    HoujiCacheSha256(reading, used, digest);
    int match = used == 2988 && memcmp(digest, info_sha, sizeof(digest)) == 0;
    if (!match) {
        snprintf(msg, sizeof(msg), "RM4 file-mismatch bytes=%zu", used);
        resource_status_line(msg);
        return;
    }
    resource_status_line("RM4 file-ok path=Preferences.app/Info.plist bytes=2988 sha256=match");
}
#endif

#if defined(HOUJI_A43_LIFE_TRIAL)
extern void *memcpy(void *, const void *, size_t);
extern void *memset(void *, int, size_t);
extern size_t strlen(const char *);
enum { A44MaxFrames = 24, A44ReportFrames = 24,
       A45MaxTexts = 6, A45TextChars = 520, A45WireBudget = 540,
       A46DetailChars = 160, A46SavedChars = 128, A46StrChars = 384,
       A46LsdBudget = 1000, A46UmBudget = 500,
       A47GregsChars = 160, A47RawChars = 220, A47HeapChars = 240,
       A47SessionChars = 512, A47UstacksChars = 4096,
       A47SessionBudget = 600, A47UstacksBudget = 1200 };
struct a44_abort_stack {
    int pid;
    uint32_t slide;
    unsigned nframes;
    unsigned long long frames[A44MaxFrames];
};
struct a45_snapshot {
    unsigned log_bytes, lsd_lines, um_lines, abort_total, trap_lines;
    unsigned exception_log_seen, text_count;
    struct a44_abort_stack lsd, um;
    char trap_line[180];
    char lsd_detail[A46DetailChars];
    char lsd_saved[A46SavedChars];
    char lsd_str[A46StrChars];
    char um_detail[A46DetailChars];
    char um_saved[A46SavedChars];
    char um_str[A46StrChars];
    char lsd_gregs[A47GregsChars];
    char lsd_raw[A47RawChars];
    char lsd_heap[A47HeapChars];
    char um_gregs[A47GregsChars];
    char um_raw[A47RawChars];
    char um_heap[A47HeapChars];
    char session_text[A47SessionChars];
    char ustacks[A47UstacksChars];
    char texts[A45MaxTexts][A45TextChars];
};
static struct a45_snapshot g_a45_early, g_a45_late;
static unsigned g_a45_sent;
static unsigned g_a46_sent_lsd, g_a46_sent_um;
static unsigned g_a47_session_sent, g_a47_ustacks_sent;

static bool
a44_hex_value(const char **pp, unsigned long long *value)
{
    const char *p = *pp;
    unsigned long long v = 0;
    unsigned digits = 0;
    for (;;) {
        unsigned d;
        if (*p >= '0' && *p <= '9') d = (unsigned)(*p - '0');
        else if (*p >= 'a' && *p <= 'f') d = (unsigned)(*p - 'a') + 10;
        else if (*p >= 'A' && *p <= 'F') d = (unsigned)(*p - 'A') + 10;
        else break;
        v = (v << 4) | d;
        ++p;
        ++digits;
        if (digits >= 16) break;
    }
    *pp = p;
    if (!digits) return false;
    *value = v;
    return true;
}

static bool
a45_ci_has(const char *line, const char *needle)
{
    size_t nl = 0;
    while (needle[nl]) ++nl;
    if (!nl) return false;
    for (; *line; ++line) {
        size_t i = 0;
        while (i < nl) {
            char a = line[i], b = needle[i];
            if (!a) break;
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
            ++i;
        }
        if (i == nl) return true;
    }
    return false;
}

static int
a45_text_score(const char *line)
{
    if (strstr(line, "userabort_str: lsd[") != NULL) return 1200;
    if (strstr(line, "userabort_str:") != NULL) return 1100;
    if (strstr(line, "userabort_saved: lsd[") != NULL) return 900;
    if (strstr(line, "userabort_saved:") != NULL) return 850;
    if (strstr(line, "userabort_detail:") != NULL) return 800;
    if (strstr(line, "userabort:") != NULL) return 700; /* unknown service name */
    if (strstr(line, "usertrap:") != NULL) return 0;
    if (strstr(line, "triggered unnest of range") != NULL) return 0;
    int score = 0;
    if (a45_ci_has(line, "invalid_persona")) score += 900;
    if (a45_ci_has(line, "persona") &&
        (a45_ci_has(line, "fail") || a45_ci_has(line, "error"))) score += 500;
    if (a45_ci_has(line, "container") &&
        (a45_ci_has(line, "fail") || a45_ci_has(line, "error") ||
         a45_ci_has(line, "invalid"))) score += 450;
    if (a45_ci_has(line, "containermanagerd")) score += 300;
    if (a45_ci_has(line, "failed to") || a45_ci_has(line, "failure")) score += 200;
    if (a45_ci_has(line, "error")) score += 100;
    if (a45_ci_has(line, "lsd[") || a45_ci_has(line, "usermanagerd[")) score += 100;
    return score;
}

static void
a45_consider_text(struct a45_snapshot *s, const char *line)
{
    const char *clean = line;
    const char *sep = strstr(line, "]: ");
    if (sep != NULL) clean = sep + 3;
    if (!*clean) return;
    const int score = a45_text_score(clean);
    if (score <= 0) return;
    char candidate[A45TextChars];
    snprintf(candidate, sizeof(candidate), "%s", clean);
    for (unsigned i = 0; i < s->text_count; ++i)
        if (strcmp(s->texts[i], candidate) == 0) return;
    unsigned pos;
    if (s->text_count < A45MaxTexts) {
        pos = s->text_count++;
    } else {
        pos = 0;
        int low = a45_text_score(s->texts[0]);
        for (unsigned i = 1; i < s->text_count; ++i) {
            const int sc = a45_text_score(s->texts[i]);
            if (sc < low) { low = sc; pos = i; }
        }
        if (score <= low) return;
    }
    snprintf(s->texts[pos], sizeof(s->texts[pos]), "%s", candidate);
    while (pos > 0 &&
           a45_text_score(s->texts[pos]) > a45_text_score(s->texts[pos - 1])) {
        char tmp[A45TextChars];
        memcpy(tmp, s->texts[pos - 1], sizeof(tmp));
        memcpy(s->texts[pos - 1], s->texts[pos], sizeof(tmp));
        memcpy(s->texts[pos], tmp, sizeof(tmp));
        --pos;
    }
}

static void
a44_store_abort(struct a45_snapshot *s, char *line, bool um)
{
    struct a44_abort_stack *dst = um ? &s->um : &s->lsd;
    ++s->abort_total;
    if (um) ++s->um_lines;
    else ++s->lsd_lines;
    if (dst->pid != 0) return;
    const char *p = strstr(line, "userabort: ");
    if (p == NULL) return;
    const char *name = um ? "usermanagerd[" : "lsd[";
    if (strstr(p, name) == NULL) return;
    while (*p && *p != '[') ++p;
    if (*p != '[') return;
    ++p;
    int pid = 0;
    unsigned digits = 0;
    while (*p >= '0' && *p <= '9') { pid = pid * 10 + (*p - '0'); ++p; ++digits; }
    if (!digits || pid <= 0) return;
    uint32_t slide = 0;
    const char *sp = strstr(line, "shared cache slide 0x");
    if (sp != NULL) {
        sp += 21;
        unsigned long long sv = 0;
        if (a44_hex_value(&sp, &sv)) slide = (uint32_t)sv;
    }
    unsigned n = 0;
    const char *cf = strstr(line, "called from:");
    if (cf != NULL) {
        p = cf + 12;
        while (*p && n < A44MaxFrames) {
            while (*p == ' ') ++p;
            if (p[0] != '0' || p[1] != 'x') break;
            p += 2;
            unsigned long long v = 0;
            if (!a44_hex_value(&p, &v)) break;
            dst->frames[n++] = v;
        }
    }
    dst->pid = pid;
    dst->slide = slide;
    dst->nframes = n;
}

static void
a46_store_critical(struct a45_snapshot *s, const char *line)
{
    const char *p;
    p = strstr(line, "userabort_detail:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_detail[0] == '\0')
                snprintf(s->lsd_detail, sizeof(s->lsd_detail), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_detail[0] == '\0')
                snprintf(s->um_detail, sizeof(s->um_detail), "%s", p);
        }
    }
    p = strstr(line, "userabort_saved:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_saved[0] == '\0')
                snprintf(s->lsd_saved, sizeof(s->lsd_saved), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_saved[0] == '\0')
                snprintf(s->um_saved, sizeof(s->um_saved), "%s", p);
        }
    }
    p = strstr(line, "userabort_str:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_str[0] == '\0')
                snprintf(s->lsd_str, sizeof(s->lsd_str), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_str[0] == '\0')
                snprintf(s->um_str, sizeof(s->um_str), "%s", p);
        }
    }
}

static void
a47_append_line(char *dst, size_t cap, const char *line)
{
    const size_t used = strlen(dst);
    if (used + 2 >= cap) return;
    size_t n = strlen(line);
    if (used + n + 1 >= cap) n = cap - used - 2;
    memcpy(dst + used, line, n);
    dst[used + n] = '\n';
    dst[used + n + 1] = '\0';
}

static void
a47_store_evidence(struct a45_snapshot *s, const char *line)
{
    const char *p = strstr(line, "userabort_gregs:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_gregs[0] == '\0') snprintf(s->lsd_gregs, sizeof(s->lsd_gregs), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_gregs[0] == '\0') snprintf(s->um_gregs, sizeof(s->um_gregs), "%s", p);
        }
    }
    p = strstr(line, "userabort_raw:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_raw[0] == '\0') snprintf(s->lsd_raw, sizeof(s->lsd_raw), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_raw[0] == '\0') snprintf(s->um_raw, sizeof(s->um_raw), "%s", p);
        }
    }
    p = strstr(line, "userabort_heap:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_heap[0] == '\0') snprintf(s->lsd_heap, sizeof(s->lsd_heap), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_heap[0] == '\0') snprintf(s->um_heap, sizeof(s->um_heap), "%s", p);
        }
    }
    if (strstr(line, "USERMANAGERD SESSION SETUP DONE") != NULL ||
        strstr(line, "Loaded persona manifest") != NULL) {
        a47_append_line(s->session_text, sizeof(s->session_text), line);
    }
    if (strstr(line, "ustacks:") != NULL) {
        a47_append_line(s->ustacks, sizeof(s->ustacks), line);
    }
}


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

static void
a45_capture_log(struct a45_snapshot *dst)
{
    static char log[256 * 1024];
    memset(dst, 0, sizeof(*dst));
    const int length = proc_kmsgbuf(log, sizeof(log));
    if (length <= 0 || (size_t)length > sizeof(log)) return;
    log[length - 1] = '\0';
    dst->log_bytes = (unsigned)length;
    dst->exception_log_seen =
        strstr(log, "Logging all exceptions where pid < exception_log_max_pid (") != NULL;
    for (char *line = log; *line;) {
        char *end = line;
        while (*end && *end != '\n') ++end;
        const bool more = *end == '\n';
        if (more) *end = '\0';
        if (strstr(line, "userabort: lsd[") != NULL) {
            a44_store_abort(dst, line, false);
        } else if (strstr(line, "userabort: usermanagerd[") != NULL) {
            a44_store_abort(dst, line, true);
        } else if (strstr(line, "usertrap: lsd[") != NULL ||
                   strstr(line, "usertrap: usermanagerd[") != NULL) {
            ++dst->trap_lines;
            if (dst->trap_line[0] == '\0')
                snprintf(dst->trap_line, sizeof(dst->trap_line), "%.150s", line);
        } else {
            a45_consider_text(dst, line);
        }
        a46_store_critical(dst, line);
        a47_store_evidence(dst, line);
        if (!more) break;
        line = end + 1;
    }
}

static void
a45_emit(const char *out)
{
    HoujiCacheStatus(out);
    g_a45_sent += (unsigned)strlen(out);
}

static void
a45_send_stack(char phase, char label, const struct a44_abort_stack *s, unsigned limit)
{
    char out[180];
    snprintf(out, sizeof(out), "V1%c %c,%d,%x,%u", phase, label, s->pid, s->slide, s->nframes);
    a45_emit(out);
    if (s->pid <= 0 || s->nframes == 0 || limit == 0) return;
    unsigned n = s->nframes < limit ? s->nframes : limit;
    unsigned i = 0;
    while (i < n) {
        size_t used = (size_t)snprintf(out, sizeof(out), "V2%c %c,%d", phase, label, s->pid);
        const unsigned before = i;
        while (i < n) {
            char item[24];
            const unsigned long long v = s->frames[i] & 0xfffffffffULL;
            const int need = snprintf(item, sizeof(item), ",%llx", v);
            if (need < 0 || (size_t)need >= sizeof(item)) break;
            if (used + (size_t)need >= sizeof(out)) break;
            snprintf(out + used, sizeof(out) - used, "%s", item);
            used += (size_t)need;
            ++i;
        }
        a45_emit(out);
        if (i == before) { a45_emit("V2 overflow"); return; }
    }
}

static void
a46_add_stat(char *out, size_t cap, unsigned *used, const char *tag, const char *path)
{
    struct stat st;
    const int rc = lstat(path, &st);
    int n;
    if (rc == 0) {
        n = snprintf(out, cap, "R0 %s r=0 sz=%lld mode=%o uid=%u gid=%u",
                     tag, (long long)st.st_size, (unsigned)(st.st_mode & 07777),
                     (unsigned)st.st_uid, (unsigned)st.st_gid);
    } else {
        n = snprintf(out, cap, "R0 %s r=%d", tag, rc);
    }
    if (n > 0 && (size_t)n < cap) {
        a45_emit(out);
        *used += (unsigned)n;
    }
}

static const char *
a46_slot(const struct a45_snapshot *s, char svc, char kind)
{
    if (svc == 'l') {
        if (kind == 'd') return s->lsd_detail;
        if (kind == 'x') return s->lsd_saved;
        if (kind == 'r') return s->lsd_str;
        if (kind == 'g') return s->lsd_gregs;
        if (kind == 'w') return s->lsd_raw;
        if (kind == 'h') return s->lsd_heap;
    } else {
        if (kind == 'd') return s->um_detail;
        if (kind == 'x') return s->um_saved;
        if (kind == 'r') return s->um_str;
        if (kind == 'g') return s->um_gregs;
        if (kind == 'w') return s->um_raw;
        if (kind == 'h') return s->um_heap;
    }
    return NULL;
}

/* A tagged critical text record with an explicit full length and offset.
 * The tag is K<phase><service><kind>; kind d=detail, x=saved slots, r=str.
 * The per-service permit is inclusive of the chunk wire prefixes. */
static bool
a46_send_field(char phase, char svc, char kind, const char *text)
{
    if (text == NULL || *text == '\0') return false;
    unsigned *used = svc == 'l' ? &g_a46_sent_lsd : &g_a46_sent_um;
    const unsigned cap = svc == 'l' ? A46LsdBudget : A46UmBudget;
    const unsigned total = (unsigned)strlen(text);
    unsigned off = 0;
    char out[180];
    while (off < total) {
        char prefix[48];
        const int pn = snprintf(prefix, sizeof(prefix), "K%c%c%c %u,%u ",
                                phase, svc, kind, total, off);
        if (pn <= 0 || pn >= (int)sizeof(prefix) || *used + (unsigned)pn + 1 > cap)
            return false;
        size_t chunk = total - off;
        size_t room = sizeof(out) - 1 - (size_t)pn;
        if (chunk > room) chunk = room;
        if (chunk > (size_t)(cap - *used - (unsigned)pn))
            chunk = (size_t)(cap - *used - (unsigned)pn);
        if (chunk == 0) return false;
        memcpy(out, prefix, (size_t)pn);
        memcpy(out + pn, text + off, chunk);
        out[pn + chunk] = '\0';
        a45_emit(out);
        *used += (unsigned)pn + (unsigned)chunk;
        off += (unsigned)chunk;
    }
    return off == total;
}

static void
a46_send_service_fields(char svc)
{
    static const char kinds[] = "rhwgdx"; /* string, heap preview, raw hex, gregs, detail, saved */
    for (unsigned k = 0; k < sizeof(kinds) - 1; ++k) {
        const char *early = a46_slot(&g_a45_early, svc, kinds[k]);
        const char *late = a46_slot(&g_a45_late, svc, kinds[k]);
        if (early[0] != '\0') {
            (void)a46_send_field('E', svc, kinds[k], early);
            if (late[0] != '\0' && strcmp(early, late) != 0)
                (void)a46_send_field('L', svc, kinds[k], late);
        } else if (late[0] != '\0') {
            (void)a46_send_field('L', svc, kinds[k], late);
        }
    }
}

static bool
a47_summary_for(const struct a45_snapshot *s, char phase, char svc, char *out, size_t cap)
{
    const char *d = a46_slot(s, svc, 'd');
    if (d == NULL || *d == '\0') return false;
    const char *p = strstr(d, "pc=0x");
    if (p == NULL) return false;
    unsigned long long pc=0, lr=0, sp=0, x19=0, x20=0, x21=0, x22=0, x23=0, x24=0;
    if (sscanf(p, "pc=0x%llx lr=0x%llx sp=0x%llx", &pc, &lr, &sp) != 3) return false;
    const char *v = a46_slot(s, svc, 'x');
    if (v != NULL) {
        p = strstr(v, "x20=0x");
        if (p != NULL) (void)sscanf(p, "x20=0x%llx x19=0x%llx", &x20, &x19);
    }
    v = a46_slot(s, svc, 'g');
    if (v != NULL) {
        p = strstr(v, "x21=0x");
        if (p != NULL) (void)sscanf(p, "x21=0x%llx x22=0x%llx x23=0x%llx x24=0x%llx",
                                   &x21, &x22, &x23, &x24);
    }
    const int pid = svc == 'l' ? s->lsd.pid : s->um.pid;
    const unsigned slide = svc == 'l' ? s->lsd.slide : s->um.slide;
    unsigned flags = 0;
    if (a46_slot(s, svc, 'r')[0] != '\0') flags |= 1;
    if (a46_slot(s, svc, 'w')[0] != '\0') flags |= 2;
    if (a46_slot(s, svc, 'h')[0] != '\0') flags |= 4;
    if (a46_slot(s, svc, 'g')[0] != '\0') flags |= 8;
    snprintf(out, cap, "S1 %c,%c,%d,%x,%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx,%u",
             phase, svc, pid, slide, pc, lr, sp, x19, x20, x21, x22, x23, x24, flags);
    return true;
}

static bool
a47_send_payload(const char *tag, const char *text, unsigned *used, unsigned cap)
{
    if (text == NULL || *text == '\0') return false;
    const unsigned total = (unsigned)strlen(text);
    unsigned off = 0;
    while (off < total) {
        char prefix[48], out[180];
        const int pn = snprintf(prefix, sizeof(prefix), "Q%s %u,%u ", tag, total, off);
        if (pn <= 0 || pn >= (int)sizeof(prefix) || *used + (unsigned)pn + 1 > cap) return false;
        size_t chunk = total - off;
        const size_t room = sizeof(out) - 1 - (size_t)pn;
        if (chunk > room) chunk = room;
        if (chunk > (size_t)(cap - *used - (unsigned)pn)) chunk = cap - *used - (unsigned)pn;
        if (chunk == 0) return false;
        memcpy(out, prefix, (size_t)pn);
        memcpy(out + pn, text + off, chunk);
        out[pn + chunk] = '\0';
        a45_emit(out);
        *used += (unsigned)pn + (unsigned)chunk;
        off += (unsigned)chunk;
    }
    return off == total;
}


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
#endif

static int observe_ufs_cache(char **envp)
{
    static char source[] = "/dev/md2";
    static char target[] = "/System/Library/Caches/com.apple.dyld";
    static char helper[] = "houji-cache-runtime";
    /* The verified stock cache contains executable text pages. Keep the
     * read-only/nosuid/nodev guards but permit the shared cache mapping;
     * MNT_NOEXEC would refuse the file-backed executable mappings. */
    const int flags = MNT_RDONLY | MNT_NOSUID | MNT_NODEV;
    struct statfs data, system, volume;

    alarm(20);
    if (getppid() != 1 || statfs("/private/var", &data) != 0 || !is_ram_data(&data) ||
        statfs("/", &system) != 0 || !is_readonly_system(&system)) {
        dprintf(STDERR_FILENO, "HOUJI UFS CACHE: RAM root or Data identity check failed\n");
        return 1;
    }
#if defined(HOUJI_STOCK_PID1_TRIAL)
    char pre_mount_status[180];
    stock_pid1_status("pre_mount", pre_mount_status, sizeof(pre_mount_status));
#endif
    struct stat node;
    if (lstat(source, &node) != 0) {
        report_cache_failure("/dev/md2 lookup failed", errno);
        return 1;
    }
    if (!S_ISBLK(node.st_mode)) {
        report_cache_failure("/dev/md2 is not a block device", 0);
        return 1;
    }
    if (lstat(target, &node) != 0 || !S_ISDIR(node.st_mode)) {
        dprintf(STDERR_FILENO, "HOUJI UFS CACHE: canonical cache mount point missing\n");
        return 1;
    }
    if (statfs(target, &volume) != 0 ||
        memcmp(&volume.f_fsid, &system.f_fsid, sizeof(system.f_fsid)) != 0) {
        dprintf(STDERR_FILENO, "HOUJI UFS CACHE: canonical mount point is outside RAM root\n");
        return 1;
    }
    if (mount("hfs", target, flags,
              &(struct hfs_mount_args){.device = source, .journal_disable = 1}) != 0) {
        int mount_errno = errno;
        report_cache_failure("read-only HFSX mount failed with /dev/md2 present", mount_errno);
        return 1;
    }
    if (statfs(target, &volume) != 0 || strcmp(volume.f_mntfromname, source) != 0 ||
        strcmp(volume.f_mntonname, target) != 0 || strcmp(volume.f_fstypename, "hfs") != 0 ||
        (volume.f_flags & flags) != (unsigned int)flags ||
        memcmp(&volume.f_fsid, &data.f_fsid, sizeof(data.f_fsid)) == 0 ||
        memcmp(&volume.f_fsid, &system.f_fsid, sizeof(system.f_fsid)) == 0) {
        dprintf(STDERR_FILENO, "HOUJI UFS CACHE: mounted filesystem identity refused\n");
        return 1;
    }
    dprintf(STDERR_FILENO, "HOUJI UFS CACHE: /dev/md2 mounted read-only for file readback\n");
#if defined(HOUJI_STOCK_PID1_TRIAL)
    /* The pre-mount sanity alarm must not fire while the first status is
     * being serialised behind the graphics services' cache reads. */
    alarm(0);
#endif
#if defined(HOUJI_UFS_CACHE_TRIAL) && defined(HOUJI_STOCK_PID1_TRIAL) && !defined(HOUJI_A43_EARLY_LIFECYCLE_TRIAL)
    observe_resource_mount();
#endif
#if defined(HOUJI_STOCK_REPORTER_TRIAL)
    reporter_observe();
    return 0;
#endif
#if defined(HOUJI_STOCK_GRAPHICS_DEEP_TRIAL)
#if defined(HOUJI_STOCK_DISPLAY_STAGE_TRIAL)
    char display[768] = {0};
#if defined(HOUJI_STOCK_USERSTATE_TRIAL)
    struct houji_userstate_snapshot userstate = {0};
    observe_userstate(&userstate);
#if defined(HOUJI_A43_LIFE_TRIAL)
    a45_capture_log(&g_a45_early);
#endif
#else
    char snapshot_b[180];
    sleep(90);
    graph_activity_status("t90", snapshot_b, sizeof(snapshot_b));
#endif
    size_t display_size = sizeof(display);
    const int display_result = sysctlbyname("kern.houji_display_stage", display, &display_size, NULL, 0);
    const int display_error = display_result ? errno : 0;
    if (display_result || display_size == 0 || display_size > sizeof(display) || display[display_size - 1] != '\0') {
        snprintf(display, sizeof(display), "DISPLAY QUERY error=%d length=%zu", display_error, display_size);
    }
#if defined(HOUJI_STOCK_PREFDIR_TRIAL) && !defined(HOUJI_STOCK_WAITLATE_TRIAL)
    char thread_states[180];
    observe_thread_states(&userstate, thread_states, sizeof(thread_states));
#if !defined(HOUJI_STOCK_WAITIO_TRIAL)
    char preferences[180];
    observe_preference_transaction(preferences, sizeof(preferences));
#endif
#endif
#if defined(HOUJI_STOCK_WAITLATE_TRIAL)
    /* Keep the stock tasks runnable through the late sample. Transmit once, after both snapshots. */
    struct preftrace_timebase late_base = {0};
    (void)mach_timebase_info(&late_base);
#if defined(HOUJI_STOCK_LATE_LIFE_TRIAL)
    struct houji_late_life late_life = {0};
    observe_late_life(&userstate, &late_base, &late_life);
#if defined(HOUJI_A43_LIFE_TRIAL)
    a45_capture_log(&g_a45_late);
    a43_report_life(&late_life, &userstate, &late_base);
#endif
#else
    const unsigned long long now_ms = preftrace_millis(mach_absolute_time(), &late_base);
    if (late_base.denom && now_ms < 230000) {
        unsigned remaining = (unsigned)((230000 - now_ms) / 1000);
        while (remaining) remaining = sleep(remaining);
    }
#endif
    struct waitio_interval late_resources = {0};
    sample_waitio(&userstate, &late_resources, true);
    char late_display[768] = {0}, late_time[96];
    size_t late_size = sizeof(late_display);
    const int late_result = sysctlbyname("kern.houji_display_stage", late_display, &late_size, NULL, 0);
    if (late_result || !late_size || late_size > sizeof(late_display) || late_display[late_size - 1] != '\0')
        snprintf(late_display, sizeof(late_display), "DISPLAY QUERY error=%d", late_result ? errno : -1);
    snprintf(late_time, sizeof(late_time), "A2 %llu,%u,%d",
             preftrace_millis(late_resources.guest_ticks, &late_base), late_resources.available_pages,
             late_resources.memory_error);
    HoujiCacheFreezeAll();
    sleep(2);
    /* Explicit references keep the original static reporters type-checked. */
    (void)report_waitio_anchor; (void)report_preftrace_display; (void)report_late_life;
    (void)report_preftrace_userstate; (void)report_stock_graphics_faults;
    fd_report(&late_life, &late_base, display, late_display, &userstate, &late_resources);
    HoujiCacheThawAll();
#if defined(HOUJI_A43_LIFE_TRIAL)
    a48_report_post(&late_life, &userstate, &late_base);
#endif
    return 0;
#else
    HoujiCacheFreezeAll();
    sleep(2);
#if defined(HOUJI_STOCK_WAITIO_TRIAL)
    report_waitio_anchor(&userstate);
#endif
    HoujiCacheStatus("MOUNT PASS canonical");
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL)
    report_preftrace_display(display, "D1");
    report_preftrace_userstate(&userstate);
    HoujiCacheStatus(thread_states);
#if defined(HOUJI_STOCK_WAITIO_TRIAL)
    report_waitio_tasks(&userstate);
    report_stock_graphics_faults();
#else
    report_um_wait(&userstate);
    HoujiCacheStatus(preferences);
    report_preftrace_run('w', &trace_writer);
    if (trace_reader.start) report_preftrace_run('r', &trace_reader);
    report_preftrace_faults();
    struct preftrace_faults fault_summary = preftrace_faults(trace_ring_after, trace_ring_after_valid);
    if (!trace_ring_after_valid || fault_summary.xpc || fault_summary.backboard || fault_summary.other)
        report_stock_graphics_faults();
#endif
#else
    report_display_stage(display);
#if defined(HOUJI_STOCK_USERSTATE_TRIAL)
    report_userstate(&userstate);
#if defined(HOUJI_STOCK_PREFDIR_TRIAL)
    HoujiCacheStatus(thread_states);
    HoujiCacheStatus(preferences);
#endif
#else
    HoujiCacheStatus(snapshot_b);
#endif
    report_stock_graphics_faults();
#endif
    HoujiCacheThawAll();
#if defined(HOUJI_STOCK_WAITIO_TRIAL)
    /* One additional display-only observation after the original tasks resume. */
    struct preftrace_timebase late_timebase = {0};
    (void)mach_timebase_info(&late_timebase);
    if (late_timebase.denom && preftrace_millis(mach_absolute_time(), &late_timebase) < 230000) {
        sleep(25);
        char late_display[768] = {0}, late_time[48];
        size_t late_size = sizeof(late_display);
        const int late_result = sysctlbyname("kern.houji_display_stage", late_display, &late_size, NULL, 0);
        if (late_result || !late_size || late_size > sizeof(late_display) || late_display[late_size - 1] != '\0')
            snprintf(late_display, sizeof(late_display), "DISPLAY QUERY error=%d", late_result ? errno : -1);
        snprintf(late_time, sizeof(late_time), "A2 %llu", preftrace_millis(mach_absolute_time(), &late_timebase));
        HoujiCacheFreezeAll();
        HoujiCacheStatus(late_time);
        report_preftrace_display(late_display, "D2");
        HoujiCacheThawAll();
    }
#endif
    return 0;
#endif /* HOUJI_STOCK_WAITLATE_TRIAL */
#else
    char snapshot_a[180], snapshot_b[180];
    sleep(60);
    graph_activity_status("t60", snapshot_a, sizeof(snapshot_a));
    sleep(30);
    graph_activity_status("t90", snapshot_b, sizeof(snapshot_b));
    HoujiCacheFreezeAll();
    sleep(2);
    HoujiCacheStatus("MOUNT PASS canonical");
    HoujiCacheStatus(snapshot_a);
    HoujiCacheStatus(snapshot_b);
    report_stock_graphics_faults();
    HoujiCacheThawAll();
    return 0;
#endif
#endif
    HoujiCacheStatus("MOUNT PASS canonical");
#if defined(HOUJI_STOCK_PID1_TRIAL)
#if !defined(HOUJI_STOCK_GRAPHICS_DEEP_TRIAL)
    HoujiCacheStatus(pre_mount_status);
#endif
    report_stock_pid1("mounted");
#endif
    char *args[] = {helper, source, target, NULL};
    const int cache_result = houji_cache_runtime_main(3, args);

#if defined(HOUJI_STOCK_PID1_TRIAL)
    report_stock_pid1("cache_checked");
    sleep(12);
    report_stock_pid1("settled");
#if defined(HOUJI_STOCK_GRAPHICS_DEEP_TRIAL)
    sleep(10);
    report_stock_pid1("settled2");
#endif
#if defined(HOUJI_STOCK_GRAPHICS_TRIAL)
    report_stock_graphics_faults();
#endif
    return cache_result;
#endif

    char *child_env[64];
    unsigned env_count = 0;
    for (unsigned i = 0; envp != NULL && envp[i] != NULL && env_count < 60; ++i) {
        if (starts_with(envp[i], "DYLD_SHARED_CACHE_DIR=")) continue;
        child_env[env_count++] = envp[i];
    }
    child_env[env_count++] = "DYLD_SHARED_CACHE_DIR=/System/Library/Caches/com.apple.dyld/";
    child_env[env_count] = NULL;
    int hw_page = 0;
    size_t hw_page_size = sizeof(hw_page);
    const int hw_query = sysctlbyname("hw.pagesize", &hw_page, &hw_page_size, NULL, 0);
    char pages[88];
    snprintf(pages, sizeof(pages), "PAGES userspace=%d hw_query=%d hw=%d", getpagesize(), hw_query, hw_page);
    HoujiCacheStatus(pages);

    /* dyld was already initialized before md2 existed. Exec a fresh process
     * now that the verified stock cache is at its canonical path so dyld
     * itself performs the mapping and library load we need to verify. */
    char *stock[] = {"/usr/libexec/xpcproxy", NULL};
    execute_cache_probe("stock-xpcproxy", stock, child_env);
    char *helper_probe[] = {"/usr/appleinternal/sbin/launchd.houji-data", "--dyld-probe", NULL};
    execute_cache_probe("arm64-helper", helper_probe, child_env);
    return cache_result;
}
#endif

static int find_stock_service(const char *executable)
{
    int children[128];
    int bytes = proc_listpids(PROC_PPID_ONLY, 1, children, sizeof(children));
    if (bytes < 0 || (size_t)bytes > sizeof(children) || bytes % sizeof(int) != 0) {
        return -1;
    }
    for (size_t i = 0; i < (size_t)bytes / sizeof(int); ++i) {
        char path[PROC_PIDPATHINFO_MAXSIZE];
        if (children[i] > 1 && proc_pidpath(children[i], path, sizeof(path)) > 0 &&
            strcmp(path, executable) == 0) {
            return children[i];
        }
    }
    return 0;
}

#if defined(HOUJI_NOTIFY_TRIAL)
static void report_memory(void)
{
    uint64_t memory_bytes = 0;
    uint64_t page_bytes = 0;
    uint32_t available_pages = 0;
    size_t memory_length = sizeof(memory_bytes);
    size_t page_length = sizeof(page_bytes);
    size_t available_length = sizeof(available_pages);
    if (sysctlbyname("hw.memsize", &memory_bytes, &memory_length, NULL, 0) != 0 ||
        sysctlbyname("hw.pagesize", &page_bytes, &page_length, NULL, 0) != 0 ||
        sysctlbyname("kern.memorystatus_available_pages", &available_pages, &available_length, NULL, 0) != 0) {
        dprintf(STDERR_FILENO, "HOUJI VERIFY: memory query failed errno=%d\n", errno);
        return;
    }
    if (memory_length != sizeof(memory_bytes) || page_length != sizeof(page_bytes) ||
        available_length != sizeof(available_pages) || page_bytes == 0 || available_pages == UINT32_MAX) {
        dprintf(STDERR_FILENO, "HOUJI VERIFY: memory statistics unavailable\n");
        return;
    }
    dprintf(STDERR_FILENO, "HOUJI VERIFY: XNU memory=%llu bytes; available=%llu bytes (%u pages)\n",
            (unsigned long long)memory_bytes, (unsigned long long)(page_bytes * available_pages), available_pages);
}
#endif

#if defined(HOUJI_TRANSPORT_TRIAL)
static void report_firmware_transport(void)
{
    char bootargs[1024];
    size_t bytes = sizeof(bootargs);
    const char key[] = " houji_usb_census=";
    if (sysctlbyname("kern.bootargs", bootargs, &bytes, NULL, 0) != 0 ||
        bytes == 0 || bytes > sizeof(bootargs) || bootargs[bytes - 1] != '\0') {
        dprintf(STDERR_FILENO, "HOUJI TRANSPORT: boot arguments unavailable\n");
        return;
    }
    const char *field = strstr(bootargs, key);
    if (field == NULL) {
        dprintf(STDERR_FILENO, "HOUJI TRANSPORT: firmware census unavailable\n");
        return;
    }
    field += sizeof(key) - 1;
    size_t length = 0;
    while (length < 84 && ((field[length] >= '0' && field[length] <= '9') ||
                           field[length] == ',' || field[length] == '-')) {
        ++length;
    }
    if (length == 0 || (field[length] != '\0' && field[length] != ' ')) {
        dprintf(STDERR_FILENO, "HOUJI TRANSPORT: invalid firmware census\n");
        return;
    }
    dprintf(STDERR_FILENO, "HOUJI TRANSPORT: host,usb,function,fs,block,present,removable = %.*s\n",
            (int)length, field);
}
#endif

static int observe_startup(int initially_missing)
{
    if (getppid() != 1) {
        return 1;
    }
    int tmp_verified = 0;
    int data_ok = 0;
    int pid = 0;
#if defined(HOUJI_NOTIFY_TRIAL)
    int prior_notify_pid = 0;
#else
    int previous_pid = 0;
#endif
    for (int elapsed = 5; elapsed <= 80; elapsed += 5) {
        sleep(5);
        char init_path[PROC_PIDPATHINFO_MAXSIZE];
        if (proc_pidpath(1, init_path, sizeof(init_path)) <= 0 || strcmp(init_path, "/sbin/launchd") != 0) {
#if defined(HOUJI_NOTIFY_TRIAL)
            prior_notify_pid = 0;
#else
            previous_pid = 0;
#endif
            continue;
        }
        struct statfs data;
        struct statfs system;
        data_ok = statfs("/private/var", &data) == 0 && is_ram_data(&data) &&
                  statfs("/", &system) == 0 && is_readonly_system(&system) &&
                  memcmp(&system.f_fsid, &data.f_fsid, sizeof(data.f_fsid)) != 0;

        struct stat entry;
        struct statfs tmp_volume;
        if (!tmp_verified && data_ok && initially_missing && lstat(mobile_tmp, &entry) == 0 &&
            S_ISDIR(entry.st_mode) && statfs(mobile_tmp, &tmp_volume) == 0 &&
            memcmp(&tmp_volume.f_fsid, &data.f_fsid, sizeof(data.f_fsid)) == 0) {
            const char probe[] = "/private/var/mobile/tmp/.houji-observe-write";
            if (mkdir(probe, 0700) == 0) {
                if (rmdir(probe) == 0) {
                    tmp_verified = 1;
                    dprintf(STDERR_FILENO,
                            "HOUJI VERIFY: mobile/tmp created on /dev/md1; write/remove OK; owner=%u:%u mode=%o\n",
                            entry.st_uid, entry.st_gid, entry.st_mode & 07777);
                } else {
                    dprintf(STDERR_FILENO, "HOUJI VERIFY: mobile/tmp probe cleanup errno=%d\n", errno);
                }
            }
        }
        pid = find_stock_service(stock_service);
#if defined(HOUJI_NOTIFY_TRIAL)
        int notify_pid = find_stock_service("/usr/sbin/notifyd");
        if (elapsed == 15 || elapsed == 40 || elapsed == 80) {
            dprintf(STDERR_FILENO, "HOUJI VERIFY: t=%ds notifyd_pid=%d\n", elapsed, notify_pid);
            report_memory();
        }
        if (notify_pid > 1 && prior_notify_pid == notify_pid && data_ok && tmp_verified) {
            dprintf(STDERR_FILENO,
                    "HOUJI VERIFY: /usr/sbin/notifyd pid=%d parent=launchd[1]; seen twice 5s apart\n",
                    notify_pid);
            report_memory();
#if defined(HOUJI_TRANSPORT_TRIAL)
            report_firmware_transport();
#endif
            return 0;
        }
        prior_notify_pid = notify_pid;
#else
        if (pid > 1 && previous_pid == pid && data_ok && tmp_verified) {
            dprintf(STDERR_FILENO, "HOUJI VERIFY: root RO; /private/var md1 RW; mobile/tmp verified\n");
            dprintf(STDERR_FILENO, "HOUJI VERIFY: /usr/sbin/syslogd pid=%d parent=launchd[1]; seen twice 5s apart\n", pid);
            return 0;
        }
        previous_pid = pid;
#endif
        if (elapsed == 15 || elapsed == 40 || elapsed == 80) {
            dprintf(STDERR_FILENO, "HOUJI VERIFY: t=%ds launchd[1] active; md1=%d tmp=%d syslogd_pid=%d\n",
                    elapsed, data_ok, tmp_verified, pid);
        }
    }
    dprintf(STDERR_FILENO, "HOUJI VERIFY: observation ended; md1=%d tmp=%d last_syslogd_pid=%d\n",
            data_ok, tmp_verified, pid);
#if defined(HOUJI_TRANSPORT_TRIAL)
    report_firmware_transport();
#endif
    return 1;
}

static void report(const char *name, int ok, const char *format, ...)
{
    ++g_total;
    if (ok) {
        ++g_pass;
    }
    dprintf(STDERR_FILENO, "HOUJI-CHECK %-22s %s", name, ok ? "PASS" : "FAIL");
    if (format != NULL) {
        dprintf(STDERR_FILENO, " ");
        va_list arguments;
        va_start(arguments, format);
        vdprintf(STDERR_FILENO, format, arguments);
        va_end(arguments);
    }
    dprintf(STDERR_FILENO, "\n");
}

int main(int argc, char **argv, char **envp)
{
#if defined(HOUJI_STOCK_PREFTRACE_TRIAL) && !defined(HOUJI_STOCK_WAITIO_TRIAL)
    if (argc == 3 && getpid() != 1 &&
        (strcmp(argv[1], "--prefdir-write") == 0 || strcmp(argv[1], "--prefdir-read") == 0)) {
        int fd;
        char extra;
        if (sscanf(argv[2], "%d%c", &fd, &extra) != 1 || fd < 3) return 18;
        trace_fd = fd;
        if (fcntl(trace_fd, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */) < 0) {
            PREF_MARK(18, errno);
            return 18;
        }
        return preference_probe_main(strcmp(argv[1], "--prefdir-write") == 0);
    }
#endif
    if (argc == 2 && getpid() != 1) {
#if defined(HOUJI_UFS_CACHE_TRIAL)
#if defined(HOUJI_STOCK_PREFDIR_TRIAL) && !defined(HOUJI_STOCK_WAITIO_TRIAL)
        if (strcmp(argv[1], "--prefdir-write") == 0) return preference_probe_main(true);
        if (strcmp(argv[1], "--prefdir-read") == 0) return preference_probe_main(false);
#endif
        if (strcmp(argv[1], "--dyld-probe") == 0) {
            return run_dyld_probe();
        }
        if (strcmp(argv[1], "--observe-ufs-cache") == 0) {
            return observe_ufs_cache(envp);
        }
#endif
        return observe_startup(strcmp(argv[1], "--tmp-initially-missing") == 0);
    }
    if (getpid() != 1) {
        return 1;
    }

    int console = open("/dev/console", O_RDWR);
    if (console >= 0) {
        for (int fd = 0; fd < 3; ++fd) {
            if (dup2(console, fd) < 0) {
                break;
            }
        }
        if (console > STDERR_FILENO) {
            close(console);
        }
    }

    dprintf(STDERR_FILENO, "HOUJI RAM DATA: two-volume bootstrap, system read-only + Data writable\n");

    struct statfs system;
    int system_status = statfs("/", &system);
    int system_ok = system_status == 0 && is_readonly_system(&system);
    report("system-root", system_ok, "%.80s flags=0x%x readonly=%d",
           system_status == 0 ? system.f_mntfromname : "(statfs failed)",
           system_status == 0 ? system.f_flags : 0,
           system_status == 0 ? (system.f_flags & MNT_RDONLY) != 0 : 0);

    /* This RAM image has no executables on Data. */
    errno = 0;
    int mount_status = mount("hfs", "/private/var", data_flags, &(struct hfs_mount_args){.device = "/dev/md1"});
    int mount_errno = errno;
    int mounted = mount_status == 0;

    struct statfs data;
    int data_status = mounted ? statfs("/private/var", &data) : -1;
    int data_ok = system_ok && mounted && data_status == 0 && is_ram_data(&data) &&
                  memcmp(&system.f_fsid, &data.f_fsid, sizeof(data.f_fsid)) != 0;
    report("data-mount", data_ok, "errno=%d %.80s flags=0x%x writable=%d",
           mount_errno, data_status == 0 ? data.f_mntfromname : "(not mounted)",
           data_status == 0 ? data.f_flags : 0,
           data_status == 0 ? (data.f_flags & MNT_RDONLY) == 0 : 0);

    errno = 0;
    struct passwd *mobile = getpwnam("mobile");
    int passwd_errno = errno;
    int passwd_ok = mobile != NULL && mobile->pw_uid == 501 && mobile->pw_gid == 501;
    report("resolve-mobile", passwd_ok, "uid=%u gid=%u home=%s errno=%d",
           mobile != NULL ? mobile->pw_uid : 0, mobile != NULL ? mobile->pw_gid : 0,
           mobile != NULL && mobile->pw_dir != NULL ? mobile->pw_dir : "(none)", passwd_errno);

    errno = 0;
    struct group *group = getgrnam("mobile");
    int group_errno = errno;
    report("resolve-mobile-group", group != NULL && group->gr_gid == 501, "gid=%u errno=%d",
           group != NULL ? group->gr_gid : 0, group_errno);

    struct stat home;
    int home_status = lstat("/private/var/mobile", &home);
    int home_ok = home_status == 0 && S_ISDIR(home.st_mode) && home.st_uid == 501 &&
                  home.st_gid == 501 && (home.st_mode & 07777) == 0711;
    report("mobile-home", home_ok, "uid=%u gid=%u mode=%o",
           home_status == 0 ? home.st_uid : 0, home_status == 0 ? home.st_gid : 0,
           home_status == 0 ? (home.st_mode & 07777) : 0);

    /* launchd creates /private/var/mobile/tmp itself; only prove the tree is
     * writable, then remove the probe so the real create is still observable. */
    const char *probe = "/private/var/mobile/.houji-ram-data-check";
    errno = 0;
    int mkdir_status = data_ok ? mkdir(probe, 0700) : -1;
    int mkdir_errno = data_ok ? errno : mount_errno;
    int rmdir_status = mkdir_status == 0 ? rmdir(probe) : -1;
    report("data-writable", mkdir_status == 0 && rmdir_status == 0, "mkdir errno=%d rmdir=%d",
           mkdir_errno, rmdir_status);

    errno = 0;
    int initially_missing = lstat(mobile_tmp, &home) < 0 && errno == ENOENT;
    dprintf(STDERR_FILENO, "HOUJI-CHECK %-22s %s\n", "tmp-initially-missing",
            initially_missing ? "YES" : "NO");

    dprintf(STDERR_FILENO, "HOUJI RAM DATA: %d/%d checks passed\n", g_pass, g_total);
    int observer = fork();
    if (observer == 0) {
        char *observe[] = {"/usr/appleinternal/sbin/launchd.houji-data",
#if defined(HOUJI_UFS_CACHE_TRIAL)
                           "--observe-ufs-cache", NULL};
#else
                           initially_missing ? "--tmp-initially-missing" : "--observe", NULL};
#endif
        execve(observe[0], observe, envp);
        dprintf(STDERR_FILENO, "HOUJI VERIFY: observer exec failed errno=%d\n", errno);
        return 1;
    }
    if (observer < 0) {
        dprintf(STDERR_FILENO, "HOUJI VERIFY: observer fork failed errno=%d\n", errno);
    }
    dprintf(STDERR_FILENO, "HOUJI RAM DATA: handing off to /sbin/launchd\n");

    char *arguments[] = {"/sbin/launchd", NULL};
    execve(arguments[0], arguments, envp);

    int exec_errno = errno;
    dprintf(STDERR_FILENO, "HOUJI RAM DATA: execve /sbin/launchd failed errno=%d: %s\n",
            exec_errno, strerror(exec_errno));
    return 1;
}
