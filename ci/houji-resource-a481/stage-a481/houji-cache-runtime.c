/* 23G90 cache witness for a normal XNU userspace process. */
#include "houji-ram-data-abi.h"
#include <stdbool.h>

enum { ReadOnly = 0, NoFollow = 0x100, CloseOnExec = 0x1000000, NoCache = 48 };

extern int fcntl(int, int, ...);
extern int fstatfs(int, struct statfs *);
extern int fstat(int, struct stat *);
extern long read(int, void *, size_t);
extern int snprintf(char *, size_t, const char *, ...) __attribute__((format(printf, 3, 4)));
extern uint32_t mach_task_self_;
extern int task_info(uint32_t task, int flavor, int *info, uint32_t *count);
extern int mach_vm_read_overwrite(uint32_t task, uint64_t address, uint64_t size,
                                  uint64_t buffer, uint64_t *copied);
void HoujiCacheSha256(const uint8_t *, size_t, uint8_t[32]);

struct cache_sample {
    const char *name;
    size_t bytes;
    uint8_t sha256[32];
};

struct cache_file {
    const char *name;
    int64_t bytes;
};

#include "houji-cache-runtime-manifest.h"

static uint8_t sample_data[MaxSampleBytes];

enum {
    StatusChunkBytes = 262144,
    StatusHiBase = 19968,
    StatusLoBase = 19984,
    StatusStart = 20000,
    StatusEnd = 20001,
    StatusMaxChars = 180,
    ReportValueBase = 20002,
    ReportValueCount = 128,
    ReportEnd = 20130,
    ReportSeparator = 20131,
};

static int gStatusFd = -2;

#if defined(HOUJI_STOCK_GRAPHICS_TRIAL)
enum {
    MaxStatusFrozenPids = 1024,
    SignalStop = 17,
    SignalContinue = 19,
};
static int gStatusFrozenPids[MaxStatusFrozenPids];
static unsigned gStatusFrozenCount;

/* The graphics services issue a heavy stream of HFS page-in reads from the
 * same md2 cache.  A 256 KiB status nibble can be separated from the next by
 * hundreds of their requests, so send the diagnostic with the other user
 * processes (including PID 1, so it cannot spawn new readers during the
 * burst) briefly stopped. */
static void status_freeze_other_tasks(void)
{
    int pids[MaxStatusFrozenPids];
    const int self = getpid();
    const int bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, sizeof(pids));
    gStatusFrozenCount = 0;
    if (bytes <= 0 || (unsigned)bytes > sizeof(pids)) return;
    const unsigned count = (unsigned)bytes / sizeof(pids[0]);
    for (unsigned i = 0; i < count && gStatusFrozenCount < MaxStatusFrozenPids; ++i) {
        const int pid = pids[i];
        if (pid <= 0 || pid == self) continue;
        if (kill(pid, SignalStop) == 0) gStatusFrozenPids[gStatusFrozenCount++] = pid;
    }
    if (gStatusFrozenCount != 0) (void)sleep(1);
}

static void status_unfreeze_other_tasks(void)
{
    for (unsigned i = 0; i < gStatusFrozenCount; ++i) {
        (void)kill(gStatusFrozenPids[i], SignalContinue);
    }
    gStatusFrozenCount = 0;
}
#if defined(HOUJI_STOCK_GRAPHICS_DEEP_TRIAL)
void HoujiCacheFreezeAll(void)
{
    status_freeze_other_tasks();
}

void HoujiCacheThawAll(void)
{
    status_unfreeze_other_tasks();
}
#endif
#endif

/* The host COM3 server already sees every verified md2 chunk request. Encode
 * a short diagnostic as a run of reserved-chunk reads so userland logs reach
 * the host even when the graphical console cannot be photographed. */
static void status_read_chunk(unsigned index)
{
    if (gStatusFd < 0) return;
    const long offset = (long)((uint64_t)index * StatusChunkBytes);
    char byte;
    if (lseek(gStatusFd, offset, 0) != offset || read(gStatusFd, &byte, 1) != 1) {
        close(gStatusFd);
        gStatusFd = -1;
    }
}

void HoujiCacheStatus(const char *message)
{
    if (!message) return;
    if (gStatusFd == -2) {
        gStatusFd = open("/dev/rmd2", 0);
        if (gStatusFd < 0) gStatusFd = open("/dev/md2", 0);
        if (gStatusFd < 0) {
            gStatusFd = -1;
            return;
        }
    }
    if (gStatusFd < 0) return;
#if defined(HOUJI_STOCK_GRAPHICS_TRIAL) && !defined(HOUJI_STOCK_GRAPHICS_DEEP_TRIAL)
    status_freeze_other_tasks();
#endif
    status_read_chunk(StatusStart);
    for (unsigned i = 0; message[i] != '\0' && i < StatusMaxChars; ++i) {
        const unsigned char c = (unsigned char)message[i] & 0x7fu;
        status_read_chunk(StatusHiBase + (c >> 4));
        status_read_chunk(StatusLoBase + (c & 15u));
    }
    status_read_chunk(StatusEnd);
#if defined(HOUJI_STOCK_GRAPHICS_TRIAL) && !defined(HOUJI_STOCK_GRAPHICS_DEEP_TRIAL)
    status_unfreeze_other_tasks();
#endif
}

/* The host decodes ReportValueBase..ReportValueBase+127 as one seven-bit
 * digit each.  This is an out-of-band report transport that still uses the
 * existing verified cache request path; it does not alter any cache bytes. */
void HoujiCacheReportValue(unsigned value)
{
    status_read_chunk(ReportValueBase + (value & (ReportValueCount - 1)));
}

void HoujiCacheReportEnd(void)
{
    status_read_chunk(ReportEnd);
}

/* Avoid the driver's one-chunk last-read cache: repeating the same chunk
 * index twice in a row would not generate a USB request. */
void HoujiCacheReportSeparator(void)
{
    status_read_chunk(ReportSeparator);
}

static bool readonly_hfs(const struct statfs *volume)
{
    return (volume->f_flags & MNT_RDONLY) != 0 && strcmp(volume->f_fstypename, "hfs") == 0;
}

static bool same_mount(const struct statfs *volume, const struct statfs *expected)
{
    return readonly_hfs(volume) &&
           strcmp(volume->f_mntfromname, expected->f_mntfromname) == 0 &&
           strcmp(volume->f_mntonname, expected->f_mntonname) == 0 &&
           memcmp(volume->f_fsid, expected->f_fsid, sizeof(volume->f_fsid)) == 0;
}

static const char *verify_cache(int fd, const struct cache_sample *sample, const struct statfs *mount)
{
    struct statfs actual;
    struct stat file;
    if (fstatfs(fd, &actual) != 0 || !same_mount(&actual, mount)) {
        return "unexpected mount";
    }
    if (fstat(fd, &file) != 0 || (file.st_mode & 0170000) != 0100000 ||
        file.st_size != (int64_t)sample->bytes || sample->bytes > sizeof(sample_data)) {
        return "unexpected file type or size";
    }
    if (fcntl(fd, NoCache, 1) != 0) {
        return "F_NOCACHE failed";
    }

    size_t received = 0;
    while (received < sample->bytes) {
        size_t remaining = sample->bytes - received;
        long count = read(fd, sample_data + received, remaining);
        if (count <= 0 || (size_t)count > remaining) {
            return "short or failed read";
        }
        received += (size_t)count;
    }
    uint8_t digest[32];
    HoujiCacheSha256(sample_data, received, digest);
    return memcmp(digest, sample->sha256, sizeof(digest)) == 0 ? NULL : "SHA-256 mismatch";
}

static int run_pass(const char *directory, const struct statfs *mount, unsigned pass)
{
    for (size_t i = 0; i < sizeof(cache_samples) / sizeof(cache_samples[0]); ++i) {
        const struct cache_sample *sample = &cache_samples[i];
        char path[1024];
        int length = snprintf(path, sizeof(path), "%s/%s", directory, sample->name);
        if (length < 0 || (size_t)length >= sizeof(path)) {
            dprintf(STDERR_FILENO, "HOUJI CACHE XNU: cache path too long\n");
            return 1;
        }
        int fd = open(path, ReadOnly | NoFollow | CloseOnExec);
        if (fd < 0) {
            dprintf(STDERR_FILENO, "HOUJI CACHE XNU: open failed errno=%d path=%s\n", errno, path);
            return 1;
        }
        const char *error = verify_cache(fd, sample, mount);
        int close_result = close(fd);
        if (error != NULL || close_result != 0) {
            dprintf(STDERR_FILENO, "HOUJI CACHE XNU: %s path=%s\n",
                    error == NULL ? "close failed" : error, path);
            return 1;
        }
        dprintf(STDERR_FILENO, "HOUJI CACHE XNU: pass=%u bytes=%zu SHA256 PASS path=%s source=%s\n",
                pass, sample->bytes, path, mount->f_mntfromname);
    }
    return 0;
}

static void report_canonical_cache(void)
{
    struct statfs volume;
    if (statfs(default_cache_directory, &volume) != 0) {
        dprintf(STDERR_FILENO, "HOUJI CACHE XNU: canonical_path=UNAVAILABLE errno=%d\n", errno);
        HoujiCacheStatus("CANON UNAVAILABLE");
        return;
    }

    const size_t total = sizeof(cache_files) / sizeof(cache_files[0]);
    size_t present = 0, missing = 0, invalid = 0;
    const char *first_failure = "-";
    int first_errno = 0;
    for (size_t i = 0; i < total; ++i) {
        char path[256];
        int length = snprintf(path, sizeof(path), "%s/%s", default_cache_directory, cache_files[i].name);
        if (length < 0 || (size_t)length >= sizeof(path)) {
            dprintf(STDERR_FILENO, "HOUJI CACHE XNU: canonical_path=INVALID\n");
            HoujiCacheStatus("CANON INVALID");
            return;
        }
        struct stat file;
        int result = lstat(path, &file);
        int error = result == 0 ? 0 : errno;
        if (result == 0 && (file.st_mode & 0170000) == 0100000 && file.st_size == cache_files[i].bytes) {
            ++present;
            continue;
        }
        if (missing + invalid == 0) {
            first_failure = cache_files[i].name;
            first_errno = error;
        }
        if (error == ENOENT) {
            ++missing;
        } else {
            ++invalid;
        }
    }
    dprintf(STDERR_FILENO,
            "HOUJI CACHE XNU: canonical_sizes=%zu/%zu missing=%zu invalid=%zu first=%s errno=%d source=%s noexec=%u\n",
            present, total, missing, invalid, first_failure, first_errno, volume.f_mntfromname,
            (unsigned)((volume.f_flags & MNT_NOEXEC) != 0));
    char summary[160];
    snprintf(summary, sizeof(summary), "CANON %zu/%zu missing=%zu invalid=%zu",
             present, total, missing, invalid);
    HoujiCacheStatus(summary);
}

static bool report_mapped_cache(void)
{
    enum { TaskDyldInfo = 17, TaskDyldInfo64 = 1, ImageInfoVersion = 15 };
    union {
        struct {
            uint64_t address;
            uint64_t size;
            int format;
        } dyld;
        int words[6];
    } info = {0};
    // LP64 dyld_all_image_infos through the final field introduced in v15.
    struct {
        uint32_t version;
        uint8_t previous_fields[156];
        uint8_t cache_uuid[16];
        uint64_t cache_base;
    } images = {0};
    struct {
        char magic[16];
        uint8_t previous_fields[72];
        uint8_t uuid[16];
    } header = {0};
    _Static_assert(offsetof(__typeof__(images), cache_uuid) == 160 &&
                   offsetof(__typeof__(images), cache_base) == 176, "LP64 dyld cache info");
    _Static_assert(offsetof(__typeof__(header), uuid) == 88, "dyld cache header UUID");
    uint32_t count = sizeof(info.words) / sizeof(info.words[0]);
    uint32_t task = mach_task_self_;
    uint64_t copied = 0;
    int kr = task_info(task, TaskDyldInfo, info.words, &count);
    if (kr != 0 || count < 5 || info.dyld.format != TaskDyldInfo64 || !info.dyld.address ||
        info.dyld.size < sizeof(images)) {
        dprintf(STDERR_FILENO,
                "HOUJI CACHE XNU: mapped_23G90_uuid=UNVERIFIED cache_base=UNKNOWN stage=task_info kr=%d count=%u format=%d info_size=%llu\n",
                kr, count, info.dyld.format, (unsigned long long)info.dyld.size);
        HoujiCacheStatus("MAPPED FAIL task_info");
        return false;
    }
    kr = mach_vm_read_overwrite(task, info.dyld.address, sizeof(images), (uintptr_t)&images, &copied);
    if (kr != 0 || copied != sizeof(images) || images.version < ImageInfoVersion) {
        dprintf(STDERR_FILENO,
                "HOUJI CACHE XNU: mapped_23G90_uuid=UNVERIFIED cache_base=UNKNOWN stage=image_infos kr=%d copied=%llu version=%u\n",
                kr, (unsigned long long)copied, images.version);
        HoujiCacheStatus("MAPPED FAIL image_infos");
        return false;
    }
    if (!images.cache_base) {
        dprintf(STDERR_FILENO, "HOUJI CACHE XNU: mapped_23G90_uuid=UNVERIFIED cache_base=0 stage=no_mapping\n");
        HoujiCacheStatus("MAPPED FAIL no_mapping");
        return false;
    }

    char uuid_text[33];
    const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(images.cache_uuid); ++i) {
        uuid_text[2 * i] = hex[images.cache_uuid[i] >> 4];
        uuid_text[2 * i + 1] = hex[images.cache_uuid[i] & 15];
    }
    uuid_text[32] = 0;
    copied = 0;
    kr = mach_vm_read_overwrite(task, images.cache_base, sizeof(header), (uintptr_t)&header, &copied);
    const char *stage = "mapped";
    if (kr != 0 || copied != sizeof(header)) {
        stage = "header_read";
    } else if (memcmp(header.magic, "dyld_v1  arm64e", sizeof(header.magic)) != 0) {
        stage = "header_magic";
    } else if (memcmp(header.uuid, images.cache_uuid, sizeof(header.uuid)) != 0) {
        stage = "header_uuid";
    } else if (memcmp(images.cache_uuid, cache_main_uuid, sizeof(images.cache_uuid)) != 0) {
        stage = "other_uuid";
    }
    const bool mapped = strcmp(stage, "mapped") == 0;
    dprintf(STDERR_FILENO,
            "HOUJI CACHE XNU: mapped_23G90_uuid=%s cache_base=%llx stage=%s infos_uuid=%s kr=%d copied=%llu\n",
            mapped ? "PASS" : "UNVERIFIED", (unsigned long long)images.cache_base, stage,
            uuid_text, kr, (unsigned long long)copied);
    char summary[180];
    snprintf(summary, sizeof(summary), "MAPPED %s base=%llx stage=%s",
             mapped ? "PASS" : "FAIL", (unsigned long long)images.cache_base, stage);
    HoujiCacheStatus(summary);
    return mapped;
}

int houji_cache_runtime_main(int argc, char **argv)
{
    if (argc < 2 || argc > 3 || (argc == 3 && argv[2][0] != '/')) {
        dprintf(STDERR_FILENO, "Usage: houji-cache-runtime <expected mount source> [absolute cache directory]\n");
        return 1;
    }
    const char *directory = argc == 3 ? argv[2] : default_cache_directory;
    alarm(20);
    struct statfs mount;
    if (statfs(directory, &mount) != 0 ||
        strcmp(mount.f_mntfromname, argv[1]) != 0 || !readonly_hfs(&mount)) {
        dprintf(STDERR_FILENO, "HOUJI CACHE XNU: expected read-only HFS source was not available\n");
        HoujiCacheStatus("MOUNT FAIL source");
        report_mapped_cache();
        report_canonical_cache();
        alarm(0);
        return 1;
    }
    const bool readback = run_pass(directory, &mount, 1) == 0 && sleep(5) == 0 &&
                          run_pass(directory, &mount, 2) == 0;
    dprintf(STDERR_FILENO, "HOUJI CACHE XNU: file_readback=%s\n", readback ? "PASS" : "FAIL");
    HoujiCacheStatus(readback ? "READBACK PASS" : "READBACK FAIL");
    bool mapped = report_mapped_cache();
    report_canonical_cache();
    alarm(0);
    return !readback ? 1 : (mapped ? 0 : 2);
}

extern void *dlopen(const char *, int);
extern void *dlsym(void *, const char *);
extern char *dlerror(void);
extern uint32_t _dyld_image_count(void);
extern const char *_dyld_get_image_name(uint32_t);
extern const void *_dyld_get_image_header(uint32_t);
extern const void *_dyld_get_shared_cache_range(size_t *);

static bool probe_shared_library(void)
{
    const char *path = "/System/Library/Frameworks/Foundation.framework/Foundation";
    void *handle = dlopen(path, 2);
    if (!handle) {
        const char *error = dlerror();
        dprintf(STDERR_FILENO, "HOUJI CACHE XNU: library_load=FAIL path=%s error=%s\n",
                path, error ? error : "-");
        HoujiCacheStatus("LIB FAIL dlopen");
        return false;
    }
    void *symbol = dlsym(handle, "NSClassFromString");
    size_t length = 0;
    const uintptr_t base = (uintptr_t)_dyld_get_shared_cache_range(&length);
    const uint32_t count = _dyld_image_count();
    uint32_t index = 0, found = 0;
    uintptr_t address = 0, libsystem = 0;
    for (; index < count; ++index) {
        const char *name = _dyld_get_image_name(index);
        if (name == NULL) continue;
        if (found == 0 && strstr(name, "Foundation.framework/Foundation") != NULL) {
            address = (uintptr_t)_dyld_get_image_header(index);
            found = index + 1;
        }
        if (libsystem == 0 && strstr(name, "/usr/lib/libSystem.B.dylib") != NULL)
            libsystem = (uintptr_t)_dyld_get_image_header(index);
    }
    const bool in_cache = length != 0 && address >= base && address < base + length;
    const bool libsystem_in_cache = length != 0 && libsystem >= base && libsystem < base + length;
    const bool ok = symbol != NULL && found != 0 && in_cache && libsystem_in_cache;
    dprintf(STDERR_FILENO,
            "HOUJI CACHE XNU: library_load=%s path=%s symbol=%s image_index=%u load_address=%llx "
            "shared_base=%llx shared_bytes=%llu in_cache=%d libsystem=%llx libsystem_in_cache=%d images=%u\n",
            ok ? "PASS" : "FAIL", path, symbol ? "NSClassFromString" : "missing", found,
            (unsigned long long)address, (unsigned long long)base, (unsigned long long)length,
            in_cache, (unsigned long long)libsystem, libsystem_in_cache, count);
    char summary[180];
    snprintf(summary, sizeof(summary),
             "LIB %s Foundation idx=%u addr=%llx in_cache=%d libSystem_in_cache=%d",
             ok ? "PASS" : "FAIL", found, (unsigned long long)address, in_cache, libsystem_in_cache);
    HoujiCacheStatus(summary);
    return ok;
}

int houji_cache_dyld_probe_main(void)
{
    alarm(180);
    const bool mapped = report_mapped_cache();
    report_canonical_cache();
    const bool library = probe_shared_library();
    const bool ok = mapped && library;
    dprintf(STDERR_FILENO, "HOUJI CACHE XNU: dyld_probe=%s\n", ok ? "PASS" : "FAIL");
    HoujiCacheStatus(ok ? "DYLD PROBE PASS" : "DYLD PROBE FAIL");
    alarm(0);
    return ok ? 0 : 1;
}

#ifndef HOUJI_CACHE_RUNTIME_EMBEDDED
int main(int argc, char **argv)
{
    return houji_cache_runtime_main(argc, argv);
}
#endif
