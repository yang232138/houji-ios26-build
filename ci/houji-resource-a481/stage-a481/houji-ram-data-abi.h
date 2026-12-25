#ifndef HOUJI_RAM_DATA_ABI_H
#define HOUJI_RAM_DATA_ABI_H

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

/* The build host has Clang but no iOS headers. These are the Darwin arm64
 * interfaces used by the RAM Data bootstrap, from XNU mount.h/stat.h and libc. */
typedef uint32_t uid_t;
typedef uint32_t gid_t;
typedef uint16_t mode_t;

enum { F_OK = 0 };

struct statfs {
    uint32_t f_bsize;
    int32_t f_iosize;
    uint64_t f_blocks, f_bfree, f_bavail, f_files, f_ffree;
    int32_t f_fsid[2];
    uid_t f_owner;
    uint32_t f_type, f_flags, f_fssubtype;
    char f_fstypename[16];
    char f_mntonname[1024];
    char f_mntfromname[1024];
    uint32_t f_flags_ext, f_reserved[7];
};

struct stat {
    int32_t st_dev;
    mode_t st_mode;
    uint16_t st_nlink;
    uint64_t st_ino;
    uid_t st_uid;
    gid_t st_gid;
    int32_t st_rdev;
    int64_t st_times[8], st_size, st_blocks;
    int32_t st_blksize;
    uint32_t st_flags, st_gen;
    int32_t st_lspare;
    int64_t st_qspare[2];
};

struct passwd {
    char *pw_name;
    char *pw_passwd;
    uid_t pw_uid;
    gid_t pw_gid;
    long pw_change;
    char *pw_class, *pw_gecos, *pw_dir, *pw_shell;
    long pw_expire;
    int pw_fields;
};

struct group {
    char *gr_name;
    char *gr_passwd;
    gid_t gr_gid;
    char **gr_mem;
};

_Static_assert(offsetof(struct statfs, f_flags) == 64, "Darwin statfs flags");
_Static_assert(offsetof(struct statfs, f_mntfromname) == 1112, "Darwin statfs mount source");
_Static_assert(sizeof(struct statfs) == 2168, "Darwin statfs size");
_Static_assert(offsetof(struct stat, st_uid) == 16 && sizeof(struct stat) == 144, "Darwin stat");

enum { O_WRONLY = 1, O_RDWR = 2, STDERR_FILENO = 2, O_CREAT = 0x200, O_TRUNC = 0x400 };
enum { MNT_RDONLY = 1, MNT_NOEXEC = 4, MNT_NOSUID = 8, MNT_NODEV = 16 };
enum { ENOENT = 2, PROC_ALL_PIDS = 1, PROC_PPID_ONLY = 6, PROC_PIDPATHINFO_MAXSIZE = 4096 };
#define S_ISDIR(mode) (((mode) & 0170000) == 0040000)
#define S_ISBLK(mode) (((mode) & 0170000) == 0060000)
#define errno (*__error())

int *__error(void);
int access(const char *, int);
unsigned int alarm(unsigned int);
int close(int);
int dprintf(int, const char *, ...) __attribute__((format(printf, 2, 3)));
int kill(int, int);
int vdprintf(int, const char *, va_list);
int dup2(int, int);
int execve(const char *, char *const *, char *const *);
int fork(void);
int getpid(void);
int getppid(void);
int getpagesize(void);
void _exit(int) __attribute__((noreturn));
struct group *getgrnam(const char *);
struct passwd *getpwnam(const char *);
int lstat(const char *, struct stat *);
int memcmp(const void *, const void *, size_t);
int mkdir(const char *, mode_t);
int mount(const char *, const char *, int, void *);
int open(const char *, int, ...);
long read(int, void *, size_t);
int snprintf(char *, size_t, const char *, ...) __attribute__((format(printf, 3, 4)));
int proc_kmsgbuf(void *, uint32_t);
int proc_listpids(uint32_t, uint32_t, void *, int);
int proc_pidpath(int, void *, uint32_t);
int proc_pidinfo(int, int, uint64_t, void *, int);
int rmdir(const char *);
unsigned int sleep(unsigned int);
int statfs(const char *, struct statfs *);
int strcmp(const char *, const char *);
char *strstr(const char *, const char *);
char *strerror(int);
int sysctlbyname(const char *, void *, size_t *, void *, size_t);
long lseek(int, long, int);
int wait4(int, int *, int, void *);

#endif
