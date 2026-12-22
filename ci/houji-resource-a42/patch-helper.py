from pathlib import Path
import sys

root = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6/work/a42')
temp = Path(sys.argv[1])
source = Path(temp) / 'work/houji-ram-data-init2.c'
text = source.read_text()
assert 'observe_resource_mount' not in text

marker = 'static int observe_ufs_cache(char **envp)\n'
assert text.count(marker) == 1
snippet = r'''#if defined(HOUJI_UFS_CACHE_TRIAL) && defined(HOUJI_STOCK_PID1_TRIAL)
/* A4.2: the verified resource carrier was registered as md3 but no prior
 * component ever opened or mounted it. Wait for mdInited via its disk-size
 * ioctl, then mount the fixed A1 volume at the canonical empty mount point. */
extern int ioctl(int, unsigned long, ...);
extern void HoujiCacheSha256(const uint8_t *, size_t, uint8_t[32]);
enum {
    HoujiDKIOCGETBLOCKSIZE = 0x40000000u | (4u << 16) | ('d' << 8) | 24u,
    HoujiDKIOCGETBLOCKCOUNT = 0x40000000u | (8u << 16) | ('d' << 8) | 25u
};
static void resource_status_line(const char *line) { HoujiCacheStatus(line); }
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

'''
text = text.replace(marker, snippet + marker)
needle = '''#if defined(HOUJI_STOCK_PID1_TRIAL)
    /* The pre-mount sanity alarm must not fire while the first status is
     * being serialised behind the graphics services' cache reads. */
    alarm(0);
#endif
'''
assert text.count(needle) == 1
text = text.replace(needle, needle + '''#if defined(HOUJI_UFS_CACHE_TRIAL) && defined(HOUJI_STOCK_PID1_TRIAL)
    observe_resource_mount();
#endif
''')
source.write_text(text)
print('patched', source, len(text))
