/*
 * U3.4 pre-launch policy for the houji SM8650 bring-up.
 *
 * This is host-testable logic for PID 1's /redwood/etc/rc overlay launcher.
 * It is a proposal only until the matching kernel contract exists:
 *   kern.houji34_data_mode    int32: 0 not requested, 1 authorized, 2 denied
 *   kern.houji34_data_device  char[]: /dev/disk<digits> (whole block device)
 *
 * Mode 0 (or an absent mode selector) preserves the current ramfs path and
 * executes /sbin/launchd.ios.  Mode 1 requires the kernel's explicit
 * authorization and a matching, writable, case-sensitive HFSX volume with the
 * U3.4 marker.  Mode 2 or any unexpected state stops before launchd.
 */
#ifndef HOUJI34_LAUNCH_POLICY_H
#define HOUJI34_LAUNCH_POLICY_H

#include <stddef.h>
#include <stdint.h>

#define HOUJI34_VAR_PATH "/private/var"
#define HOUJI34_LAUNCHD_PATH "/sbin/launchd.ios"
#define HOUJI34_DATA_MARKER_PATH "/private/var/.houji34-data-v1"
#define HOUJI34_DATA_MARKER_BYTES "HOUJI34 HFSX DATA V1\n"
#define HOUJI34_DATA_MARKER_SIZE 21u

#define HOUJI34_SYSCTL_MODE "kern.houji34_data_mode"
#define HOUJI34_SYSCTL_DEVICE "kern.houji34_data_device"
#define HOUJI34_DATA_MODE_NOT_REQUESTED 0
#define HOUJI34_DATA_MODE_PERSISTENT 1
#define HOUJI34_DATA_MODE_DENIED 2
#define HOUJI34_DEVICE_WAIT_ATTEMPTS 240u
#define HOUJI34_DEVICE_WAIT_US 50000u
#define HOUJI34_DEVICE_PATH_MAX 32u

/* Darwin MNT_* and HFS subtype bits used by the mount check. */
#define HOUJI34_MNT_RDONLY 0x00000001u
#define HOUJI34_MNT_NOSUID 0x00000008u
#define HOUJI34_MNT_NODEV 0x00000010u
#define HOUJI34_HFS_SUBTYPE_CASE_SENSITIVE 0x00000002u

/* Darwin S_IFMT types; the numeric values for stat64 on arm64. */
#define HOUJI34_S_IFMT 0170000u
#define HOUJI34_S_IFREG 0100000u
#define HOUJI34_S_IFBLK 0060000u

/* BSD errno values used for retry/stop classification. */
#define HOUJI34_ERRNO_ENOENT 2
#define HOUJI34_ERRNO_ENXIO 6
#define HOUJI34_ERRNO_ENOMEM 12
#define HOUJI34_ERRNO_ENODEV 19
#define HOUJI34_ERRNO_EINVAL 22
#define HOUJI34_ERRNO_EAGAIN 35

/* xnu bsd/sweet_hfs/core/hfs_mount.h ABI for struct hfs_mount_args. */
struct houji34_hfs_mount_args {
	char *device;
	uint32_t uid, gid;
	uint16_t mask;
	uint32_t encoding;
	int32_t timezone_minuteswest, timezone_dsttime;
	int32_t flags, journal_tbuffer_size, journal_flags, journal_disable;
};
_Static_assert(sizeof(struct houji34_hfs_mount_args) == 48, "HFS mount args ABI");
_Static_assert(__builtin_offsetof(struct houji34_hfs_mount_args, encoding) == 20, "HFS encoding offset");

/* Subset copied from the full xnu statfs64 result (2168 bytes on arm64). */
struct houji34_statfs_info {
	uint32_t flags;
	uint32_t subtype;
	char type_name[16];
	char mounted_on[1024];
	char mounted_from[1024];
};

/* Subset of struct stat64 needed for device and marker checks. */
struct houji34_file_info {
	uint32_t type;
	uint32_t mode;
	uint32_t uid;
	uint32_t gid;
	uint64_t nlink;
	int64_t size;
};

/*
 * All callbacks return 0 on success or a positive BSD errno.  read_fd uses a
 * count return (or a negative value on failure).  exec_program returns 0 only
 * where execution is simulated; the real adapter returns non-zero when
 * execve failed (a successful execve does not return).
 */
struct houji34_launch_ops {
	void *ctx;
	void (*log)(void *ctx, const char *message);
	int (*getpid_value)(void *ctx);
	int (*read_mode)(void *ctx, int32_t *mode);
	int (*read_device)(void *ctx, char *buffer, size_t buffer_size, size_t *length);
	int (*lstat_path)(void *ctx, const char *path, struct houji34_file_info *info);
	int (*statfs_path)(void *ctx, const char *path, struct houji34_statfs_info *info);
	int (*mount_hfs_rw)(void *ctx, const char *device, const char *target,
	                    const struct houji34_hfs_mount_args *args);
	int (*open_readonly)(void *ctx, const char *path, int no_follow, int *fd);
	int (*fstat_fd)(void *ctx, int fd, struct houji34_file_info *info);
	long (*read_fd)(void *ctx, int fd, void *buffer, size_t count);
	int (*close_fd)(void *ctx, int fd);
	void (*sleep_us)(void *ctx, unsigned microseconds);
	int (*exec_program)(void *ctx, const char *path);
};

enum houji34_launch_result {
	HOUJI34_LAUNCH_EXECED = 0,
	HOUJI34_LAUNCH_STOP_INTERNAL = 1,
	HOUJI34_LAUNCH_STOP_NOT_PID1 = 2,
	HOUJI34_LAUNCH_STOP_MODE = 3,
	HOUJI34_LAUNCH_STOP_MODE_DENIED = 4,
	HOUJI34_LAUNCH_STOP_DEVICE = 5,
	HOUJI34_LAUNCH_STOP_DEVICE_TIMEOUT = 6,
	HOUJI34_LAUNCH_STOP_FS_READ = 7,
	HOUJI34_LAUNCH_STOP_FS_UNEXPECTED = 8,
	HOUJI34_LAUNCH_STOP_FS_MISMATCH = 9,
	HOUJI34_LAUNCH_STOP_MOUNT = 10,
	HOUJI34_LAUNCH_STOP_MARKER = 11,
	HOUJI34_LAUNCH_STOP_EXEC = 12
};

enum houji34_launch_result houji34_launch_run(const struct houji34_launch_ops *ops,
                                               const char *launchd_path);

#endif
