/* Host tests for launch_policy.c.  No real mount, device or image is used. */
#include <stdio.h>
#include <string.h>
#include "launch_policy.h"

static int failures;
static int checks;

#define CHECK(condition) do { \
	++checks; \
	if (!(condition)) { \
		++failures; \
		printf("FAIL %s:%d: %s\n", __func__, __LINE__, #condition); \
	} \
} while (0)

enum { EVENT_STATFS = 1, EVENT_LSTAT = 2, EVENT_MOUNT = 3, EVENT_MARKER_OPEN = 4, EVENT_EXEC = 5 };

struct world {
	int pid;
	int mode_rc;
	int32_t mode;

	const char *device_path;
	int device_fail_count;
	int device_errno;
	int device_calls;
	int lstat_rc;
	uint32_t device_type;
	int lstat_calls;
	int sleep_calls;
	unsigned sleep_us_total;

	struct houji34_statfs_info pre_fs;
	struct houji34_statfs_info post_fs;
	int pre_statfs_rc;
	int post_statfs_rc;
	int statfs_calls;
	int mounted;

	int mount_rc;
	int mount_calls;
	char mount_device[64];
	char mount_target[64];
	uint32_t mount_uid, mount_gid, mount_encoding;
	uint16_t mount_mask;
	int32_t mount_flags, mount_journal_flags;

	int open_rc;
	int fstat_rc;
	int read_error;
	int close_rc;
	int open_calls;
	int open_nofollow;
	int open_path_ok;
	int fds_open;
	struct houji34_file_info marker_info;
	unsigned char marker_content[64];
	size_t marker_len;

	int exec_calls;
	int exec_rc;
	char exec_path[64];
	int log_calls;
	int trace[64];
	int trace_count;
};

static void copy_text(char *destination, size_t capacity, const char *source)
{
	size_t i = 0;

	while (i + 1 < capacity && source[i] != '\0') {
		destination[i] = source[i];
		++i;
	}
	destination[i] = '\0';
}

static void set_fs(struct houji34_statfs_info *fs, const char *type, const char *on,
                   const char *from, uint32_t flags, uint32_t subtype)
{
	memset(fs, 0, sizeof(*fs));
	copy_text(fs->type_name, sizeof(fs->type_name), type);
	copy_text(fs->mounted_on, sizeof(fs->mounted_on), on);
	copy_text(fs->mounted_from, sizeof(fs->mounted_from), from);
	fs->flags = flags;
	fs->subtype = subtype;
}

static void init_marker(struct world *w)
{
	w->marker_info.type = HOUJI34_S_IFREG;
	w->marker_info.mode = 0600;
	w->marker_info.uid = 0;
	w->marker_info.gid = 0;
	w->marker_info.nlink = 1;
	w->marker_info.size = (int64_t)HOUJI34_DATA_MARKER_SIZE;
	memset(w->marker_content, 0, sizeof(w->marker_content));
	memcpy(w->marker_content, HOUJI34_DATA_MARKER_BYTES, HOUJI34_DATA_MARKER_SIZE);
	w->marker_len = HOUJI34_DATA_MARKER_SIZE;
}

static void world_init(struct world *w)
{
	memset(w, 0, sizeof(*w));
	w->pid = 1;
	w->mode_rc = 0;
	w->mode = HOUJI34_DATA_MODE_PERSISTENT;
	w->device_path = "/dev/disk4";
	w->device_errno = HOUJI34_ERRNO_ENOENT;
	w->device_type = HOUJI34_S_IFBLK;
	w->pre_statfs_rc = 0;
	w->post_statfs_rc = 0;
	set_fs(&w->pre_fs, "ramfs", HOUJI34_VAR_PATH, "ramfs", 0, 0);
	set_fs(&w->post_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk4", 0,
	       HOUJI34_HFS_SUBTYPE_CASE_SENSITIVE);
	init_marker(w);
}

static void trace(struct world *w, int event)
{
	if (w->trace_count < (int)(sizeof(w->trace) / sizeof(w->trace[0])))
		w->trace[w->trace_count++] = event;
}

static int trace_is(const struct world *w, const int *expected, int count)
{
	int i;

	if (w->trace_count != count)
		return 0;
	for (i = 0; i < count; ++i)
		if (w->trace[i] != expected[i])
			return 0;
	return 1;
}

static void fake_log(void *ctx, const char *message)
{
	struct world *w = (struct world *)ctx;

	(void)message;
	++w->log_calls;
}

static int fake_getpid(void *ctx)
{
	return ((struct world *)ctx)->pid;
}

static int fake_read_mode(void *ctx, int32_t *mode)
{
	struct world *w = (struct world *)ctx;

	if (w->mode_rc != 0)
		return w->mode_rc;
	*mode = w->mode;
	return 0;
}

static int fake_read_device(void *ctx, char *buffer, size_t buffer_size, size_t *length)
{
	struct world *w = (struct world *)ctx;
	size_t size;

	++w->device_calls;
	if (w->device_calls <= w->device_fail_count)
		return w->device_errno;
	size = strlen(w->device_path) + 1;
	if (size > buffer_size)
		return HOUJI34_ERRNO_ENOMEM;
	memcpy(buffer, w->device_path, size);
	*length = size;
	return 0;
}

static int fake_lstat(void *ctx, const char *path, struct houji34_file_info *info)
{
	struct world *w = (struct world *)ctx;

	(void)path;
	++w->lstat_calls;
	trace(w, EVENT_LSTAT);
	if (w->lstat_rc != 0)
		return w->lstat_rc;
	memset(info, 0, sizeof(*info));
	info->type = w->device_type;
	info->mode = 0600;
	return 0;
}

static int fake_statfs(void *ctx, const char *path, struct houji34_statfs_info *info)
{
	struct world *w = (struct world *)ctx;
	int error;

	(void)path;
	++w->statfs_calls;
	trace(w, EVENT_STATFS);
	if (w->mounted) {
		error = w->post_statfs_rc;
		if (error != 0)
			return error;
		*info = w->post_fs;
		return 0;
	}
	error = w->pre_statfs_rc;
	if (error != 0)
		return error;
	*info = w->pre_fs;
	return 0;
}

static int fake_mount(void *ctx, const char *device, const char *target,
                      const struct houji34_hfs_mount_args *args)
{
	struct world *w = (struct world *)ctx;

	++w->mount_calls;
	trace(w, EVENT_MOUNT);
	copy_text(w->mount_device, sizeof(w->mount_device), device);
	copy_text(w->mount_target, sizeof(w->mount_target), target);
	w->mount_uid = args->uid;
	w->mount_gid = args->gid;
	w->mount_mask = args->mask;
	w->mount_encoding = args->encoding;
	w->mount_flags = args->flags;
	w->mount_journal_flags = args->journal_flags;
	if (w->mount_rc != 0)
		return w->mount_rc;
	w->mounted = 1;
	return 0;
}

static int fake_open(void *ctx, const char *path, int no_follow, int *fd)
{
	struct world *w = (struct world *)ctx;

	++w->open_calls;
	trace(w, EVENT_MARKER_OPEN);
	w->open_nofollow = no_follow;
	w->open_path_ok = strcmp(path, HOUJI34_DATA_MARKER_PATH) == 0;
	if (w->open_rc != 0)
		return w->open_rc;
	++w->fds_open;
	*fd = 1;
	return 0;
}

static int fake_fstat(void *ctx, int fd, struct houji34_file_info *info)
{
	struct world *w = (struct world *)ctx;

	(void)fd;
	if (w->fstat_rc != 0)
		return w->fstat_rc;
	*info = w->marker_info;
	return 0;
}

static long fake_read(void *ctx, int fd, void *buffer, size_t count)
{
	struct world *w = (struct world *)ctx;
	size_t size;

	(void)fd;
	if (w->read_error)
		return -1;
	size = w->marker_len < count ? w->marker_len : count;
	memcpy(buffer, w->marker_content, size);
	return (long)size;
}

static int fake_close(void *ctx, int fd)
{
	struct world *w = (struct world *)ctx;

	(void)fd;
	if (w->fds_open > 0)
		--w->fds_open;
	return w->close_rc;
}

static void fake_sleep(void *ctx, unsigned microseconds)
{
	struct world *w = (struct world *)ctx;

	++w->sleep_calls;
	w->sleep_us_total += microseconds;
}

static int fake_exec(void *ctx, const char *path)
{
	struct world *w = (struct world *)ctx;

	++w->exec_calls;
	trace(w, EVENT_EXEC);
	copy_text(w->exec_path, sizeof(w->exec_path), path);
	return w->exec_rc;
}

static struct houji34_launch_ops make_ops(void)
{
	struct houji34_launch_ops ops;

	memset(&ops, 0, sizeof(ops));
	ops.log = fake_log;
	ops.getpid_value = fake_getpid;
	ops.read_mode = fake_read_mode;
	ops.read_device = fake_read_device;
	ops.lstat_path = fake_lstat;
	ops.statfs_path = fake_statfs;
	ops.mount_hfs_rw = fake_mount;
	ops.open_readonly = fake_open;
	ops.fstat_fd = fake_fstat;
	ops.read_fd = fake_read;
	ops.close_fd = fake_close;
	ops.sleep_us = fake_sleep;
	ops.exec_program = fake_exec;
	return ops;
}

static enum houji34_launch_result run(struct world *w)
{
	struct houji34_launch_ops ops = make_ops();
	ops.ctx = w;
	return houji34_launch_run(&ops, HOUJI34_LAUNCHD_PATH);
}

static void test_mode0_legacy(void)
{
	struct world w;
	enum houji34_launch_result r;

	world_init(&w);
	w.mode = HOUJI34_DATA_MODE_NOT_REQUESTED;
	r = run(&w);
	CHECK(r == HOUJI34_LAUNCH_EXECED);
	CHECK(w.exec_calls == 1);
	CHECK(strcmp(w.exec_path, HOUJI34_LAUNCHD_PATH) == 0);
	CHECK(w.statfs_calls == 0 && w.device_calls == 0 && w.mount_calls == 0);
	CHECK(w.open_calls == 0 && w.log_calls > 0);

	world_init(&w);
	w.mode_rc = HOUJI34_ERRNO_ENOENT; /* selector not published by current kernel */
	r = run(&w);
	CHECK(r == HOUJI34_LAUNCH_EXECED);
	CHECK(w.exec_calls == 1);
	CHECK(w.statfs_calls == 0 && w.device_calls == 0 && w.mount_calls == 0);
}

static void test_mode_denied_unknown_errors(void)
{
	struct world w;

	world_init(&w);
	w.mode = HOUJI34_DATA_MODE_DENIED;
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_MODE_DENIED);
	CHECK(w.exec_calls == 0 && w.statfs_calls == 0 && w.mount_calls == 0 && w.device_calls == 0);

	world_init(&w);
	w.mode = 3;
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_MODE);
	CHECK(w.exec_calls == 0 && w.statfs_calls == 0 && w.mount_calls == 0);

	world_init(&w);
	w.mode_rc = 13; /* EACCES */
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_MODE);
	CHECK(w.exec_calls == 0 && w.statfs_calls == 0 && w.device_calls == 0);

	world_init(&w);
	w.pid = 2;
	w.mode = HOUJI34_DATA_MODE_NOT_REQUESTED;
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_NOT_PID1);
	CHECK(w.exec_calls == 0 && w.statfs_calls == 0 && w.mount_calls == 0);
}

static void test_correct_mount_and_no_second_mount(void)
{
	struct world w;
	const int expected[] = {EVENT_STATFS, EVENT_LSTAT, EVENT_STATFS, EVENT_MOUNT,
	                        EVENT_STATFS, EVENT_MARKER_OPEN, EVENT_EXEC};
	enum houji34_launch_result r;

	world_init(&w);
	r = run(&w);
	CHECK(r == HOUJI34_LAUNCH_EXECED);
	CHECK(w.device_calls == 1 && w.lstat_calls == 1 && w.statfs_calls == 3);
	CHECK(w.sleep_calls == 0);
	CHECK(w.mount_calls == 1);
	CHECK(strcmp(w.mount_device, "/dev/disk4") == 0);
	CHECK(strcmp(w.mount_target, HOUJI34_VAR_PATH) == 0);
	CHECK(w.mount_uid == 0 && w.mount_gid == 0 && w.mount_mask == 0 && w.mount_encoding == 0);
	CHECK(w.mount_flags == 0 && w.mount_journal_flags == 0);
	CHECK(w.open_calls == 1 && w.open_nofollow == 1 && w.open_path_ok == 1);
	CHECK(w.fds_open == 0);
	CHECK(w.exec_calls == 1 && strcmp(w.exec_path, HOUJI34_LAUNCHD_PATH) == 0);
	CHECK(trace_is(&w, expected, (int)(sizeof(expected) / sizeof(expected[0]))));
	CHECK(w.log_calls >= 4);

	/* Once mounted, the same call must skip the mount; no ramfs-over-Data. */
	r = run(&w);
	CHECK(r == HOUJI34_LAUNCH_EXECED);
	CHECK(w.mount_calls == 1);
	CHECK(w.exec_calls == 2);
	CHECK(w.statfs_calls == 5);
	CHECK(w.device_calls == 2);
}

static void test_device_retry_and_timeout(void)
{
	const int errnos[] = {HOUJI34_ERRNO_ENOENT, HOUJI34_ERRNO_ENXIO, HOUJI34_ERRNO_ENODEV,
	                      HOUJI34_ERRNO_EAGAIN};
	size_t i;
	struct world w;

	for (i = 0; i < sizeof(errnos) / sizeof(errnos[0]); ++i) {
		world_init(&w);
		w.device_fail_count = 2;
		w.device_errno = errnos[i];
		CHECK(run(&w) == HOUJI34_LAUNCH_EXECED);
		CHECK(w.device_calls == 3);
		CHECK(w.sleep_calls == 2);
		CHECK(w.sleep_us_total == 2 * HOUJI34_DEVICE_WAIT_US);
		CHECK(w.mount_calls == 1);
	}

	world_init(&w);
	w.device_fail_count = 100000;
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_DEVICE_TIMEOUT);
	CHECK(w.device_calls == (int)HOUJI34_DEVICE_WAIT_ATTEMPTS);
	CHECK(w.sleep_calls == (int)HOUJI34_DEVICE_WAIT_ATTEMPTS - 1);
	CHECK(w.lstat_calls == 0 && w.mount_calls == 0 && w.exec_calls == 0);
	CHECK(w.statfs_calls == 1);

	/* Node is published by sysctl, but lstat still reports "not there". */
	world_init(&w);
	w.lstat_rc = HOUJI34_ERRNO_ENOENT;
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_DEVICE_TIMEOUT);
	CHECK(w.device_calls == (int)HOUJI34_DEVICE_WAIT_ATTEMPTS);
	CHECK(w.lstat_calls == (int)HOUJI34_DEVICE_WAIT_ATTEMPTS);
	CHECK(w.sleep_calls == (int)HOUJI34_DEVICE_WAIT_ATTEMPTS - 1);
	CHECK(w.mount_calls == 0 && w.exec_calls == 0);

	/* Unexpected errors stop at once and never mount. */
	world_init(&w);
	w.device_fail_count = 1;
	w.device_errno = HOUJI34_ERRNO_EINVAL;
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_DEVICE);
	CHECK(w.device_calls == 1 && w.sleep_calls == 0 && w.mount_calls == 0 && w.exec_calls == 0);

	world_init(&w);
	w.lstat_rc = 13; /* EACCES */
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_DEVICE);
	CHECK(w.device_calls == 1 && w.mount_calls == 0 && w.exec_calls == 0);
}

static void test_device_path_and_type_validation(void)
{
	const char *bad_paths[] = {"/dev/disk4s1", "/dev/disk", "/dev/diskX", "/dev/disk4/",
	                           "../dev/disk4", "/tmp/disk4", "", "/dev/disk999999999999999999999999"};
	size_t i;
	struct world w;

	for (i = 0; i < sizeof(bad_paths) / sizeof(bad_paths[0]); ++i) {
		world_init(&w);
		w.device_path = bad_paths[i];
		CHECK(run(&w) == HOUJI34_LAUNCH_STOP_DEVICE);
		CHECK(w.mount_calls == 0 && w.exec_calls == 0 && w.open_calls == 0);
	}

	world_init(&w);
	w.device_path = "/dev/disk12";
	w.device_type = HOUJI34_S_IFREG;
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_DEVICE);
	CHECK(w.mount_calls == 0 && w.exec_calls == 0 && w.lstat_calls == 1);

	world_init(&w);
	w.device_path = "/dev/disk12";
	w.device_type = 0040000; /* S_IFDIR */
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_DEVICE);
	CHECK(w.mount_calls == 0 && w.exec_calls == 0);
}

static void test_existing_mount_states(void)
{
	const int expected_existing[] = {EVENT_STATFS, EVENT_LSTAT, EVENT_STATFS, EVENT_MARKER_OPEN, EVENT_EXEC};
	struct world w;

	world_init(&w);
	set_fs(&w.pre_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk4", 0,
	       HOUJI34_HFS_SUBTYPE_CASE_SENSITIVE);
	CHECK(run(&w) == HOUJI34_LAUNCH_EXECED);
	CHECK(w.mount_calls == 0 && w.exec_calls == 1 && w.open_calls == 1);
	CHECK(trace_is(&w, expected_existing, (int)(sizeof(expected_existing) / sizeof(expected_existing[0]))));

	world_init(&w);
	set_fs(&w.pre_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk4", HOUJI34_MNT_RDONLY,
	       HOUJI34_HFS_SUBTYPE_CASE_SENSITIVE);
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_MISMATCH);
	CHECK(w.mount_calls == 0 && w.exec_calls == 0 && w.open_calls == 0);

	world_init(&w);
	set_fs(&w.pre_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk4", 0, 0);
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_MISMATCH);
	CHECK(w.mount_calls == 0 && w.exec_calls == 0);

	world_init(&w);
	set_fs(&w.pre_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk4", 0, 0x1);
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_MISMATCH);
	CHECK(w.mount_calls == 0 && w.exec_calls == 0);

	world_init(&w);
	set_fs(&w.pre_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk5", 0,
	       HOUJI34_HFS_SUBTYPE_CASE_SENSITIVE);
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_MISMATCH);
	CHECK(w.mount_calls == 0 && w.exec_calls == 0);

	world_init(&w);
	set_fs(&w.pre_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk4", 0,
	       HOUJI34_HFS_SUBTYPE_CASE_SENSITIVE);
	w.open_rc = HOUJI34_ERRNO_ENOENT;
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_MARKER);
	CHECK(w.mount_calls == 0 && w.exec_calls == 0 && w.fds_open == 0);

	world_init(&w);
	set_fs(&w.pre_fs, "apfs", HOUJI34_VAR_PATH, "/dev/disk4", 0, 0);
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_UNEXPECTED);
	CHECK(w.device_calls == 0 && w.mount_calls == 0 && w.exec_calls == 0);

	world_init(&w);
	set_fs(&w.pre_fs, "hfs", "/", "/dev/disk4", 0, HOUJI34_HFS_SUBTYPE_CASE_SENSITIVE);
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_UNEXPECTED);
	CHECK(w.device_calls == 0 && w.mount_calls == 0 && w.exec_calls == 0);

	world_init(&w);
	set_fs(&w.pre_fs, "ramfs", "/", "ramfs", 0, 0);
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_UNEXPECTED);
	CHECK(w.device_calls == 0 && w.mount_calls == 0 && w.exec_calls == 0);

	world_init(&w);
	w.pre_statfs_rc = 6; /* ENXIO */
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_READ);
	CHECK(w.device_calls == 0 && w.mount_calls == 0 && w.exec_calls == 0);
}

static void test_mount_failure_and_post_checks(void)
{
	struct world w;

	world_init(&w);
	w.mount_rc = 1; /* EPERM */
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_MOUNT);
	CHECK(w.mount_calls == 1 && w.statfs_calls == 2 && w.open_calls == 0);
	CHECK(w.exec_calls == 0 && w.fds_open == 0);

	world_init(&w);
	set_fs(&w.post_fs, "apfs", HOUJI34_VAR_PATH, "/dev/disk4", 0, 2);
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_MISMATCH);
	CHECK(w.mount_calls == 1 && w.open_calls == 0 && w.exec_calls == 0);

	world_init(&w);
	set_fs(&w.post_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk5", 0, 2);
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_MISMATCH);
	CHECK(w.mount_calls == 1 && w.exec_calls == 0);

	world_init(&w);
	set_fs(&w.post_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk4", HOUJI34_MNT_RDONLY, 2);
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_MISMATCH);
	CHECK(w.mount_calls == 1 && w.exec_calls == 0);

	world_init(&w);
	set_fs(&w.post_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk4", 0, 1); /* journaled only */
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_MISMATCH);
	CHECK(w.mount_calls == 1 && w.exec_calls == 0);

	world_init(&w);
	set_fs(&w.post_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk4", 0, 3); /* journaled + case-sensitive */
	CHECK(run(&w) == HOUJI34_LAUNCH_EXECED);
	CHECK(w.mount_calls == 1 && w.open_calls == 1 && w.exec_calls == 1);

	world_init(&w);
	w.post_statfs_rc = 5; /* EIO */
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_FS_READ);
	CHECK(w.mount_calls == 1 && w.statfs_calls == 3 && w.open_calls == 0 && w.exec_calls == 0);
}

static void test_marker_validation(void)
{
	struct world w;
	enum houji34_launch_result r;

	/* Every case starts as mode 1/ramfs so the marker is checked post-mount. */
#define MARKER_CASE_BEGIN() do { world_init(&w); } while (0)
#define MARKER_EXPECT_STOP() do { \
		r = run(&w); \
		CHECK(r == HOUJI34_LAUNCH_STOP_MARKER); \
		CHECK(w.mount_calls == 1 && w.exec_calls == 0 && w.fds_open == 0); \
	} while (0)

	MARKER_CASE_BEGIN();
	w.open_rc = HOUJI34_ERRNO_ENOENT;
	MARKER_EXPECT_STOP();
	CHECK(w.open_calls == 1 && w.open_nofollow == 1);

	MARKER_CASE_BEGIN();
	w.marker_info.type = 0120000; /* symlink */
	MARKER_EXPECT_STOP();

	MARKER_CASE_BEGIN();
	w.marker_info.mode = 0644;
	MARKER_EXPECT_STOP();
	MARKER_CASE_BEGIN();
	w.marker_info.mode = 0700;
	MARKER_EXPECT_STOP();
	MARKER_CASE_BEGIN();
	w.marker_info.uid = 1;
	MARKER_EXPECT_STOP();
	MARKER_CASE_BEGIN();
	w.marker_info.gid = 1;
	MARKER_EXPECT_STOP();
	MARKER_CASE_BEGIN();
	w.marker_info.nlink = 2;
	MARKER_EXPECT_STOP();
	MARKER_CASE_BEGIN();
	w.marker_info.size = 20;
	MARKER_EXPECT_STOP();
	MARKER_CASE_BEGIN();
	w.marker_info.size = 22;
	MARKER_EXPECT_STOP();
	MARKER_CASE_BEGIN();
	w.marker_info.size = 0;
	MARKER_EXPECT_STOP();

	MARKER_CASE_BEGIN();
	w.marker_content[3] = 'X';
	MARKER_EXPECT_STOP();
	CHECK(w.open_calls == 1 && w.open_nofollow == 1 && w.open_path_ok == 1 && w.fds_open == 0);

	MARKER_CASE_BEGIN();
	w.marker_len = 20; /* fstat says 21, the read is short */
	MARKER_EXPECT_STOP();
	MARKER_CASE_BEGIN();
	w.marker_len = 22; /* fstat says 21, an extra byte is visible */
	MARKER_EXPECT_STOP();
	MARKER_CASE_BEGIN();
	w.read_error = 1;
	MARKER_EXPECT_STOP();
	MARKER_CASE_BEGIN();
	w.fstat_rc = 5;
	MARKER_EXPECT_STOP();
	CHECK(w.open_calls == 1 && w.fds_open == 0);
	MARKER_CASE_BEGIN();
	w.close_rc = 5;
	MARKER_EXPECT_STOP();

	/* Existing matching HFS path must also check the marker, never mount. */
	world_init(&w);
	set_fs(&w.pre_fs, "hfs", HOUJI34_VAR_PATH, "/dev/disk4", 0,
	       HOUJI34_HFS_SUBTYPE_CASE_SENSITIVE);
	w.marker_info.mode = 0644;
	r = run(&w);
	CHECK(r == HOUJI34_LAUNCH_STOP_MARKER);
	CHECK(w.mount_calls == 0 && w.exec_calls == 0 && w.open_calls == 1);
#undef MARKER_CASE_BEGIN
#undef MARKER_EXPECT_STOP

	/* Positive control: the same fake world with a valid marker succeeds. */
	world_init(&w);
	r = run(&w);
	CHECK(r == HOUJI34_LAUNCH_EXECED);
	CHECK(w.open_path_ok == 1 && w.open_nofollow == 1 && w.fds_open == 0);
}

static void test_exec_failure(void)
{
	struct world w;

	world_init(&w);
	w.exec_rc = 5;
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_EXEC);
	CHECK(w.mount_calls == 1 && w.open_calls == 1 && w.exec_calls == 1 && w.fds_open == 0);

	/* mode 0 exec failure also stops and is not retried. */
	world_init(&w);
	w.mode = HOUJI34_DATA_MODE_NOT_REQUESTED;
	w.exec_rc = 5;
	CHECK(run(&w) == HOUJI34_LAUNCH_STOP_EXEC);
	CHECK(w.exec_calls == 1 && w.mount_calls == 0 && w.statfs_calls == 0);
}

static void test_internal_callback_validation(void)
{
	struct world w;
	struct houji34_launch_ops ops;

	CHECK(houji34_launch_run(0, HOUJI34_LAUNCHD_PATH) == HOUJI34_LAUNCH_STOP_INTERNAL);
	world_init(&w);
	ops = make_ops();
	ops.ctx = &w;
	ops.mount_hfs_rw = 0;
	CHECK(houji34_launch_run(&ops, HOUJI34_LAUNCHD_PATH) == HOUJI34_LAUNCH_STOP_INTERNAL);
	CHECK(w.exec_calls == 0 && w.statfs_calls == 0);

	ops = make_ops();
	ops.ctx = &w;
	ops.exec_program = 0;
	CHECK(houji34_launch_run(&ops, HOUJI34_LAUNCHD_PATH) == HOUJI34_LAUNCH_STOP_INTERNAL);
	ops = make_ops();
	ops.ctx = &w;
	CHECK(houji34_launch_run(&ops, 0) == HOUJI34_LAUNCH_STOP_INTERNAL);
	CHECK(w.exec_calls == 0);
}

static void test_abi_constants(void)
{
	CHECK(sizeof(struct houji34_hfs_mount_args) == 48);
	CHECK(HOUJI34_DATA_MARKER_SIZE == 21);
	CHECK(HOUJI34_DEVICE_PATH_MAX == 32);
	CHECK((HOUJI34_MNT_NOSUID | HOUJI34_MNT_NODEV) == 0x18);
	CHECK((HOUJI34_MNT_NOSUID | HOUJI34_MNT_NODEV) != HOUJI34_MNT_RDONLY);
}

int main(void)
{
	puts("U3.4 launch_policy host tests (synthetic ops; no real mounts)");
	test_mode0_legacy();
	test_mode_denied_unknown_errors();
	test_correct_mount_and_no_second_mount();
	test_device_retry_and_timeout();
	test_device_path_and_type_validation();
	test_existing_mount_states();
	test_mount_failure_and_post_checks();
	test_marker_validation();
	test_exec_failure();
	test_internal_callback_validation();
	test_abi_constants();
	printf("launch_policy checks=%d failures=%d\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
