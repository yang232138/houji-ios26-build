/* U3.4 PID 1 pre-launch policy.  No libc calls: only the callbacks in ops. */
#include "launch_policy.h"

static void say(const struct houji34_launch_ops *ops, const char *message)
{
	if (ops != 0 && ops->log != 0)
		ops->log(ops->ctx, message);
}

static int fixed_equals(const char *field, size_t capacity, const char *literal)
{
	size_t i = 0;

	for (; i < capacity && literal[i] != '\0'; ++i) {
		if (field[i] != literal[i])
			return 0;
	}
	if (i == capacity)
		return 0;
	return field[i] == '\0' && literal[i] == '\0';
}

static int bytes_equal(const unsigned char *a, const char *b, size_t count)
{
	size_t i;

	for (i = 0; i < count; ++i) {
		if (a[i] != (unsigned char)b[i])
			return 0;
	}
	return 1;
}

/* Only the whole-disk nodes the kernel contract can name are accepted. */
static int valid_device_path(const char *path, size_t length)
{
	static const char prefix[] = "/dev/disk";
	size_t i;

	if (length < sizeof("/dev/disk0") || length > HOUJI34_DEVICE_PATH_MAX)
		return 0;
	if (path[length - 1] != '\0')
		return 0;
	for (i = 0; i + 1 < length; ++i) {
		if (path[i] == '\0')
			return 0;
	}
	for (i = 0; i < sizeof(prefix) - 1; ++i) {
		if (path[i] != prefix[i])
			return 0;
	}
	if (length - 1 == sizeof(prefix) - 1)
		return 0;
	for (i = sizeof(prefix) - 1; i + 1 < length; ++i) {
		if (path[i] < '0' || path[i] > '9')
			return 0;
	}
	return 1;
}

static int is_target_ramfs(const struct houji34_statfs_info *fs)
{
	return fixed_equals(fs->type_name, sizeof(fs->type_name), "ramfs") &&
	       fixed_equals(fs->mounted_on, sizeof(fs->mounted_on), HOUJI34_VAR_PATH);
}

/* HFS+ type name is "hfs" in Darwin statfs; HFSX is indicated by subtype. */
static int is_matching_data_hfs(const struct houji34_statfs_info *fs, const char *device)
{
	return fixed_equals(fs->type_name, sizeof(fs->type_name), "hfs") &&
	       fixed_equals(fs->mounted_on, sizeof(fs->mounted_on), HOUJI34_VAR_PATH) &&
	       fixed_equals(fs->mounted_from, sizeof(fs->mounted_from), device) &&
	       (fs->flags & HOUJI34_MNT_RDONLY) == 0 &&
	       (fs->subtype & HOUJI34_HFS_SUBTYPE_CASE_SENSITIVE) != 0;
}

static int valid_preexisting_fs(const struct houji34_statfs_info *fs)
{
	if (is_target_ramfs(fs))
		return 1;
	return fixed_equals(fs->type_name, sizeof(fs->type_name), "hfs") &&
	       fixed_equals(fs->mounted_on, sizeof(fs->mounted_on), HOUJI34_VAR_PATH);
}

static enum houji34_launch_result wait_for_device(const struct houji34_launch_ops *ops,
                                                  char device[HOUJI34_DEVICE_PATH_MAX])
{
	unsigned attempt;

	for (attempt = 0; attempt < HOUJI34_DEVICE_WAIT_ATTEMPTS; ++attempt) {
		size_t length = 0;
		int error = ops->read_device(ops->ctx, device, HOUJI34_DEVICE_PATH_MAX, &length);

		if (error == 0) {
			struct houji34_file_info info = {0};

			if (!valid_device_path(device, length)) {
				say(ops, "invalid Data device path from kernel selector");
				return HOUJI34_LAUNCH_STOP_DEVICE;
			}
			error = ops->lstat_path(ops->ctx, device, &info);
			if (error == 0) {
				if (info.type != HOUJI34_S_IFBLK) {
					say(ops, "Data device path is not a block device");
					return HOUJI34_LAUNCH_STOP_DEVICE;
				}
				return HOUJI34_LAUNCH_EXECED; /* ready; not an exec result */
			}
			if (error != HOUJI34_ERRNO_ENOENT && error != HOUJI34_ERRNO_ENXIO) {
				say(ops, "cannot stat the Data block device");
				return HOUJI34_LAUNCH_STOP_DEVICE;
			}
		} else if (error != HOUJI34_ERRNO_ENOENT && error != HOUJI34_ERRNO_ENXIO &&
		           error != HOUJI34_ERRNO_ENODEV && error != HOUJI34_ERRNO_EAGAIN) {
			say(ops, "Data device selector failed unexpectedly");
			return HOUJI34_LAUNCH_STOP_DEVICE;
		}
		if (attempt + 1 < HOUJI34_DEVICE_WAIT_ATTEMPTS)
			ops->sleep_us(ops->ctx, HOUJI34_DEVICE_WAIT_US);
	}
	say(ops, "timed out waiting for the Data block device");
	return HOUJI34_LAUNCH_STOP_DEVICE_TIMEOUT;
}

static int marker_ok(const struct houji34_launch_ops *ops)
{
	unsigned char content[HOUJI34_DATA_MARKER_SIZE + 1];
	struct houji34_file_info info = {0};
	int fd = -1;
	int ok = 0;

	if (ops->open_readonly(ops->ctx, HOUJI34_DATA_MARKER_PATH, 1, &fd) != 0)
		return 0;
	if (ops->fstat_fd(ops->ctx, fd, &info) == 0 &&
	    info.type == HOUJI34_S_IFREG &&
	    info.mode == 0600 && info.uid == 0 && info.gid == 0 &&
	    info.nlink == 1 && info.size == (int64_t)HOUJI34_DATA_MARKER_SIZE) {
		long got = ops->read_fd(ops->ctx, fd, content, sizeof(content));

		if (got == (long)HOUJI34_DATA_MARKER_SIZE &&
		    bytes_equal(content, HOUJI34_DATA_MARKER_BYTES, HOUJI34_DATA_MARKER_SIZE))
			ok = 1;
	}
	if (ops->close_fd(ops->ctx, fd) != 0)
		ok = 0;
	return ok;
}

static enum houji34_launch_result run_launchd(const struct houji34_launch_ops *ops,
                                              const char *launchd_path)
{
	say(ops, "exec /sbin/launchd.ios");
	if (ops->exec_program(ops->ctx, launchd_path) == 0)
		return HOUJI34_LAUNCH_EXECED;
	say(ops, "execve launchd.ios failed; stopping");
	return HOUJI34_LAUNCH_STOP_EXEC;
}

enum houji34_launch_result houji34_launch_run(const struct houji34_launch_ops *ops,
                                               const char *launchd_path)
{
	struct houji34_statfs_info fs = {0};
	enum houji34_launch_result wait_result;
	char device[HOUJI34_DEVICE_PATH_MAX];
	int32_t mode = HOUJI34_DATA_MODE_NOT_REQUESTED;
	int error;

	if (ops == 0 || launchd_path == 0 || ops->getpid_value == 0 ||
	    ops->read_mode == 0 || ops->read_device == 0 || ops->lstat_path == 0 ||
	    ops->statfs_path == 0 || ops->mount_hfs_rw == 0 ||
	    ops->open_readonly == 0 || ops->fstat_fd == 0 || ops->read_fd == 0 ||
	    ops->close_fd == 0 || ops->sleep_us == 0 || ops->exec_program == 0)
		return HOUJI34_LAUNCH_STOP_INTERNAL;
	if (ops->getpid_value(ops->ctx) != 1) {
		say(ops, "launcher is not PID 1; refusing to act");
		return HOUJI34_LAUNCH_STOP_NOT_PID1;
	}

	error = ops->read_mode(ops->ctx, &mode);
	if (error == HOUJI34_ERRNO_ENOENT) {
		/* The current U3.1 kernel has no selector: legacy ramfs path only. */
		mode = HOUJI34_DATA_MODE_NOT_REQUESTED;
	} else if (error != 0) {
		say(ops, "cannot read the Data mode selector; stopping");
		return HOUJI34_LAUNCH_STOP_MODE;
	}
	if (mode == HOUJI34_DATA_MODE_NOT_REQUESTED) {
		say(ops, "Data not requested; leaving /private/var as init made it");
		return run_launchd(ops, launchd_path);
	}
	if (mode == HOUJI34_DATA_MODE_DENIED) {
		say(ops, "Data denied by kernel mode; not mounting or starting launchd");
		return HOUJI34_LAUNCH_STOP_MODE_DENIED;
	}
	if (mode != HOUJI34_DATA_MODE_PERSISTENT) {
		say(ops, "unknown Data mode; not mounting or starting launchd");
		return HOUJI34_LAUNCH_STOP_MODE;
	}
	say(ops, "Data mode 1: checking current /private/var");

	/* Fast, read-only preflight: never mount over an unexpected filesystem. */
	error = ops->statfs_path(ops->ctx, HOUJI34_VAR_PATH, &fs);
	if (error != 0) {
		say(ops, "statfs of /private/var failed before Data mount");
		return HOUJI34_LAUNCH_STOP_FS_READ;
	}
	if (!valid_preexisting_fs(&fs)) {
		say(ops, "existing /private/var is neither init ramfs nor hfs at the target");
		return HOUJI34_LAUNCH_STOP_FS_UNEXPECTED;
	}

	wait_result = wait_for_device(ops, device);
	if (wait_result != HOUJI34_LAUNCH_EXECED)
		return wait_result;

	/* Re-read immediately before the only decision that can mount. */
	{
		struct houji34_statfs_info current = {0};

		error = ops->statfs_path(ops->ctx, HOUJI34_VAR_PATH, &current);
		if (error != 0) {
			say(ops, "final statfs of /private/var failed before Data mount");
			return HOUJI34_LAUNCH_STOP_FS_READ;
		}
		if (is_target_ramfs(&current)) {
			struct houji34_hfs_mount_args args = {0};

			args.device = device;
			args.uid = 0;
			args.gid = 0;
			say(ops, "authorized HFSX Data: mounting the one selected block device");
			error = ops->mount_hfs_rw(ops->ctx, device, HOUJI34_VAR_PATH, &args);
			if (error != 0) {
				say(ops, "mount of authorized Data failed; stopping");
				return HOUJI34_LAUNCH_STOP_MOUNT;
			}
			{
				struct houji34_statfs_info after = {0};

				error = ops->statfs_path(ops->ctx, HOUJI34_VAR_PATH, &after);
				if (error != 0) {
					say(ops, "statfs after Data mount failed; stopping");
					return HOUJI34_LAUNCH_STOP_FS_READ;
				}
				if (!is_matching_data_hfs(&after, device)) {
					say(ops, "mounted Data is not matching RW case-sensitive HFSX");
					return HOUJI34_LAUNCH_STOP_FS_MISMATCH;
				}
				if (!marker_ok(ops)) {
					say(ops, "Data marker is missing or invalid; stopping");
					return HOUJI34_LAUNCH_STOP_MARKER;
				}
			}
			say(ops, "Data HFSX and marker verified after mount");
			return run_launchd(ops, launchd_path);
		}
		if (fixed_equals(current.type_name, sizeof(current.type_name), "hfs") &&
		    fixed_equals(current.mounted_on, sizeof(current.mounted_on), HOUJI34_VAR_PATH)) {
			if (!is_matching_data_hfs(&current, device)) {
				say(ops, "existing HFS at /private/var is not matching RW case-sensitive HFSX");
				return HOUJI34_LAUNCH_STOP_FS_MISMATCH;
			}
			if (!marker_ok(ops)) {
				say(ops, "existing Data marker is missing or invalid; stopping");
				return HOUJI34_LAUNCH_STOP_MARKER;
			}
			say(ops, "matching Data already mounted and verified; not mounting again");
			return run_launchd(ops, launchd_path);
		}
		say(ops, "/private/var changed to an unexpected filesystem during the wait");
		return HOUJI34_LAUNCH_STOP_FS_UNEXPECTED;
	}
}
