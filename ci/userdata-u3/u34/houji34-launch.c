/*
 * U3.4 proposed /redwood/sbin/houji34-launch (libmini, static, no dyld).
 *
 * This is the syscall adapter around launch_policy.c.  It is installed by the
 * private System overlay and invoked from the one-line /redwood/etc/rc
 * replacement.  It never formats, repairs or writes a filesystem file: the
 * only writes in this file are launchd's exec and console log messages on
 * fd 2.  The single mount(2) call is the authorized Data HFSX mount.
 */
#include "mini.h"
#include "launch_policy.h"

/* clang lowers large zero initialisers to bzero; libmini has memset only. */
void bzero(void *bytes, size_t count)
{
	memset(bytes, 0, count);
}

/* The full xnu struct statfs64 for syscall 345 (arm64 ABI). */
struct houji34_darwin_statfs64 {
	uint32_t block_size, io_size;
	uint64_t blocks, free, available, files, files_free;
	uint32_t fsid[2], owner, type, flags, subtype;
	char type_name[16], mounted_on[1024], mounted_from[1024];
	uint32_t extended_flags, reserved[7];
};
_Static_assert(sizeof(struct houji34_darwin_statfs64) == 2168, "statfs64 ABI");

#define HOUJI34_HFS_MOUNT_FLAGS (HOUJI34_MNT_NOSUID | HOUJI34_MNT_NODEV)
_Static_assert((HOUJI34_HFS_MOUNT_FLAGS & HOUJI34_MNT_RDONLY) == 0,
               "the authorized Data mount must not be read-only");

static void copy_bounded_string(char *destination, size_t capacity,
                                const char *source, size_t source_capacity)
{
	size_t i = 0;

	while (i + 1 < capacity && i < source_capacity && source[i] != '\0') {
		destination[i] = source[i];
		++i;
	}
	destination[i] = '\0';
}

static void fill_file_info(struct houji34_file_info *info, const struct stat *st)
{
	info->type = (uint32_t)(st->st_mode & S_IFMT);
	info->mode = (uint32_t)(st->st_mode & 07777);
	info->uid = st->st_uid;
	info->gid = st->st_gid;
	info->nlink = st->st_nlink;
	info->size = st->st_size;
}

static void log_console(const char *message)
{
	dprintf(2, "houji34-launch: %s\n", message);
}

static int log_syscall_error(const char *what, int error)
{
	dprintf(2, "houji34-launch: %s failed: %d\n", what, error);
	return error;
}

static void op_log(void *ctx, const char *message)
{
	(void)ctx;
	log_console(message);
}

static int op_getpid(void *ctx)
{
	(void)ctx;
	return (int)getpid();
}

static int op_read_mode(void *ctx, int32_t *mode)
{
	int32_t value = 0;
	size_t size = sizeof(value);

	(void)ctx;
	if (sysctlbyname(HOUJI34_SYSCTL_MODE, &value, &size, 0, 0) != 0)
		return log_syscall_error("sysctlbyname(kern.houji34_data_mode)", errno);
	if (size != sizeof(value)) {
		log_console("kern.houji34_data_mode has an unexpected size");
		return HOUJI34_ERRNO_EINVAL;
	}
	*mode = value;
	return 0;
}

static int op_read_device(void *ctx, char *buffer, size_t buffer_size, size_t *length)
{
	size_t size = buffer_size;

	(void)ctx;
	if (sysctlbyname(HOUJI34_SYSCTL_DEVICE, buffer, &size, 0, 0) != 0)
		return log_syscall_error("sysctlbyname(kern.houji34_data_device)", errno);
	if (size > buffer_size) {
		log_console("kern.houji34_data_device does not fit the path buffer");
		return HOUJI34_ERRNO_ENOMEM;
	}
	*length = size;
	return 0;
}

static int op_lstat_path(void *ctx, const char *path, struct houji34_file_info *info)
{
	struct stat st;

	(void)ctx;
	if (lstat(path, &st) != 0)
		return log_syscall_error("lstat", errno);
	fill_file_info(info, &st);
	return 0;
}

static int op_statfs_path(void *ctx, const char *path, struct houji34_statfs_info *info)
{
	struct houji34_darwin_statfs64 raw;
	int result;

	(void)ctx;
	for (size_t i = 0; i < sizeof(raw); ++i)
		((unsigned char *)&raw)[i] = 0;
	result = (int)mini_syscall(345, (long)path, (long)&raw, 0, 0, 0, 0);
	if (result != 0)
		return log_syscall_error("statfs64(/private/var)", errno);
	info->flags = raw.flags;
	info->subtype = raw.subtype;
	copy_bounded_string(info->type_name, sizeof(info->type_name), raw.type_name, sizeof(raw.type_name));
	copy_bounded_string(info->mounted_on, sizeof(info->mounted_on), raw.mounted_on, sizeof(raw.mounted_on));
	copy_bounded_string(info->mounted_from, sizeof(info->mounted_from), raw.mounted_from, sizeof(raw.mounted_from));
	return 0;
}

static int op_mount_hfs_rw(void *ctx, const char *device, const char *target,
                           const struct houji34_hfs_mount_args *args)
{
	struct houji34_hfs_mount_args request = *args;

	(void)ctx;
	request.device = (char *)device;
	if (mount("hfs", target, HOUJI34_HFS_MOUNT_FLAGS, &request) != 0)
		return log_syscall_error("mount(hfs, rw)", errno);
	return 0;
}

static int op_open_readonly(void *ctx, const char *path, int no_follow, int *fd)
{
	int descriptor;

	(void)ctx;
	descriptor = open(path, O_RDONLY | (no_follow ? O_NOFOLLOW : 0), 0);
	if (descriptor < 0)
		return log_syscall_error("open(marker, O_NOFOLLOW)", errno);
	*fd = descriptor;
	return 0;
}

static int op_fstat_fd(void *ctx, int fd, struct houji34_file_info *info)
{
	struct stat st;

	(void)ctx;
	if (fstat(fd, &st) != 0)
		return log_syscall_error("fstat(marker)", errno);
	fill_file_info(info, &st);
	return 0;
}

static long op_read_fd(void *ctx, int fd, void *buffer, size_t count)
{
	(void)ctx;
	return (long)read(fd, buffer, count);
}

static int op_close_fd(void *ctx, int fd)
{
	(void)ctx;
	if (close(fd) != 0)
		return log_syscall_error("close(marker)", errno);
	return 0;
}

static void op_sleep_us(void *ctx, unsigned microseconds)
{
	(void)ctx;
	(void)usleep(microseconds);
}

static int op_exec_program(void *ctx, const char *path)
{
	char *arguments[2];
	int error;

	(void)ctx;
	arguments[0] = (char *)path;
	arguments[1] = 0;
	execve(path, arguments, environ);
	error = errno;
	dprintf(2, "houji34-launch: execve(%s) failed: %d\n", path, error);
	return error != 0 ? error : 1;
}

int main(int argc, char **argv, char **envp)
{
	struct houji34_launch_ops ops;
	enum houji34_launch_result result;

	(void)argc;
	(void)argv;
	(void)envp;
	/*
	 * Fill the callback table at run time.  A static function-pointer table
	 * would need arm64e authenticated-pointer relocations that ld64.lld
	 * cannot emit; runtime assignment keeps the source buildable here.
	 */
	ops.ctx = 0;
	ops.log = op_log;
	ops.getpid_value = op_getpid;
	ops.read_mode = op_read_mode;
	ops.read_device = op_read_device;
	ops.lstat_path = op_lstat_path;
	ops.statfs_path = op_statfs_path;
	ops.mount_hfs_rw = op_mount_hfs_rw;
	ops.open_readonly = op_open_readonly;
	ops.fstat_fd = op_fstat_fd;
	ops.read_fd = op_read_fd;
	ops.close_fd = op_close_fd;
	ops.sleep_us = op_sleep_us;
	ops.exec_program = op_exec_program;
	result = houji34_launch_run(&ops, HOUJI34_LAUNCHD_PATH);
	/* A successful execve does not return.  Any return here is a safe stop. */
	dprintf(2, "houji34-launch: stopped with result %d; not starting launchd\n", (int)result);
	for (;;)
		(void)usleep(1000000);
}
