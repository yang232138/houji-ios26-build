'''Generate the real target translation units from the frozen U3.4 sources.'''
from pathlib import Path
import shutil
import sys

here = Path(__file__).resolve().parent
parent = here.parent/'u34'
out = Path(sys.argv[1])
out.mkdir(exist_ok=True, parents=True)
for path in ('libmini/mini.c','libmini/mini.h','libmini/start.S','launch_policy.c',
             'launch_policy.h','launch_host_test.c','houji34-launch.c'):
    src = parent/path
    content=src.read_text()
    def patch(old,new):
        global content
        if content.count(old)!=1:
            raise ValueError((path,old[:72]))
        content=content.replace(old,new)
    if path=='launch_policy.c':
        i=content.index('static int valid_device_path')
        k=content.index('static int is_target_ramfs',i)
        content=content[:i]+'''static int valid_device_path(const char *path, size_t length)
{
    /* No other md slot, raw alias, partition suffix or arbitrary disk. */
    return length == sizeof("/dev/md5") && fixed_equals(path, length, "/dev/md5");
}

'''+content[k:]
        first=content.index('if (error == HOUJI34_ERRNO_ENOENT)')
        cut=content.index('} else if (error != 0)',first)
        content=content[:first]+'if (error != 0)'+content[cut+len('} else if (error != 0)'):]
        patch('if (mode == HOUJI34_DATA_MODE_NOT_REQUESTED) {',
              '''if (mode == HOUJI34_DATA_MODE_NOT_REQUESTED) {
        /* Only the published legacy state may opt out of this protocol. */''')
    if path=='launch_host_test.c':
        # Same policy tests with the deployed whole-node contract.
        content=content.replace('"/dev/disk4"','"/dev/md5"').replace('"/dev/disk12"','"/dev/md5"')
        patch('const char *bad_paths[] = {','const char *bad_paths[] = {"/dev/disk4", "/dev/md4", "/dev/md05", "/dev/md5s1", "/dev/rmd5",')
        start=content.index('w.mode_rc = HOUJI34_ERRNO_ENOENT;')
        end=content.index('\n}',start)
        content=content[:start]+'''w.mode_rc = HOUJI34_ERRNO_ENOENT;
    CHECK(run(&w) == HOUJI34_LAUNCH_STOP_MODE);
    CHECK(!w.exec_calls && !w.mount_calls && !w.device_calls);'''+content[end:]
    if path.endswith('-launch.c'):
        # Verify the actual BSD dev_t, not just the node name and class.
        i=content.index('fill_file_info(',content.index('static int op_lstat_path'))
        content=content[:i]+'''if ((st.st_mode & S_IFMT) == S_IFBLK) {
        int32_t expected = -1;
        size_t bytes = sizeof(expected);
        if (sysctlbyname("kern.houji35_data_rdev", &expected, &bytes, 0, 0) != 0)
            return errno ? errno : HOUJI34_ERRNO_EINVAL;
        if (bytes != sizeof(expected) || expected < 0 || st.st_rdev != expected)
            return HOUJI34_ERRNO_EINVAL;
    }
    '''+content[i:]
        patch('ops.ctx = 0;', '''environ = envp;
    ops.ctx = 0;''')
        patch('struct houji34_darwin_statfs64 raw;', '''_Static_assert(__builtin_offsetof(struct houji34_darwin_statfs64, mounted_from) == 1112, "XNU statfs64 source");
    _Static_assert(__builtin_offsetof(struct stat, st_size) == 96, "XNU stat64");
    struct houji34_darwin_statfs64 raw;''')
    if path=='libmini/start.S':
        patch('\t.globl _start','''#ifndef U35_LIBSYSTEM
    .globl _start''')
        patch('brk\t#1','brk\t#1\n#endif')
    dest=out/Path(path).name
    dest.write_text(content)
