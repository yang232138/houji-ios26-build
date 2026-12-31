// Adapter regression: call the target mini.c wrappers and launcher, substituting
// the Darwin trap boundary. Never perform a host mount, exec or sysctl.
#include "mini.h"
#include "launch_policy.h"
#include <setjmp.h>
static jmp_buf halt;
static int grant, mode_error, bad_rdev, calls, execs, mounting, pid;
static char *env[]={"TEST=1",0};
#define CHECK(x) do { if (!(x)) __builtin_trap(); } while (0)
#define main launch_target
#include "houji34-launch.c"
#undef main
long mini_syscall(long nr,long a,long b,long c,long d,long e,long f) {
    ++calls;
    CHECK(calls<160);
    if (nr==SYS_getpid) return pid;
    if (nr==SYS_write) return c;
    if (nr==SYS_execve) {
        CHECK(!strcmp((char *)a,HOUJI34_LAUNCHD_PATH) && (char **)c==env);
        ++execs; longjmp(halt,1);
    }
    if (nr==SYS_sysctlbyname) {
        CHECK(!e && !f && b==(long)strlen((char *)a));
        if (!strcmp((const char *)a,HOUJI34_SYSCTL_MODE)) {
            if (mode_error) { errno=mode_error; return -1; }
            CHECK(*(size_t *)d==4);
            *(int *)c=grant;
        } else if (!strcmp((const char *)a,HOUJI34_SYSCTL_DEVICE)) {
            CHECK(*(size_t *)d>=9);
            memcpy((void *)c,"/dev/md5",9);
            *(size_t *)d=9;
        } else {
            CHECK(!strcmp((const char *)a,"kern.houji35_data_rdev") && *(size_t *)d==4);
            *(int *)c=0x06000005;
        }
        return 0;
    }
    if (nr==SYS_lstat64) {
        CHECK(!strcmp((char *)a,"/dev/md5"));
        struct stat *st=(struct stat *)b;
        memset(st,0,sizeof(*st));
        st->st_mode=S_IFBLK|0600;
        st->st_rdev=bad_rdev?0x06000004:0x06000005;
        return 0;
    }
    if (nr==345) {
        CHECK(!strcmp((const char *)a,HOUJI34_VAR_PATH));
        struct houji34_darwin_statfs64 *fs=(struct houji34_darwin_statfs64 *)b;
        memcpy(fs->type_name,"ramfs",6);
        memcpy(fs->mounted_on,HOUJI34_VAR_PATH,sizeof(HOUJI34_VAR_PATH));
        return 0;
    }
    if (nr==SYS_mount) {
        struct houji34_hfs_mount_args *args=(struct houji34_hfs_mount_args *)d;
        CHECK(!strcmp((char *)a,"hfs") && !strcmp((char *)b,HOUJI34_VAR_PATH));
        CHECK(c==HOUJI34_HFS_MOUNT_FLAGS && !strcmp(args->device,"/dev/md5"));
        ++mounting; errno=30; return -1;
    }
    // PID 1's safe stop ends in a sleep. Terminate this fixture there.
    longjmp(halt,2);
}
static void scenario(int proc,int mode,int missing,int wrong,int mounts,int exec) {
    pid=proc; grant=mode; mode_error=missing; bad_rdev=wrong;
    mounting=execs=calls=0;
    if (!setjmp(halt)) launch_target(0,0,env);
    CHECK(execs==exec && mounting==mounts);
}
int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    scenario(1,0,0,0,0,1);
    scenario(8,0,0,0,0,0);
    scenario(1,1,2,0,0,0);
    scenario(1,2,0,0,0,0);
    scenario(1,1,0,1,0,0);
    scenario(1,1,0,0,1,0);
    return 0;
}
