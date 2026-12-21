/* Passive, bounded sampling. No mounts, opens or USB writes. */
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/proc.h>
#include <kern/clock.h>
#include <kern/thread_call.h>
#include <libkern/libkern.h>
#include <sys/random.h>
#include "a32_status.h"
uint32_t a32_words[S_COUNT];
static unsigned samples;
static uint32_t now_ms(void) {
    uint64_t ns=0;
    absolutetime_to_nanoseconds(mach_absolute_time(),&ns);
    return (uint32_t)(ns/1000000);
}
void a32_random(uint8_t *dst) { read_random(dst,16); }
static int check_mount(mount_t mp,void *arg) {
    struct vfsstatfs *s=vfs_statfs(mp);
    if (s && !strcmp(s->f_mntfromname,"/dev/md3")) {
        *(unsigned *)arg=strcmp(s->f_fstypename,"hfs") ? 4 : (vfs_isrdonly(mp)?2:3);
    }
    return VFS_RETURNED;
}
static void sample(thread_call_param_t a,thread_call_param_t b) {
    (void)a; (void)b;
    char name[32]={0};
    unsigned status=1;
    proc_name(1,name,sizeof(name));
    if (!strcmp(name,"launchd") && !__atomic_load_n(&a32_words[S_PID1],__ATOMIC_ACQUIRE))
        a32_set(S_PID1,now_ms());
    if (__atomic_load_n(&a32_words[S_DEVICE],__ATOMIC_ACQUIRE)==3) {
        if (vfs_iterate(0,check_mount,&status)!=0) status=5;
        if (status==2 && !__atomic_load_n(&a32_words[S_MOUNT],__ATOMIC_ACQUIRE))
            a32_set(S_MOUNT,now_ms());
        a32_set(S_VFS,status);
    }
    a32_set(S_CLOCK,now_ms());
    if (++samples<40) a32_sample_start();
}
void a32_sample_start(void) {
    uint64_t when;
    clock_interval_to_deadline(samples<12?1:8,NSEC_PER_SEC,&when);
    thread_call_func_delayed(sample,NULL,when);
}
