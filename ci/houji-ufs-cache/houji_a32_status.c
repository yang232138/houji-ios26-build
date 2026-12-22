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
#include <sys/vnode.h>
#include <sys/ubc.h>
#include <machine/machine_routines.h>
extern boolean_t preemption_enabled(void);
int a41_sleepable(void)
{
    return !ml_at_interrupt_context() && preemption_enabled();
}

static unsigned md2_state(mount_t mp)
{
    struct vfsstatfs *s=vfs_statfs(mp);
    if (!s || strcmp(s->f_mntfromname,"/dev/md2")) return 0;
    if (strcmp(s->f_fstypename,"hfs") || !vfs_isrdonly(mp) ||
        strcmp(s->f_mntonname,"/System/Library/Caches/com.apple.dyld")) return 3;
    return 2;
}

/* Diagnostic metadata only. No lookups, opens, mounts or policy changes.
 * Triggered after successful read opens with an iocount held. */
static const struct { const char *name; uint32_t size; } expected41[]={
    {"dyld_shared_cache_arm64e",638976u},
    {"dyld_shared_cache_arm64e.01",112623616u},
    {"dyld_shared_cache_arm64e.02",294912u},
    {"dyld_shared_cache_arm64e.03",113442816u},
    {"dyld_shared_cache_arm64e.04",311296u},
    {"dyld_shared_cache_arm64e.05",108576768u},
    {"dyld_shared_cache_arm64e.06",425984u},
    {"dyld_shared_cache_arm64e.07",113491968u},
    {"dyld_shared_cache_arm64e.08",376832u},
    {"dyld_shared_cache_arm64e.09",87310336u},
    {"dyld_shared_cache_arm64e.10",327680u},
    {"dyld_shared_cache_arm64e.11",90800128u},
    {"dyld_shared_cache_arm64e.12",229376u},
    {"dyld_shared_cache_arm64e.13",105299968u},
    {"dyld_shared_cache_arm64e.14",393216u},
    {"dyld_shared_cache_arm64e.15",111673344u},
    {"dyld_shared_cache_arm64e.16",442368u},
    {"dyld_shared_cache_arm64e.17",115195904u},
    {"dyld_shared_cache_arm64e.18",475136u},
    {"dyld_shared_cache_arm64e.19",109248512u},
    {"dyld_shared_cache_arm64e.20",622592u},
    {"dyld_shared_cache_arm64e.21",113950720u},
    {"dyld_shared_cache_arm64e.22",622592u},
    {"dyld_shared_cache_arm64e.23",109461504u},
    {"dyld_shared_cache_arm64e.24",557056u},
    {"dyld_shared_cache_arm64e.25",115032064u},
    {"dyld_shared_cache_arm64e.26",245760u},
    {"dyld_shared_cache_arm64e.27",114688000u},
    {"dyld_shared_cache_arm64e.28",540672u},
    {"dyld_shared_cache_arm64e.29",111968256u},
    {"dyld_shared_cache_arm64e.30",688128u},
    {"dyld_shared_cache_arm64e.31",71647232u},
    {"dyld_shared_cache_arm64e.32",327680u},
    {"dyld_shared_cache_arm64e.33.dylddata",228360192u},
    {"dyld_shared_cache_arm64e.34.dyldreadonly",135708672u},
    {"dyld_shared_cache_arm64e.35.dyldlinkedit",188186624u},
    {"dyld_shared_cache_arm64e.36",114753536u},
    {"dyld_shared_cache_arm64e.37",589824u},
    {"dyld_shared_cache_arm64e.38",115245056u},
    {"dyld_shared_cache_arm64e.39",180224u},
    {"dyld_shared_cache_arm64e.40",115343360u},
    {"dyld_shared_cache_arm64e.41",557056u},
    {"dyld_shared_cache_arm64e.42",115621888u},
    {"dyld_shared_cache_arm64e.43",704512u},
    {"dyld_shared_cache_arm64e.44",105791488u},
    {"dyld_shared_cache_arm64e.45",753664u},
    {"dyld_shared_cache_arm64e.46",113049600u},
    {"dyld_shared_cache_arm64e.47",638976u},
    {"dyld_shared_cache_arm64e.48",113917952u},
    {"dyld_shared_cache_arm64e.49",737280u},
    {"dyld_shared_cache_arm64e.50",113508352u},
    {"dyld_shared_cache_arm64e.51",507904u},
    {"dyld_shared_cache_arm64e.52",116015104u},
    {"dyld_shared_cache_arm64e.53",901120u},
    {"dyld_shared_cache_arm64e.54",106299392u},
    {"dyld_shared_cache_arm64e.55",786432u},
    {"dyld_shared_cache_arm64e.56",104005632u},
    {"dyld_shared_cache_arm64e.57",802816u},
    {"dyld_shared_cache_arm64e.58",111935488u},
    {"dyld_shared_cache_arm64e.59",573440u},
    {"dyld_shared_cache_arm64e.60",115916800u},
    {"dyld_shared_cache_arm64e.61",573440u},
    {"dyld_shared_cache_arm64e.62",115851264u},
    {"dyld_shared_cache_arm64e.63",835584u},
    {"dyld_shared_cache_arm64e.64",111919104u},
    {"dyld_shared_cache_arm64e.65",655360u},
    {"dyld_shared_cache_arm64e.66",115556352u},
    {"dyld_shared_cache_arm64e.67",983040u},
    {"dyld_shared_cache_arm64e.68",26165248u},
    {"dyld_shared_cache_arm64e.69",245760u},
    {"dyld_shared_cache_arm64e.70.dylddata",235323392u},
    {"dyld_shared_cache_arm64e.71.dyldreadonly",5586944u},
    {"dyld_shared_cache_arm64e.72.dyldlinkedit",183468032u},
    {"dyld_shared_cache_arm64e.73",106332160u},
    {"dyld_shared_cache_arm64e.74",524288u},
    {"dyld_shared_cache_arm64e.75",114606080u},
    {"dyld_shared_cache_arm64e.76",655360u},
    {"dyld_shared_cache_arm64e.77",116162560u},
    {"dyld_shared_cache_arm64e.78",901120u},
    {"dyld_shared_cache_arm64e.79",67616768u},
    {"dyld_shared_cache_arm64e.80",638976u},
    {"dyld_shared_cache_arm64e.81.dylddata",59080704u},
    {"dyld_shared_cache_arm64e.82.dyldreadonly",65536u},
    {"dyld_shared_cache_arm64e.83.dyldlinkedit",227540992u},
};
static void note41(const char *name,uint64_t bytes)
{
    for (unsigned i=0;i<sizeof(expected41)/sizeof(expected41[0]);++i) {
        if (strcmp(name,expected41[i].name)) continue;
        if (bytes!=expected41[i].size) {
            a32_inc(S_MISMATCH);
            return;
        }
        unsigned mask=1u<<(i%32);
        __atomic_fetch_or(&a32_words[S_MAP0+i/32],mask,__ATOMIC_RELAXED);
        return;
    }
}
void a41_observe_open(vnode_t vp);
void a41_observe_open(vnode_t vp)
{
    if (!vp || !vnode_isreg(vp) || !__atomic_load_n(&a32_words[S_PHASE],__ATOMIC_ACQUIRE)) return;
    mount_t mp=vnode_mount(vp);
    if (!mp || md2_state(mp)!=2) return;
    a32_set(S_MD2,2);
    const char *name=vnode_getname(vp);
    if (name) {
        note41(name,(uint64_t)ubc_getsize(vp));
        vnode_putname(name);
    }
}

static unsigned samples;
static uint32_t now_ms(void) {
    uint64_t ns=0;
    absolutetime_to_nanoseconds(mach_absolute_time(),&ns);
    return (uint32_t)(ns/1000000);
}
void a32_random(uint8_t *dst) { read_random(dst,16); }
static int check_mount(mount_t mp,void *arg) {
    struct vfsstatfs *s=vfs_statfs(mp);
    unsigned md2=md2_state(mp);
    if (md2) ((unsigned *)arg)[1]=md2;
    if (s && !strcmp(s->f_mntfromname,"/dev/md3")) {
        *(unsigned *)arg=strcmp(s->f_fstypename,"hfs") ? 4 : (vfs_isrdonly(mp)?2:3);
    }
    return VFS_RETURNED;
}
static void sample(thread_call_param_t a,thread_call_param_t b) {
    (void)a; (void)b;
    char name[32]={0};
    unsigned status[2]={1,1};
    proc_name(1,name,sizeof(name));
    if (!strcmp(name,"launchd") && !__atomic_load_n(&a32_words[S_PID1],__ATOMIC_ACQUIRE))
        a32_set(S_PID1,now_ms());
    if (vfs_iterate(0,check_mount,status)!=0) status[0]=status[1]=5;
    a32_set(S_MD2,status[1]);
    if (__atomic_load_n(&a32_words[S_DEVICE],__ATOMIC_ACQUIRE)==3) {
        if (status[0]==2 && !__atomic_load_n(&a32_words[S_MOUNT],__ATOMIC_ACQUIRE))
            a32_set(S_MOUNT,now_ms());
        a32_set(S_VFS,status[0]);
    }
    a32_set(S_CLOCK,now_ms());
    if (++samples<40) a32_sample_start();
}
void a32_sample_start(void) {
    uint64_t when;
    clock_interval_to_deadline(samples<12?1:8,NSEC_PER_SEC,&when);
    thread_call_func_delayed(sample,NULL,when);
}
