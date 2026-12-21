/* Included in the experimental memdev.c after a31_add_body. */
#ifndef A31_DUAL
#define mdevadd_internal a31_add_body
#else
#ifndef A31_TEST
#include <kern/locks.h>
LCK_GRP_DECLARE(a31_group, "houji.md");
LCK_MTX_DECLARE(a31_lock, &a31_group);
#define A31_LOCK() lck_mtx_lock(&a31_lock)
#define A31_UNLOCK() lck_mtx_unlock(&a31_lock)
#endif
#ifndef A31_REMOVE_BOUND
#error "Bind mdevremoveall to the same mutex before building dual mode"
#endif
static int a31_closing;
static void a31_remove_body(void);
void mdevremoveall(void)
{
    A31_LOCK();
    a31_closing = 1;
    a31_remove_body();
    A31_UNLOCK();
}
static dev_t mdevadd_internal(int id, uint64_t base, unsigned size, int phys,
    const struct mdev_ops *ops, void *ctx)
{
    dev_t result = (dev_t)-1;
    A31_LOCK();
    if (id >= NB_MAX_MDEVICES) goto done;
    if (id >= 3 && (mdev[id].mdFlags & mdInited)) goto done;
    if (id < 0) {
        int i;
        for (i=0; i<NB_MAX_MDEVICES && (mdev[i].mdFlags & mdInited); ++i) {}
        if (i == NB_MAX_MDEVICES) goto done;
    }
    /* All original parameter, overlap and access checks remain in the body. */
    result = a31_add_body(id,base,size,phys,ops,ctx);
done:
    A31_UNLOCK();
    return result;
}
/* Return only a fully published device. No speculative add or dynamic fallback. */
int a31_register_resource(dev_t expected, const struct mdev_ops *dyld,
                          const struct mdev_ops *ops, void *ctx, unsigned *number);
int a31_register_resource(dev_t expected, const struct mdev_ops *dyld,
                          const struct mdev_ops *ops, void *ctx, unsigned *number)
{
    int err=ENXIO;
    dev_t result;
    if (!number || !ctx || !ops || !ops->transfer || !ops->synchronize || !dyld ||
        expected==(dev_t)-1 || NB_MAX_MDEVICES<=3) return EINVAL;
    A31_LOCK();
    if (a31_closing) goto done;
    for (int i=0;i<3;i++) if (!(mdev[i].mdFlags & mdInited)) goto done;
    if (mdev[2].mdBDev!=expected || mdev[2].mdOps!=dyld) goto done;
    if (mdev[3].mdFlags & mdInited) { err=EBUSY; goto done; }
    result=a31_add_body(3,0,2048,0,ops,ctx);
    err=result==(dev_t)-1 ? EIO : 0;
    if (!err) *number=(unsigned)minor(result);
done:
    A31_UNLOCK();
    return err;
}
#endif
