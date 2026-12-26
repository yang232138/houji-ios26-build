// SPDX-License-Identifier: BSD-2-Clause-Patent
// Included once after the houji command engine. No production pins in U1.
static const houji_u1::Policy u1Policy = {};
static IOLock *u1Lock;
static void u1Publish();
static void u1Attach()
{
    static bool attempted;
    if (attempted) return;
    attempted = true;
    static const houji_u1::Policy disabled = {};
    if (!memcmp(&u1Policy, &disabled, sizeof(u1Policy))) return;
    const char *why = "UFS not ready";
    if (!hostBringUp(&why)) {
        nativeStage(why);
        return;
    }
    if (!u1Reader.probe(u1Policy)) {
        nativeStage("U1 metadata rejected");
        return;
    }
    gGptVerified = true;
    u1Publish();
}
static void u1Publish()
{
    static const struct mdev_ops ops = {
        [](void *ctx, uint64_t offset, void *data, size_t bytes, int write) -> int {
            IOLockLock(u1Lock);
            int error = u1Reader.transfer(*static_cast<unsigned *>(ctx), offset, data, bytes, write);
            IOLockUnlock(u1Lock);
            return error;
        },
        [](void *) -> int { return 0; } // no dirty blocks
    };
    static unsigned indices[2] = {0, 1};
    u1Lock = IOLockAlloc();
    if (!u1Lock) return;
    for (unsigned i = 0; i < u1Reader.devices; ++i) {
        uint64_t bytes = u1Reader.windows[i].count * houji_u1::block;
        if (mdevadd_ops(4 + i, bytes, &ops, &indices[i]) == (dev_t)-1)
            panic("U1 read-only window registration failed");
    }
}
