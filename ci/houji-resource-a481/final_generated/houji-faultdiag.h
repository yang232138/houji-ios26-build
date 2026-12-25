/* Diagnostic-only guest overlay. No action on the watched processes. */
#include "houji-faultdiag-parse.h"
struct fd_target {
    int pid, error;
    unsigned attempts, other, changes, exits;
    uint32_t flags, data;
    uint64_t seen_tick, read_tick, exit_tick;
    struct fd_result trace;
};
static struct fd_target fd_sb, fd_um;

static void fd_read(struct fd_target *target)
{
    static char buf[256 * 1024];
    struct fd_result other = {0};
    if (!target->pid || target->attempts >= 2 || target->trace.count || target->trace.bad) return;
    ++target->attempts;
    target->read_tick = mach_absolute_time();
    int amount = proc_kmsgbuf(buf, sizeof(buf));
    if (amount <= 0 || (size_t)amount > sizeof(buf)) {
        target->error = amount < 0 ? errno : -1;
        return;
    }
    target->error = 0;
    size_t n = (size_t)amount;
    if (buf[n-1] == 0) --n;
    if (target == &fd_sb) fd_parse(buf, n, target->pid, 0, &target->trace, &other);
    else fd_parse(buf, n, 0, target->pid, &other, &target->trace);
}

/* The event slot is assigned by the existing exact executable path watch.
 * Lock the first observed PID. Never join a later PID's exit to its trace. */
static void fd_event(unsigned slot, int pid, bool exiting, uint32_t flags, uint32_t status)
{
    if (pid <= 0 || (slot != 2 && slot != 3)) return;
    struct fd_target *t = slot == 3 ? &fd_sb : &fd_um;
    if (!t->pid) {
        t->pid = pid;
        t->seen_tick = mach_absolute_time();
    }
    if (pid != t->pid) { ++t->other; return; }
    if (exiting) {
        if (++t->exits > 1) return;
        t->exit_tick = mach_absolute_time();
        t->flags = flags;
        t->data = status;
    } else if (++t->changes > 1) return;
    fd_read(t);
}
