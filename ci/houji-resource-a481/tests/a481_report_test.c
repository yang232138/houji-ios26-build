#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "houji-faultdiag-parse.h"

struct preftrace_timebase { uint32_t numer, denom; };
static uint64_t g_fake_now = 260000;
static uint64_t mach_absolute_time(void) { return g_fake_now; }
static unsigned long long preftrace_millis(uint64_t tick, const struct preftrace_timebase *base)
{
    (void)base; return tick;
}
struct houji_rusage_v2 { uint64_t user, system, start; };
struct um_wait_sample {
    int pid, threads, running, waiting, uninterruptible, other, idle, max_sleep, errors;
    int32_t pageins, faults, received, sent;
    bool task_valid;
};
struct waitio_task_sample {
    struct um_wait_sample run;
    struct houji_rusage_v2 io;
    int io_error;
};
struct waitio_interval {
    uint64_t guest_ticks;
    uint32_t available_pages;
    int memory_error;
    struct waitio_task_sample task[8];
};
struct houji_service_lifecycle {
    unsigned seen, changes, exits;
    unsigned long long first_seen_tick, last_seen_tick;
};
struct houji_userstate_snapshot {
    struct houji_service_lifecycle service[8];
    struct waitio_interval waitio[3];
};
struct houji_late_life {
    struct waitio_interval on_um_exit;
    unsigned count, dropped, polls, queue_errors;
    unsigned seen_polls[8], late_changes[8], late_exits[8];
    unsigned long long first_seen_ms[8], last_seen_ms[8];
    int current[8];
    unsigned long long begin_ms, end_ms;
};

struct fd_target {
    int pid, error;
    unsigned attempts, other, changes, exits;
    uint32_t flags, data;
    uint64_t seen_tick, read_tick, exit_tick;
    struct fd_result trace;
};
static struct fd_target fd_sb, fd_um;

static char g_msgs[64][180];
static int g_nmsgs;
static void HoujiCacheStatus(const char *line)
{
    size_t n = strlen(line);
    if (n >= 180) { fprintf(stderr, "OVERLONG %zu\n", n); exit(2); }
    if (g_nmsgs < 64) { memcpy(g_msgs[g_nmsgs], line, n + 1); ++g_nmsgs; }
}

#include "houji-faultdiag-report.h"

static int failures;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)
static const char *find_prefix(const char *p)
{
    for (int i = 0; i < g_nmsgs; ++i) if (!strncmp(g_msgs[i], p, strlen(p))) return g_msgs[i];
    return NULL;
}
static void reset(void) { g_nmsgs = 0; gfx_bytes = 0; }
static void set_task(struct waitio_task_sample *t, int pid, unsigned flags_unused,
                     unsigned running, unsigned waiting, unsigned unint, unsigned other,
                     unsigned pageins, unsigned sent, unsigned received, unsigned long long cpu)
{
    (void)flags_unused;
    memset(t, 0, sizeof(*t));
    t->run.pid = pid; t->run.threads = 1; t->run.task_valid = true;
    t->run.running = running; t->run.waiting = waiting;
    t->run.uninterruptible = unint; t->run.other = other;
    t->run.pageins = pageins; t->run.sent = sent; t->run.received = received;
    t->io.user = cpu / 2; t->io.system = cpu - t->io.user;
}
static void init_case(struct houji_userstate_snapshot *st, struct houji_late_life *life,
                      struct waitio_interval *last)
{
    memset(st, 0, sizeof(*st)); memset(life, 0, sizeof(*life)); memset(last, 0, sizeof(*last));
    life->begin_ms = 153377; life->end_ms = 231346; life->polls = 79; life->count = 19;
    life->seen_polls[2] = 79; life->seen_polls[3] = 79; life->seen_polls[5] = 69;
    life->seen_polls[6] = 79; life->seen_polls[7] = 79;
    life->current[2] = 9; life->current[3] = 28; life->current[5] = 16;
    life->current[6] = 15; life->current[7] = 7;
    life->late_changes[0] = 1; life->late_changes[3] = 2; life->late_changes[5] = 1;
    life->late_exits[3] = 2;
    life->first_seen_ms[5] = 164498;
    life->last_seen_ms[2] = life->last_seen_ms[3] = life->last_seen_ms[5] = life->last_seen_ms[6] = life->last_seen_ms[7] = 231346;
    st->service[2].seen = 9; st->service[3].seen = 9; st->service[6].seen = 9; st->service[7].seen = 9;
    st->service[2].first_seen_tick = 73341; st->service[3].first_seen_tick = 73341;
    st->service[6].first_seen_tick = 73341; st->service[7].first_seen_tick = 73341;

    st->waitio[2].guest_ticks = 153358;
    set_task(&st->waitio[2].task[3], 10, 16, 0, 0, 1, 0, 0x399, 0x13, 0x9, 0x4d09);
    set_task(&st->waitio[2].task[0], 7, 16, 0, 3, 0, 0, 0x2fc, 0x3e, 0x1a, 0x2c52);
    set_task(&st->waitio[2].task[1], 4, 0, 0, 1, 2, 0, 0x2a0, 0x48, 0x1d, 0x1f5b);
    set_task(&st->waitio[2].task[2], 9, 0, 0, 2, 0, 0, 0x161, 0x4e, 0x20, 0xb83);
    last->guest_ticks = 244588;
    set_task(&last->task[1], 4, 0, 0, 6, 0, 0, 0x42e, 0xfc, 0xb2, 0x34a8);
    set_task(&last->task[2], 9, 0, 0, 2, 0, 0, 0x187, 0x55, 0x24, 0xe0f);
}
static void set_sb_trace(void)
{
    memset(&fd_sb, 0, sizeof(fd_sb)); memset(&fd_um, 0, sizeof(fd_um));
    fd_sb.pid = 10; fd_sb.changes = 1; fd_sb.exits = 1; fd_sb.attempts = 2; fd_sb.other = 2;
    fd_sb.seen_tick = 222658; fd_sb.exit_tick = 222664; fd_sb.read_tick = 222664;
    fd_sb.flags = 0x86000000; fd_sb.data = 6;
    fd_sb.trace.count = 1; fd_sb.trace.nframes = 4; fd_sb.trace.slide = 0x1c1e0000;
    fd_sb.trace.pc = 0x24f0f81d0ULL; fd_sb.trace.lr = 0x1ff07d7dcULL;
    fd_sb.trace.sp = 0x16f2e3220ULL; fd_sb.trace.fp = 0x16f2e3370ULL;
    fd_sb.trace.frames[0] = 0x18f0defccULL; fd_sb.trace.frames[1] = 0x18178b390ULL;
    fd_sb.trace.frames[2] = 0x18179141cULL; fd_sb.trace.frames[3] = 0x1be02c1e4ULL;
}
static const char early_display[] =
    "HOUJI26 FRAMEBUFFER: swaps=0 CPU-copies=0 HOUJI26 DISPLAY STARTUP: node=added published=1 "
    "logical=1x1 open-attempts=0 clients=0 methods=0/0 IOSURFACE published=1 clients=0 attempts=0 "
    "creates=0 backboard=0 springboard=0";
int main(void)
{
    struct houji_userstate_snapshot st; struct houji_late_life life; struct waitio_interval last;
    struct preftrace_timebase base = {1, 1};
    /* Normal run values (A4.7 data where known; CM PIDs are test placeholders). */
    init_case(&st, &life, &last); set_sb_trace(); reset();
    fd_report(&life, &base, (char *)early_display, (char *)early_display, &st, &last);
    const char *f1 = find_prefix("F1 ");
    CHECK(f1 != NULL);
    CHECK(f1 && strcmp(f1, "F1 10,1c1e0000,24f0f81d0,1ff07d7dc,16f2e3220,16f2e3370,4,18f0defcc,18178b390,18179141c,1be02c1e4") == 0);
    CHECK(find_prefix("F3 ")==NULL);
    CHECK(find_prefix("X1 s,10,222658,222664,86000000,6") != NULL);
    CHECK(find_prefix("D1 added,1,0,0,0,0,1,0,0,0,0,0,0,0") != NULL);
    CHECK(find_prefix("D2 added,1,0,0,0,0,1,0,0,0,0,0,0,0") != NULL);
    CHECK(find_prefix("X1 u,0,0,0,0,0") != NULL);
    CHECK(find_prefix("Q5 153377,231346,79,0,19,0,2,0,2,0") != NULL);
    CHECK(find_prefix("S0 u,1,9,73341,231346,0,0") != NULL);
    CHECK(find_prefix("S0 s,1,28,73341,231346,2,2") != NULL);
    CHECK(find_prefix("S0 l,1,16,164498,231346,1,0") != NULL);
    CHECK(find_prefix("S0 m,1,15,73341,231346,0,0") != NULL);
    CHECK(find_prefix("S0 n,1,7,73341,231346,0,0") != NULL);
    CHECK(find_prefix("W1 153358 a,10,100,399,13,9,4d09 7,10,30000,2fc,3e,1a,2c52 4,0,10200,2a0,48,1d,1f5b 9,0,20000,161,4e,20,b83") != NULL);
    CHECK(find_prefix("W2 244588 - - 4,0,60000,42e,fc,b2,34a8 9,0,20000,187,55,24,e0f") != NULL);
    CHECK(find_prefix("W3 ")==NULL);
    CHECK(strcmp(g_msgs[g_nmsgs-1], "MOUNT PASS canonical")==0);
    CHECK(g_nmsgs == 14);

    /* Completely unresponsive service snapshot: S0 zero states, no W, but all
       other records still generated (no dependency on service state). */
    struct houji_userstate_snapshot zero_st; struct houji_late_life zero_life;
    memset(&zero_st, 0, sizeof zero_st); memset(&zero_life, 0, sizeof zero_life);
    reset(); fd_report(&zero_life, &base, "no display", "no display", &zero_st, &last);
    CHECK(find_prefix("F1 ") != NULL);
    CHECK(find_prefix("S0 u,0,0,0,0,0,0") != NULL);
    CHECK(find_prefix("S0 m,0,0,0,0,0,0") != NULL);
    CHECK(find_prefix("S0 n,0,0,0,0,0,0") != NULL);
    CHECK(find_prefix("D1 missing") != NULL && find_prefix("D2 missing") != NULL);
    CHECK(find_prefix("W1 ")==NULL && find_prefix("MOUNT PASS canonical") != NULL);

    /* Optional diagnostic failure: F1 gets bad trace -> F0 fallback, while
       D/W and all other base records remain present. */
    init_case(&st, &life, &last); set_sb_trace();
    fd_sb.trace.count = 0; fd_sb.trace.bad = 1; fd_sb.trace.nframes = 0;
    reset(); fd_report(&life, &base, (char *)early_display, (char *)early_display, &st, &last);
    CHECK(find_prefix("F0 10,222664,2,0,0,1,1,1") != NULL);
    CHECK(find_prefix("F1 ")==NULL);
    CHECK(find_prefix("Q5 153377,231346,79,0,19,0,2,0,2,0") != NULL);
    CHECK(find_prefix("W1 ") != NULL && find_prefix("W2 ") != NULL);
    CHECK(find_prefix("D1 added,1,0,0,0,0,1,0,0,0,0,0,0,0") != NULL);
    CHECK(find_prefix("MOUNT PASS canonical") != NULL);

    if (!failures) puts("A481_REPORT_TESTS_PASS");
    return failures ? 1 : 0;
}
