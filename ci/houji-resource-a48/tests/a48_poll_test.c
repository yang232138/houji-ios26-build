
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static char g_log[256 * 1024];
static size_t g_log_len;
static int proc_kmsgbuf(void *p, size_t n)
{
    size_t take = g_log_len < n ? g_log_len : n;
    memcpy(p, g_log, take);
    return (int)take;
}
static void add(const char *s)
{
    size_t n = strlen(s);
    if (g_log_len + n >= sizeof(g_log)) { fprintf(stderr, "test log overflow\n"); exit(2); }
    memcpy(g_log + g_log_len, s, n);
    g_log_len += n;
}
static void reset(void) { memset(g_log, 0, sizeof(g_log)); g_log_len = 0; }
static const char *a48_line_end(const char *p) { while (*p && *p != '\n') ++p; return p; }

static void a48_poll_kmsg(void);

enum { A48SbEvents = 4, A48SbFrames = 24, A48SbCtx = 8, A48SbCtxChars = 192,
       A48UstacksChars = 4096, A48SessionChars = 2048, A48CmLogChars = 4096 };
struct a48_sb_event {
    unsigned kind;              /* 1=userabort/SIGABRT, 2=usertrap exception */
    int pid;
    uint32_t slide;
    unsigned nframes;
    unsigned long long frames[A48SbFrames];
    char detail[256];
    char saved[160];
    char gregs[200];
    char raw[256];
    char heap[300];
    char str[512];
    char trap[512];
    unsigned nctx;
    char ctx[A48SbCtx][A48SbCtxChars];
};
static struct a48_sb_event g_a48_sb[A48SbEvents];
static unsigned g_a48_sb_count;
static char g_a48_ustacks[A48UstacksChars];
static unsigned g_a48_ustacks_len;
static char g_a48_session[A48SessionChars];
static unsigned g_a48_session_len;
static char g_a48_cm_log[A48CmLogChars];
static unsigned g_a48_cm_len;
static unsigned g_a48_poll_count;
static int g_a48_mach[6];
static bool g_a48_mach_probed;

static bool
a44_hex_value(const char **pp, unsigned long long *value)
{
    const char *p = *pp;
    unsigned long long v = 0;
    unsigned digits = 0;
    for (;;) {
        unsigned d;
        if (*p >= '0' && *p <= '9') d = (unsigned)(*p - '0');
        else if (*p >= 'a' && *p <= 'f') d = (unsigned)(*p - 'a') + 10;
        else if (*p >= 'A' && *p <= 'F') d = (unsigned)(*p - 'A') + 10;
        else break;
        v = (v << 4) | d;
        ++p;
        ++digits;
        if (digits >= 16) break;
    }
    *pp = p;
    if (!digits) return false;
    *value = v;
    return true;
}

static struct a48_sb_event *
a48_sb_find(int pid)
{
    for (unsigned i = 0; i < g_a48_sb_count; ++i)
        if (g_a48_sb[i].pid == pid) return &g_a48_sb[i];
    return NULL;
}

static struct a48_sb_event *
a48_sb_slot(int pid)
{
    struct a48_sb_event *e = a48_sb_find(pid);
    if (e != NULL) return e;
    if (g_a48_sb_count >= A48SbEvents) return NULL;
    e = &g_a48_sb[g_a48_sb_count++];
    memset(e, 0, sizeof(*e));
    e->pid = pid;
    return e;
}

static int
a48_marker_pid(const char *line, const char *marker)
{
    const char *p = strstr(line, marker);
    if (p == NULL) return 0;
    p += strlen(marker);
    int value = 0, digits = 0;
    while (*p >= '0' && *p <= '9') {
        value = value * 10 + (*p - '0');
        ++digits; ++p;
    }
    return digits ? value : 0;
}

static unsigned long long
a48_hex_after(const char *line, const char *key)
{
    const char *p = strstr(line, key);
    unsigned long long value = 0;
    if (p != NULL) (void)sscanf(p + strlen(key), "%llx", &value);
    return value;
}

static void
a48_sb_parse_abort(struct a48_sb_event *e, const char *line)
{
    const unsigned long long slide = a48_hex_after(line, "shared cache slide 0x");
    if (slide != 0) e->slide = (uint32_t)slide;
    const char *p = strstr(line, "called from:");
    if (p == NULL) return;
    p += strlen("called from:");
    unsigned n = 0;
    while (*p && n < A48SbFrames) {
        while (*p == ' ' || *p == '\t') ++p;
        if (p[0] != '0' || p[1] != 'x') break;
        p += 2;
        const char *q = p;
        unsigned long long value = 0;
        if (!a44_hex_value(&q, &value)) break;
        e->frames[n++] = value;
        p = q;
    }
    if (n > e->nframes) e->nframes = n;
}

static void
a48_sb_ctx(struct a48_sb_event *e, char ring[][A48SbCtxChars],
           unsigned ring_pos, unsigned ring_count)
{
    e->nctx = 0;
    const unsigned oldest = (ring_pos + A48SbCtx - (ring_count % A48SbCtx)) % A48SbCtx;
    for (unsigned i = 0; i < ring_count && e->nctx < A48SbCtx; ++i) {
        const unsigned at = (oldest + i) % A48SbCtx;
        snprintf(e->ctx[e->nctx], sizeof(e->ctx[e->nctx]), "%s", ring[at]);
        ++e->nctx;
    }
}

static void
a48_append_unique(char *dst, unsigned *used, unsigned cap, const char *line)
{
    if (*used >= cap || strstr(dst, line) != NULL) return;
    size_t n = strlen(line);
    if (*used + n + 2 > cap) n = cap - *used - 2;
    if (n == 0) return;
    memcpy(dst + *used, line, n);
    dst[*used + n] = '\n';
    dst[*used + n + 1] = '\0';
    *used += (unsigned)n + 1;
}

static struct a48_sb_event *
a48_sb_from_marker(const char *line, const char *marker, bool abort_kind)
{
    const int pid = a48_marker_pid(line, marker);
    if (pid <= 0) return NULL;
    struct a48_sb_event *e = a48_sb_find(pid);
    if (e == NULL) e = a48_sb_slot(pid);
    if (e != NULL && abort_kind && e->kind == 0) e->kind = 1;
    return e;
}

static void
a48_poll_kmsg(void)
{
    static char log[256 * 1024];
    char ring[A48SbCtx][A48SbCtxChars];
    unsigned ring_pos = 0, ring_count = 0;
    const int length = proc_kmsgbuf(log, sizeof(log));
    ++g_a48_poll_count;
    if (length <= 0 || (size_t)length > sizeof(log)) return;
    log[length - 1] = '\0';
    for (char *line = log; *line;) {
        char *end = line;
        while (*end && *end != '\n') ++end;
        const bool more = *end == '\n';
        if (more) *end = '\0';
        if (strstr(line, "userabort: SpringBoard[") != NULL) {
            const int pid = a48_marker_pid(line, "userabort: SpringBoard[");
            if (pid > 0) {
                bool fresh = false;
                struct a48_sb_event *e = a48_sb_find(pid);
                if (e == NULL) { e = a48_sb_slot(pid); fresh = true; }
                if (e != NULL) {
                    e->kind = 1;
                    if (fresh) a48_sb_ctx(e, ring, ring_pos, ring_count);
                    a48_sb_parse_abort(e, line);
                }
            }
        } else if (strstr(line, "usertrap: SpringBoard[") != NULL) {
            const int pid = a48_marker_pid(line, "usertrap: SpringBoard[");
            if (pid > 0) {
                bool fresh = false;
                struct a48_sb_event *e = a48_sb_find(pid);
                if (e == NULL) { e = a48_sb_slot(pid); fresh = true; }
                if (e != NULL) {
                    if (e->kind == 0) e->kind = 2;
                    if (fresh) a48_sb_ctx(e, ring, ring_pos, ring_count);
                    if (e->trap[0] == '\0')
                        snprintf(e->trap, sizeof(e->trap), "%s", line);
                }
            }
        }
        const char *marker = "userabort_detail: SpringBoard[";
        struct a48_sb_event *e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->detail[0] == '\0')
            snprintf(e->detail, sizeof(e->detail), "%s", line);
        marker = "userabort_saved: SpringBoard[";
        e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->saved[0] == '\0')
            snprintf(e->saved, sizeof(e->saved), "%s", line);
        marker = "userabort_gregs: SpringBoard[";
        e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->gregs[0] == '\0')
            snprintf(e->gregs, sizeof(e->gregs), "%s", line);
        marker = "userabort_raw: SpringBoard[";
        e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->raw[0] == '\0')
            snprintf(e->raw, sizeof(e->raw), "%s", line);
        marker = "userabort_heap: SpringBoard[";
        e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->heap[0] == '\0')
            snprintf(e->heap, sizeof(e->heap), "%s", line);
        marker = "userabort_str: SpringBoard[";
        e = a48_sb_from_marker(line, marker, true);
        if (e != NULL && e->str[0] == '\0')
            snprintf(e->str, sizeof(e->str), "%s", line);

        if (strstr(line, "ustacks:") != NULL)
            a48_append_unique(g_a48_ustacks, &g_a48_ustacks_len,
                              A48UstacksChars, line);
        if (strstr(line, "containermanager") != NULL)
            a48_append_unique(g_a48_cm_log, &g_a48_cm_len,
                              A48CmLogChars, line);
        if (strstr(line, "SESSION SETUP DONE") != NULL ||
            strstr(line, "Loaded persona manifest") != NULL ||
            strstr(line, "USERMANAGERD SESSION") != NULL ||
            strstr(line, "UserSession") != NULL) {
            a48_append_unique(g_a48_session, &g_a48_session_len,
                              A48SessionChars, line);
        }

        snprintf(ring[ring_pos], sizeof(ring[ring_pos]), "%s", line);
        ring_pos = (ring_pos + 1) % A48SbCtx;
        if (ring_count < A48SbCtx) ++ring_count;
        if (!more) break;
        line = end + 1;
    }
}


static unsigned
a48_parse_ustack_values(const char *line, unsigned long long *v, unsigned maxn)
{
    const char *t = strstr(line, "thread ");
    if (t == NULL) return 0;
    const char *p = strstr(t, ": 0x");
    if (p == NULL) return 0;
    p += 2;
    unsigned n = 0;
    while (n < maxn && p[0] == '0' && p[1] == 'x') {
        p += 2;
        const char *q = p;
        unsigned long long value = 0;
        if (!a44_hex_value(&q, &value)) break;
        v[n++] = value;
        p = q;
        while (*p == ' ') ++p;
    }
    return n;
}

static void
a48_build_ustacks_summary(char *out, size_t cap)
{
    static const char *names[2] = { "usermanagerd", "lsd" };
    static const char labels[2] = { 'u', 'l' };
    size_t used = (size_t)snprintf(out, cap, "U2");
    for (unsigned which = 0; which < 2; ++which) {
        char needle[64];
        snprintf(needle, sizeof(needle), "ustacks: %s[", names[which]);
        const char *h = strstr(g_a48_ustacks, needle);
        if (h == NULL) {
            const int n = snprintf(out + used, cap - used, ";%c,-", labels[which]);
            if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
            continue;
        }
        int pid = 0;
        (void)sscanf(h + strlen(needle), "%d", &pid);
        const unsigned long long slide = a48_hex_after(h, "shared cache slide 0x");
        const char *end = a48_line_end(h);
        unsigned nv = 0;
        unsigned long long values[24];
        if (*end == '\n') nv = a48_parse_ustack_values(end + 1, values, 24);
        int n = snprintf(out + used, cap - used, ";%c,%d,%llx,%u",
                         labels[which], pid, slide, nv);
        if (n <= 0 || used + (size_t)n >= cap) continue;
        used += (size_t)n;
        for (unsigned j = 0; j < nv && j < 6; ++j) {
            n = snprintf(out + used, cap - used, ",%llx",
                         values[j] & 0xfffffffffULL);
            if (n <= 0 || used + (size_t)n >= cap) break;
            used += (size_t)n;
        }
    }
}



int main(void)
{
    reset();
    add("plain line before\n");
    add("SPRINGBOARD ASSERTION REASON: test reason 0x30\n");
    add("userabort: SpringBoard[77] aborts, shared cache slide 0x1c1e0000; called from: 0x18f0defcc 0x18178b390 0x18179141c 0x1be02c1e4 0x1be0222e0 0x1816c3c38 0x1816c3adc 0x18178b8fc 0x1817fd300 0x180125c1c\n");
    add("userabort_detail: SpringBoard[77] pc=0x1800aa1 lr=0x1800bb2 sp=0x16f2e3220 fp=0x16f2e3370\n");
    add("userabort_gregs: SpringBoard[77] x21=0x11 x22=0x22 x23=0x33 x24=0x44\n");
    add("userabort_str: SpringBoard[77] \"assertion failed: test\"\n");
    add("usermanagerd[8] ****** USERMANAGERD SESSION SETUP DONE  ****\n");
    add("ustacks: usermanagerd[8] 1 threads, shared cache slide 0x1c1e0000, uptime 1.0, at 160\n");
    add("ustacks:  thread 0x101 \"main\": 0x18001 0x18002 0x18003 0x18004\n");
    add("ustacks: lsd[16] 1 threads, shared cache slide 0x1c1e0000, uptime 1.0, at 160\n");
    add("ustacks:  thread 0x102 \"main\": 0x18011 0x18012 0x18013\n");
    add("containermanagerd[15] started test\n");
    a48_poll_kmsg();
    if (g_a48_sb_count != 1 || g_a48_sb[0].pid != 77 || g_a48_sb[0].kind != 1) return 10;
    if (g_a48_sb[0].nframes != 10 || g_a48_sb[0].slide != 0x1c1e0000) return 11;
    if (strstr(g_a48_sb[0].detail, "fp=0x16f2e3370") == NULL) return 12;
    if (strstr(g_a48_sb[0].gregs, "x24=0x44") == NULL) return 13;
    if (strstr(g_a48_sb[0].str, "assertion failed") == NULL) return 14;
    int ctx_hit = 0;
    for (unsigned i = 0; i < g_a48_sb[0].nctx; ++i) if (strstr(g_a48_sb[0].ctx[i], "ASSERTION")) ctx_hit++;
    if (!ctx_hit) return 15;
    if (strstr(g_a48_session, "SESSION SETUP DONE") == NULL) return 16;
    if (strstr(g_a48_cm_log, "containermanagerd[15]") == NULL) return 17;
    if (strstr(g_a48_ustacks, "ustacks: lsd[16]") == NULL) return 18;
    char sum[1024];
    a48_build_ustacks_summary(sum, sizeof(sum));
    if (strstr(sum, "U2;u") == NULL || strstr(sum, "1c1e0000") == NULL ||
        strstr(sum, "18011") == NULL) { fprintf(stderr, "sum=%s\n", sum); return 19; }
    /* Simulated kmsg rollover: old event must persist after the ring is filled. */
    reset();
    for (int i = 0; i < 700; ++i) add("noise line after rollover noise line after rollover\n");
    a48_poll_kmsg();
    if (g_a48_sb_count != 1 || g_a48_sb[0].pid != 77) return 20;
    if (strstr(g_a48_sb[0].detail, "userabort_detail") == NULL) return 21;
    /* Second SpringBoard PID and a no-new-event repeat must be recorded correctly. */
    reset();
    add("userabort: SpringBoard[78] aborts, shared cache slide 0x1c1e0000; called from: 0x180000001 0x180000002\n");
    add("userabort_detail: SpringBoard[78] pc=0x10 lr=0x20 sp=0x30 fp=0x40\n");
    a48_poll_kmsg();
    if (g_a48_sb_count != 2 || g_a48_sb[1].pid != 78 || g_a48_sb[1].nframes != 2) return 22;
    a48_poll_kmsg();
    if (g_a48_sb_count != 2) return 23;
    if (g_a48_poll_count != 4) return 24;
    puts("A48_POLL_TESTS_PASS");
    return 0;
}
