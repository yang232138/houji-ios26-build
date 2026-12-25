#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
struct houji_late_life; struct houji_userstate_snapshot;
static char g_log[65536]; static size_t g_log_len;
static int proc_kmsgbuf(void *p, size_t n) { if (g_log_len >= n) return 0; memcpy(p,g_log,g_log_len); return (int)g_log_len; }
static char msgs[400][180]; static int nmsgs; static size_t msgchars;
static void HoujiCacheStatus(const char *s) { size_t n=strlen(s); if(nmsgs<400){if(n>=180){fprintf(stderr,"OVERLONG %zu\n",n);exit(2);} memcpy(msgs[nmsgs],s,n+1); ++nmsgs;} msgchars+=n; }
static void reset_msgs(void){nmsgs=0;msgchars=0;}
static void addline(const char *fmt, ...) { va_list ap; va_start(ap,fmt); int k=vsnprintf(g_log+g_log_len,sizeof(g_log)-g_log_len,fmt,ap); va_end(ap); if(k>0) g_log_len+=(size_t)k; }
#define HOUJI_A43_LIFE_TRIAL 1
#if defined(HOUJI_A43_LIFE_TRIAL)
extern void *memcpy(void *, const void *, size_t);
extern void *memset(void *, int, size_t);
extern size_t strlen(const char *);
enum { A44MaxFrames = 24, A44ReportFrames = 24,
       A45MaxTexts = 6, A45TextChars = 520, A45WireBudget = 540,
       A46DetailChars = 160, A46SavedChars = 128, A46StrChars = 384,
       A46LsdBudget = 1000, A46UmBudget = 500,
       A47GregsChars = 160, A47RawChars = 220, A47HeapChars = 240,
       A47SessionChars = 512, A47UstacksChars = 4096,
       A47SessionBudget = 600, A47UstacksBudget = 1200 };
struct a44_abort_stack {
    int pid;
    uint32_t slide;
    unsigned nframes;
    unsigned long long frames[A44MaxFrames];
};
struct a45_snapshot {
    unsigned log_bytes, lsd_lines, um_lines, abort_total, trap_lines;
    unsigned exception_log_seen, text_count;
    struct a44_abort_stack lsd, um;
    char trap_line[180];
    char lsd_detail[A46DetailChars];
    char lsd_saved[A46SavedChars];
    char lsd_str[A46StrChars];
    char um_detail[A46DetailChars];
    char um_saved[A46SavedChars];
    char um_str[A46StrChars];
    char lsd_gregs[A47GregsChars];
    char lsd_raw[A47RawChars];
    char lsd_heap[A47HeapChars];
    char um_gregs[A47GregsChars];
    char um_raw[A47RawChars];
    char um_heap[A47HeapChars];
    char session_text[A47SessionChars];
    char ustacks[A47UstacksChars];
    char texts[A45MaxTexts][A45TextChars];
};
static struct a45_snapshot g_a45_early, g_a45_late;
static unsigned g_a45_sent;
static unsigned g_a46_sent_lsd, g_a46_sent_um;
static unsigned g_a47_session_sent, g_a47_ustacks_sent;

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

static bool
a45_ci_has(const char *line, const char *needle)
{
    size_t nl = 0;
    while (needle[nl]) ++nl;
    if (!nl) return false;
    for (; *line; ++line) {
        size_t i = 0;
        while (i < nl) {
            char a = line[i], b = needle[i];
            if (!a) break;
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
            ++i;
        }
        if (i == nl) return true;
    }
    return false;
}

static int
a45_text_score(const char *line)
{
    if (strstr(line, "userabort_str: lsd[") != NULL) return 1200;
    if (strstr(line, "userabort_str:") != NULL) return 1100;
    if (strstr(line, "userabort_saved: lsd[") != NULL) return 900;
    if (strstr(line, "userabort_saved:") != NULL) return 850;
    if (strstr(line, "userabort_detail:") != NULL) return 800;
    if (strstr(line, "userabort:") != NULL) return 700; /* unknown service name */
    if (strstr(line, "usertrap:") != NULL) return 0;
    if (strstr(line, "triggered unnest of range") != NULL) return 0;
    int score = 0;
    if (a45_ci_has(line, "invalid_persona")) score += 900;
    if (a45_ci_has(line, "persona") &&
        (a45_ci_has(line, "fail") || a45_ci_has(line, "error"))) score += 500;
    if (a45_ci_has(line, "container") &&
        (a45_ci_has(line, "fail") || a45_ci_has(line, "error") ||
         a45_ci_has(line, "invalid"))) score += 450;
    if (a45_ci_has(line, "containermanagerd")) score += 300;
    if (a45_ci_has(line, "failed to") || a45_ci_has(line, "failure")) score += 200;
    if (a45_ci_has(line, "error")) score += 100;
    if (a45_ci_has(line, "lsd[") || a45_ci_has(line, "usermanagerd[")) score += 100;
    return score;
}

static void
a45_consider_text(struct a45_snapshot *s, const char *line)
{
    const char *clean = line;
    const char *sep = strstr(line, "]: ");
    if (sep != NULL) clean = sep + 3;
    if (!*clean) return;
    const int score = a45_text_score(clean);
    if (score <= 0) return;
    char candidate[A45TextChars];
    snprintf(candidate, sizeof(candidate), "%s", clean);
    for (unsigned i = 0; i < s->text_count; ++i)
        if (strcmp(s->texts[i], candidate) == 0) return;
    unsigned pos;
    if (s->text_count < A45MaxTexts) {
        pos = s->text_count++;
    } else {
        pos = 0;
        int low = a45_text_score(s->texts[0]);
        for (unsigned i = 1; i < s->text_count; ++i) {
            const int sc = a45_text_score(s->texts[i]);
            if (sc < low) { low = sc; pos = i; }
        }
        if (score <= low) return;
    }
    snprintf(s->texts[pos], sizeof(s->texts[pos]), "%s", candidate);
    while (pos > 0 &&
           a45_text_score(s->texts[pos]) > a45_text_score(s->texts[pos - 1])) {
        char tmp[A45TextChars];
        memcpy(tmp, s->texts[pos - 1], sizeof(tmp));
        memcpy(s->texts[pos - 1], s->texts[pos], sizeof(tmp));
        memcpy(s->texts[pos], tmp, sizeof(tmp));
        --pos;
    }
}

static void
a44_store_abort(struct a45_snapshot *s, char *line, bool um)
{
    struct a44_abort_stack *dst = um ? &s->um : &s->lsd;
    ++s->abort_total;
    if (um) ++s->um_lines;
    else ++s->lsd_lines;
    if (dst->pid != 0) return;
    const char *p = strstr(line, "userabort: ");
    if (p == NULL) return;
    const char *name = um ? "usermanagerd[" : "lsd[";
    if (strstr(p, name) == NULL) return;
    while (*p && *p != '[') ++p;
    if (*p != '[') return;
    ++p;
    int pid = 0;
    unsigned digits = 0;
    while (*p >= '0' && *p <= '9') { pid = pid * 10 + (*p - '0'); ++p; ++digits; }
    if (!digits || pid <= 0) return;
    uint32_t slide = 0;
    const char *sp = strstr(line, "shared cache slide 0x");
    if (sp != NULL) {
        sp += 21;
        unsigned long long sv = 0;
        if (a44_hex_value(&sp, &sv)) slide = (uint32_t)sv;
    }
    unsigned n = 0;
    const char *cf = strstr(line, "called from:");
    if (cf != NULL) {
        p = cf + 12;
        while (*p && n < A44MaxFrames) {
            while (*p == ' ') ++p;
            if (p[0] != '0' || p[1] != 'x') break;
            p += 2;
            unsigned long long v = 0;
            if (!a44_hex_value(&p, &v)) break;
            dst->frames[n++] = v;
        }
    }
    dst->pid = pid;
    dst->slide = slide;
    dst->nframes = n;
}

static void
a46_store_critical(struct a45_snapshot *s, const char *line)
{
    const char *p;
    p = strstr(line, "userabort_detail:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_detail[0] == '\0')
                snprintf(s->lsd_detail, sizeof(s->lsd_detail), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_detail[0] == '\0')
                snprintf(s->um_detail, sizeof(s->um_detail), "%s", p);
        }
    }
    p = strstr(line, "userabort_saved:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_saved[0] == '\0')
                snprintf(s->lsd_saved, sizeof(s->lsd_saved), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_saved[0] == '\0')
                snprintf(s->um_saved, sizeof(s->um_saved), "%s", p);
        }
    }
    p = strstr(line, "userabort_str:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_str[0] == '\0')
                snprintf(s->lsd_str, sizeof(s->lsd_str), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_str[0] == '\0')
                snprintf(s->um_str, sizeof(s->um_str), "%s", p);
        }
    }
}

static void
a47_append_line(char *dst, size_t cap, const char *line)
{
    const size_t used = strlen(dst);
    if (used + 2 >= cap) return;
    size_t n = strlen(line);
    if (used + n + 1 >= cap) n = cap - used - 2;
    memcpy(dst + used, line, n);
    dst[used + n] = '\n';
    dst[used + n + 1] = '\0';
}

static void
a47_store_evidence(struct a45_snapshot *s, const char *line)
{
    const char *p = strstr(line, "userabort_gregs:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_gregs[0] == '\0') snprintf(s->lsd_gregs, sizeof(s->lsd_gregs), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_gregs[0] == '\0') snprintf(s->um_gregs, sizeof(s->um_gregs), "%s", p);
        }
    }
    p = strstr(line, "userabort_raw:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_raw[0] == '\0') snprintf(s->lsd_raw, sizeof(s->lsd_raw), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_raw[0] == '\0') snprintf(s->um_raw, sizeof(s->um_raw), "%s", p);
        }
    }
    p = strstr(line, "userabort_heap:");
    if (p != NULL) {
        if (strstr(p, "lsd[") != NULL) {
            if (s->lsd_heap[0] == '\0') snprintf(s->lsd_heap, sizeof(s->lsd_heap), "%s", p);
        } else if (strstr(p, "usermanagerd[") != NULL) {
            if (s->um_heap[0] == '\0') snprintf(s->um_heap, sizeof(s->um_heap), "%s", p);
        }
    }
    if (strstr(line, "USERMANAGERD SESSION SETUP DONE") != NULL ||
        strstr(line, "Loaded persona manifest") != NULL) {
        a47_append_line(s->session_text, sizeof(s->session_text), line);
    }
    if (strstr(line, "ustacks:") != NULL) {
        a47_append_line(s->ustacks, sizeof(s->ustacks), line);
    }
}

static void
a45_capture_log(struct a45_snapshot *dst)
{
    static char log[256 * 1024];
    memset(dst, 0, sizeof(*dst));
    const int length = proc_kmsgbuf(log, sizeof(log));
    if (length <= 0 || (size_t)length > sizeof(log)) return;
    log[length - 1] = '\0';
    dst->log_bytes = (unsigned)length;
    dst->exception_log_seen =
        strstr(log, "Logging all exceptions where pid < exception_log_max_pid (") != NULL;
    for (char *line = log; *line;) {
        char *end = line;
        while (*end && *end != '\n') ++end;
        const bool more = *end == '\n';
        if (more) *end = '\0';
        if (strstr(line, "userabort: lsd[") != NULL) {
            a44_store_abort(dst, line, false);
        } else if (strstr(line, "userabort: usermanagerd[") != NULL) {
            a44_store_abort(dst, line, true);
        } else if (strstr(line, "usertrap: lsd[") != NULL ||
                   strstr(line, "usertrap: usermanagerd[") != NULL) {
            ++dst->trap_lines;
            if (dst->trap_line[0] == '\0')
                snprintf(dst->trap_line, sizeof(dst->trap_line), "%.150s", line);
        } else {
            a45_consider_text(dst, line);
        }
        a46_store_critical(dst, line);
        a47_store_evidence(dst, line);
        if (!more) break;
        line = end + 1;
    }
}

static void
a45_emit(const char *out)
{
    HoujiCacheStatus(out);
    g_a45_sent += (unsigned)strlen(out);
}

static void
a45_send_stack(char phase, char label, const struct a44_abort_stack *s, unsigned limit)
{
    char out[180];
    snprintf(out, sizeof(out), "V1%c %c,%d,%x,%u", phase, label, s->pid, s->slide, s->nframes);
    a45_emit(out);
    if (s->pid <= 0 || s->nframes == 0 || limit == 0) return;
    unsigned n = s->nframes < limit ? s->nframes : limit;
    unsigned i = 0;
    while (i < n) {
        size_t used = (size_t)snprintf(out, sizeof(out), "V2%c %c,%d", phase, label, s->pid);
        const unsigned before = i;
        while (i < n) {
            char item[24];
            const unsigned long long v = s->frames[i] & 0xfffffffffULL;
            const int need = snprintf(item, sizeof(item), ",%llx", v);
            if (need < 0 || (size_t)need >= sizeof(item)) break;
            if (used + (size_t)need >= sizeof(out)) break;
            snprintf(out + used, sizeof(out) - used, "%s", item);
            used += (size_t)need;
            ++i;
        }
        a45_emit(out);
        if (i == before) { a45_emit("V2 overflow"); return; }
    }
}

static void
a46_add_stat(char *out, size_t cap, unsigned *used, const char *tag, const char *path)
{
    struct stat st;
    const int rc = lstat(path, &st);
    int n;
    if (rc == 0) {
        n = snprintf(out, cap, "R0 %s r=0 sz=%lld mode=%o uid=%u gid=%u",
                     tag, (long long)st.st_size, (unsigned)(st.st_mode & 07777),
                     (unsigned)st.st_uid, (unsigned)st.st_gid);
    } else {
        n = snprintf(out, cap, "R0 %s r=%d", tag, rc);
    }
    if (n > 0 && (size_t)n < cap) {
        a45_emit(out);
        *used += (unsigned)n;
    }
}

static const char *
a46_slot(const struct a45_snapshot *s, char svc, char kind)
{
    if (svc == 'l') {
        if (kind == 'd') return s->lsd_detail;
        if (kind == 'x') return s->lsd_saved;
        if (kind == 'r') return s->lsd_str;
        if (kind == 'g') return s->lsd_gregs;
        if (kind == 'w') return s->lsd_raw;
        if (kind == 'h') return s->lsd_heap;
    } else {
        if (kind == 'd') return s->um_detail;
        if (kind == 'x') return s->um_saved;
        if (kind == 'r') return s->um_str;
        if (kind == 'g') return s->um_gregs;
        if (kind == 'w') return s->um_raw;
        if (kind == 'h') return s->um_heap;
    }
    return NULL;
}

/* A tagged critical text record with an explicit full length and offset.
 * The tag is K<phase><service><kind>; kind d=detail, x=saved slots, r=str.
 * The per-service permit is inclusive of the chunk wire prefixes. */
static bool
a46_send_field(char phase, char svc, char kind, const char *text)
{
    if (text == NULL || *text == '\0') return false;
    unsigned *used = svc == 'l' ? &g_a46_sent_lsd : &g_a46_sent_um;
    const unsigned cap = svc == 'l' ? A46LsdBudget : A46UmBudget;
    const unsigned total = (unsigned)strlen(text);
    unsigned off = 0;
    char out[180];
    while (off < total) {
        char prefix[48];
        const int pn = snprintf(prefix, sizeof(prefix), "K%c%c%c %u,%u ",
                                phase, svc, kind, total, off);
        if (pn <= 0 || pn >= (int)sizeof(prefix) || *used + (unsigned)pn + 1 > cap)
            return false;
        size_t chunk = total - off;
        size_t room = sizeof(out) - 1 - (size_t)pn;
        if (chunk > room) chunk = room;
        if (chunk > (size_t)(cap - *used - (unsigned)pn))
            chunk = (size_t)(cap - *used - (unsigned)pn);
        if (chunk == 0) return false;
        memcpy(out, prefix, (size_t)pn);
        memcpy(out + pn, text + off, chunk);
        out[pn + chunk] = '\0';
        a45_emit(out);
        *used += (unsigned)pn + (unsigned)chunk;
        off += (unsigned)chunk;
    }
    return off == total;
}

static void
a46_send_service_fields(char svc)
{
    static const char kinds[] = "rhwgdx"; /* string, heap preview, raw hex, gregs, detail, saved */
    for (unsigned k = 0; k < sizeof(kinds) - 1; ++k) {
        const char *early = a46_slot(&g_a45_early, svc, kinds[k]);
        const char *late = a46_slot(&g_a45_late, svc, kinds[k]);
        if (early[0] != '\0') {
            (void)a46_send_field('E', svc, kinds[k], early);
            if (late[0] != '\0' && strcmp(early, late) != 0)
                (void)a46_send_field('L', svc, kinds[k], late);
        } else if (late[0] != '\0') {
            (void)a46_send_field('L', svc, kinds[k], late);
        }
    }
}

static bool
a47_summary_for(const struct a45_snapshot *s, char phase, char svc, char *out, size_t cap)
{
    const char *d = a46_slot(s, svc, 'd');
    if (d == NULL || *d == '\0') return false;
    const char *p = strstr(d, "pc=0x");
    if (p == NULL) return false;
    unsigned long long pc=0, lr=0, sp=0, x19=0, x20=0, x21=0, x22=0, x23=0, x24=0;
    if (sscanf(p, "pc=0x%llx lr=0x%llx sp=0x%llx", &pc, &lr, &sp) != 3) return false;
    const char *v = a46_slot(s, svc, 'x');
    if (v != NULL) {
        p = strstr(v, "x20=0x");
        if (p != NULL) (void)sscanf(p, "x20=0x%llx x19=0x%llx", &x20, &x19);
    }
    v = a46_slot(s, svc, 'g');
    if (v != NULL) {
        p = strstr(v, "x21=0x");
        if (p != NULL) (void)sscanf(p, "x21=0x%llx x22=0x%llx x23=0x%llx x24=0x%llx",
                                   &x21, &x22, &x23, &x24);
    }
    const int pid = svc == 'l' ? s->lsd.pid : s->um.pid;
    const unsigned slide = svc == 'l' ? s->lsd.slide : s->um.slide;
    unsigned flags = 0;
    if (a46_slot(s, svc, 'r')[0] != '\0') flags |= 1;
    if (a46_slot(s, svc, 'w')[0] != '\0') flags |= 2;
    if (a46_slot(s, svc, 'h')[0] != '\0') flags |= 4;
    if (a46_slot(s, svc, 'g')[0] != '\0') flags |= 8;
    snprintf(out, cap, "S1 %c,%c,%d,%x,%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx,%u",
             phase, svc, pid, slide, pc, lr, sp, x19, x20, x21, x22, x23, x24, flags);
    return true;
}

static bool
a47_send_payload(const char *tag, const char *text, unsigned *used, unsigned cap)
{
    if (text == NULL || *text == '\0') return false;
    const unsigned total = (unsigned)strlen(text);
    unsigned off = 0;
    while (off < total) {
        char prefix[48], out[180];
        const int pn = snprintf(prefix, sizeof(prefix), "Q%s %u,%u ", tag, total, off);
        if (pn <= 0 || pn >= (int)sizeof(prefix) || *used + (unsigned)pn + 1 > cap) return false;
        size_t chunk = total - off;
        const size_t room = sizeof(out) - 1 - (size_t)pn;
        if (chunk > room) chunk = room;
        if (chunk > (size_t)(cap - *used - (unsigned)pn)) chunk = cap - *used - (unsigned)pn;
        if (chunk == 0) return false;
        memcpy(out, prefix, (size_t)pn);
        memcpy(out + pn, text + off, chunk);
        out[pn + chunk] = '\0';
        a45_emit(out);
        *used += (unsigned)pn + (unsigned)chunk;
        off += (unsigned)chunk;
    }
    return off == total;
}


struct preftrace_timebase { unsigned long long numer, denom; };
struct houji_service_lifecycle {
    unsigned seen, changes, exits;
    unsigned long long first_seen_tick, last_seen_tick;
};
struct houji_userstate_snapshot { struct houji_service_lifecycle service[8]; };
struct houji_late_event {
    char kind; unsigned service; unsigned long long ms, previous_ms;
    int pid, next_pid; unsigned flags, data;
};
struct houji_late_life {
    unsigned long long begin_ms, end_ms;
    unsigned polls, queue_errors, count, dropped;
    struct houji_late_event events[64];
    unsigned seen_polls[8], late_changes[8], late_exits[8];
    unsigned long long first_seen_ms[8], last_seen_ms[8];
    int current[8];
    unsigned launchd_mentions[8];
};
struct a48_fd_stub { int pid; unsigned data; unsigned long long exit_tick; unsigned attempts; };
static struct a48_fd_stub fd_sb;
unsigned int bootstrap_port;
int bootstrap_look_up(unsigned int bp, const char *name, unsigned int *port)
{
    (void)bp; (void)port;
    if (name == NULL) return -1;
    return strstr(name, "containermanagerd") || strstr(name, "lsd.") ? 0 : 1102;
}
static unsigned long long mach_absolute_time(void) { return 280000; }
static unsigned long long preftrace_millis(unsigned long long tick,
                                          const struct preftrace_timebase *base)
{
    (void)base; return tick;
}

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


static void
a48_probe_mach(void)
{
    static const char *names[6] = {
        "com.apple.containermanagerd", "com.apple.containermanagerd.system",
        "com.apple.lsd.xpc", "com.apple.lsd.mapdb", "com.apple.lsd.open",
        "com.apple.mobile.usermanagerd.xpc"
    };
    if (g_a48_mach_probed) return;
    g_a48_mach_probed = true;
    for (unsigned i = 0; i < 6; ++i) {
        unsigned int port = 0;
        g_a48_mach[i] = bootstrap_look_up(bootstrap_port, names[i], &port);
    }
}

static unsigned
a48_state_code(const struct houji_late_life *life,
               const struct houji_userstate_snapshot *state, unsigned i)
{
    const unsigned ever = (state->service[i].seen || life->seen_polls[i]) ? 1U : 0U;
    if (!ever) return 0;
    if (life->current[i] > 0) return 1;
    if (state->service[i].exits + life->late_exits[i] > 0) return 2;
    return 3;
}

static unsigned long long
a48_first_ms(const struct houji_late_life *life,
             const struct houji_userstate_snapshot *state,
             const struct preftrace_timebase *base, unsigned i)
{
    unsigned long long first = 0, last = 0;
    if (state->service[i].first_seen_tick)
        first = preftrace_millis(state->service[i].first_seen_tick, base);
    if (life->seen_polls[i]) {
        if (!first) first = life->first_seen_ms[i];
    } else if (state->service[i].last_seen_tick) {
        last = preftrace_millis(state->service[i].last_seen_tick, base);
    }
    if (!first) first = last;
    return first;
}

static unsigned long long
a48_last_ms(const struct houji_late_life *life,
            const struct houji_userstate_snapshot *state,
            const struct preftrace_timebase *base, unsigned i)
{
    if (life->seen_polls[i]) return life->last_seen_ms[i];
    if (state->service[i].last_seen_tick)
        return preftrace_millis(state->service[i].last_seen_tick, base);
    return 0;
}

static size_t
a48_append_state(char *out, size_t cap, size_t used, unsigned i, bool with_times,
                 const struct houji_late_life *life,
                 const struct houji_userstate_snapshot *state,
                 const struct preftrace_timebase *base)
{
    static const char labels[] = "brusclmn";
    const unsigned code = a48_state_code(life, state, i);
    const unsigned chg = state->service[i].changes + life->late_changes[i];
    const unsigned exits = state->service[i].exits + life->late_exits[i];
    int n;
    if (with_times)
        n = snprintf(out + used, cap - used, "|%c%u,%d,%llu,%llu,%u,%u",
                     labels[i], code, life->current[i],
                     a48_first_ms(life, state, base, i) / 1000,
                     a48_last_ms(life, state, base, i) / 1000, chg, exits);
    else
        n = snprintf(out + used, cap - used, "|%c%u,%d,%u,%u",
                     labels[i], code, life->current[i], chg, exits);
    if (n > 0 && used + (size_t)n < cap) return used + (size_t)n;
    return used;
}

static const char *
a48_line_end(const char *p)
{
    while (*p && *p != '\n') ++p;
    return p;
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

static void
a48_build_sb_extra(char *out, size_t cap)
{
    if (g_a48_sb_count == 0 || cap < 32) return;
    const struct a48_sb_event *e = &g_a48_sb[0];
    size_t used = 0;
    int n = snprintf(out, cap, "SBX %u,%d,%x,%u,%llx",
                     e->kind, e->pid, e->slide, e->nframes,
                     e->nframes ? e->frames[0] & 0xfffffffffULL : 0);
    if (n <= 0 || (size_t)n >= cap) return;
    used = (size_t)n;
    for (unsigned i = 1; i < e->nframes; ++i) {
        n = snprintf(out + used, cap - used, ",%llx", e->frames[i] & 0xfffffffffULL);
        if (n <= 0 || used + (size_t)n >= cap) break;
        used += (size_t)n;
    }
    if (e->str[0] != '\0') {
        n = snprintf(out + used, cap - used, "|%s", e->str);
        if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
    }
    if (e->detail[0] != '\0') {
        n = snprintf(out + used, cap - used, "|%s", e->detail);
        if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
    }
    if (e->gregs[0] != '\0') {
        n = snprintf(out + used, cap - used, "|%s", e->gregs);
        if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
    }
    if (e->saved[0] != '\0') {
        n = snprintf(out + used, cap - used, "|%s", e->saved);
        if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
    }
    for (unsigned i = 0; i < e->nctx; ++i) {
        n = snprintf(out + used, cap - used, "|C%s", e->ctx[i]);
        if (n <= 0 || used + (size_t)n >= cap) break;
        used += (size_t)n;
    }
}

static void
a48_send_compact_stats(void)
{
    static const char *paths[4] = {
        "/private/var/keybags/persona.kb", "/private/var/keybags/usersession.kb",
        "/private/var/keybags", "/private/var/mobile/Library/UserManagement"
    };
    static const char *tags[4] = { "pk", "uk", "kd", "ud" };
    char out[240];
    size_t used = (size_t)snprintf(out, sizeof(out), "R1");
    for (unsigned i = 0; i < 4; ++i) {
        struct stat st;
        int n;
        if (lstat(paths[i], &st) == 0)
            n = snprintf(out + used, sizeof(out) - used, "|%s=0:%lld:%o:%u:%u",
                         tags[i], (long long)st.st_size,
                         (unsigned)(st.st_mode & 07777),
                         (unsigned)st.st_uid, (unsigned)st.st_gid);
        else
            n = snprintf(out + used, sizeof(out) - used, "|%s=-1", tags[i]);
        if (n < 0 || used + (size_t)n >= sizeof(out)) break;
        used += (size_t)n;
    }
    a45_emit(out);
}

static void
a48_emit_bounded(const char *tag, const char *text)
{
    if (strlen(text) <= 179) {
        a45_emit(text);
    } else {
        unsigned used = 0;
        (void)a47_send_payload(tag, text, &used, 1700);
    }
}

static void
a43_report_life(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state,
                const struct preftrace_timebase *base)
{
    static const unsigned selected[] = { 2, 3, 5, 6, 7 };
    static const unsigned simple[] = { 0, 1 };
    static const char labels[] = "brusclmn";
    char out[2048];
    size_t used;
    int n;
    g_a46_sent_lsd = g_a46_sent_um = 0;
    g_a45_sent = 0;
    a48_poll_kmsg();
    a48_probe_mach();
    n = snprintf(out, sizeof(out), "Z0 %llu,%llu,%u,%u,%u,%u",
                 life->begin_ms, life->end_ms, life->polls, life->queue_errors,
                 life->count, life->dropped);
    if (n <= 0 || (size_t)n >= sizeof(out)) return;
    used = (size_t)n;
    for (unsigned j = 0; j < sizeof(selected)/sizeof(selected[0]); ++j)
        used = a48_append_state(out, sizeof(out), used, selected[j], false,
                                life, state, base);
    n = snprintf(out + used, sizeof(out) - used,
                 "|a%u,%u|g%u,%u|x%u,%u,%u,%u,%u|k%d,%d,%d,%d,%d,%d",
                 g_a45_early.abort_total, g_a45_late.abort_total,
                 g_a45_early.log_bytes, g_a45_late.log_bytes,
                 g_a48_sb_count, g_a48_session_len > 0, g_a48_ustacks_len > 0,
                 g_a48_cm_len > 0, g_a48_poll_count,
                 g_a48_mach[0], g_a48_mach[1], g_a48_mach[2],
                 g_a48_mach[3], g_a48_mach[4], g_a48_mach[5]);
    if (n > 0 && used + (size_t)n < sizeof(out)) used += (size_t)n;
    a48_emit_bounded("Z0", out);

    used = (size_t)snprintf(out, sizeof(out), "Z1");
    for (unsigned j = 0; j < sizeof(simple)/sizeof(simple[0]); ++j)
        used = a48_append_state(out, sizeof(out), used, simple[j], false,
                                life, state, base);
    unsigned exit_events = 0, sb_changes = 0;
    for (unsigned i = 0; i < life->count; ++i) {
        if (life->events[i].kind == 'E') ++exit_events;
        else if (life->events[i].service == 3) ++sb_changes;
    }
    n = snprintf(out + used, sizeof(out) - used, "|e%u,c%u", exit_events, sb_changes);
    if (n > 0 && used + (size_t)n < sizeof(out)) used += (size_t)n;
    for (unsigned i = 0; i < life->count; ++i) {
        const struct houji_late_event *e = &life->events[i];
        if (e->kind != 'E') continue;
        n = snprintf(out + used, sizeof(out) - used, "|E%c,%llu,%d,%x",
                     labels[e->service], e->ms, e->pid, e->data);
        if (n <= 0 || used + (size_t)n >= sizeof(out)) break;
        used += (size_t)n;
    }
    n = snprintf(out + used, sizeof(out) - used, "|l%u,%u",
                 life->launchd_mentions[6], life->launchd_mentions[7]);
    if (n > 0 && used + (size_t)n < sizeof(out)) used += (size_t)n;
    a48_emit_bounded("Z1", out);

    if (g_a48_sb_count > 0) {
        const struct a48_sb_event *e = &g_a48_sb[0];
        unsigned long long pc = 0, lr = 0, sp = 0, fp = 0;
        if (e->detail[0] != '\0') {
            pc = a48_hex_after(e->detail, "pc=0x");
            lr = a48_hex_after(e->detail, "lr=0x");
            sp = a48_hex_after(e->detail, "sp=0x");
            fp = a48_hex_after(e->detail, "fp=0x");
        }
        unsigned long long exit_ms = 0;
        unsigned data = 0;
        for (unsigned i = 0; i < life->count; ++i) {
            const struct houji_late_event *v = &life->events[i];
            if (v->kind == 'E' && v->service == 3 && v->pid == e->pid) {
                exit_ms = v->ms;
                data = v->data;
                break;
            }
        }
        if (exit_ms == 0 && fd_sb.pid == e->pid) {
            exit_ms = preftrace_millis(fd_sb.exit_tick, base);
            data = fd_sb.data;
        }
        n = snprintf(out, sizeof(out), "Z2 %u,%d,%u,%llu,%x,%u,%llx,%llx,%llx,%llx",
                     e->kind, e->pid, data, exit_ms, e->slide, e->nframes,
                     pc & 0xfffffffffULL, lr & 0xfffffffffULL,
                     sp & 0xfffffffffULL, fp & 0xfffffffffULL);
        if (n > 0 && (size_t)n < sizeof(out)) {
            used = (size_t)n;
            for (unsigned i = 0; i < e->nframes && i < 4; ++i) {
                n = snprintf(out + used, sizeof(out) - used, ",%llx",
                             e->frames[i] & 0xfffffffffULL);
                if (n <= 0 || used + (size_t)n >= sizeof(out)) break;
                used += (size_t)n;
            }
            a48_emit_bounded("Z2", out);
        }
    }
    if (a47_summary_for(&g_a45_late, 'L', 'l', out, sizeof(out)) ||
        a47_summary_for(&g_a45_early, 'E', 'l', out, sizeof(out)))
        a45_emit(out);
    if (a47_summary_for(&g_a45_late, 'L', 'u', out, sizeof(out)) ||
        a47_summary_for(&g_a45_early, 'E', 'u', out, sizeof(out)))
        a45_emit(out);
}

static void
a48_report_post(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state,
                const struct preftrace_timebase *base)
{
    char text[2048];
    unsigned used;
    (void)life; (void)state;
    (void)a46_add_stat;
    a48_poll_kmsg();
    g_a46_sent_lsd = g_a46_sent_um = 0;
    g_a47_session_sent = g_a47_ustacks_sent = 0;
    if (g_a48_ustacks_len > 0) {
        used = 0;
        a48_build_ustacks_summary(text, sizeof(text));
        (void)a47_send_payload("US", text, &used, 600);
    }
    if (preftrace_millis(mach_absolute_time(), base) < 292000 && g_a48_session_len > 0) {
        used = 0;
        (void)a47_send_payload("SS", g_a48_session, &used, 400);
    }
    if (preftrace_millis(mach_absolute_time(), base) < 296000 && g_a48_sb_count > 0) {
        used = 0;
        a48_build_sb_extra(text, sizeof(text));
        (void)a47_send_payload("SBX", text, &used, 420);
    }
    if (preftrace_millis(mach_absolute_time(), base) < 298000 && g_a48_cm_len > 0) {
        used = 0;
        (void)a47_send_payload("CM", g_a48_cm_log, &used, 280);
    }
    a46_send_service_fields('l');
    a46_send_service_fields('u');
    if (g_a45_early.lsd.pid > 0 && g_a45_early.lsd.nframes > 0)
        a45_send_stack('E', 'l', &g_a45_early.lsd, A44ReportFrames);
    else if (g_a45_late.lsd.pid > 0 && g_a45_late.lsd.nframes > 0)
        a45_send_stack('L', 'l', &g_a45_late.lsd, A44ReportFrames);
    if (g_a45_early.um.pid > 0 && g_a45_early.um.nframes > 0)
        a45_send_stack('E', 'u', &g_a45_early.um, A44ReportFrames);
    else if (g_a45_late.um.pid > 0 && g_a45_late.um.nframes > 0)
        a45_send_stack('L', 'u', &g_a45_late.um, A44ReportFrames);
    if (preftrace_millis(mach_absolute_time(), base) < 299000)
        a48_send_compact_stats();
}

#endif

static size_t k_wire(char svc) { size_t z=0; for(int i=0;i<nmsgs;i++) if(msgs[i][0]=='K' && msgs[i][2]==svc) z+=strlen(msgs[i]); return z; }
static size_t k_payload(char svc) {
  size_t z=0;
  for(int i=0;i<nmsgs;i++) if(msgs[i][0]=='K' && msgs[i][2]==svc) {
    char a,b,c; unsigned total,off; int used=0;
    if(sscanf(msgs[i],"K%c%c%c %u,%u %n",&a,&b,&c,&total,&off,&used)!=5) { fprintf(stderr,"badK %s\n",msgs[i]); exit(9); }
    if(used<=0 || (size_t)used>strlen(msgs[i])) return (size_t)-1;
    z += strlen(msgs[i])-(size_t)used;
  }
  return z;
}
static void setmax(char *p, size_t n, char c) { memset(p,c,n-1); p[n-1]=0; }

static void q_reset(void) { nmsgs=0; msgchars=0; }
static int has_prefix(const char *p) { for(int i=0;i<nmsgs;i++) if(!strncmp(msgs[i],p,strlen(p))) return 1; return 0; }

static void q_lines(void)
{
    for (int i = 0; i < nmsgs; ++i) fprintf(stderr, "%d(%zu): %s\n", i, strlen(msgs[i]), msgs[i]);
}
int main(void)
{
    memset(&g_a48_sb, 0, sizeof(g_a48_sb)); g_a48_sb_count = 0;
    g_a48_ustacks_len = g_a48_session_len = g_a48_cm_len = 0;
    g_a48_ustacks[0] = g_a48_session[0] = g_a48_cm_log[0] = '\0';
    g_log_len = 0;
    addline("reason before abort: assertion in libtest\n");
    addline("userabort: SpringBoard[77] aborts, shared cache slide 0x1c1e0000; called from: 0x18f0defcc 0x18178b390 0x18179141c 0x1be02c1e4 0x1be0222e0\n");
    addline("userabort_detail: SpringBoard[77] pc=0x1800aa1 lr=0x1800bb2 sp=0x16f2e3220 fp=0x16f2e3370\n");
    addline("userabort_gregs: SpringBoard[77] x21=0x11 x22=0x22 x23=0x33 x24=0x44\n");
    addline("userabort_str: SpringBoard[77] \"assertion failed: test\"\n");
    addline("usermanagerd[8] USERMANAGERD SESSION SETUP DONE\n");
    addline("ustacks: usermanagerd[8] 1 threads, shared cache slide 0x1c1e0000, uptime 1.0, at 180\n");
    addline("ustacks:  thread 0x101 \"main\": 0x18001 0x18002 0x18003 0x18004\n");
    addline("ustacks: lsd[16] 1 threads, shared cache slide 0x1c1e0000, uptime 1.0, at 180\n");
    addline("ustacks:  thread 0x102 \"main\": 0x18011 0x18012 0x18013\n");
    addline("containermanagerd[15] test startup line\n");
    a48_poll_kmsg();
    struct houji_userstate_snapshot state = {0};
    struct houji_late_life life = {0};
    life.begin_ms = 153377; life.end_ms = 231346; life.polls = 79;
    life.count = 4; life.dropped = 0;
    state.service[2].seen = 9; state.service[3].seen = 9; state.service[5].seen = 0;
    state.service[6].seen = 9; state.service[7].seen = 9;
    life.seen_polls[2] = 79; life.seen_polls[3] = 79; life.seen_polls[5] = 69;
    life.seen_polls[6] = 79; life.seen_polls[7] = 79;
    life.current[2] = 9; life.current[3] = 28; life.current[5] = 16;
    life.current[6] = 15; life.current[7] = 7;
    life.events[0] = (struct houji_late_event){.kind='E',.service=3,.ms=222664,.pid=77,.data=6};
    life.events[1] = (struct houji_late_event){.kind='E',.service=3,.ms=231000,.pid=28,.data=6};
    life.events[2] = (struct houji_late_event){.kind='C',.service=3,.ms=231100,.pid=28,.next_pid=0};
    life.events[3] = (struct houji_late_event){.kind='C',.service=3,.ms=231200,.pid=0,.next_pid=28};
    struct preftrace_timebase base = {1, 1};
    q_reset(); a43_report_life(&life, &state, &base);
    if (nmsgs < 3) { fprintf(stderr, "too few early msgs %d\n", nmsgs); q_lines(); return 2; }
    if (strncmp(msgs[0], "Z0 ", 3) || strncmp(msgs[1], "Z1", 2) || strncmp(msgs[2], "Z2 ", 3)) {
        fprintf(stderr, "early order wrong\n"); q_lines(); return 3;
    }
    for (int i = 0; i < nmsgs; ++i) if (strlen(msgs[i]) >= 180) { fprintf(stderr, "overlong early\n"); q_lines(); return 4; }
    if (strstr(msgs[0], "|u1,9,") == NULL || strstr(msgs[0], "|s1,28,") == NULL ||
        strstr(msgs[0], "|l1,16,") == NULL || strstr(msgs[0], "|m1,15,") == NULL ||
        strstr(msgs[0], "|n1,7,") == NULL) { fprintf(stderr, "Z0 states missing\n"); q_lines(); return 5; }
    if (strstr(msgs[0], "|k0,0,0,0,0,1102") == NULL) { fprintf(stderr, "mach result missing\n"); q_lines(); return 6; }
    if (strstr(msgs[2], "Z2 1,77,6,222664,1c1e0000,5,1800aa1,1800bb2,16f2e3220,16f2e3370") == NULL) {
        fprintf(stderr, "Z2 fields mismatch\n"); q_lines(); return 7;
    }
    q_reset(); a48_report_post(&life, &state, &base);
    if (!has_prefix("QUS ") || !has_prefix("QSS ") || !has_prefix("QSBX ")) {
        fprintf(stderr, "post streams missing\n"); q_lines(); return 8;
    }
    if (has_prefix("QSBX") == 0) { q_lines(); return 9; }
    for (int i = 0; i < nmsgs; ++i) if (strlen(msgs[i]) >= 180) { fprintf(stderr, "overlong post\n"); q_lines(); return 10; }
    if (msgchars > 1800) { fprintf(stderr, "post chars %zu\n", msgchars); q_lines(); return 11; }
    puts("A48_REPORT_TESTS_PASS");
    return 0;
}
