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

static void
a43_report_life(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state)
{
    char out[240];
    (void)life; (void)state;
    g_a46_sent_lsd = g_a46_sent_um = 0;
    g_a45_sent = 0;
    snprintf(out, sizeof(out),
             "C0 E:l%u/%u/%u:u%u/%u/%u;L:l%u/%u/%u:u%u/%u/%u",
             (unsigned)strlen(g_a45_early.lsd_detail),
             (unsigned)strlen(g_a45_early.lsd_saved),
             (unsigned)strlen(g_a45_early.lsd_str),
             (unsigned)strlen(g_a45_early.um_detail),
             (unsigned)strlen(g_a45_early.um_saved),
             (unsigned)strlen(g_a45_early.um_str),
             (unsigned)strlen(g_a45_late.lsd_detail),
             (unsigned)strlen(g_a45_late.lsd_saved),
             (unsigned)strlen(g_a45_late.lsd_str),
             (unsigned)strlen(g_a45_late.um_detail),
             (unsigned)strlen(g_a45_late.um_saved),
             (unsigned)strlen(g_a45_late.um_str));
    a45_emit(out);
    snprintf(out, sizeof(out),
             "V0 %u,%u,%u,%u,%u,%u;%u,%u,%u,%u,%u,%u",
             g_a45_early.log_bytes, g_a45_early.lsd_lines, g_a45_early.um_lines,
             g_a45_early.abort_total, g_a45_early.trap_lines,
             g_a45_early.exception_log_seen,
             g_a45_late.log_bytes, g_a45_late.lsd_lines, g_a45_late.um_lines,
             g_a45_late.abort_total, g_a45_late.trap_lines,
             g_a45_late.exception_log_seen);
    a45_emit(out);
    if (a47_summary_for(&g_a45_late, 'L', 'l', out, sizeof(out)) ||
        a47_summary_for(&g_a45_early, 'E', 'l', out, sizeof(out))) {
        a45_emit(out);
    }
    if (a47_summary_for(&g_a45_late, 'L', 'u', out, sizeof(out)) ||
        a47_summary_for(&g_a45_early, 'E', 'u', out, sizeof(out))) {
        a45_emit(out);
    }
}

static void
a47_report_post(const struct houji_late_life *life,
                const struct houji_userstate_snapshot *state)
{
    (void)life; (void)state;
    char out[240];
    g_a46_sent_lsd = g_a46_sent_um = 0;
    g_a47_session_sent = g_a47_ustacks_sent = 0;
    a46_send_service_fields('l');
    a46_send_service_fields('u');
    const char *session = g_a45_late.session_text[0] != '\0' ?
        g_a45_late.session_text : g_a45_early.session_text;
    const char *ustacks = g_a45_late.ustacks[0] != '\0' ?
        g_a45_late.ustacks : g_a45_early.ustacks;
    (void)a47_send_payload("SS", session, &g_a47_session_sent, A47SessionBudget);
    (void)a47_send_payload("US", ustacks, &g_a47_ustacks_sent, A47UstacksBudget);
    if (g_a45_early.lsd.pid > 0 && g_a45_early.lsd.nframes > 0)
        a45_send_stack('E', 'l', &g_a45_early.lsd, A44ReportFrames);
    else if (g_a45_late.lsd.pid > 0 && g_a45_late.lsd.nframes > 0)
        a45_send_stack('L', 'l', &g_a45_late.lsd, A44ReportFrames);
    if (g_a45_early.um.pid > 0 && g_a45_early.um.nframes > 0)
        a45_send_stack('E', 'u', &g_a45_early.um, A44ReportFrames);
    else if (g_a45_late.um.pid > 0 && g_a45_late.um.nframes > 0)
        a45_send_stack('L', 'u', &g_a45_late.um, A44ReportFrames);
    unsigned rused = 0;
    a46_add_stat(out, sizeof(out), &rused, "pk", "/private/var/keybags/persona.kb");
    a46_add_stat(out, sizeof(out), &rused, "uk", "/private/var/keybags/usersession.kb");
    a46_add_stat(out, sizeof(out), &rused, "kd", "/private/var/keybags");
    a46_add_stat(out, sizeof(out), &rused, "ud", "/private/var/mobile/Library/UserManagement");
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
int main(void)
{
    g_log_len=0;
    addline("[131.700000]: userabort: lsd[14] aborts, shared cache slide 0x15c28000; called from: 0x11111111 0x22222222 0x33333333\n");
    addline("userabort_detail: lsd[14] pc=0x10 lr=0x20 sp=0x30\n");
    addline("userabort_gregs: lsd[14] x21=0x40 x22=0x50 x23=0x60 x24=0x70\n");
    addline("userabort_saved: lsd[14] x20=0x60000000 x19=0x70000000\n");
    addline("userabort_str: lsd[14] \"INVALID_PERSONA at path [/private/var] container query\"\n");
    addline("userabort_raw: lsd[14] n=32 00112233445566778899aabbccddeeff00000000000000000000000000000000\n");
    addline("userabort_heap: lsd[14] best=7 \"INVALID_PERSONA container query\"\n");
    addline("usermanagerd[8] ****** USERMANAGERD SESSION SETUP DONE  ****\n");
    addline("ustacks: usermanagerd[8] 1 threads, shared cache slide 0x1c1e0000, uptime 160000 ms, at 160\n");
    addline("ustacks:  thread 0x1234 \"main\": 0x1800 0x1700 0x1 0x2\n");
    for(int i=0;i<80;i++) addline("[131.8]: systrace: SpringBoard[9] open(...) = 2\n");
    a45_capture_log(&g_a45_early);
    if (g_a45_early.lsd_lines!=1 || g_a45_early.lsd.pid!=14) return 20;
    if (!strstr(g_a45_early.lsd_gregs,"x21=0x40") || !strstr(g_a45_early.lsd_raw,"n=32") || !strstr(g_a45_early.lsd_heap,"INVALID_PERSONA")) return 21;
    if (!strstr(g_a45_early.session_text,"SESSION SETUP DONE") || !strstr(g_a45_early.ustacks,"thread 0x1234")) return 22;
    q_reset(); a43_report_life(NULL,NULL);
    if(nmsgs!=3 || strncmp(msgs[0],"C0 ",3) || strncmp(msgs[1],"V0 ",3) || strncmp(msgs[2],"S1 E,l,14,15c28000,10,20,30,",28)) { fprintf(stderr,"early messages n=%d m0=%s m1=%s m2=%s\n",nmsgs,nmsgs>0?msgs[0]:"",nmsgs>1?msgs[1]:"",nmsgs>2?msgs[2]:""); return 23; }
    if (has_prefix("K") || has_prefix("QSS")) return 24;
    fprintf(stderr,"early PASS: %s | %s\n",msgs[0],msgs[2]);
    q_reset(); a47_report_post(NULL,NULL);
    if (!has_prefix("K")) { fprintf(stderr,"no K post\n"); return 25; }
    if (!has_prefix("QSS ") || !has_prefix("QUS ")) { fprintf(stderr,"no Q post n=%d\n",nmsgs); return 26; }
    if (k_payload('l') != strlen(g_a45_early.lsd_str)+strlen(g_a45_early.lsd_heap)+strlen(g_a45_early.lsd_raw)+strlen(g_a45_early.lsd_gregs)+strlen(g_a45_early.lsd_detail)+strlen(g_a45_early.lsd_saved)) { fprintf(stderr,"payload %zu\n",k_payload('l')); return 27; }
    if (!has_prefix("V1E ") || !has_prefix("V2E ") || !has_prefix("R0 pk ")) { fprintf(stderr,"post stack/stat missing\n"); return 28; }
    for(int i=0;i<nmsgs;i++) if(strstr(msgs[i],"systrace")) { fprintf(stderr,"generic leaked\n"); return 29; }
    if(msgchars>2500) { fprintf(stderr,"chars %zu\n",msgchars); return 30; }
    memset(&g_a45_early,0,sizeof(g_a45_early)); memset(&g_a45_late,0,sizeof(g_a45_late));
    q_reset(); a43_report_life(NULL,NULL);
    if(nmsgs!=2 || has_prefix("S1 ")) { fprintf(stderr,"empty early n=%d\n",nmsgs); return 31; }
    q_reset(); a47_report_post(NULL,NULL);
    if(nmsgs!=4 || !has_prefix("R0 pk ") || !has_prefix("R0 ud ")) { fprintf(stderr,"empty post n=%d m0=%s\n",nmsgs,nmsgs?msgs[0]:""); return 32; }
    puts("A47_CRITICAL_TESTS_PASS"); return 0;
}
