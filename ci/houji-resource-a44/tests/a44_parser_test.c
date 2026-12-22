#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
static int proc_kmsgbuf(void *p, unsigned int n) { (void)p; (void)n; return 0; }
static void HoujiCacheStatus(const char *);
enum { A44MaxFrames = 24, A44ReportFrames = 12 };
struct a44_abort_stack {
    int pid;
    uint32_t slide;
    unsigned nframes;
    unsigned long long frames[A44MaxFrames];
};
static struct a44_abort_stack g_a44_lsd, g_a44_um;
static unsigned g_a44_log_bytes, g_a44_abort_total;
static unsigned g_a44_lsd_lines, g_a44_um_lines, g_a44_trap_lines;
static char g_a44_trap_line[180];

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

static void
a44_store_abort(char *line, bool um)
{
    struct a44_abort_stack *dst = um ? &g_a44_um : &g_a44_lsd;
    ++g_a44_abort_total;
    if (um) ++g_a44_um_lines;
    else ++g_a44_lsd_lines;
    if (dst->pid != 0) return;                 /* first observed stack per service */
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
a43_capture_log(void)
{
    static char log[256 * 1024];
    const int length = proc_kmsgbuf(log, sizeof(log));
    if (length <= 0 || (size_t)length > sizeof(log)) return;
    log[length - 1] = '\0';
    g_a44_log_bytes = (unsigned)length;
    for (char *line = log; *line;) {
        char *end = line;
        while (*end && *end != '\n') ++end;
        const bool more = *end == '\n';
        if (more) *end = '\0';
        if (strstr(line, "userabort: lsd[") != NULL)
            a44_store_abort(line, false);
        else if (strstr(line, "userabort: usermanagerd[") != NULL)
            a44_store_abort(line, true);
        if (strstr(line, "usertrap: lsd[") != NULL ||
            strstr(line, "usertrap: usermanagerd[") != NULL) {
            ++g_a44_trap_lines;
            if (g_a44_trap_line[0] == '\0') snprintf(g_a44_trap_line, sizeof(g_a44_trap_line), "%.150s", line);
        }
        if (!more) break;
        line = end + 1;
    }
}

static void
a44_send_stack(char label, const struct a44_abort_stack *s)
{
    char out[180];
    snprintf(out, sizeof(out), "U1 %c,%d,%x,%u", label, s->pid, s->slide, s->nframes);
    HoujiCacheStatus(out);
    if (s->pid <= 0 || s->nframes == 0) return;
    unsigned n = s->nframes < A44ReportFrames ? s->nframes : A44ReportFrames;
    unsigned i = 0;
    while (i < n) {
        size_t used = (size_t)snprintf(out, sizeof(out), "U2 %c,%d", label, s->pid);
        const size_t before = i;
        while (i < n) {
            char item[24];
            const int need = snprintf(item, sizeof(item), ",%llx", s->frames[i]);
            if (need < 0 || (size_t)need >= sizeof(item)) break;
            if (used + (size_t)need >= sizeof(out)) break;
            snprintf(out + used, sizeof(out) - used, "%s", item);
            used += (size_t)need;
            ++i;
        }
        HoujiCacheStatus(out);
        if (i == before) { HoujiCacheStatus("U2 overflow"); return; }
    }
}

/* Replaces the A4.3 event-detail report.  Q5/S0 from fd_report already give
 * the lifecycle state; the new U records are the higher-value crash context. */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
static char msgs[32][180];
static unsigned nmsgs;
static void HoujiCacheStatus(const char *s) {
    size_t n = strlen(s);
    if (nmsgs < 32) { if (n >= sizeof(msgs[0])) { fprintf(stderr,"OVERLONG %zu\n",n); exit(2); } memcpy(msgs[nmsgs],s,n+1); ++nmsgs; }
}
static void reset(void) { struct a44_abort_stack z={0}; g_a44_lsd=z; g_a44_um=z; g_a44_log_bytes=g_a44_abort_total=g_a44_lsd_lines=g_a44_um_lines=g_a44_trap_lines=0; nmsgs=0; memset(msgs,0,sizeof(msgs)); }
int main(void) {
    a43_capture_log(); if (g_a44_log_bytes != 0) return 9;
    char line[4096]; int p=0;
    reset();
    p+=snprintf(line+p,sizeof(line)-p,"userabort: lsd[14] aborts, shared cache slide 0x19918000; called from:");
    for (unsigned i=0;i<24;i++) p+=snprintf(line+p,sizeof(line)-p," 0x%llx",0x180000000ULL+i*0x100ULL);
    a44_store_abort(line,false);
    if (g_a44_lsd.pid!=14 || g_a44_lsd.slide!=0x19918000U || g_a44_lsd.nframes!=24 || g_a44_lsd.frames[0]!=0x180000000ULL || g_a44_lsd.frames[23]!=0x180001700ULL) return 10;
    a44_store_abort(line,false); if (g_a44_lsd_lines!=2 || g_a44_lsd.pid!=14) return 11;
    a44_send_stack('l',&g_a44_lsd);
    unsigned addrs=0, chunks=0; for (unsigned i=0;i<nmsgs;i++) { if (strlen(msgs[i])>=180) return 12; if (!strncmp(msgs[i],"U2 ",3)) { ++chunks; for (const char *q=msgs[i]; *q; q++) if (*q==',') ++addrs; } }
    if (chunks!=1 || addrs!=13 || nmsgs!=2) { fprintf(stderr,"chunks %u commas %u msgs %u\n",chunks,addrs,nmsgs); return 13; }
    /* 16 hex digits per address must still be split safely across U2 lines. */
    reset(); p=0;
    p+=snprintf(line+p,sizeof(line)-p,"userabort: lsd[21] aborts, shared cache slide 0x19918000; called from:");
    for (unsigned i=0;i<24;i++) p+=snprintf(line+p,sizeof(line)-p," 0x%llx",0xfffffffffffff000ULL+i);
    a44_store_abort(line,false); a44_send_stack('l',&g_a44_lsd);
    unsigned frames=0; chunks=0; for (unsigned i=0;i<nmsgs;i++) { if (strlen(msgs[i])>=180) return 14; if (!strncmp(msgs[i],"U2 ",3)) { ++chunks; for (const char *q=msgs[i]; *q; q++) if (*q==',') ++frames; } }
    if (chunks<2 || frames!=14) { fprintf(stderr,"wide chunks %u commas %u nmsgs %u\n",chunks,frames,nmsgs); return 15; }
    /* usermanagerd separation and a line with no frame list. */
    reset(); strcpy(line,"userabort: usermanagerd[8] aborts, shared cache slide 0x19918000; called from:");
    a44_store_abort(line,true); if (g_a44_um.pid!=8 || g_a44_um.nframes!=0 || g_a44_lsd_lines!=0) return 16;
    a44_send_stack('u',&g_a44_um); if (nmsgs!=1 || strncmp(msgs[0],"U1 u,8,19918000,0",17)) return 17;
    reset(); strcpy(line,"userabort: lsd[44] aborts, shared cache slide 0x12345678; called from: 0xnothex");
    a44_store_abort(line,false); if (g_a44_lsd.pid!=44 || g_a44_lsd.nframes!=0) return 18;
    printf("A44_PARSER_TESTS_PASS\n"); return 0;
}
