#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static unsigned long long
a481_hex_after(const char *line, const char *key)
{
    const char *p = strstr(line, key);
    unsigned long long value = 0;
    if (p != NULL) (void)sscanf(p + strlen(key), "%llx", &value);
    return value;
}

static const char *
a481_line_end(const char *p)
{
    while (*p && *p != '\n') ++p;
    return p;
}

static unsigned
a481_parse_ustack_values(const char *line, unsigned long long *v, unsigned maxn)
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
a481_build_ustacks_summary(const char *text, char *out, size_t cap)
{
    static const char *names[2] = { "usermanagerd", "lsd" };
    static const char labels[2] = { 'u', 'l' };
    size_t used = (size_t)snprintf(out, cap, "U2");
    for (unsigned which = 0; which < 2; ++which) {
        char needle[64];
        snprintf(needle, sizeof(needle), "ustacks: %s[", names[which]);
        const char *h = strstr(text, needle);
        if (h == NULL) {
            const int n = snprintf(out + used, cap - used, ";%c,-", labels[which]);
            if (n > 0 && used + (size_t)n < cap) used += (size_t)n;
            continue;
        }
        int pid = 0;
        (void)sscanf(h + strlen(needle), "%d", &pid);
        const unsigned long long slide = a481_hex_after(h, "shared cache slide 0x");
        const char *end = a481_line_end(h);
        unsigned nv = 0;
        unsigned long long values[2];
        if (*end == '\n') nv = a481_parse_ustack_values(end + 1, values, 2);
        int n = snprintf(out + used, cap - used, ";%c,%d,%llx,%u", labels[which], pid, slide, nv);
        if (n <= 0 || used + (size_t)n >= cap) continue;
        used += (size_t)n;
        for (unsigned j = 0; j < nv; ++j) {
            n = snprintf(out + used, cap - used, ",%llx", values[j] & 0xfffffffffULL);
            if (n <= 0 || used + (size_t)n >= cap) break;
            used += (size_t)n;
        }
    }
}


int main(void)
{
    char out[240];
    const char *text =
        "boot noise\n"
        "ustacks: usermanagerd[9] 1 threads, shared cache slide 0x1c1e0000, uptime 220.001, at 220001000\n"
        "ustacks:  thread 0x101 \"main\" (waiting): 0x24f0f81d0 0x1ff07d7dc 0x18f0defcc 0x18178b390 0x18179141c\n"
        "ustacks: lsd[16] 1 threads, shared cache slide 0x1c1e0000, uptime 220.002, at 220002000\n"
        "ustacks:  thread 0x102 \"main\": 0x180001 0x180002 0x180003\n"
        "tail\n";
    a481_build_ustacks_summary(text, out, sizeof(out));
    if (strstr(out,"U2;u,9,1c1e0000,2,24f0f81d0,1ff07d7dc")==NULL) { fprintf(stderr,"u missing: %s\n",out); return 2; }
    if (strstr(out,";l,16,1c1e0000,2,180001,180002")==NULL) { fprintf(stderr,"l missing: %s\n",out); return 3; }
    if (strlen(out) >= 180) { fprintf(stderr,"overlong %zu\n",strlen(out)); return 4; }
    a481_build_ustacks_summary("", out, sizeof(out));
    if (strcmp(out,"U2;u,-;l,-")) { fprintf(stderr,"empty: %s\n",out); return 5; }
    a481_build_ustacks_summary("ustacks: usermanagerd[9] 1 threads, shared cache slide 0x", out, sizeof(out));
    if (strlen(out)>=180) return 6;
    /* Every truncation of the real text must be safe. */
    size_t n=strlen(text);
    for(size_t cut=0; cut<=n; ++cut){
        char *t=malloc(cut+1); if(!t) return 7; memcpy(t,text,cut); t[cut]=0;
        a481_build_ustacks_summary(t,out,sizeof(out));
        if(strlen(out)>=180){fprintf(stderr,"cut overlong %zu\n",cut); return 8;}
        free(t);
    }
    unsigned st=0xabcdef01u;
    for(unsigned it=0; it<1200; ++it){
        unsigned len=(st=st*1664525u+1013904223u)%4096u;
        char *t=malloc(len+1); if(!t) return 9;
        for(unsigned k=0;k<len;++k){st=st*1664525u+1013904223u; t[k]=(char)(32+(st%95));}
        t[len]=0;
        if((it%5u)==0 && len>50) memcpy(t,"ustacks: usermanagerd[9] 1 threads, shared cache slide 0x1c1e0000",46);
        a481_build_ustacks_summary(t,out,sizeof(out));
        if(strlen(out)>=180){fprintf(stderr,"fuzz overlong %zu\n",strlen(out)); return 10;}
        free(t);
    }
    puts("A481_USTACK_SUMMARY_TESTS_PASS");
    return 0;
}
