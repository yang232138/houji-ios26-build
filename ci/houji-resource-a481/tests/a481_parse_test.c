#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "houji-faultdiag-parse.h"

static int failures;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)

static void finish(const char *name)
{
    if (failures) { fprintf(stderr, "%s FAILED (%d)\n", name, failures); exit(1); }
    printf("A481_%s_PASS\n", name);
}

int main(void)
{
    static const char *header =
        "userabort: SpringBoard[77] aborts, shared cache slide 0x1c1e0000; called from: "
        "0x18f0defcc 0x18178b390 0x18179141c 0x1be02c1e4 0x1be0222e0\n";
    static const char *detail =
        "userabort_detail: SpringBoard[77] pc=0x1800aa1 lr=0x1800bb2 sp=0x16f2e3220 fp=0x16f2e3370\n";
    char line[2048];
    struct fd_result sb = {0}, um = {0};

    int n = snprintf(line, sizeof(line), "noise before\n%s%snoise after\n", header, detail);
    CHECK(n > 0 && n < (int)sizeof(line));
    fd_parse(line, (size_t)n, 77, 0, &sb, &um);
    CHECK(sb.count == 1 && sb.bad == 0 && sb.nframes == 4);
    CHECK(sb.slide == 0x1c1e0000ULL);
    CHECK(sb.pc == 0x1800aa1ULL && sb.lr == 0x1800bb2ULL);
    CHECK(sb.sp == 0x16f2e3220ULL && sb.fp == 0x16f2e3370ULL);
    CHECK(sb.frames[0] == 0x18f0defccULL && sb.frames[1] == 0x18178b390ULL);
    CHECK(sb.frames[2] == 0x18179141cULL && sb.frames[3] == 0x1be02c1e4ULL);
    CHECK(um.count == 0 && um.bad == 0 && um.nframes == 0);

    /* Header alone is still a valid, bounded stack record (detail absent). */
    n = snprintf(line, sizeof(line), "%s", header);
    fd_parse(line, (size_t)n, 77, 0, &sb, &um);
    CHECK(sb.count == 1 && sb.bad == 0 && sb.pc == 0 && sb.fp == 0 && sb.nframes == 4);

    /* Wrong PID must not attribute another process's abort. */
    fd_parse(line, (size_t)n, 78, 0, &sb, &um);
    CHECK(sb.count == 0 && sb.bad == 0);

    /* A truncated/invalid detail line must not fetch partial registers. */
    n = snprintf(line, sizeof(line), "%suserabort_detail: SpringBoard[77] pc=0x1", header);
    fd_parse(line, (size_t)n, 77, 0, &sb, &um);
    CHECK(sb.count == 1 && sb.bad == 0 && sb.pc == 0 && sb.fp == 0 && sb.nframes == 4);

    /* A second valid abort record makes the snapshot ambiguous: no values. */
    n = snprintf(line, sizeof(line), "%s%s%s%s", header, detail, header, detail);
    fd_parse(line, (size_t)n, 77, 0, &sb, &um);
    CHECK(sb.count == 2 && sb.bad == 0 && sb.nframes == 0 && sb.pc == 0);

    /* Existing usertrap (SIGSEGV-class) path remains recognized. */
    n = snprintf(line, sizeof(line),
        "usertrap: SpringBoard[12] exception 1 code 0x1 0x2: pc 0x10 lr 0x20 sp 0x30, shared cache slide 0x1c1e0000\n");
    fd_parse(line, (size_t)n, 12, 0, &sb, &um);
    CHECK(sb.count == 1 && sb.bad == 0 && sb.code0 == 1 && sb.code1 == 2);
    CHECK(sb.pc == 0x10 && sb.lr == 0x20 && sb.sp == 0x30 && sb.slide == 0x1c1e0000ULL);

    /* Every prefix, including every mid-token cut, is memory safe. */
    size_t full = strlen(header) + strlen(detail);
    char *copy = malloc(full + 1);
    CHECK(copy != NULL);
    if (copy == NULL) return 2;
    for (size_t cut = 0; cut <= full; ++cut) {
        memcpy(copy, header, strlen(header));
        memcpy(copy + strlen(header), detail, strlen(detail));
        copy[cut] = '\0';
        sb = (struct fd_result){0}; um = (struct fd_result){0};
        fd_parse(copy, cut, 77, 0, &sb, &um);
        CHECK(sb.nframes <= 4 && um.nframes <= 4);
    }
    free(copy);

    /* 1 MiB log pressure: valid record at the tail must still be parsed. */
    const size_t big = 1024u * 1024u;
    char *log = calloc(1, big + 1);
    CHECK(log != NULL);
    if (log == NULL) return 3;
    memset(log, 'x', 0x80000);
    log[0x7ffff] = '\n';
    size_t pos = 0x80000;
    memcpy(log + pos, header, strlen(header)); pos += strlen(header);
    memcpy(log + pos, detail, strlen(detail)); pos += strlen(detail);
    log[pos] = '\n';
    fd_parse(log, pos + 1, 77, 0, &sb, &um);
    CHECK(sb.count == 1 && sb.bad == 0 && sb.pc == 0x1800aa1ULL && sb.fp == 0x16f2e3370ULL);
    free(log);

    /* Deterministic fuzz: no read outside [0,len), no runaway. */
    unsigned state = 0x12345678u;
    for (unsigned iter = 0; iter < 2500; ++iter) {
        unsigned len = (state = state * 1664525u + 1013904223u) % 1024u;
        unsigned char data[1024];
        for (unsigned i = 0; i < len; ++i) {
            state = state * 1664525u + 1013904223u;
            data[i] = (unsigned char)(state >> 24);
        }
        if (len && (iter % 7u) == 0) {
            const char *m = "userabort: SpringBoard[77] aborts";
            unsigned ml = (unsigned)strlen(m);
            if (ml <= len) memcpy(data, m, ml);
        }
        sb = (struct fd_result){0}; um = (struct fd_result){0};
        fd_parse((const char *)data, len, 77, 0, &sb, &um);
        CHECK(sb.nframes <= 4 && um.nframes <= 4);
    }

    finish("PARSE_TESTS");
    return failures ? 1 : 0;
}
