#ifndef HOUJI_FAULTDIAG_PARSE_H
#define HOUJI_FAULTDIAG_PARSE_H

/* Read-only parsing of a bounded proc_kmsgbuf snapshot. The caller supplies
 * the expected PIDs and correlates their instance lifetimes separately. */
#include <stddef.h>

struct fd_result {
    unsigned count, bad, nframes;
    unsigned long long code0, code1, pc, lr, sp, fp, slide, frames[4];
};

static int fd_take(const char **p, const char *end, const char *lit)
{
    const char *s = *p;
    while (*lit) {
        if (s == end || *s++ != *lit++) return 0;
    }
    *p = s;
    return 1;
}

/* Do not search arbitrary log text for the marker. In particular, a quoted
 * register string or another process's message can contain the same words. */
static const char *fd_prefix(const char *p, const char *end)
{
    while (p < end) {
        const char c = *p;
        if ((c >= '0' && c <= '9') || c == ' ' || c == '\t' || c == '<' ||
            c == '>' || c == '[' || c == ']' || c == ':' || c == '.' ||
            c == '-' || c == '+' || c == 'T' || c == 'Z') {
            ++p;
        } else if (!fd_take(&p, end, "kernel") && !fd_take(&p, end, "CPU") &&
                   !fd_take(&p, end, "cpu")) {
            break;
        }
    }
    return p;
}

static int fd_pid(const char **p, const char *end, int wanted)
{
    const char *s = *p;
    unsigned v = 0;
    if (wanted <= 0 || s == end || *s < '1' || *s > '9') return 0;
    while (s < end && *s >= '0' && *s <= '9') {
        const unsigned digit = (unsigned)(*s++ - '0');
        if (v > (2147483647u - digit) / 10u) return 0;
        v = v * 10u + digit;
    }
    if (v != (unsigned)wanted || !fd_take(&s, end, "]")) return 0;
    *p = s;
    return 1;
}

static int fd_hex(const char **p, const char *end, unsigned long long *out)
{
    unsigned long long value = 0;
    unsigned digits = 0;
    if (!fd_take(p, end, "0x")) return 0;
    while (*p < end) {
        unsigned digit;
        const char c = **p;
        if (c >= '0' && c <= '9') digit = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') digit = (unsigned)(c - 'a') + 10u;
        else if (c >= 'A' && c <= 'F') digit = (unsigned)(c - 'A') + 10u;
        else break;
        if (++digits > 16u) return 0;
        value = value * 16u + digit;
        ++*p;
    }
    *out = value;
    return digits != 0;
}

static int fd_abort_line(const char *p, const char *end, struct fd_result *r)
{
    if (!fd_take(&p, end, " aborts, shared cache slide ") ||
        !fd_hex(&p, end, &r->slide) || r->slide > 0xffffffffu ||
        !fd_take(&p, end, "; called from:")) return 0;
    for (unsigned i = 0; p < end; ++i) {
        unsigned long long value;
        if (i >= 24 || !fd_take(&p, end, " ") || !fd_hex(&p, end, &value)) return 0;
        if (i < 4) r->frames[r->nframes++] = value;
    }
    return 1;
}

static int fd_access_line(const char *p, const char *end, struct fd_result *r)
{
    return fd_take(&p, end, " code ") && fd_hex(&p, end, &r->code0) &&
        fd_take(&p, end, " ") && fd_hex(&p, end, &r->code1) &&
        fd_take(&p, end, ": pc ") && fd_hex(&p, end, &r->pc) &&
        fd_take(&p, end, " lr ") && fd_hex(&p, end, &r->lr) &&
        fd_take(&p, end, " sp ") && fd_hex(&p, end, &r->sp) &&
        fd_take(&p, end, ", shared cache slide ") && fd_hex(&p, end, &r->slide) &&
        r->slide <= 0xffffffffu && p == end;
}

static int fd_detail_line(const char *p, const char *end, struct fd_result *r)
{
    return fd_take(&p, end, " pc=") && fd_hex(&p, end, &r->pc) &&
        fd_take(&p, end, " lr=") && fd_hex(&p, end, &r->lr) &&
        fd_take(&p, end, " sp=") && fd_hex(&p, end, &r->sp) &&
        fd_take(&p, end, " fp=") && fd_hex(&p, end, &r->fp) &&
        p == end;
}

static void fd_record(struct fd_result *slot, const struct fd_result *r, int valid)
{
    const unsigned count = slot->count + (valid != 0);
    const unsigned bad = slot->bad + (valid == 0);
    if (count == 1 && !bad) *slot = *r;
    else *slot = (struct fd_result){0};
    slot->count = count;
    slot->bad = bad;
}

/* count is the number of valid target lines in this snapshot. Missing,
 * malformed or ambiguous records never deliver register values. Caller
 * addresses are adjacent hints only, as XNU omits their PID and TID. */
static void fd_parse(const char *buf, size_t len, int sb_pid, int um_pid,
                     struct fd_result *sb, struct fd_result *um)
{
    int follow = 0, quoted = 0;
    *sb = (struct fd_result){0};
    *um = (struct fd_result){0};
    if (!buf || !len) return;
    const char *limit = buf + len;
    while (buf < limit) {
        const char *start = buf;
        while (buf < limit && *buf != '\n') ++buf;
        const int complete = buf < limit;
        const char *end = buf;
        if (complete) ++buf;
        if (end > start && end[-1] == '\r') --end;
        const char *p = fd_prefix(start, end);
        const int adjacent = follow;
        follow = 0;
        if (quoted || fd_take(&p, end, "usertrap:   x")) {
            /* A register string may span multiple physical lines. */
            quoted = end == start || end[-1] != '"';
            continue;
        }
        if (adjacent && fd_take(&p, end, "usertrap:   called from ")) {
            unsigned long long frame;
            if (complete && fd_hex(&p, end, &frame) && p == end) {
                sb->frames[sb->nframes++] = frame;
                follow = sb->nframes < 4;
            }
            continue;
        }
        struct fd_result candidate = {0};
        if (fd_take(&p, end, "usertrap: SpringBoard[")) {
            if (!fd_pid(&p, end, sb_pid)) continue;
            if (!fd_take(&p, end, " exception ") || p == end) {
                fd_record(sb, &candidate, 0);
                continue;
            }
            if (*p++ != '1' || (p < end && *p >= '0' && *p <= '9')) continue;
            const int valid = complete && fd_access_line(p, end, &candidate);
            fd_record(sb, &candidate, valid);
            follow = sb->count == 1 && !sb->bad;
        } else if (fd_take(&p, end, "userabort: usermanagerd[") && fd_pid(&p, end, um_pid)) {
            const int valid = complete && fd_abort_line(p, end, &candidate);
            fd_record(um, &candidate, valid);
        } else if (fd_take(&p, end, "userabort: SpringBoard[") && fd_pid(&p, end, sb_pid)) {
            const int valid = complete && fd_abort_line(p, end, &candidate);
            fd_record(sb, &candidate, valid);
        } else if (fd_take(&p, end, "userabort_detail: SpringBoard[") && fd_pid(&p, end, sb_pid)) {
            struct fd_result detail = {0};
            if (complete && fd_detail_line(p, end, &detail) && sb->count == 1 && !sb->bad) {
                sb->pc = detail.pc;
                sb->lr = detail.lr;
                sb->sp = detail.sp;
                sb->fp = detail.fp;
            }
        }
    }
}

#endif
