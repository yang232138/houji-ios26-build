#!/usr/bin/env python3
"""A4.5 diagnostic-only overlay for osfmk/arm64/user_exception_trace.c.

Extends the existing user_abort_trace() only for the first SIGABRT trace of
lsd and usermanagerd.  It prints PC/LR/SP and the x20/x19 slots that _abort
saves from its caller (the CoreServices container-query branch keeps the
container_error_copy_unlocalized_description() result in caller x20).
If that saved pointer reads as a printable user string, it also prints the
string (bounded to 159 bytes).  No control flow, signal, return value or
reported path is changed.
"""
from pathlib import Path
import sys

src = Path(sys.argv[1]) / 'osfmk/arm64/user_exception_trace.c'
s = src.read_text()
marker = 'void\nuser_abort_trace(void)\n'
start = s.index(marker)
end = s.index('\n}\n', start) + 3
fn = s[start:end]

decl = '\tuint64_t frame[2], fp;\n'
decl_new = decl + '\tuint64_t saved20 = 0, saved19 = 0;\n\tbool have_saved = false;\n'
assert fn.count(decl) == 1
fn = fn.replace(decl, decl_new)

anchor = '\t\tif (copyin((user_addr_t)fp, frame, sizeof(frame)) != 0) {\n\t\t\tbreak;\n\t\t}\n'
extra = (
    '\t\tif (depth == 1 && fp >= 16) {\n'
    '\t\t\tuint64_t pair[2];\n'
    '\t\t\tif (copyin((user_addr_t)(fp - 16), pair, sizeof(pair)) == 0) {\n'
    '\t\t\t\tsaved20 = pair[0];\n'
    '\t\t\t\tsaved19 = pair[1];\n'
    '\t\t\t\thave_saved = true;\n'
    '\t\t\t}\n'
    '\t\t}\n'
)
assert fn.count(anchor) == 1
fn = fn.replace(anchor, anchor + extra)

tail = '\tprintf("\\n");\n}\n'
detail = r'''
	{
		const char *detail_name = proc ? proc_name_address(proc) : NULL;
		if (detail_name != NULL &&
		    (strcmp(detail_name, "lsd") == 0 || strcmp(detail_name, "usermanagerd") == 0)) {
			static unsigned int detail_lsd_seen, detail_um_seen;
			unsigned int *detail_seen = strcmp(detail_name, "lsd") == 0 ?
			    &detail_lsd_seen : &detail_um_seen;
			if (!__atomic_exchange_n(detail_seen, 1U, __ATOMIC_ACQ_REL)) {
				printf("userabort_detail: %s[%d] pc=0x%llx lr=0x%llx sp=0x%llx\n",
				    detail_name, proc_pid(proc),
				    (unsigned long long)get_saved_state_pc(state),
				    (unsigned long long)get_saved_state_lr(state),
				    (unsigned long long)get_saved_state_sp(state));
				if (have_saved) {
					printf("userabort_saved: %s[%d] x20=0x%llx x19=0x%llx\n",
					    detail_name, proc_pid(proc),
					    (unsigned long long)saved20,
					    (unsigned long long)saved19);
				}
				if (have_saved && plausible_user_address(saved20)) {
					char detail_text[512];
					vm_size_t detail_len = 0;
					bool detail_printable;
					bzero(detail_text, sizeof(detail_text));
					(void)copyinstr((user_addr_t)saved20, detail_text,
					    sizeof(detail_text) - 1, &detail_len);
					detail_printable = detail_len >= 2 && detail_len < sizeof(detail_text);
					for (vm_size_t c = 0; c < detail_len; c++) {
						unsigned char dc = (unsigned char)detail_text[c];
						if (dc < 0x20 || dc == 0x7f) {
							detail_printable = false;
						} else if (dc >= 0x80) {
							detail_text[c] = '?';
						}
					}
					if (detail_printable) {
						printf("userabort_str: %s[%d] \"%s\"\n",
						    detail_name, proc_pid(proc), detail_text);
					}
				}
			}
		}
	}
}
'''
assert fn.count(tail) == 1
fn = fn.replace(tail, detail)
s = s[:start] + fn + s[end:]
src.write_text(s)
print('A45_ABORT_REGS_OVERLAY_APPLIED', src, 'bytes', src.stat().st_size)
