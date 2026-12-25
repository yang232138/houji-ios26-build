#!/usr/bin/env python3
"""A4.8 diagnostic-only overlay for osfmk/arm64/user_exception_trace.c.

Extends the existing user_abort_trace() only for the first SIGABRT trace of
lsd and usermanagerd.  It prints PC/LR/SP, the caller's saved x20/x19 slots,
the still-live saved-state x21-x24, and a bounded 128-byte copyin preview of
the x20 pointer.  The 128-byte preview is for diagnosing a possible freed
container-error description: the A4.6 exit hook found no printable C string
at x20.  No control flow, signal, return value or abort path is changed.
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
detail = r'''	printf("\n");
	{
		const char *detail_name = proc ? proc_name_address(proc) : NULL;
		if (detail_name != NULL) {
			static unsigned int detail_seen[7];
			int detail_index = -1;
			if (strcmp(detail_name, "lsd") == 0) detail_index = 0;
			else if (strcmp(detail_name, "usermanagerd") == 0) detail_index = 1;
			else if (strcmp(detail_name, "SpringBoard") == 0) detail_index = 2;
			else if (strcmp(detail_name, "backboardd") == 0) detail_index = 3;
			else if (strcmp(detail_name, "runningboardd") == 0) detail_index = 4;
			else if (strcmp(detail_name, "containermanagerd") == 0) detail_index = 5;
			else if (strcmp(detail_name, "containermanagerd_system") == 0) detail_index = 6;
			if (detail_index >= 0 &&
			    __atomic_fetch_add(&detail_seen[detail_index], 1U, __ATOMIC_ACQ_REL) < 2U) {
				printf("userabort_detail: %s[%d] pc=0x%llx lr=0x%llx sp=0x%llx fp=0x%llx\n",
				    detail_name, proc_pid(proc),
				    (unsigned long long)get_saved_state_pc(state),
				    (unsigned long long)get_saved_state_lr(state),
				    (unsigned long long)get_saved_state_sp(state),
				    (unsigned long long)get_saved_state_fp(state));
				printf("userabort_gregs: %s[%d] x21=0x%llx x22=0x%llx x23=0x%llx x24=0x%llx\n",
				    detail_name, proc_pid(proc),
				    (unsigned long long)get_saved_state_reg(state, 21),
				    (unsigned long long)get_saved_state_reg(state, 22),
				    (unsigned long long)get_saved_state_reg(state, 23),
				    (unsigned long long)get_saved_state_reg(state, 24));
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
					{
						unsigned char rawbytes[128];
						unsigned got = 0, printable = 0, run = 0, best = 0;
						for (unsigned off = 0; off < sizeof(rawbytes); off += 32) {
							if (copyin((user_addr_t)(saved20 + off),
							    rawbytes + off, 32) != 0) break;
							got += 32;
						}
						if (got > 0) {
							printf("userabort_raw: %s[%d] n=%u ",
							    detail_name, proc_pid(proc), got);
							for (unsigned i = 0; i < got && i < 64; i++) {
								printf("%02x", rawbytes[i]);
							}
							printf("\n");
							for (unsigned i = 0; i < got; i++) {
								if (rawbytes[i] >= 0x20 && rawbytes[i] < 0x7f) {
									run++;
									if (run >= 4) printable = 1;
									if (run > best) best = run;
								} else {
									run = 0;
								}
							}
							if (printable) {
								char rawsan[129];
								for (unsigned i = 0; i < got; i++) {
									unsigned char dc = rawbytes[i];
									rawsan[i] = (dc >= 0x20 && dc < 0x7f) ? (char)dc : '.';
								}
								rawsan[got] = '\0';
								printf("userabort_heap: %s[%d] best=%u \"%s\"\n",
								    detail_name, proc_pid(proc), best, rawsan);
							}
						}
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

# A4.8 second ustacks target: capture lsd's main thread in the same one-shot
# sample as the existing usermanagerd target.
anchor = 'static char ustacks_name[32];\n'
assert s.count(anchor) == 1
s = s.replace(anchor, anchor + 'static char ustacks_name2[32];\n')
anchor2 = '''\tfor (unsigned i = 0; i < count; i++) {
\t\tstruct proc *proc = get_bsdtask_info(found[i]);

\t\tif (proc != NULL) {
\t\t\tustacks_task(found[i], proc);
\t\t}
\t\ttask_deallocate(found[i]);
\t}
again:
'''
assert s.count(anchor2) == 1
extra2 = '''\tif (ustacks_name2[0] != 0) {
\t\tcount = 0;
\t\tlck_mtx_lock(&tasks_threads_lock);
\t\tqueue_iterate(&tasks, task, task_t, tasks) {
\t\t\tstruct proc *proc = get_bsdtask_info(task);
\t\t\tif (count < 8 && proc != NULL &&
\t\t\t    strncmp(proc_name_address(proc), ustacks_name2, sizeof(ustacks_name2)) == 0) {
\t\t\t\ttask_reference(task);
\t\t\t\tfound[count++] = task;
\t\t\t}
\t\t}
\t\tlck_mtx_unlock(&tasks_threads_lock);
\t\tif (count == 0) printf("ustacks: no process called %s\\n", ustacks_name2);
\t\tfor (unsigned i = 0; i < count; i++) {
\t\t\tstruct proc *proc = get_bsdtask_info(found[i]);
\t\t\tif (proc != NULL) ustacks_task(found[i], proc);
\t\t\ttask_deallocate(found[i]);
\t\t}
\t}
again:
'''
s = s.replace(anchor2, extra2)
anchor3 = '\tPE_parse_boot_argn("ustacks_count", &ustacks_count, sizeof(ustacks_count));\n'
assert s.count(anchor3) == 1
s = s.replace(anchor3, anchor3 + '\tPE_parse_boot_argn("ustacks2", ustacks_name2, sizeof(ustacks_name2));\n')
src.write_text(s)
print('A48_ABORT_REGS_OVERLAY_APPLIED', src, 'bytes', src.stat().st_size)
