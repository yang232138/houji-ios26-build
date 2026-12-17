"""Add bounded xpcproxy exception telemetry after applying PAC diagnostics."""

from pathlib import Path
import sys


def insert(text, anchor, replacement):
    if text.count(anchor) != 1:
        raise ValueError(f"Expected a single source anchor: {anchor!r}")
    return text.replace(anchor, replacement)


tree = Path(sys.argv[1])
sleh = tree / "osfmk/arm64/sleh.c"
source = sleh.read_text(encoding="utf-8")
anchor = "\nstatic void\nhandle_user_breakpoint(arm_saved_state_t *state, uint64_t esr __unused)\n{"
diagnostic = r'''
#if DEVELOPMENT || DEBUG
static bool
houji_trace_xpcproxy(void)
{
	int enabled = 0;
	PE_parse_boot_argn("houji_usb_cache", &enabled, sizeof(enabled));
	if (enabled != 1) {
		return false;
	}
	extern void proc_selfname(char *, int);
	char name[32];
	proc_selfname(name, sizeof(name));
	return strcmp(name, "xpcproxy") == 0;
}

static void
houji_log_xpcproxy_state(arm_saved_state_t *state, const char *source, uint64_t esr)
{
	if (!state || !is_saved_state64(state) || !PSR64_IS_USER(get_saved_state_cpsr(state))) {
		return;
	}
	extern int proc_selfpid(void);
	const int pid = proc_selfpid();
	printf("HOUJI XPC p=%d %s esr=%llx pc=%llx lr=%llx sp=%llx fp=%llx cpsr=%x\n",
	    pid, source, (unsigned long long)esr,
	    (unsigned long long)get_saved_state_pc(state), (unsigned long long)get_saved_state_lr(state),
	    (unsigned long long)get_saved_state_sp(state), (unsigned long long)get_saved_state_fp(state),
	    (unsigned)get_saved_state_cpsr(state));
	for (unsigned reg = 0; reg < 28; reg += 4) {
		printf("HOUJI XPC p=%d %s x%u..x%u=%llx,%llx,%llx,%llx\n",
		    pid, source, reg, reg + 3,
		    (unsigned long long)get_saved_state_reg(state, reg),
		    (unsigned long long)get_saved_state_reg(state, reg + 1),
		    (unsigned long long)get_saved_state_reg(state, reg + 2),
		    (unsigned long long)get_saved_state_reg(state, reg + 3));
	}
	printf("HOUJI XPC p=%d %s x28=%llx map=%u jop_zero=%u\n", pid, source,
	    (unsigned long long)get_saved_state_reg(state, 28), (unsigned)vm_map_page_size(current_map()),
	    (unsigned)(current_task()->jop_pid == 0));
}

void houji_xpcproxy_sigtrap(unsigned code, int sender, unsigned reason, uint64_t reason_code);

void
houji_xpcproxy_sigtrap(unsigned code, int sender, unsigned reason, uint64_t reason_code)
{
	static unsigned snapshots;
	if (!houji_trace_xpcproxy() || os_atomic_inc_orig(&snapshots, relaxed) >= 2u) {
		return;
	}
	extern int proc_selfpid(void);
	printf("HOUJI XPC p=%d signal=5 code=%u sender=%d namespace=%u reason=%llx\n",
	    proc_selfpid(), code, sender, reason, (unsigned long long)reason_code);
	houji_log_xpcproxy_state(get_user_regs(current_thread()), "SIGNAL", 0);
}
#endif
'''
capture = r'''
#if DEVELOPMENT || DEBUG
	static unsigned snapshots;
	if (is_saved_state64(state) && houji_trace_xpcproxy() &&
	    os_atomic_inc_orig(&snapshots, relaxed) < 2u) {
		houji_log_xpcproxy_state(state, "BREAKPOINT", esr);
	}
#endif
'''
patched = insert(source, anchor, diagnostic + anchor + capture)
sleh.write_text(patched, encoding="utf-8")

signals = tree / "bsd/kern/kern_sig.c"
source = signals.read_text(encoding="utf-8")
anchor = "\t\texit_with_reason(p, W_EXITCODE(0, signum), (int *)NULL, TRUE, TRUE, 0, ut_exit_reason);"
capture = r'''#if defined(__arm64__) && (DEVELOPMENT || DEBUG)
		if ((signum & ~WCOREFLAG) == SIGTRAP) {
			extern void houji_xpcproxy_sigtrap(unsigned, int, unsigned, uint64_t);
			houji_xpcproxy_sigtrap((unsigned)ut->uu_code, p->si_pid,
			    ut_exit_reason ? ut_exit_reason->osr_namespace : 0,
			    ut_exit_reason ? ut_exit_reason->osr_code : 0);
		}
#endif
'''
signals.write_text(insert(source, anchor, capture + anchor), encoding="utf-8")
