"""Add bounded user PAC telemetry to the assembled development kernel."""

from pathlib import Path
import sys


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise SystemExit(f'PAC diagnostics anchor changed: {old[:80]!r}')
    return source.replace(old, new)


tree = Path(sys.argv[1])
sleh = tree / 'osfmk/arm64/sleh.c'
source = sleh.read_text(encoding='utf-8')

# Keep the existing early fault summary and omit key-register contents.
old = '''\t\t\tuint64_t ia, ga;
\t\t\t__asm__ volatile ("mrs %0, APIAKeyLo_EL1" : "=r" (ia));
\t\t\t__asm__ volatile ("mrs %0, APGAKeyLo_EL1" : "=r" (ga));
\t\t\tsnprintf(line, sizeof(line), "hakios: user exception esr=0x%llx far=0x%lx pc=0x%llx lr=0x%llx sp=0x%llx iaLo=%llx\\n",
\t\t\t    esr, far, get_saved_state_pc(state), get_saved_state_lr(state), get_saved_state_sp(state), ia);
\t\t\tloader_log_line(line);
\t\t\t(void)ga;'''
new = '''\t\t\tsnprintf(line, sizeof(line), "hakios: user exception esr=0x%llx far=0x%lx pc=0x%llx lr=0x%llx sp=0x%llx\\n",
\t\t\t    esr, far, get_saved_state_pc(state), get_saved_state_lr(state), get_saved_state_sp(state));
\t\t\tloader_log_line(line);'''
source = replace_once(source, old, new)

start = source.index('\nhandle_pac_fail(arm_saved_state_t *state, uint64_t esr)\n')
end = source.index('\n#endif /* __has_feature(ptrauth_calls) */', start)
anchor = '\tcodes[1] = instr;'
diagnostic = '''#if defined(HOUJI_IOS26) && (DEVELOPMENT || DEBUG)
\tint cache_probe = 0;
\tPE_parse_boot_argn("houji_usb_cache", &cache_probe, sizeof(cache_probe));
\tstatic unsigned houji_pac_faults;
\tif (cache_probe == 1 && os_atomic_inc_orig(&houji_pac_faults, relaxed) < 12u) {
\t\textern int proc_selfpid(void);
\t\tconst int pid = proc_selfpid();
\t\tprintf("HOUJI PAC1 p=%d esr=%llx insn=%08x pc=%llx lr=%llx sp=%llx cpsr=%x\\n",
\t\t    pid, (unsigned long long)esr, instr, (unsigned long long)get_saved_state_pc(state),
\t\t    (unsigned long long)get_saved_state_lr(state), (unsigned long long)get_saved_state_sp(state),
\t\t    (unsigned)get_saved_state_cpsr(state));
\t\tprintf("HOUJI PAC2 p=%d x16=%llx x17=%llx physical=%u map=%u signed=%u jop_match=%u jop_zero=%u\\n",
\t\t    pid, (unsigned long long)get_saved_state_reg(state, 16),
\t\t    (unsigned long long)get_saved_state_reg(state, 17), (unsigned)PAGE_SIZE,
\t\t    (unsigned)vm_map_page_size(current_map()), (unsigned)task_sign_pointers(current_task()),
\t\t    (unsigned)(current_thread()->machine.jop_pid == current_task()->jop_pid),
\t\t    (unsigned)(current_task()->jop_pid == 0));
\t}
#endif

'''
source = source[:start] + replace_once(source[start:end], anchor, diagnostic + anchor) + source[end:]
sleh.write_text(source, encoding='utf-8')
