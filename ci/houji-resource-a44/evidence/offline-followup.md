# A4.4 offline follow-up — no second boot

After the single authorized A4.4 boot, only offline inspection was performed.
No new image was booted, no flash/erase was issued, and no persistent state was
changed.

## Why the A4.4 snapshot had zero usermanagerd userabort lines

- The A4.1/A4.4 kernel source actually used by the built payload
  (`work/a41/pin/kernel/ios26/patches/local.patch`, the
  `HOUJI_IOS26 && (DEVELOPMENT || DEBUG)` block around lines 2201–2210)
  contains an additional, usermanagerd-specific exit-path trace:

  ```c
  if (p == current_proc() && p->p_pid <= exception_log_max_pid &&
      WTERMSIG(rv) == SIGABRT && strcmp(proc_best_name(p), "usermanagerd") == 0 &&
      !__atomic_exchange_n(&houji_usermanager_abort_seen, 1U, __ATOMIC_ACQ_REL)) {
      extern void user_abort_trace(void);
      user_abort_trace();
  }
  ```

- `exception_log_max_pid` is a writable tunable whose **default is 0**
  (`outputs/xnu-a41/osfmk__kern__exception.c:137`). The A4.4 boot arguments
  did not set it. The actual built `work/a41/artifact/kernel.macho` contains
  the strings `exception_log_max_pid`, `userabort:` and
  `Logging all exceptions where pid`, confirming the code/tunable strings are
  in that payload; it is not a newly missing kernel feature.
- The normal `__pthread_kill(SIGABRT)` hook is what produced lsd's 16
  `userabort: lsd[...]` lines. The usermanagerd exit hook is a separate
  first-abort-only trace. Since its guard was left at 0, **U0 usermanagerd=0
  is consistent with that gated hook never being enabled** and does not mean
  `usermanagerd` lacked a kernel-visible abort path. The exact reason its
  normal __pthread_kill hook did not print is still unproven.
- Additional caveat: A4.4 read kmsgbuf at ~230 s. The first usermanagerd
  abort was at ~131.7 s. Even with the exit hook enabled, the next round
  should snapshot early (at the first visibility/lifecycle window) as well as
  late, so ring-buffer rollover cannot erase the trace.
- Before using it next time, verify the accepted TUNABLE boot-arg spelling in
  preflight/gate (the A4.4 boot args intentionally did not include it, so the
  exact injection syntax remains to be validated). This is an existing
  kernel diagnostic switch, not a new kernel build.

## Offline file/strings checks (same root HFS; no new runtime evidence)

An additional read-only HFS mount of `work/a44/system-a44.hfs` confirmed:

- `/usr/libexec/usermanagerd` exists.
- `/usr/lib/system/libsystem_containermanager.dylib` exists.
- **No** containermanagerd / containermanagerd_system executable and **no**
  containermanager LaunchDaemon plist is present. Mentioned files only include
  `/usr/libexec/usermanagerd` and
  `/System/Library/LaunchDaemons/com.apple.mobile.usermanagerd.plist` in the
  matching search.
- `usermanagerd` strings include:
  `Daemon failed to load persona manifest.`,
  `Failed to load persona manifest`, `_gPersonaManager == nil`,
  `/private/var/PersonaVolumes`, `/private/var/keybags/persona.kb`,
  `/private/var/mobile/Library/Preferences/com.apple.migration.plist`, etc.
  These support the historical observation that its boot path is
  persona/manifest sensitive, but they are not an A4.4 stack and cannot be
  presented as the runtime cause. No new phone-side evidence was produced.

## Next-round capture/fix suggestions (not executed)

1. Keep the A4.1 kernel and try boot arg `exception_log_max_pid` with a value
   such as 1000 after proving the accepted syntax; capture kmsgbuf **early**
   after the usermanagerd exit and again later. This should exercise the
   existing first-usermanagerd-exit `user_abort_trace` without a rebuild.
2. Update the helper to preserve both early and late `userabort` samples.
3. Capture the container error/return code first and distinguish invalid
   persona from a missing containermanagerd service. Earlier attempts added
   the original containermanagerd daemon plus jobs and it repeatedly
   crashed; simply adding it again is not a justified mono-causal fix.
4. For the lsd container failure, save the return value/errno and
   `container_error_copy_unlocalized_description` text in the same round;
   the current A4.4 U trace does not contain them.

## Round-2 offline additions

- Official XNU lifecycle documentation confirms `TUNABLE_WRITEABLE` variables
  are parsed from boot arguments using their key string. The key here is
  exactly `exception_log_max_pid`; a boot arg such as
  `exception_log_max_pid=1000` is the intended next diagnostic injection.
  This still has to be carried through the A4.5 preflight/gate allowed
  boot_args delta.
- `llvm-nm -u` on the original A4.4 `/usr/libexec/usermanagerd` lists both
  `_abort` and `_abort_with_reason` (plus `__os_assert_log`, `_exit`). The
  binary contains both a normal `__pthread_kill`-style abort import and a
  reason-carrying abort import. We have no runtime return address, so we
  cannot say which one its first SIGABRT used. This reinforces that the
  correct next step is the existing exit-path `user_abort_trace` plus an
  early kmsgbuf snapshot; it is not justified to conclude that usermanagerd
  had no abort trace because it was killed externally.
- K80 history (same 23G90 build) parsed an lsd `.ips` crash at
  `_LSServerMain -> -[_LSDefaults preSydroFSecurePreferencesFileURL] ->
  -[_LSDefaults userContainerURL]` and attributed it to SYSTEM_PROXY/persona
  invalid-container results (INVALID_PERSONA). The A4.4 anonymous
  CoreServices stack sits between `__LSServerMain` and `_abort`, calls the
  container query APIs including `container_query_set_persona_unique_string`,
  and is therefore fully consistent with that historical `userContainerURL`
  failure. The private symbol names in this build are literally `<redacted>`,
  so this is a strong historical mapping, not an independently resolved
  Objective-C method name.
- Consequence: the next minimal test must distinguish **invalid persona /
  SYSTEM_PROXY** from **missing containermanagerd service or container dirs**.
  Merely adding containermanagerd cannot be declared the fix; earlier
  same-project attempts (attempt14–18) added containermanagerd and it itself
  repeatedly crashed, while K80 only cleared the lsd path with a persona
  handling change (a K80-specific kernel patch that must not be blindly
  copied to houji). The A4.4 stack gives the target function and API family,
  not the returned container error code.
- No second boot was performed; all statements above are offline evidence.

The raw offline script is `work/a44/offline-followup.sh`; it is local tooling
and not required to interpret the JSON evidence.
