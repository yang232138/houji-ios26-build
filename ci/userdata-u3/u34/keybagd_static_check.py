#!/usr/bin/env python3
"""Static U3.4 checks for the provisional keybagd LaunchDaemon overlay.

Reads the candidate System root and the private same-build keybagd plist only.
It never writes to the candidate root.  Optional --stage-overlay copies the
plist (exact original bytes, 0:0 0644) into a private overlay directory whose
target path is System/Library/LaunchDaemons/com.apple.mobile.keybagd.plist.
The original plist is not committed to the repository.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import stat
import sys
import tempfile
from pathlib import Path

TARGET_REL = "System/Library/LaunchDaemons/com.apple.mobile.keybagd.plist"
EXPECTED_ARGS = ["/usr/libexec/keybagd", "-t", "15"]
EXPECTED_MACHS = {"com.apple.mobile.keybagd.mach", "com.apple.mobile.keybagd.xpc"}
EXPECTED_LABEL = "com.apple.mobile.keybagd"


def load_plist(path: Path) -> dict:
    with open(path, "rb") as f:
        value = plistlib.load(f)
    if not isinstance(value, dict):
        raise ValueError("plist root is not a dictionary")
    return value


def hash_prefix_12(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:12]


def check_keybagd_plist(plist: dict) -> dict:
    mach = plist.get("MachServices") or {}
    events = (plist.get("LaunchEvents") or {}).get("com.apple.notifyd.matching") or {}
    first = events.get("com.apple.mobile.keybagd.first_unlock") or {}
    return {
        "label": plist.get("Label"),
        "label_ok": plist.get("Label") == EXPECTED_LABEL,
        "program_arguments_ok": plist.get("ProgramArguments") == EXPECTED_ARGS,
        "program_arguments_private_not_printed": True,
        "mach_services": sorted(mach),
        "mach_services_ok": set(mach) == EXPECTED_MACHS and all(v is True for v in mach.values()),
        "launch_events_ok": first.get("Notification") == "com.apple.mobile.keybagd.first_unlock",
        "launch_event_domain": "com.apple.notifyd.matching",
        "run_at_load": plist.get("RunAtLoad"),
        "on_demand": plist.get("OnDemand"),
        "user_name_absent": "UserName" not in plist,
        "group_name_absent": "GroupName" not in plist,
        "launchdaemon_scope": "System/Library/LaunchDaemons",
        "system_domain_effective_user": "root (launchd system domain; no UserName/GroupName)",
    }


def scan_launchdaemons(system_root: Path) -> dict:
    d = system_root / "System/Library/LaunchDaemons"
    files = sorted(p.name for p in d.iterdir() if p.is_file() and p.name.endswith(".plist"))
    labels: dict[str, list[str]] = {}
    machs: dict[str, list[str]] = {}
    program_users: list[str] = []
    unparsed: list[str] = []
    for name in files:
        try:
            p = load_plist(d / name)
        except Exception:
            unparsed.append(name)
            continue
        label = p.get("Label")
        if isinstance(label, str):
            labels.setdefault(label, []).append(name)
        for name_m in (p.get("MachServices") or {}):
            machs.setdefault(name_m, []).append(name)
        argv = p.get("ProgramArguments")
        program = p.get("Program")
        candidates = []
        if isinstance(argv, list) and argv:
            candidates.append(argv[0])
        if isinstance(program, str):
            candidates.append(program)
        if any(c == "/usr/libexec/keybagd" or str(c).endswith("/keybagd") for c in candidates):
            program_users.append(name)
    return {
        "plist_files": len(files),
        "parsed_plists": len(files) - len(unparsed),
        "unparsed_plists": unparsed,
        "labels": len(labels),
        "mach_names": len(machs),
        "existing_keybagd_file": "com.apple.mobile.keybagd.plist" in files,
        "existing_keybagd_label": EXPECTED_LABEL in labels,
        "label_conflicts": labels.get(EXPECTED_LABEL, []),
        "mach_conflicts": {m: machs[m] for m in sorted(EXPECTED_MACHS) if m in machs},
        "existing_keybagd_program_users": program_users,
        "all_plists_parsed": not unparsed,
    }


def parse_embedded_boot(launchd_ios: Path) -> tuple[dict, dict]:
    blob = launchd_ios.read_bytes()
    start = blob.find(b"<?xml")
    boot = None
    found = 0
    while start >= 0:
        end = blob.find(b"</plist>", start)
        if end < 0:
            break
        obj = None
        try:
            obj = plistlib.loads(blob[start:end + len(b"</plist>")])
        except Exception:
            pass
        if isinstance(obj, dict) and isinstance(obj.get("Boot"), dict):
            boot = obj["Boot"]
            found += 1
        start = blob.find(b"<?xml", end + len(b"</plist>"))
    if boot is None:
        return {"parsed": False, "boot_tasks": 0, "boot_task_count_38": False}, {}

    def task(name: str) -> dict:
        v = boot.get(name)
        return v if isinstance(v, dict) else {}

    keybag = task("keybag")
    user_init = task("usermanagerd")
    user_switch = task("usermanagerd-switch")
    flags = task("init_featureflags")
    summary = {
        "parsed": True,
        "boot_tasks": len(boot),
        "boot_task_count_38": len(boot) == 38,
        "boot_keybag_preserved": (
            keybag.get("Program") == "/usr/libexec/keybagd"
            and keybag.get("ProgramArguments") == ["keybagd", "--init"]
            and keybag.get("PerformAfterUserspaceReboot") is True
            and keybag.get("AllowCrash") is True
        ),
        "boot_usermanagerd_init_preserved": user_init.get("ProgramArguments") == ["/usr/libexec/usermanagerd", "--init"],
        "boot_usermanagerd_switch_preserved": user_switch.get("ProgramArguments") == ["/usr/libexec/usermanagerd", "--switch"],
        "boot_init_featureflags_preserved": (
            flags.get("Program") == "/usr/libexec/init_featureflags"
            and flags.get("ProgramArguments") == ["init_featureflags", "--boot"]
        ),
        "candidate_launchd_ios_size": len(blob),
        "candidate_launchd_ios_hash_prefix12": hash_prefix_12(blob),
    }
    return summary, boot


def check_lsd_system(system_root: Path) -> dict:
    p = system_root / "System/Library/LaunchDaemons/com.apple.lsd.system.plist"
    result = {
        "present": p.is_file(),
        "label_ok": False,
        "disabled_feature_flag_condition_ok": False,
        "feature_flag": "LaunchServices/system_session_lsd",
        "not_modified_by_u34": True,
    }
    if not p.is_file():
        return result
    try:
        d = load_plist(p)
    except Exception:
        return result
    dis = d.get("Disabled")
    result["label_ok"] = d.get("Label") == "com.apple.lsd.system"
    result["disabled_feature_flag_condition_ok"] = (
        isinstance(dis, dict) and dis == {
            "#IfFeatureFlagDisabled": "LaunchServices/system_session_lsd",
            "#Then": True,
            "#Else": False,
        }
    )
    return result


def stage_overlay(overlay_root: Path, source_bytes: bytes) -> dict:
    root = overlay_root.resolve()
    target = root / TARGET_REL
    # The overlay is private staging; ensure no existing component is a symlink
    # and the target is not inside anything that looks like a mount source.
    cur = root
    if cur.exists() and cur.is_symlink():
        raise RuntimeError("overlay root is a symlink")
    for part in TARGET_REL.split("/"):
        cur = cur / part
        if cur.exists() and cur.is_symlink():
            raise RuntimeError("overlay component is a symlink: " + str(cur.name))
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        if not target.is_file() or target.is_symlink():
            raise RuntimeError("existing overlay target is not a regular file")
        if target.read_bytes() != source_bytes:
            raise RuntimeError("existing overlay target differs from source plist")
    else:
        fd, tmp_name = tempfile.mkstemp(prefix=".keybagd.", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(source_bytes)
                f.flush()
                os.fsync(f.fileno())
                os.fchmod(f.fileno(), 0o644)
                os.fchown(f.fileno(), 0, 0)
            os.replace(tmp_name, target)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
    st = target.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError("staged target is not a regular file")
    if stat.S_IMODE(st.st_mode) != 0o644:
        os.chmod(target, 0o644)
    if (st.st_uid, st.st_gid) != (0, 0):
        os.chown(target, 0, 0)
    st = target.lstat()
    return {
        "staged": True,
        "target_relative_to_overlay": TARGET_REL,
        "target_mode": format(stat.S_IMODE(st.st_mode), "04o"),
        "target_uid": st.st_uid,
        "target_gid": st.st_gid,
        "target_size": st.st_size,
        "matches_source_bytes": target.read_bytes() == source_bytes,
        "sha256_prefix12": hash_prefix_12(source_bytes),
        "original_not_modified": True,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--system-root", required=True, type=Path)
    ap.add_argument("--plist", required=True, type=Path)
    ap.add_argument("--json", type=Path)
    ap.add_argument("--stage-overlay", type=Path)
    args = ap.parse_args(argv)
    system_root = args.system_root
    plist_path = args.plist
    if not system_root.is_dir():
        raise SystemExit("system root is not a directory")
    if not plist_path.is_file():
        raise SystemExit("private keybagd plist not found")
    source = plist_path.read_bytes()
    source_stat_before = plist_path.lstat()
    plist = plistlib.loads(source)
    if not isinstance(plist, dict):
        raise SystemExit("keybagd plist root is not a dictionary")

    plist_check = check_keybagd_plist(plist)
    launchdaemons = scan_launchdaemons(system_root)
    embedded, _ = parse_embedded_boot(system_root / "sbin/launchd.ios")
    lsd = check_lsd_system(system_root)
    staged = None
    if args.stage_overlay is not None:
        overlay_root = args.stage_overlay.resolve()
        try:
            system_res = system_root.resolve()
            overlay_res = overlay_root
            if overlay_res == system_res or system_res in overlay_res.parents:
                raise RuntimeError("refusing overlay inside candidate System root")
            if args.stage_overlay.is_symlink():
                raise RuntimeError("overlay root is a symlink")
            staged = stage_overlay(args.stage_overlay, source)
        except Exception as exc:
            staged = {"staged": False, "error": str(exc)}
    source_stat_after = plist_path.lstat()
    ok = (
        plist_check["label_ok"]
        and plist_check["program_arguments_ok"]
        and plist_check["mach_services_ok"]
        and plist_check["launch_events_ok"]
        and plist_check["user_name_absent"]
        and plist_check["group_name_absent"]
        and launchdaemons["all_plists_parsed"]
        and not launchdaemons["existing_keybagd_file"]
        and not launchdaemons["existing_keybagd_label"]
        and not launchdaemons["label_conflicts"]
        and not launchdaemons["mach_conflicts"]
        and not launchdaemons["existing_keybagd_program_users"]
        and embedded.get("parsed", False)
        and embedded.get("boot_keybag_preserved", False)
        and embedded.get("boot_usermanagerd_init_preserved", False)
        and embedded.get("boot_usermanagerd_switch_preserved", False)
        and embedded.get("boot_init_featureflags_preserved", False)
        and lsd["label_ok"]
        and lsd["disabled_feature_flag_condition_ok"]
    )
    if staged is not None:
        ok = ok and bool(staged.get("staged")) and bool(staged.get("matches_source_bytes"))
        ok = ok and staged.get("target_mode") == "0644" and staged.get("target_uid") == 0 and staged.get("target_gid") == 0

    xpc_plist = system_root / "System/Library/xpc/launchd.plist"
    xpc_sig = system_root / "System/Library/xpc/launchd.plist.sig"
    result = {
        "format": "houji-u34-keybagd-static-v1",
        "evidence_scope": "STATIC",
        "result": "PASS_STATIC" if ok else "FAIL_STATIC",
        "ok": ok,
        "keybagd_plist": {
            **plist_check,
            "source_size": len(source),
            "sha256_prefix12": hash_prefix_12(source),
            "source_regular_file": stat.S_ISREG(source_stat_before.st_mode),
            "original_mtime_unchanged": source_stat_before.st_mtime_ns == source_stat_after.st_mtime_ns,
            "private_source_not_committed": True,
            "source_target_owner_mode": "0:0 0644 in the private overlay; original source not modified",
        },
        "launchdaemons": launchdaemons,
        "embedded_boot": embedded,
        "lsd_system": lsd,
        "launchd_cache": {
            "xpc_launchd_plist_present": xpc_plist.exists(),
            "xpc_launchd_plist_sig_present": xpc_sig.exists(),
            "runtime_disk_fallback": "UNKNOWN (not changed or tested on device)",
        },
        "staged_overlay": staged,
        "notes": [
            "No file in the candidate System root was written.",
            "No launchd cache, feature flag, ForceEnabledServices or lsd.system plist was changed.",
            "The private keybagd plist and staged overlay are not committed.",
            "Static checks do not prove runtime loading or service success.",
        ],
    }
    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
