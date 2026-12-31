#!/usr/bin/env python3
"""Apply the U3.4 incremental overlay to a disposable synthetic HFSX image.

This test never opens a candidate image or a phone.  It creates a 64 MiB
case-sensitive, non-journaled HFSX filesystem in /var/tmp, creates the empty
directories that the candidate Data already has (from the sanitized
classification, no file contents), extracts the small directory-only overlay
into it, verifies metadata, unmounts, runs fsck.hfsplus read-only, remounts
read-only, and verifies again.

Requires Linux/WSL as root with hfsprogs (mkfs.hfsplus, fsck.hfsplus) and a
kernel that can mount hfsplus read-write.  It is a host simulation, not an
XNU or device test.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import seed_tool as st  # noqa: E402


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True)


def mount_hfs(image: Path, mnt: Path, opts: str) -> subprocess.CompletedProcess:
    return run(["mount", "-t", "hfsplus", "-o", opts, str(image), str(mnt)])


def umount(mnt: Path) -> subprocess.CompletedProcess:
    return run(["umount", str(mnt)])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--classification", required=True, type=Path)
    ap.add_argument("--tar", required=True, type=Path)
    ap.add_argument("--json", type=Path)
    ap.add_argument("--size-mib", type=int, default=64)
    args = ap.parse_args(argv)
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise SystemExit("this synthetic HFSX test must run as root")
    cls = json.loads(args.classification.read_text(encoding="utf-8"))
    if cls.get("format") != "houji-u34-classification-v1":
        raise SystemExit("unexpected classification format")
    tar_path = args.tar
    if not tar_path.is_file():
        raise SystemExit("tar not found")

    result: dict = {
        "format": "houji-u34-synthetic-hfsx-result-v1",
        "evidence_scope": "HOST-SIMULATION",
        "image": {
            "size_mib": args.size_mib,
            "case_sensitive": True,
            "journaled": False,
            "created_from": "synthetic empty image, not a candidate/copy",
            "removed_after_test": True,
        },
        "started_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ok": False,
        "steps": {},
    }
    tmp = Path(tempfile.mkdtemp(prefix="houji34-hfsx-", dir="/var/tmp"))
    image = tmp / "synthetic.hfsx"
    mnt = tmp / "mnt"
    mnt.mkdir(mode=0o700)
    mounted_rw = False
    mounted_ro = False
    try:
        with open(image, "wb") as f:
            f.truncate(args.size_mib * 1024 * 1024)
        r = run(["/sbin/mkfs.hfsplus", "-s", "-v", "HOUJI34SYNTH", str(image)])
        result["steps"]["mkfs"] = {"returncode": r.returncode, "ok": r.returncode == 0}
        if r.returncode != 0:
            raise RuntimeError("mkfs.hfsplus failed: " + r.stderr.strip())
        r = mount_hfs(image, mnt, "rw,loop,nosuid,nodev,noatime")
        result["steps"]["mount_rw"] = {"returncode": r.returncode, "ok": r.returncode == 0}
        if r.returncode != 0:
            raise RuntimeError("rw mount failed: " + r.stderr.strip())
        mounted_rw = True

        existing = [e for e in cls["entries"] if e.get("action") == "keep_existing" and e.get("type") == "d"]
        for e in sorted(existing, key=lambda x: (x["path"].count("/"), x["path"])):
            if not e["path"]:
                continue
            p = mnt / st.safe_rel(e["path"])
            p.mkdir(parents=True, exist_ok=True)
            os.chown(p, int(e["uid"]), int(e["gid"]))
            os.chmod(p, int(e["mode"], 8))
        root_e = next(e for e in existing if e["path"] == "")
        os.chown(mnt, int(root_e["uid"]), int(root_e["gid"]))
        os.chmod(mnt, int(root_e["mode"], 8))
        result["steps"]["create_empty_existing_dirs"] = {
            "count": len(existing),
            "file_contents_copied": 0,
            "ok": True,
        }
        before = st.verify_tree(mnt, cls)
        result["steps"]["verify_before_overlay"] = {
            "checked": before["checked"],
            "failures": len(before["failures"]),
            "ok": before["ok"],
        }
        if before["ok"]:
            raise RuntimeError("overlay dirs unexpectedly already present")

        # Record existing parent metadata to prove the incremental tar leaves
        # those real-seed-like directories untouched.
        shadow_names = ["mobile", "mobile/Library", "db", "tmp", "containers", "keybags", "keybags/backup", "root", "Library"]
        def stat_spot() -> dict:
            out = {}
            for rel in shadow_names:
                s = (mnt / rel).stat()
                out[rel] = {"mode": format(stat.S_IMODE(s.st_mode), "04o"), "uid": s.st_uid, "gid": s.st_gid}
            return out
        shadow_before = stat_spot()

        with tarfile.open(tar_path, "r") as tf:
            members = tf.getmembers()
            for m in members:
                if not (m.isdir() or (m.isfile() and m.name == st.MARKER)):
                    raise RuntimeError("overlay tar contains a non-directory/non-marker member")
            if not members or members[-1].name != st.MARKER:
                raise RuntimeError("marker is not the last tar member")
            try:
                tf.extractall(mnt, numeric_owner=True, filter="fully_trusted")
            except TypeError:
                tf.extractall(mnt, numeric_owner=True)
        result["steps"]["extract_overlay_tar"] = {
            "members": len(members),
            "directories": sum(1 for m in members if m.isdir()),
            "regular_files": sum(1 for m in members if m.isfile()),
            "marker_last": True,
            "ok": True,
        }
        after = st.verify_tree(mnt, cls)
        result["steps"]["verify_after_overlay"] = {"checked": after["checked"], "failures": after["failures"][:10], "ok": after["ok"]}
        if not after["ok"]:
            raise RuntimeError("verify failed after overlay extraction")
        shadow_after = stat_spot()
        result["steps"]["existing_parents_unchanged"] = {
            "checked": len(shadow_names),
            "ok": shadow_before == shadow_after,
            "names": shadow_names,
        }
        if shadow_before != shadow_after:
            raise RuntimeError("existing parent metadata changed")

        spot_names = ["Keychains", "PersonaVolumes", "mobile/Documents", "mobile/tmp",
                      "containers/Bundle", "db/lsd"]
        entry_by_path = {e["path"]: e for e in cls["entries"]}
        spot_out = {}
        for rel in spot_names:
            e = entry_by_path.get(rel)
            if e is None or e.get("action") != "create_directory":
                raise RuntimeError("spot-check path is not actionable in this classification: " + rel)
            want = (int(e["mode"], 8), int(e["uid"]), int(e["gid"]))
            s = (mnt / rel).stat()
            got = (stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid)
            spot_out[rel] = {
                "mode": format(got[0], "04o"),
                "uid": got[1],
                "gid": got[2],
                "matches_classification": got == want,
            }
            if got != want:
                raise RuntimeError("metadata mismatch on synthetic HFSX: " + rel)
        mk = (mnt / st.MARKER).stat()
        mk_fd = os.open(mnt / st.MARKER, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            mk_content = os.read(mk_fd, 64)
        finally:
            os.close(mk_fd)
        marker_ok = (
            stat.S_ISREG(mk.st_mode) and stat.S_IMODE(mk.st_mode) == st.MARKER_MODE
            and (mk.st_uid, mk.st_gid, mk.st_nlink) == (0, 0, 1) and mk_content == st.MARKER_CONTENT
        )
        result["steps"]["spot_metadata"] = {"entries": spot_out, "marker_ok": marker_ok}
        if not marker_ok:
            raise RuntimeError("marker check failed on synthetic HFSX")

        reapplied = st.apply_manifest(mnt, cls)
        result["steps"]["repeat_apply"] = {
            "created": reapplied["created"],
            "existing": reapplied["existing"],
            "marker": reapplied["marker"],
            "ok": reapplied["created"] == 0 and reapplied["marker"] == "existing",
        }
        if not result["steps"]["repeat_apply"]["ok"]:
            raise RuntimeError("repeat apply was not idempotent")

        os.sync()
        r = umount(mnt)
        result["steps"]["umount_rw"] = {"returncode": r.returncode, "ok": r.returncode == 0}
        if r.returncode != 0:
            raise RuntimeError("umount after rw failed: " + r.stderr.strip())
        mounted_rw = False

        r = run(["/sbin/fsck.hfsplus", "-fn", str(image)])
        ok_line = "appears to be OK" in (r.stdout + r.stderr)
        result["steps"]["fsck_readonly"] = {
            "returncode": r.returncode,
            "appears_ok": ok_line,
            "ok": r.returncode == 0 and ok_line,
        }
        if not result["steps"]["fsck_readonly"]["ok"]:
            raise RuntimeError("fsck.hfsplus -fn failed after overlay")

        r = mount_hfs(image, mnt, "ro,loop,nosuid,nodev,noexec,noatime")
        result["steps"]["mount_ro"] = {"returncode": r.returncode, "ok": r.returncode == 0}
        if r.returncode != 0:
            raise RuntimeError("ro mount failed: " + r.stderr.strip())
        mounted_ro = True
        ro = st.verify_tree(mnt, cls)
        result["steps"]["verify_readonly_remount"] = {"checked": ro["checked"], "failures": ro["failures"][:10], "ok": ro["ok"]}
        if not ro["ok"]:
            raise RuntimeError("verify failed after read-only remount")
        r = umount(mnt)
        result["steps"]["umount_ro"] = {"returncode": r.returncode, "ok": r.returncode == 0}
        if r.returncode != 0:
            raise RuntimeError("umount after ro failed: " + r.stderr.strip())
        mounted_ro = False

        result["ok"] = True
    except Exception as exc:
        result["error"] = type(exc).__name__ + ": " + str(exc)[:300]
    finally:
        if mounted_ro:
            umount(mnt)
        if mounted_rw:
            umount(mnt)
        shutil.rmtree(tmp, ignore_errors=True)
        result["finished_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if args.json is not None:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
