#!/usr/bin/env python3
"""U3.4 Data seed classification and small, metadata-preserving overlay builder.

Inputs are read-only trees extracted from the candidate System/Data volumes (or
small synthetic trees in tests).  This tool never opens an image or a device
for writing.  --apply only accepts an existing disposable directory tree.
"""
from __future__ import annotations

import argparse
import csv
import errno
import io
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path, PurePosixPath

MARKER = ".houji34-data-v1"
MARKER_CONTENT = b"HOUJI34 HFSX DATA V1\n"
MARKER_MODE = 0o600

# Relative to /private/var.  These are from the K80 fresh-data reference
# (prepare-fresh-data.py / README-fresh-data.md), not device identities.
K80_SELECTED = {
    "PersonaVolumes": (0o755, 0, 0, "usermanagerd references /private/var/PersonaVolumes; K80 fixture uses 0:0 0755; houji runtime still requires verification"),
    "mobile/Documents": (0o755, 501, 501, "K80 23G90 fixture; user Documents directory"),
    "mobile/tmp": (0o1777, 501, 501, "K80 23G90 fixture; sticky user tmp"),
    "containers/Bundle": (0o755, 33, 33, "K80 fresh-data fixture; 23G90 global bundle owner is _installd (houji passwd uid/gid 33:33)"),
    "containers/Data/System": (0o755, 0, 0, "K80 session fixture; system container data"),
    "mobile/Containers": (0o755, 0, 501, "K80 23G90 fixture; existing houji seed uses 501:501 and is preserved as-is"),
    "keybags/backup": (0o700, 0, 0, "K80 fresh-data fixture; keybag backup directory"),
    "containers/Shared/SystemGroup": (0o755, 0, 0, "K80 session fixture; shared system group parent"),
    "containers": (0o755, 0, 0, "K80 session fixture; container root"),
    "Library": (0o755, 0, 0, "K80 session fixture; /private/var/Library"),
}
# K80 also creates these from its upstream fixture, but houji 23G90 has no
# same-build evidence that they are required (iOS 26 uses DarwinDirectory here).
K80_REFERENCE_ONLY = {
    "db/dslocal": (0o755, 0, 0),
    "db/dslocal/nodes": (0o755, 0, 0),
    "db/dslocal/nodes/Default": (0o755, 0, 0),
    "db/dslocal/nodes/Default/users": (0o755, 0, 0),
    "db/dslocal/nodes/Default/groups": (0o755, 0, 0),
    "db/dslocal/nodes/Default/config": (0o755, 0, 0),
    "preboot": (0o755, 0, 0),
}

VAR_MOUNT = "/private/var"


class SeedError(RuntimeError):
    pass


def safe_rel(path: str) -> str:
    if not isinstance(path, str) or not path or "\x00" in path or "\\" in path:
        raise SeedError(f"unsafe relative path: {path!r}")
    p = PurePosixPath(path)
    if p.is_absolute() or any(part in ("", ".", "..") for part in p.parts):
        raise SeedError(f"path escape rejected: {path!r}")
    return p.as_posix()


def _kind(mode: int) -> str:
    if stat.S_ISDIR(mode):
        return "d"
    if stat.S_ISLNK(mode):
        return "l"
    if stat.S_ISREG(mode):
        return "f"
    return "?"


def _mode_octal(mode: int) -> str:
    return format(stat.S_IMODE(mode), "04o")


def parse_var_skel(text: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        f = line.split("\t")
        if f[0] == "l" and len(f) == 3:
            target, path = f[1], f[2]
            meta = {"type": "l", "target": target, "origin": "var.skel"}
        elif len(f) in (5, 6) and f[0] in ("d", "f"):
            meta = {
                "type": f[0],
                "mode": int(f[1], 8),
                "uid": int(f[2], 10),
                "gid": int(f[3], 10),
                "origin": "var.skel",
            }
            path = f[4]
        else:
            raise SeedError(f"var.skel line {lineno}: unsupported record")
        if path == VAR_MOUNT:
            rel = ""
        elif path.startswith(VAR_MOUNT + "/"):
            rel = safe_rel(path[len(VAR_MOUNT) + 1:])
        else:
            raise SeedError(f"var.skel line {lineno}: outside {VAR_MOUNT}: {path!r}")
        if rel in out:
            raise SeedError(f"var.skel duplicate path: {rel!r}")
        out[rel] = meta
    return out


def scan_tree(root: Path) -> tuple[dict[str, dict], dict]:
    root = Path(root)
    if not root.is_dir() or root.is_symlink():
        raise SeedError(f"input tree is not a real directory: {root}")
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode):
        raise SeedError(f"input tree is not a directory: {root}")
    out: dict[str, dict] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, topdown=True):
        base = Path(dirpath)
        # os.walk puts symlinks-to-directories in dirnames but does not recurse.
        for name in dirnames + filenames:
            p = base / name
            ls = p.lstat()
            rel = p.relative_to(root).as_posix()
            rec = {"type": _kind(ls.st_mode), "origin": "data"}
            if rec["type"] == "l":
                rec["target"] = os.readlink(p)
            else:
                rec.update(mode=stat.S_IMODE(ls.st_mode), uid=st_uid(ls), gid=st_gid(ls))
            out[safe_rel(rel)] = rec
    rootmeta = {"type": "d", "mode": stat.S_IMODE(st.st_mode), "uid": st_uid(st), "gid": st_gid(st)}
    return out, rootmeta


def st_uid(st: os.stat_result) -> int:
    return int(st.st_uid)


def st_gid(st: os.stat_result) -> int:
    return int(st.st_gid)


def _record(path: str, meta: dict, source: str, action: str, category: str, evidence: str) -> dict:
    rec = {"path": path, "type": meta.get("type", "?"), "source": source, "action": action,
           "category": category, "evidence": evidence}
    if "mode" in meta:
        rec["mode"] = _mode_octal(meta["mode"])
        rec["uid"] = meta["uid"]
        rec["gid"] = meta["gid"]
    if "target" in meta:
        rec["target"] = meta["target"]
    return rec


def _same_meta(a: dict, b: dict) -> bool:
    if a.get("type") != b.get("type"):
        return False
    if a.get("type") == "l":
        return a.get("target") == b.get("target")
    return (a.get("mode"), a.get("uid"), a.get("gid")) == (b.get("mode"), b.get("uid"), b.get("gid"))


def classify(system_root: Path, data_root: Path) -> dict:
    skel_path = Path(system_root) / "redwood/etc/var.skel"
    skel = parse_var_skel(skel_path.read_text(encoding="utf-8"))
    data, rootmeta = scan_tree(Path(data_root))
    entries: list[dict] = []
    entries.append(_record("", rootmeta, "data", "keep_existing", "present_keep",
                           "Data root (/private/var) exists; metadata is not changed by this tool"))

    # All var.skel entries.  No file template or symlink is copied by default.
    for rel in sorted(p for p in skel if p):
        meta = skel[rel]
        if rel in data:
            d = data[rel]
            if _same_meta(meta, d):
                entries.append(_record(rel, meta, "var.skel", "keep_existing", "present_match",
                                       "same path/type/mode/uid/gid as var.skel; preserve existing"))
            else:
                entries.append(_record(rel, d, "data", "keep_existing", "present_metadata_mismatch",
                                       "existing Data metadata differs from var.skel; preserved, requires runtime review"))
            continue
        if meta["type"] == "d":
            if rel == "MobileAsset" or rel.startswith("MobileAsset/"):
                entries.append(_record(rel, meta, "var.skel", "skip", "defer_asset_tree",
                                       "same-root MobileAsset directory; asset tree is not needed for the U3.4 early chain"))
            else:
                entries.append(_record(rel, meta, "var.skel", "create_directory", "create_same_root_dir",
                                       "empty directory from same-build var.skel; no file content or device identity copied"))
        elif meta["type"] == "f":
            cat = "defer_file_template"
            if rel.startswith("MobileAsset/"):
                cat = "defer_asset_file"
            entries.append(_record(rel, meta, "var.skel", "skip", cat,
                                   "file template/runtime preference; not copied into the U3.4 minimal seed"))
        elif meta["type"] == "l":
            entries.append(_record(rel, meta, "var.skel", "skip", "defer_symlink_runtime",
                                   "var.skel symlink; its target or setup is runtime/service-specific in this phase"))

    # Existing Data entries not in var.skel are never removed.
    for rel in sorted(p for p in data if p not in skel and p != MARKER):
        entries.append(_record(rel, data[rel], "data", "keep_existing", "present_keep_extra",
                               "existing Data entry not in var.skel; preserved"))

    # K80 reference directories that are already present are recorded as
    # reference-present, without overwriting their metadata.
    for rel, (mode, uid, gid, why) in sorted(K80_SELECTED.items()):
        meta = {"type": "d", "mode": mode, "uid": uid, "gid": gid}
        if rel in data or rel in skel:
            # Already represented once by the data/var.skel pass.
            continue
        entries.append(_record(rel, meta, "k80_reference", "create_directory", "create_k80_reference_dir",
                               why + "; reference metadata is HYPOTHESIS for houji"))
    for rel, (mode, uid, gid) in sorted(K80_REFERENCE_ONLY.items()):
        if rel in data or rel in skel:
            continue
        meta = {"type": "d", "mode": mode, "uid": uid, "gid": gid}
        entries.append(_record(rel, meta, "k80_reference", "skip", "reference_only_verify",
                               "K80 upstream fixture directory; no houji 23G90 requirement evidence, not created in U3.4 minimal seed"))

    # U3.4 marker.  It is data, not a key or device identity.
    if MARKER in data:
        entries.append(_record(MARKER, data[MARKER], "u34_marker", "keep_existing", "marker_present",
                               "existing U3.4 marker; verifier requires exact content and 0:0 0600"))
    elif MARKER in skel:
        entries.append(_record(MARKER, skel[MARKER], "var.skel", "keep_existing", "marker_collision",
                               "Unexpected var.skel collision with U3.4 marker"))
    else:
        entries.append(_record(MARKER, {"type": "f", "mode": MARKER_MODE, "uid": 0, "gid": 0}, "u34_marker",
                               "create_marker", "create_marker",
                               "U3.4 completion marker created only after all directory entries are present"))

    ref_status = {}
    for rel in sorted(K80_SELECTED):
        ref_status[rel] = "present" if rel in data or rel in skel else "create_reference"
    summary = {
        "var_skel_entries_including_root": len(skel),
        "data_entries_including_root": len(data) + 1,
        "k80_reference_paths": len(K80_SELECTED) + len(K80_REFERENCE_ONLY),
        "k80_reference_status": ref_status,
        "action_counts": dict(sorted(Counter(e["action"] for e in entries).items())),
        "category_counts": dict(sorted(Counter(e["category"] for e in entries).items())),
        "created_directory_count": sum(e["action"] == "create_directory" for e in entries),
        "marker": MARKER,
    }
    return {"format": "houji-u34-classification-v1", "summary": summary, "entries": sorted(entries, key=lambda e: (e["path"], e["source"], e["category"]))}


def actionable(classification: dict) -> list[dict]:
    return [e for e in classification["entries"] if e.get("action") in ("create_directory", "create_marker")]


def _manifest(classification: dict) -> list[dict]:
    return [dict(e) for e in sorted(actionable(classification), key=lambda e: (e["path"].count("/"), e["path"]))]


def _mkdir_set(fd: int, name: str, mode: int, uid: int, gid: int) -> None:
    os.mkdir(name, 0o700, dir_fd=fd)
    nfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        os.fchmod(nfd, mode)
        os.fchown(nfd, uid, gid)
    finally:
        os.close(nfd)


def _open_dir_chain(base_fd: int, parts: list[str], create: bool = False) -> int:
    fd = os.dup(base_fd)
    try:
        for part in parts:
            try:
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise SeedError("required parent directory is missing: " + "/".join(parts))
                os.mkdir(part, 0o700, dir_fd=fd)
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    os.fchmod(nfd, 0o755)
                    os.fchown(nfd, 0, 0)
                except BaseException:
                    os.close(nfd)
                    raise
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def _entry_meta(e: dict) -> tuple[str, int, int, int]:
    mode = int(e.get("mode", "0000"), 8)
    return e["type"], mode, int(e.get("uid", 0)), int(e.get("gid", 0))


def _verify_marker_fd(rootfd: int) -> bool:
    try:
        st = os.stat(MARKER, dir_fd=rootfd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0 or stat.S_IMODE(st.st_mode) != MARKER_MODE or st.st_nlink != 1 or st.st_size != len(MARKER_CONTENT):
            return False
        fd = os.open(MARKER, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=rootfd)
        try:
            data = os.read(fd, len(MARKER_CONTENT) + 1)
        finally:
            os.close(fd)
        return data == MARKER_CONTENT
    except (FileNotFoundError, OSError):
        return False


def _cleanup_stale_temps(rootfd: int) -> None:
    try:
        names = os.listdir(rootfd)
    except OSError:
        return
    for name in names:
        if not name.startswith(MARKER + ".tmp."):
            continue
        try:
            st = os.stat(name, dir_fd=rootfd, follow_symlinks=False)
            if stat.S_ISREG(st.st_mode) and st.st_uid == 0:
                os.unlink(name, dir_fd=rootfd)
        except OSError:
            pass


def _create_marker(rootfd: int) -> str:
    try:
        st = os.stat(MARKER, dir_fd=rootfd, follow_symlinks=False)
    except FileNotFoundError:
        st = None
    if st is not None:
        if not _verify_marker_fd(rootfd):
            raise SeedError("existing marker has unexpected content/type/owner/mode")
        return "existing"
    tmp = f"{MARKER}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=rootfd)
    try:
        if os.write(fd, MARKER_CONTENT) != len(MARKER_CONTENT):
            raise SeedError("marker write failed")
        os.fsync(fd)
        os.fchmod(fd, MARKER_MODE)
        os.fchown(fd, 0, 0)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp, dir_fd=rootfd)
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        os.link(tmp, MARKER, src_dir_fd=rootfd, dst_dir_fd=rootfd, follow_symlinks=False)
    except FileExistsError:
        if not _verify_marker_fd(rootfd):
            raise SeedError("marker appeared with unexpected metadata/content")
    finally:
        try:
            os.unlink(tmp, dir_fd=rootfd)
        except FileNotFoundError:
            pass
    try:
        os.fsync(rootfd)
    except OSError:
        pass
    return "created"


def apply_manifest(base: Path, classification: dict) -> dict:
    """Apply only listed entries to an existing disposable directory tree.

    Existing entries are never repaired or overwritten.  Unsafe paths and
    symlinked ancestors are rejected.  The marker is published only after all
    directory entries have been checked/created.
    """
    base = Path(base)
    if not base.is_dir() or base.is_symlink():
        raise SeedError("apply target must be an existing real directory (never an image file)")
    entries = _manifest(classification)
    unexpected = [e for e in entries if e["path"] != MARKER]
    basefd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    created = 0
    existing = 0
    try:
        _cleanup_stale_temps(basefd)
        for e in unexpected:
            rel = safe_rel(e["path"])
            parts = rel.split("/")
            parent = _open_dir_chain(basefd, parts[:-1], create=False)
            try:
                name = parts[-1]
                typ, mode, uid, gid = _entry_meta(e)
                try:
                    st = os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    if typ != "d":
                        raise SeedError(f"unsupported overlay entry type: {typ}")
                    _mkdir_set(parent, name, mode, uid, gid)
                    created += 1
                else:
                    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != mode or st.st_uid != uid or st.st_gid != gid:
                        raise SeedError(f"existing path differs from manifest: {rel}")
                    existing += 1
            finally:
                os.close(parent)
        marker = _create_marker(basefd)
        if marker == "created":
            created += 1
        else:
            existing += 1
    finally:
        os.close(basefd)
    return {"created": created, "existing": existing, "marker": marker}


def verify_tree(base: Path, classification: dict) -> dict:
    base = Path(base)
    basefd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    failures: list[str] = []
    checked = 0
    try:
        for e in _manifest(classification):
            rel = safe_rel(e["path"])
            parts = rel.split("/")
            try:
                parent = _open_dir_chain(basefd, parts[:-1], create=False)
                try:
                    st = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                finally:
                    os.close(parent)
                if e["path"] == MARKER:
                    if not _verify_marker_fd(basefd):
                        failures.append(rel + ": marker metadata/content")
                else:
                    typ, mode, uid, gid = _entry_meta(e)
                    if typ != "d" or not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != mode or st.st_uid != uid or st.st_gid != gid:
                        failures.append(rel + ": type/mode/uid/gid")
                checked += 1
            except Exception as exc:
                failures.append(f"{rel}: {type(exc).__name__}")
    finally:
        os.close(basefd)
    return {"checked": checked, "failures": failures, "ok": not failures}


def _make_staging(parent: Path) -> Path:
    parent.mkdir(parents=True, exist_ok=True)
    d = Path(tempfile.mkdtemp(prefix=".houji34-overlay-", dir=str(parent)))
    os.chmod(d, 0o755)
    return d


def _shadow_entries(classification: dict) -> dict[str, dict]:
    """Existing parent directories needed only to build the overlay tree.

    These paths already exist in the candidate Data tree.  They must never be
    members of the published incremental overlay or its tar archive: copying
    them would restate and possibly overwrite real Data directory metadata.
    """
    existing = {}
    for e in classification["entries"]:
        if e.get("action") == "keep_existing" and e.get("type") == "d":
            existing[safe_rel(e["path"]) if e["path"] else ""] = e
    actionable_dirs = {
        e["path"] for e in _manifest(classification)
        if e["path"] != MARKER and e.get("type") == "d"
    }
    shadows: dict[str, dict] = {}
    for e in _manifest(classification):
        if e["path"] == MARKER:
            continue
        parts = safe_rel(e["path"]).split("/")
        for i in range(1, len(parts)):
            anc = "/".join(parts[:i])
            if anc in actionable_dirs or anc in shadows:
                continue
            ae = existing.get(anc)
            if ae is None or ae.get("type") != "d":
                raise SeedError(
                    "actionable path has no existing/creatable parent directory: " + anc
                )
            shadows[anc] = ae
    return shadows


def _ensure_tree_dir(basefd: int, rel: str, meta: dict) -> None:
    parts = safe_rel(rel).split("/")
    parent = _open_dir_chain(basefd, parts[:-1], create=False)
    try:
        name = parts[-1]
        typ, mode, uid, gid = _entry_meta(meta)
        if typ != "d":
            raise SeedError("only directories belong in the structural tree: " + rel)
        try:
            st = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            _mkdir_set(parent, name, mode, uid, gid)
        else:
            if (
                not stat.S_ISDIR(st.st_mode)
                or stat.S_IMODE(st.st_mode) != mode
                or st.st_uid != uid
                or st.st_gid != gid
            ):
                raise SeedError("existing structural directory differs from manifest: " + rel)
    finally:
        os.close(parent)


def _tree_signature(root: Path, classification: dict) -> tuple:
    """Return a deterministic signature of manifest entries only."""
    basefd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    sig = []
    try:
        for e in _manifest(classification):
            parts = safe_rel(e["path"]).split("/")
            try:
                parent = _open_dir_chain(basefd, parts[:-1], create=False)
                try:
                    st = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                finally:
                    os.close(parent)
            except Exception:
                sig.append((e["path"], "MISSING"))
                continue
            if e["path"] == MARKER:
                sig.append((e["path"], "marker_ok" if _verify_marker_fd(basefd) else "marker_bad"))
            else:
                sig.append((e["path"], _mode_octal(st.st_mode), st.st_uid, st.st_gid, _kind(st.st_mode)))
    finally:
        os.close(basefd)
    return tuple(sig)


def _expected_signature(classification: dict) -> tuple:
    sig = []
    for e in _manifest(classification):
        if e["path"] == MARKER:
            sig.append((e["path"], "marker_ok"))
        else:
            sig.append((e["path"], e["mode"], int(e["uid"]), int(e["gid"]), e["type"]))
    return tuple(sig)


def build_overlay(classification: dict, out_dir: Path, manifest_path: Path) -> dict:
    out_dir = Path(out_dir)
    if out_dir.exists() or out_dir.is_symlink():
        # Reproducible repeated build: accept only an identical existing tree.
        if not out_dir.is_dir() or out_dir.is_symlink():
            raise SeedError("overlay target exists and is not a directory")
        sig = _tree_signature(out_dir, classification)
        if sig != _expected_signature(classification):
            raise SeedError("existing overlay differs from the manifest; refusing to overwrite")
        _write_manifest(manifest_path, classification)
        return {"out": str(out_dir), "created": 0, "existing": len(_manifest(classification)), "reused": True}
    parent = out_dir.parent
    stage = _make_staging(parent)
    try:
        # Build a complete directory tree in staging so every actionable path
        # can be checked with the same confinement as --apply.  Existing parent
        # directories are shadows: they make deep paths resolvable here but are
        # excluded from the published tar (see pack_overlay_tar).
        shadows = _shadow_entries(classification)
        dir_entries = {
            e["path"]: e for e in [*shadows.values(), *_manifest(classification)]
            if e.get("type") == "d"
        }
        root_entry = next(
            (e for e in classification["entries"] if e.get("path") == "" and e.get("type") == "d"),
            None,
        )
        if root_entry is not None:
            _typ, root_mode, root_uid, root_gid = _entry_meta(root_entry)
            os.chmod(stage, root_mode)
            os.chown(stage, root_uid, root_gid)
        sfd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for rel in sorted(dir_entries, key=lambda p: (p.count("/"), p)):
                _ensure_tree_dir(sfd, rel, dir_entries[rel])
            marker = _create_marker(sfd)
        finally:
            os.close(sfd)
        vres = verify_tree(stage, classification)
        if not vres["ok"]:
            raise SeedError("built overlay failed verification: " + "; ".join(vres["failures"][:5]))
        if out_dir.exists() or out_dir.is_symlink():
            raise SeedError("overlay target appeared during build")
        os.rename(stage, out_dir)
        stage = None
        _write_manifest(manifest_path, classification)
        return {
            "out": str(out_dir),
            "created_directories": len(dir_entries) - len(shadows),
            "shadow_parents": len(shadows),
            "marker": marker,
            "reused": False,
        }
    finally:
        if stage is not None and stage.exists():
            shutil.rmtree(stage, ignore_errors=True)


def pack_overlay_tar(classification: dict, overlay_dir: Path, tar_path: Path) -> dict:
    """Write an incremental tar containing only actionable entries + marker.

    Shadow parent directories used while building the tree are deliberately
    omitted.  Extractors are expected to start on the real Data root (or a
    disposable synthetic equivalent), never on a frozen image or phone.
    """
    overlay_dir = Path(overlay_dir)
    if not overlay_dir.is_dir() or overlay_dir.is_symlink():
        raise SeedError("overlay must be a real directory")
    if _tree_signature(overlay_dir, classification) != _expected_signature(classification):
        raise SeedError("overlay does not match classification; refusing to pack")
    entries = _manifest(classification)
    dirs = [e for e in entries if e.get("type") == "d"]
    dirs.sort(key=lambda e: (e["path"].count("/"), e["path"]))
    marker_entry = next((e for e in entries if e["path"] == MARKER), None)
    if marker_entry is None:
        raise SeedError("classification has no marker entry")
    tar_path = Path(tar_path)
    tar_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = tar_path.parent / (tar_path.name + ".tmp." + str(os.getpid()))
    try:
        with tarfile.open(tmp, "w", format=tarfile.GNU_FORMAT) as tf:
            for e in dirs:
                rel = safe_rel(e["path"])
                ti = tarfile.TarInfo(name=rel + "/")
                _typ, mode, uid, gid = _entry_meta(e)
                ti.type = tarfile.DIRTYPE
                ti.mode = mode
                ti.uid = uid
                ti.gid = gid
                ti.mtime = 0
                ti.uname = ""
                ti.gname = ""
                tf.addfile(ti)
            # Marker last: an interrupted extraction never leaves a completion
            # marker over an incomplete set of directories.
            ti = tarfile.TarInfo(name=MARKER)
            ti.type = tarfile.REGTYPE
            ti.mode = MARKER_MODE
            ti.uid = ti.gid = 0
            ti.mtime = 0
            ti.uname = ti.gname = ""
            ti.size = len(MARKER_CONTENT)
            tf.addfile(ti, io.BytesIO(MARKER_CONTENT))
        os.replace(tmp, tar_path)
    finally:
        if tmp.exists():
            tmp.unlink()
    with tarfile.open(tar_path, "r") as tf:
        members = tf.getmembers()
        names = [m.name.rstrip("/") for m in members]
        expected_names = [e["path"] for e in dirs] + [MARKER]
        if names != expected_names:
            raise SeedError("packed tar member list differs from manifest")
        for m, e in zip(members[:-1], dirs):
            if (
                not m.isdir()
                or stat.S_IMODE(m.mode) != int(e["mode"], 8)
                or m.uid != int(e["uid"])
                or m.gid != int(e["gid"])
            ):
                raise SeedError("packed tar metadata differs from manifest: " + e["path"])
        mm = members[-1]
        if (
            not mm.isfile()
            or mm.name != MARKER
            or stat.S_IMODE(mm.mode) != MARKER_MODE
            or mm.uid != 0
            or mm.gid != 0
            or mm.size != len(MARKER_CONTENT)
            or tf.extractfile(mm).read() != MARKER_CONTENT
        ):
            raise SeedError("packed tar marker differs from definition")
        has_shadow = any(len(m.name.strip("/").split("/")) > 1 and m.isdir() and m.name.strip("/") not in {e["path"] for e in dirs} for m in members)
        if has_shadow:
            raise SeedError("packed tar unexpectedly contains a shadow parent directory")
    return {"out": str(tar_path), "members": len(dirs) + 1, "directories": len(dirs), "sha256": _sha256_file(tar_path)}


def _sha256_file(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_manifest(path: Path, classification: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"format": "houji-u34-overlay-v1", "marker": MARKER, "geometry": {
        "page_bytes": 4096, "data_offset_blocks": 15466496, "logical_data_pages": 1048576,
        "bitmap_blocks": 32, "window_blocks": 1048609}, "entries": _manifest(classification)}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def write_classification(classification: dict, json_path: Path, csv_path: Path | None = None) -> None:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(classification, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if csv_path is not None:
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        fields = ["path", "type", "source", "mode", "uid", "gid", "target", "action", "category", "evidence"]
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
            w.writeheader()
            w.writerows(classification["entries"])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("classify")
    c.add_argument("--system-root", required=True, type=Path)
    c.add_argument("--data-root", required=True, type=Path)
    c.add_argument("--json", required=True, type=Path)
    c.add_argument("--csv", type=Path)
    b = sub.add_parser("build-overlay")
    b.add_argument("--classification", required=True, type=Path)
    b.add_argument("--out", required=True, type=Path)
    b.add_argument("--manifest", required=True, type=Path)
    a = sub.add_parser("apply")
    a.add_argument("--base", required=True, type=Path)
    a.add_argument("--classification", required=True, type=Path)
    a.add_argument("--disposable-copy", action="store_true", help="required acknowledgement: base is a disposable directory tree, never a frozen image or device")
    v = sub.add_parser("verify")
    v.add_argument("--base", required=True, type=Path)
    v.add_argument("--classification", required=True, type=Path)
    t = sub.add_parser("pack-tar")
    t.add_argument("--classification", required=True, type=Path)
    t.add_argument("--overlay", required=True, type=Path)
    t.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "classify":
        obj = classify(args.system_root, args.data_root)
        write_classification(obj, args.json, args.csv)
        print(json.dumps(obj["summary"], ensure_ascii=False))
        return 0
    if args.cmd == "build-overlay":
        obj = json.loads(args.classification.read_text(encoding="utf-8"))
        print(json.dumps(build_overlay(obj, args.out, args.manifest), ensure_ascii=False))
        return 0
    if args.cmd == "apply":
        if not args.disposable_copy:
            raise SystemExit("apply requires --disposable-copy; this tool never writes images/devices")
        obj = json.loads(args.classification.read_text(encoding="utf-8"))
        res = apply_manifest(args.base, obj)
        print(json.dumps(res, ensure_ascii=False))
        vres = verify_tree(args.base, obj)
        if not vres["ok"]:
            print(json.dumps(vres, ensure_ascii=False), file=sys.stderr)
            return 1
        return 0
    if args.cmd == "verify":
        obj = json.loads(args.classification.read_text(encoding="utf-8"))
        res = verify_tree(args.base, obj)
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if args.cmd == "pack-tar":
        obj = json.loads(args.classification.read_text(encoding="utf-8"))
        print(json.dumps(pack_overlay_tar(obj, args.overlay, args.out), ensure_ascii=False))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
