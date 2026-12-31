#!/usr/bin/env python3
"""Host-only tests for the U3.4 seed overlay tool (run as root on Linux/WSL).

All paths used here are small synthetic trees under a temporary directory.
No candidate image, mount point or device is opened by this test.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import seed_tool as st  # noqa: E402

SKEL_LINES = [
    "d\t755\t0\t0\t/private/var",
    "d\t1777\t0\t0\t/private/var/tmp",
    "d\t700\t0\t0\t/private/var/keybags",
    "d\t711\t501\t501\t/private/var/mobile",
    "d\t755\t0\t0\t/private/var/Managed Preferences",
    "d\t755\t0\t0\t/private/var/Managed Preferences/mobile",
    "d\t755\t0\t0\t/private/var/MobileAsset",
    "d\t755\t0\t0\t/private/var/MobileAsset/AssetsV2",
    "d\t755\t0\t0\t/private/var/MobileDevice",
    "d\t755\t0\t0\t/private/var/db",
    "d\t755\t0\t0\t/private/var/db/lsd",
    "d\t755\t0\t0\t/private/var/Keychains",
    "d\t755\t0\t3\t/private/var/empty",
    "d\t711\t501\t501\t/private/var/mobile/Library",
    "d\t700\t501\t501\t/private/var/mobile/Library/Caches",
    "d\t775\t501\t501\t/private/var/mobile/Library/Logs",
    "d\t755\t501\t501\t/private/var/mobile/Library/Preferences",
    "d\t755\t501\t501\t/private/var/mobile/Library/Preferences/ByHost",
    "d\t775\t501\t501\t/private/var/mobile/Library/Logs/CrashReporter",
    "d\t770\t501\t501\t/private/var/mobile/Library/Logs/CrashReporter/DiagnosticLogs",
    "d\t755\t0\t0\t/private/var/containers",
    "d\t755\t0\t0\t/private/var/Library",
    "f\t644\t0\t0\t/private/var/preferences/system.plist",
    "f\t644\t0\t0\t/private/var/MobileAsset/AssetsV2/asset",
    "l\t/private/var/foo\t/private/var/link",
]

DATA_DIRS = [
    ("tmp", 0o1777, 0, 0),
    ("mobile", 0o711, 501, 501),
    ("mobile/Library", 0o711, 501, 501),
    ("mobile/Library/Caches", 0o755, 501, 501),
    ("mobile/Library/Logs", 0o755, 501, 501),
    ("mobile/Library/Preferences", 0o755, 501, 501),
    ("mobile/Library/Caches/com.example.extra", 0o755, 501, 501),
    ("empty", 0o755, 0, 0),
    ("db", 0o755, 0, 0),
    ("containers", 0o755, 0, 0),
    ("containers/Data", 0o755, 0, 0),
    ("containers/Data/System", 0o755, 0, 0),
    ("containers/Shared", 0o755, 0, 0),
    ("containers/Shared/SystemGroup", 0o755, 0, 0),
    ("keybags", 0o700, 0, 0),
    ("Library", 0o755, 0, 0),
    ("root", 0o755, 0, 0),
    ("root/Library", 0o755, 0, 0),
    ("root/Library/MobileContainerManager", 0o755, 0, 0),
    ("root/Library/MobileContainerManager/System", 0o755, 0, 0),
    ("logs", 0o700, 0, 0),
    ("custom_extra", 0o750, 501, 501),
]


def _mkdir_meta(path: Path, mode: int, uid: int, gid: int) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, mode)
    os.chown(path, uid, gid)


def make_fixture(root: Path) -> tuple[Path, Path]:
    sysroot = root / "system"
    dataroot = root / "data"
    (sysroot / "redwood/etc").mkdir(parents=True)
    (sysroot / "redwood/etc/var.skel").write_text("\n".join(SKEL_LINES) + "\n", encoding="utf-8")
    dataroot.mkdir()
    for rel, mode, uid, gid in sorted(DATA_DIRS, key=lambda x: (x[0].count("/"), x[0])):
        _mkdir_meta(dataroot / rel, mode, uid, gid)
    os.chmod(dataroot, 0o755)
    os.chown(dataroot, 0, 0)
    return sysroot, dataroot


def extract_tar(base: Path, tar_path: Path) -> None:
    with tarfile.open(tar_path, "r") as tf:
        members = tf.getmembers()
        for m in members:
            if not (m.isdir() or (m.isfile() and m.name == st.MARKER)):
                raise AssertionError("unexpected tar member type: " + m.name)
        try:
            tf.extractall(base, numeric_owner=True, filter="fully_trusted")
        except TypeError:
            tf.extractall(base, numeric_owner=True)


@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "requires root for numeric ownership tests")
class SeedToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="houji34-test-")
        self.root = Path(self._tmp.name)
        self.sysroot, self.dataroot = make_fixture(self.root)
        self.cls = st.classify(self.sysroot, self.dataroot)
        self.by_path = {e["path"]: e for e in self.cls["entries"]}

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_cls(self) -> Path:
        p = self.root / "classification.json"
        st.write_classification(self.cls, p)
        return p

    def _build(self) -> tuple[Path, Path]:
        out = self.root / "overlay"
        manifest = self.root / "overlay-manifest.json"
        st.build_overlay(self.cls, out, manifest)
        return out, manifest

    def _tar(self) -> tuple[Path, Path]:
        out, _ = self._build()
        tar = self.root / "overlay.tar"
        st.pack_overlay_tar(self.cls, out, tar)
        return out, tar

    def _base(self) -> Path:
        n = getattr(self, "_base_serial", 0) + 1
        self._base_serial = n
        base = self.root / f"disposable-base-{n}"
        shutil.copytree(self.dataroot, base, symlinks=True)
        return base

    def test_01_classify_paths_and_actions(self) -> None:
        b = self.by_path
        self.assertEqual(b["db/lsd"]["action"], "create_directory")
        self.assertEqual(b["db/lsd"]["category"], "create_same_root_dir")
        self.assertEqual((b["db/lsd"]["mode"], b["db/lsd"]["uid"], b["db/lsd"]["gid"]), ("0755", 0, 0))
        self.assertEqual(b["Keychains"]["action"], "create_directory")
        self.assertEqual(b["MobileAsset"]["category"], "defer_asset_tree")
        self.assertEqual(b["MobileAsset/AssetsV2"]["category"], "defer_asset_tree")
        self.assertTrue(b["MobileAsset"]["action"] == "skip")
        self.assertEqual(b["preferences/system.plist"]["category"], "defer_file_template")
        self.assertEqual(b["MobileAsset/AssetsV2/asset"]["category"], "defer_asset_file")
        self.assertEqual(b["link"]["category"], "defer_symlink_runtime")
        self.assertEqual(b["link"]["target"], "/private/var/foo")
        self.assertEqual(b["db"]["category"], "present_match")
        self.assertEqual(b["logs"]["category"], "present_keep_extra")
        self.assertEqual(b["custom_extra"]["category"], "present_keep_extra")
        self.assertNotIn("empty", [e["path"] for e in st.actionable(self.cls)])
        # Existing metadata wins; mismatches are reported, never silently fixed.
        for rel, mode in (("empty", "0755"), ("mobile/Library/Caches", "0755"), ("mobile/Library/Logs", "0755")):
            self.assertEqual(b[rel]["category"], "present_metadata_mismatch")
            self.assertEqual(b[rel]["mode"], mode)
            self.assertEqual(b[rel]["action"], "keep_existing")
        self.assertEqual((b["empty"]["uid"], b["empty"]["gid"]), (0, 0))
        for rel in ("PersonaVolumes", "mobile/Documents", "mobile/tmp", "containers/Bundle",
                    "mobile/Containers", "keybags/backup"):
            self.assertEqual(b[rel]["category"], "create_k80_reference_dir", rel)
            self.assertEqual(b[rel]["action"], "create_directory", rel)
        for rel in ("db/dslocal", "db/dslocal/nodes", "db/dslocal/nodes/Default",
                    "db/dslocal/nodes/Default/users", "db/dslocal/nodes/Default/groups",
                    "db/dslocal/nodes/Default/config", "preboot"):
            self.assertEqual(b[rel]["category"], "reference_only_verify", rel)
            self.assertEqual(b[rel]["action"], "skip", rel)
        # Skipped var.skel files and links are not actionable.
        paths = {e["path"] for e in st.actionable(self.cls)}
        for rel in ("preferences/system.plist", "link", "MobileAsset/AssetsV2/asset", "MobileAsset"):
            self.assertNotIn(rel, paths)
        self.assertEqual(self.cls["summary"]["created_directory_count"], 14)
        self.assertEqual(self.cls["summary"]["category_counts"]["create_marker"], 1)
        self.assertEqual(self.cls["summary"]["var_skel_entries_including_root"], 25)
        self.assertEqual(self.cls["summary"]["data_entries_including_root"], 23)

    def test_02_overlay_tar_has_no_shadow_parents(self) -> None:
        out, tar = self._tar()
        # The staging tree needs existing parents to resolve deep entries.
        self.assertTrue((out / "db").is_dir())
        self.assertTrue((out / "mobile").is_dir())
        self.assertTrue((out / "keybags").is_dir())
        with tarfile.open(tar, "r") as tf:
            members = tf.getmembers()
            names = [m.name for m in members]
            self.assertEqual(len(members), 15)
            self.assertEqual(members[-1].name, st.MARKER)
            self.assertEqual(names[-1], st.MARKER)
            self.assertEqual({m.name for m in members if m.isdir()},
                             {e["path"] for e in st.actionable(self.cls) if e["type"] == "d"})
            for shadow in ("db", "mobile", "keybags", "containers", "Library", "root", "tmp"):
                self.assertNotIn(shadow, names)
            self.assertIn("db/lsd", names)
            self.assertIn("keybags/backup", names)
            self.assertIn("mobile/Documents", names)
            byname = {m.name: m for m in members}
            self.assertEqual(stat.S_IMODE(byname["mobile/tmp"].mode), 0o1777)
            self.assertEqual((byname["mobile/tmp"].uid, byname["mobile/tmp"].gid), (501, 501))
            self.assertEqual((byname["containers/Bundle"].uid, byname["containers/Bundle"].gid), (33, 33))
            self.assertEqual((byname["keybags/backup"].uid, byname["keybags/backup"].gid), (0, 0))
            marker = members[-1]
            self.assertEqual(stat.S_IMODE(marker.mode), 0o600)
            self.assertEqual((marker.uid, marker.gid, marker.size), (0, 0, len(st.MARKER_CONTENT)))
            self.assertEqual(tf.extractfile(marker).read(), st.MARKER_CONTENT)
        self.assertEqual(st.pack_overlay_tar(self.cls, out, self.root / "again.tar")["sha256"],
                         st.pack_overlay_tar(self.cls, out, tar)["sha256"])

    def test_03_tar_apply_to_synthetic_base_and_idempotence(self) -> None:
        _out, tar = self._tar()
        base = self._base()
        extract_tar(base, tar)
        self.assertTrue(st.verify_tree(base, self.cls)["ok"])
        for rel, mode, uid, gid in (("Keychains", 0o755, 0, 0), ("db/lsd", 0o755, 0, 0),
                                     ("mobile/Documents", 0o755, 501, 501),
                                     ("mobile/tmp", 0o1777, 501, 501),
                                     ("keybags/backup", 0o700, 0, 0),
                                     ("containers/Bundle", 0o755, 33, 33)):
            s = (base / rel).stat()
            self.assertEqual((stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid), (mode, uid, gid), rel)
        marker = (base / st.MARKER).stat()
        self.assertEqual((stat.S_IMODE(marker.st_mode), marker.st_uid, marker.st_gid, marker.st_nlink), (0o600, 0, 0, 1))
        # Existing extra and existing mismatching entries are untouched by the tar.
        self.assertTrue((base / "logs").is_dir())
        self.assertTrue((base / "mobile/Library/Caches/com.example.extra").is_dir())
        with tarfile.open(tar, "r") as tf:
            self.assertNotIn("mobile/Library/Caches", tf.getnames())
        # Extracting the same tar again is idempotent; direct apply finds all entries.
        extract_tar(base, tar)
        self.assertTrue(st.verify_tree(base, self.cls)["ok"])
        res = st.apply_manifest(base, self.cls)
        self.assertEqual((res["created"], res["existing"], res["marker"]), (0, 15, "existing"))
        self.assertTrue(st.verify_tree(base, self.cls)["ok"])
        # CLI verify works on the disposable tree.
        cp = self._write_cls()
        self.assertEqual(st.main(["verify", "--base", str(base), "--classification", str(cp)]), 0)

    def test_04_builder_reuse_and_conflict(self) -> None:
        out, manifest = self._build()
        self.assertTrue(manifest.is_file())
        first = st.build_overlay(self.cls, out, manifest)
        self.assertTrue(first["reused"])
        self.assertEqual(first["existing"], 15)
        # A matching tree can be packed; a changed one is refused, not overwritten.
        tar = self.root / "t.tar"
        st.pack_overlay_tar(self.cls, out, tar)
        (out / "Keychains").chmod(0o700)
        with self.assertRaises(st.SeedError):
            st.build_overlay(self.cls, out, manifest)
        with self.assertRaises(st.SeedError):
            st.pack_overlay_tar(self.cls, out, tar)
        self.assertEqual(stat.S_IMODE((out / "Keychains").stat().st_mode), 0o700)
        # A conflicting output cannot be silently replaced.
        dummy = self.root / "dummy"
        dummy.mkdir()
        (dummy / "x").write_text("keep", encoding="utf-8")
        with self.assertRaises(st.SeedError):
            st.build_overlay(self.cls, dummy, self.root / "dummy-manifest.json")
        self.assertEqual((dummy / "x").read_text(encoding="utf-8"), "keep")

    def test_05_interrupted_apply_recovers(self) -> None:
        base = self._base()
        shutil.rmtree(base / "db")
        with self.assertRaises(Exception):
            st.apply_manifest(base, self.cls)
        self.assertFalse((base / st.MARKER).exists())
        # Earlier top-level entries may already be complete; no completion marker
        # was published. Fix the missing parent and rerun the same operation.
        _mkdir_meta(base / "db", 0o755, 0, 0)
        res = st.apply_manifest(base, self.cls)
        self.assertEqual(res["marker"], "created")
        self.assertTrue(st.verify_tree(base, self.cls)["ok"])
        self.assertEqual(list(base.glob(st.MARKER + ".tmp.*")), [])

    def test_06_stale_marker_temp_and_preexisting_marker(self) -> None:
        base = self._base()
        stale = base / (st.MARKER + ".tmp.999")
        stale.write_bytes(b"junk")
        os.chmod(stale, 0o600)
        os.chown(stale, 0, 0)
        st.apply_manifest(base, self.cls)
        self.assertFalse(stale.exists())
        self.assertTrue(st.verify_tree(base, self.cls)["ok"])
        # Marker-first recovery: a valid marker does not excuse missing dirs.
        base2 = self._base()
        fd = os.open(base2 / st.MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, st.MARKER_CONTENT)
            os.fsync(fd)
            os.fchmod(fd, 0o600)
            os.fchown(fd, 0, 0)
        finally:
            os.close(fd)
        self.assertFalse((base2 / "Keychains").exists())
        res = st.apply_manifest(base2, self.cls)
        self.assertEqual(res["marker"], "existing")
        self.assertEqual(res["created"], 14)
        self.assertTrue(st.verify_tree(base2, self.cls)["ok"])

    def test_07_existing_metadata_mismatch_is_rejected(self) -> None:
        base = self._base()
        _mkdir_meta(base / "Keychains", 0o700, 0, 0)
        with self.assertRaises(st.SeedError):
            st.apply_manifest(base, self.cls)
        self.assertEqual(stat.S_IMODE((base / "Keychains").stat().st_mode), 0o700)
        self.assertFalse((base / st.MARKER).exists())
        bad = st.verify_tree(base, self.cls)
        self.assertFalse(bad["ok"])
        self.assertTrue(any("Keychains" in x for x in bad["failures"]))
        # A file or symlink in an actionable directory slot is rejected too.
        base2 = self._base()
        (base2 / "Keychains").write_text("not a directory", encoding="utf-8")
        with self.assertRaises(st.SeedError):
            st.apply_manifest(base2, self.cls)
        self.assertEqual((base2 / "Keychains").read_text(encoding="utf-8"), "not a directory")

    def test_08_symlink_escape_is_rejected(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        base = self._base()
        shutil.rmtree(base / "db")
        os.symlink(outside, base / "db")
        with self.assertRaises(Exception):
            st.apply_manifest(base, self.cls)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse((base / st.MARKER).exists())
        # A symlink at the final component is also rejected without touching target.
        base2 = self._base()
        os.symlink(outside, base2 / "Keychains")
        with self.assertRaises(st.SeedError):
            st.apply_manifest(base2, self.cls)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse((base2 / st.MARKER).exists())
        # verify does not follow the bad target either.
        self.assertFalse(st.verify_tree(base2, self.cls)["ok"])

    def test_09_apply_requires_disposable_copy_flag(self) -> None:
        base = self._base()
        cp = self._write_cls()
        before = sorted(p.name for p in base.iterdir())
        with self.assertRaises(SystemExit):
            st.main(["apply", "--base", str(base), "--classification", str(cp)])
        self.assertEqual(sorted(p.name for p in base.iterdir()), before)
        self.assertFalse((base / st.MARKER).exists())
        with self.assertRaises(st.SeedError):
            st.apply_manifest(self.root / "no-such-dir", self.cls)

    def test_10_malicious_classification_paths_rejected(self) -> None:
        base = self._base()
        for evil in ("../escaped", "/tmp/escaped", "db/../../escaped", "", "db\\evil"):
            obj = json.loads(json.dumps(self.cls))
            obj["entries"].append({"path": evil, "type": "d", "source": "test", "action": "create_directory",
                                   "category": "test", "evidence": "test", "mode": "0755", "uid": 0, "gid": 0})
            with self.assertRaises(Exception, msg=evil):
                st.apply_manifest(base, obj)
            self.assertFalse((self.root / "escaped").exists())
            self.assertFalse((base / st.MARKER).exists())
            with self.assertRaises(Exception, msg=evil):
                st.verify_tree(base, obj)

    def test_11_verify_detects_missing_and_tamper(self) -> None:
        base = self._base()
        extract_tar(base, self._tar()[1])
        self.assertTrue(st.verify_tree(base, self.cls)["ok"])
        os.chmod(base / "db/lsd", 0o700)
        res = st.verify_tree(base, self.cls)
        self.assertFalse(res["ok"])
        self.assertTrue(any("db/lsd" in x for x in res["failures"]))
        os.chmod(base / "db/lsd", 0o755)
        (base / st.MARKER).write_bytes(b"wrong\n")
        os.chmod(base / st.MARKER, 0o600)
        res = st.verify_tree(base, self.cls)
        self.assertFalse(res["ok"])
        self.assertTrue(any(".houji34-data-v1" in x for x in res["failures"]))
        (base / st.MARKER).unlink()
        res = st.verify_tree(base, self.cls)
        self.assertFalse(res["ok"])
        shutil.rmtree(base / "Keychains")
        res = st.verify_tree(base, self.cls)
        self.assertTrue(any("Keychains" in x for x in res["failures"]))

    def test_12_var_skel_validates_scope_and_duplicates(self) -> None:
        with self.assertRaises(st.SeedError):
            st.parse_var_skel("d\t755\t0\t0\t/etc/evil\n")
        with self.assertRaises(st.SeedError):
            st.parse_var_skel("d\t755\t0\t0\t/private/var/a\nd\t755\t0\t0\t/private/var/a\n")
        with self.assertRaises(st.SeedError):
            st.parse_var_skel("x\t755\t0\t0\t/private/var/a\n")
        got = st.parse_var_skel("l\t/private/var/x\t/private/var/link\n")
        self.assertEqual(got["link"]["type"], "l")
        self.assertEqual(got["link"]["target"], "/private/var/x")


if __name__ == "__main__":
    unittest.main(verbosity=2)
