"""A writable KVM disk resumes only from a stopped exact-source run."""

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import scripts.ci_kvm_disk_continuation as disk


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ContinuationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "rust-micro/.tmp").mkdir(parents=True)
        (self.root / "rust-micro/.tmp/hive.dat").write_bytes(b"generated hive")
        self.paths = {
            "DISK": self.root / "disk.img",
            "BACKUP": self.root / "baseline.img",
            "FAILED": self.root / "failed.img",
            "IN": self.root / "incoming",
            "OUT": self.root / "outgoing",
            "RECEIPT": self.root / "receipt.json",
            "ROLLBACK_MARKER": self.root / "rolled-back",
            "MIGRATION_CANDIDATE": self.root / "migration-candidate.img",
        }
        for name, path in self.paths.items():
            self.enterContext(patch.object(disk, name, path))
        self.paths["IN"].mkdir()
        self.baseline = b"baseline boot disk contents"
        self.advanced = b"advanced boot disk contents"
        self.paths["DISK"].write_bytes(self.baseline)
        self.current = {
            "head_sha": "a" * 40, "ref": "refs/heads/codex/pr314",
            "repo": "stakach/userspace-ntos", "workflow": disk.WORKFLOW,
            "submodule_sha": "b" * 40, "libernt_manifest_sha256": "c" * 64,
            "base_disk_sha256": sha(self.baseline),
            "disk_size_bytes": len(self.baseline),
            "rootserver_sha256": "d" * 64, "kernel_sha256": "e" * 64,
            "ntdll_sha256": "f" * 64, "image_profile": "production",
        }
        # The fixture uses equal byte lengths so a valid restore can pass its size gate.
        self.assertEqual(len(self.baseline), len(self.advanced))
        self.paths["IN"].joinpath("disk.img").write_bytes(self.advanced)
        self.manifest = {
            "schema": 1, "source_run_id": 101, "source_run_attempt": 2,
            "source_head_sha": self.current["head_sha"],
            "source_ref": self.current["ref"], "source_repo": self.current["repo"],
            "workflow": disk.WORKFLOW,
            **{key: self.current[key] for key in (
                "submodule_sha", "libernt_manifest_sha256", "base_disk_sha256",
                "disk_size_bytes", "rootserver_sha256", "kernel_sha256",
                "ntdll_sha256", "image_profile",
            )},
            "disk_sha256": sha(self.advanced), "qemu_stopped": True,
            "boot_runs": 2, "boot_seconds": 300,
        }
        self.paths["IN"].joinpath("manifest.json").write_text(json.dumps(self.manifest))
        self.run = {
            "id": 101, "run_attempt": 2, "status": "completed",
            "conclusion": "success", "event": "workflow_dispatch",
            "head_sha": self.current["head_sha"],
            "repository": {"full_name": self.current["repo"]},
            "head_repository": {"full_name": self.current["repo"]},
            "path": disk.WORKFLOW, "head_branch": "codex/pr314",
        }
        self.enterContext(patch.dict(os.environ, {"GITHUB_RUN_ID": "202"}))

    def restore(self):
        with patch.object(disk, "expected_build", return_value=self.current), \
             patch.object(disk, "ROOT", self.root), \
             patch.object(disk, "api_run", return_value=self.run), \
             patch.object(disk, "no_qemu_owner"):
            disk.restore(101, 2, "test-token")

    def test_exact_successful_run_restores_full_disk_and_retains_baseline(self):
        self.restore()
        self.assertEqual(self.paths["DISK"].read_bytes(), self.advanced)
        self.assertEqual(self.paths["BACKUP"].read_bytes(), self.baseline)
        receipt = json.loads(self.paths["RECEIPT"].read_text())
        self.assertEqual(receipt["source_run_attempt"], 2)

    def test_wrong_head_attempt_or_prior_conclusion_preserves_generated_disk(self):
        for field, value in (("head_sha", "0" * 40), ("run_attempt", 1),
                             ("conclusion", "failure")):
            with self.subTest(field=field):
                self.run[field] = value
                with self.assertRaises(disk.ContinuationError):
                    self.restore()
                self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)
                self.assertFalse(self.paths["BACKUP"].exists())
                self.run[field] = self.current["head_sha"] if field == "head_sha" else (
                    2 if field == "run_attempt" else "success")

    def test_mismatched_provenance_size_or_hash_preserves_generated_disk(self):
        for key, value in (("submodule_sha", "0" * 40),
                           ("libernt_manifest_sha256", "0" * 64),
                           ("base_disk_sha256", "bad"),
                           ("qemu_stopped", False),
                           ("disk_size_bytes", 12),
                           ("disk_sha256", "0" * 64)):
            with self.subTest(key=key):
                changed = {**self.manifest, key: value}
                self.paths["IN"].joinpath("manifest.json").write_text(json.dumps(changed))
                with self.assertRaises(disk.ContinuationError):
                    self.restore()
                self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)
                self.assertFalse(self.paths["BACKUP"].exists())

    def test_source_and_current_generated_baselines_can_have_different_bytes(self):
        self.manifest["base_disk_sha256"] = sha(b"source Simpleboot GUID and timestamp")
        self.paths["IN"].joinpath("manifest.json").write_text(json.dumps(self.manifest))
        self.restore()
        self.assertEqual(self.paths["DISK"].read_bytes(), self.advanced)
        self.assertEqual(self.paths["BACKUP"].read_bytes(), self.baseline)

    def test_source_run_lookup_uses_the_requested_attempt(self):
        response = io.BytesIO(b'{"id": 101}')
        with patch.object(disk.urllib.request, "urlopen", return_value=response) as lookup:
            self.assertEqual(disk.api_run(101, 2, "token", self.current["repo"]), {"id": 101})
        request = lookup.call_args.args[0]
        self.assertTrue(request.full_url.endswith("/actions/runs/101/attempts/2"))

    def test_symlink_disk_is_rejected_before_replacing_baseline(self):
        incoming = self.paths["IN"] / "disk.img"
        incoming.unlink()
        incoming.symlink_to(self.paths["DISK"])
        with self.assertRaises(disk.ContinuationError):
            self.restore()
        self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)
        self.assertFalse(self.paths["BACKUP"].exists())

    def test_symlink_input_directory_is_rejected(self):
        actual = self.root / "actual-incoming"
        self.paths["IN"].rename(actual)
        self.paths["IN"].symlink_to(actual, target_is_directory=True)
        with self.assertRaises(disk.ContinuationError):
            self.restore()
        self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)

    def test_publish_records_full_stopped_disk_and_final_hash(self):
        self.paths["DISK"].write_bytes(self.advanced)
        final_hash = self.root / "native-kvm-image-after-boot2.sha256"
        final_hash.write_text(f"{sha(self.advanced)}  disk.img\n")
        self.enterContext(patch.object(disk, "ROOT", self.root))
        with patch.object(disk, "stopped"), \
             patch.object(disk, "expected_build_after_boot", return_value=self.current.copy()), \
             patch.object(disk.subprocess, "check_output", return_value="QEMU 9.0\n"), \
             patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": "2"}):
            disk.publish(2, 300)
        self.assertEqual((self.paths["OUT"] / "disk.img").read_bytes(), self.advanced)
        published = json.loads((self.paths["OUT"] / "manifest.json").read_text())
        self.assertEqual(published["disk_sha256"], sha(self.advanced))
        self.assertEqual(published["source_run_attempt"], 2)
        self.assertTrue(published["qemu_stopped"])

    def publish_stop(self, stop):
        self.paths["DISK"].write_bytes(self.advanced)
        (self.root / "native-kvm-image-after-boot1.sha256").write_text(
            f"{sha(self.advanced)}  disk.img\n")
        self.enterContext(patch.object(disk, "ROOT", self.root))
        with patch.object(disk, "stopped"), \
             patch.object(disk, "expected_build_after_boot", return_value=self.current.copy()), \
             patch.object(disk.subprocess, "check_output", return_value="QEMU 9.0\n"), \
             patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": "2"}):
            disk.publish(1, 3600, stop)

    def test_publish_records_how_the_boot_stopped(self):
        self.publish_stop("desktop")
        published = json.loads((self.paths["OUT"] / "manifest.json").read_text())
        self.assertEqual(published["stop"], "desktop")

    def test_the_pre_gate_bounded_kind_is_never_published(self):
        with self.assertRaises(disk.ContinuationError):
            self.publish_stop("bounded")
        self.assertFalse(self.paths["OUT"].exists())

    def test_bound_reached_publish_needs_the_runner_marker(self):
        marker = self.root / "bound-reached.txt"
        self.enterContext(patch.object(disk, "BOUND_REACHED_MARKER", marker))
        with self.assertRaises(disk.ContinuationError):
            self.publish_stop("bound-reached")
        self.assertFalse(self.paths["OUT"].exists())
        marker.write_text("ran the whole 3600s bound\n")
        self.publish_stop("bound-reached")
        published = json.loads((self.paths["OUT"] / "manifest.json").read_text())
        self.assertEqual(published["stop"], "bound-reached")
        self.assertIn("3600s", published["bound_reached_evidence"])

    def test_post_setup_idle_publish_needs_the_runner_evidence_marker(self):
        marker = self.root / "post-setup-idle.txt"
        self.enterContext(patch.object(disk, "POST_SETUP_IDLE_MARKER", marker))
        with self.assertRaises(disk.ContinuationError):
            self.publish_stop("post-setup-idle")
        self.assertFalse(self.paths["OUT"].exists())
        marker.write_text("setup.exe pid=360 exited 0; user hive loaded\n")
        self.publish_stop("post-setup-idle")
        published = json.loads((self.paths["OUT"] / "manifest.json").read_text())
        self.assertEqual(published["stop"], "post-setup-idle")
        self.assertIn("pid=360", published["post_setup_idle_evidence"])

    def test_failed_source_run_is_accepted_only_with_a_marked_disk(self):
        self.run["conclusion"] = "failure"
        for stop in (None, "bounded", "desktop"):
            with self.subTest(stop=stop):
                manifest = dict(self.manifest)
                if stop:
                    manifest["stop"] = stop
                self.paths["IN"].joinpath("manifest.json").write_text(json.dumps(manifest))
                with self.assertRaises(disk.ContinuationError):
                    self.restore()
                self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)
        manifest = dict(self.manifest, stop="post-setup-idle")
        self.paths["IN"].joinpath("manifest.json").write_text(json.dumps(manifest))
        self.restore()
        self.assertEqual(self.paths["DISK"].read_bytes(), self.advanced)

    def test_failed_source_run_continues_a_bound_reached_disk(self):
        self.run["conclusion"] = "failure"
        manifest = dict(self.manifest, stop="bound-reached")
        self.paths["IN"].joinpath("manifest.json").write_text(json.dumps(manifest))
        self.restore()
        self.assertEqual(self.paths["DISK"].read_bytes(), self.advanced)

    def test_successful_source_run_refuses_a_post_setup_idle_disk(self):
        manifest = dict(self.manifest, stop="post-setup-idle")
        self.paths["IN"].joinpath("manifest.json").write_text(json.dumps(manifest))
        with self.assertRaises(disk.ContinuationError):
            self.restore()
        self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)

    def test_cancelled_source_run_is_never_accepted(self):
        self.run["conclusion"] = "cancelled"
        manifest = dict(self.manifest, stop="post-setup-idle")
        self.paths["IN"].joinpath("manifest.json").write_text(json.dumps(manifest))
        with self.assertRaises(disk.ContinuationError):
            self.restore()
        with self.assertRaises(disk.ContinuationError):
            disk.verify_migration_run(self.run, 101, 2, self.current)

    def test_publish_carries_migration_origin_in_disk_artifact(self):
        origin = {
            "mode": "migration", "source_run_id": 101,
            "source_run_attempt": 2, "source_head_sha": "1" * 40,
            "target_head_sha": self.current["head_sha"],
            "base_disk_sha256": sha(self.baseline),
        }
        self.paths["RECEIPT"].write_text(json.dumps(origin))
        self.paths["DISK"].write_bytes(self.advanced)
        (self.root / "native-kvm-image-after-boot1.sha256").write_text(sha(self.advanced) + "\n")
        self.enterContext(patch.object(disk, "ROOT", self.root))
        with patch.object(disk, "stopped"), \
             patch.object(disk, "expected_build_after_boot", return_value=self.current.copy()), \
             patch.object(disk.subprocess, "check_output", return_value="QEMU 9.0\n"), \
             patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": "2"}):
            disk.publish(1, 300)
        published = json.loads((self.paths["OUT"] / "manifest.json").read_text())
        self.assertEqual(published["disk_origin"], origin)

    def test_failed_resumed_boot_rolls_back_once_after_stop_receipt(self):
        self.restore()
        with patch.object(disk, "stopped"), patch.object(disk, "no_qemu_owner"):
            disk.rollback()
        self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)
        self.assertEqual(self.paths["FAILED"].read_bytes(), self.advanced)
        self.assertTrue(self.paths["ROLLBACK_MARKER"].exists())
        with patch.object(disk, "stopped"), self.assertRaises(disk.ContinuationError):
            disk.rollback()

    def test_rollback_marker_failure_does_not_overwrite_restored_baseline(self):
        self.restore()
        self.paths["ROLLBACK_MARKER"].mkdir()
        with patch.object(disk, "stopped"), patch.object(disk, "no_qemu_owner"), \
             self.assertRaises(OSError):
            disk.rollback()
        self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)
        self.assertEqual(self.paths["FAILED"].read_bytes(), self.advanced)

    def test_cross_commit_is_refused_by_exact_head_but_accepted_by_explicit_migration(self):
        prior = "1" * 40
        self.run["head_sha"] = prior
        self.manifest["source_head_sha"] = prior
        self.paths["IN"].joinpath("manifest.json").write_text(json.dumps(self.manifest))
        with self.assertRaises(disk.ContinuationError):
            self.restore()
        with patch.object(disk, "source_is_ancestor", return_value=True):
            disk.verify_migration_run(self.run, 101, 2, self.current)
            disk.verify_migration_manifest(self.manifest, 101, 2, self.current, self.run)
        self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)

    def test_migration_accepts_ancestor_from_another_branch_with_exact_source_ref(self):
        prior = "1" * 40
        self.run["head_sha"] = prior
        self.run["head_branch"] = "main"
        self.manifest["source_head_sha"] = prior
        self.manifest["source_ref"] = "refs/heads/main"
        with patch.object(disk, "source_is_ancestor", return_value=True):
            disk.verify_migration_run(self.run, 101, 2, self.current)
            disk.verify_migration_manifest(self.manifest, 101, 2, self.current, self.run)
            changed = {**self.manifest, "source_ref": self.current["ref"]}
            with self.assertRaisesRegex(disk.ContinuationError, "source_ref"):
                disk.verify_migration_manifest(changed, 101, 2, self.current, self.run)

    def test_processor_probe_migration_accepts_only_the_same_profile(self):
        self.current["image_profile"] = "processor-probe"
        self.manifest["image_profile"] = "processor-probe"
        self.manifest["generated_hive_sha256"] = sha(b"generated hive")
        disk.verify_migration_manifest(self.manifest, 101, 2, self.current, self.run)
        for source_profile in ("production", "win32k-seh-probe"):
            with self.subTest(source_profile=source_profile):
                changed = {**self.manifest, "image_profile": source_profile}
                with self.assertRaisesRegex(disk.ContinuationError, "image_profile"):
                    disk.verify_migration_manifest(changed, 101, 2, self.current, self.run)
        self.current["image_profile"] = "production"
        with self.assertRaisesRegex(disk.ContinuationError, "image_profile"):
            disk.verify_migration_manifest(self.manifest, 101, 2, self.current, self.run)
        self.current["image_profile"] = "win32k-seh-probe"
        self.manifest["image_profile"] = "win32k-seh-probe"
        with self.assertRaisesRegex(disk.ContinuationError, "no contract"):
            disk.verify_migration_manifest(self.manifest, 101, 2, self.current, self.run)

    def test_focus_observer_migrates_only_from_the_same_profile(self):
        self.current["image_profile"] = "focus-observer"
        self.manifest["image_profile"] = "production"
        with self.assertRaisesRegex(disk.ContinuationError, "image_profile"):
            disk.verify_migration_manifest(self.manifest, 101, 2, self.current, self.run)
        self.manifest["image_profile"] = "focus-observer"
        self.manifest["generated_hive_sha256"] = sha(b"generated hive")
        self.run["head_sha"] = "1" * 40
        self.manifest["source_head_sha"] = self.run["head_sha"]
        with patch.object(disk, "source_is_ancestor", return_value=True):
            disk.verify_migration_run(self.run, 101, 2, self.current)
            disk.verify_migration_manifest(self.manifest, 101, 2, self.current, self.run)
        self.current["image_profile"] = "production"
        with self.assertRaisesRegex(disk.ContinuationError, "image_profile"):
            disk.verify_migration_manifest(self.manifest, 101, 2, self.current, self.run)

    def test_diagnostic_migration_refuses_wrong_hive_or_disk_hash(self):
        incoming = self.paths["IN"] / "disk.img"
        with patch.object(disk, "expected_build", return_value=self.current), \
             patch.object(disk, "ROOT", self.root), \
             patch.object(disk, "api_run", return_value=self.run), \
             patch.object(disk, "source_is_ancestor", return_value=True), \
             patch.object(disk, "esp_geometry", return_value=(1024, 4096)), \
             patch.object(disk, "esp_file", return_value=b"generated hive"), \
             patch.object(disk, "no_qemu_owner"):
            for profile in ("processor-probe", "focus-observer"):
                with self.subTest(profile=profile):
                    self.current["image_profile"] = profile
                    self.manifest["image_profile"] = profile
                    self.run["head_sha"] = "1" * 40
                    self.manifest["source_head_sha"] = "1" * 40
                    self.manifest["generated_hive_sha256"] = sha(b"different generated hive")
                    self.manifest["disk_sha256"] = sha(self.advanced)
                    (self.paths["IN"] / "manifest.json").write_text(json.dumps(self.manifest))
                    with self.assertRaisesRegex(disk.ContinuationError, "generated hives differ"):
                        disk.migrate(101, 2, "test-token")
                    self.manifest["generated_hive_sha256"] = sha(b"generated hive")
                    self.manifest["disk_sha256"] = sha(b"wrong disk")
                    (self.paths["IN"] / "manifest.json").write_text(json.dumps(self.manifest))
                    with self.assertRaisesRegex(disk.ContinuationError, "source disk SHA-256 mismatch"):
                        disk.migrate(101, 2, "test-token")
        self.assertEqual(incoming.read_bytes(), self.advanced)
        self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)
        self.assertFalse(self.paths["BACKUP"].exists())

    def test_migration_accepts_an_ancestor_kernel_submodule_only(self):
        self.run["head_sha"] = "9" * 40
        self.manifest["source_head_sha"] = "9" * 40
        self.manifest["submodule_sha"] = "7" * 40
        calls = []

        def ancestry(source, target, cwd=disk.ROOT):
            calls.append((source, target, cwd))
            return self.submodule_ancestor

        with patch.object(disk, "source_is_ancestor", side_effect=ancestry):
            self.submodule_ancestor = True
            disk.verify_migration_manifest(self.manifest, 101, 2, self.current, self.run)
            self.assertEqual(calls[-1], ("7" * 40, "b" * 40, disk.ROOT / "rust-micro"))
            self.submodule_ancestor = False
            with self.assertRaises(disk.ContinuationError):
                disk.verify_migration_manifest(self.manifest, 101, 2, self.current, self.run)
            self.manifest["submodule_sha"] = None
            with self.assertRaises(disk.ContinuationError):
                disk.verify_migration_manifest(self.manifest, 101, 2, self.current, self.run)

    def test_migration_accepts_equal_tree_squash_but_rejects_divergent_sibling(self):
        kernel = self.root / "rust-micro"

        def git(*args):
            return subprocess.check_output(["git", *args], cwd=kernel, text=True).strip()

        git("init", "-q")
        (kernel / "source.txt").write_text("base\n")
        git("add", "source.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "base")
        base = git("rev-parse", "HEAD")

        (kernel / "source.txt").write_text("same bytes\n")
        git("add", "source.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "source commit")
        source = git("rev-parse", "HEAD")

        git("checkout", "-qB", "squashed", base)
        (kernel / "source.txt").write_text("same bytes\n")
        git("add", "source.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "squash commit")
        target = git("rev-parse", "HEAD")
        self.assertNotEqual(source, target)
        self.assertEqual(git("rev-parse", f"{source}^{{tree}}"),
                         git("rev-parse", f"{target}^{{tree}}"))

        git("checkout", "-qB", "diverged", base)
        (kernel / "source.txt").write_text("different bytes\n")
        git("add", "source.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "divergent commit")
        divergent = git("rev-parse", "HEAD")

        with patch.object(disk, "ROOT", self.root):
            self.assertTrue(disk.migration_submodule_is_compatible(source, target))
            self.assertFalse(disk.migration_submodule_is_compatible(source, divergent))
            self.assertFalse(disk.migration_submodule_is_compatible("0" * 40, target))

    def test_migration_accepts_pre_squash_source_matching_target_ancestor_tree(self):
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

        git("init", "-q")
        source_file = self.root / "source.txt"
        source_file.write_text("base\n")
        git("add", "source.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "base")
        base = git("rev-parse", "HEAD")

        source_file.write_text("merged source\n")
        git("add", "source.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "pre-squash source")
        source = git("rev-parse", "HEAD")

        git("checkout", "-qB", "main", base)
        source_file.write_text("merged source\n")
        git("add", "source.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "squash merge")
        squash = git("rev-parse", "HEAD")
        self.assertNotEqual(source, squash)
        self.assertEqual(git("rev-parse", f"{source}^{{tree}}"),
                         git("rev-parse", f"{squash}^{{tree}}"))

        (self.root / "next.txt").write_text("later target change\n")
        git("add", "next.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "target")
        target = git("rev-parse", "HEAD")
        self.assertTrue(disk.source_is_ancestor(squash, target, cwd=self.root))
        self.assertFalse(disk.source_is_ancestor(source, target, cwd=self.root))

        git("checkout", "-qB", "diverged", base)
        source_file.write_text("different source\n")
        git("add", "source.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "divergent sibling")
        divergent = git("rev-parse", "HEAD")

        self.current["head_sha"] = target
        with patch.object(disk, "ROOT", self.root):
            self.run["head_sha"] = source
            disk.verify_migration_run(self.run, 101, 2, self.current)
            for refused in (divergent, "0" * 40, target):
                with self.subTest(refused=refused):
                    self.run["head_sha"] = refused
                    with self.assertRaises(disk.ContinuationError):
                        disk.verify_migration_run(self.run, 101, 2, self.current)

    def test_migration_authenticates_missing_pre_squash_commit_by_remote_tree(self):
        history = self.root / "history"
        fresh = self.root / "fresh-checkout"
        history.mkdir()

        def git(*args, cwd=history):
            return subprocess.check_output(["git", *args], cwd=cwd, text=True).strip()

        git("init", "-q", "-b", "main")
        source_file = history / "source.txt"
        source_file.write_text("base\n")
        git("add", "source.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "base")

        git("checkout", "-qb", "source")
        source_file.write_text("installed source\n")
        git("add", "source.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "pre-squash source")
        source = git("rev-parse", "HEAD")
        source_tree = git("rev-parse", f"{source}^{{tree}}")

        git("checkout", "-q", "main")
        source_file.write_text("installed source\n")
        git("add", "source.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "squash merge")
        squash = git("rev-parse", "HEAD")
        self.assertEqual(source_tree, git("rev-parse", f"{squash}^{{tree}}"))
        (history / "next.txt").write_text("later target change\n")
        git("add", "next.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "target")
        target = git("rev-parse", "HEAD")
        subprocess.run(["git", "clone", "-q", "--no-local", "--single-branch",
                        "--branch", "main", str(history), str(fresh)], check=True)
        self.assertNotEqual(subprocess.run(
            ["git", "cat-file", "-e", f"{source}^{{commit}}"], cwd=fresh,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ).returncode, 0, "the fixture must reproduce a fresh checkout without the source object")

        self.current["head_sha"] = target
        self.run["head_sha"] = source
        self.run["head_branch"] = "source"

        def metadata(sha=source, tree=source_tree):
            return io.BytesIO(json.dumps({
                "sha": sha, "commit": {"tree": {"sha": tree}},
            }).encode())

        def exact_lookup(request, timeout):
            self.assertEqual(request.full_url,
                             f"https://api.github.com/repos/{self.current['repo']}/commits/{source}")
            self.assertEqual(request.get_header("Authorization"), "Bearer test-token")
            return metadata()

        with patch.object(disk, "ROOT", fresh), \
             patch.dict(os.environ, {"GITHUB_TOKEN": "test-token"}):
            with patch.object(disk.urllib.request, "urlopen", side_effect=exact_lookup) as lookup:
                disk.verify_migration_run(self.run, 101, 2, self.current)
                self.assertEqual(lookup.call_count, 1)

            for case, response in (
                ("wrong response SHA", metadata(sha=target)),
                ("wrong tree", metadata(tree="0" * 40)),
                ("missing tree", io.BytesIO(json.dumps({"sha": source}).encode())),
            ):
                with self.subTest(case=case), \
                     patch.object(disk.urllib.request, "urlopen", return_value=response) as lookup, \
                     self.assertRaises(disk.ContinuationError):
                    disk.verify_migration_run(self.run, 101, 2, self.current)
                self.assertEqual(lookup.call_count, 1)

            with patch.object(disk.urllib.request, "urlopen", side_effect=OSError("unavailable")), \
                 self.assertRaises(disk.ContinuationError):
                disk.verify_migration_run(self.run, 101, 2, self.current)

            self.run["repository"] = {"full_name": "stakach/another-repo"}
            with patch.object(disk.urllib.request, "urlopen", return_value=metadata()), \
                 self.assertRaises(disk.ContinuationError):
                disk.verify_migration_run(self.run, 101, 2, self.current)

    def test_migration_rejects_unrelated_head_release_or_layout(self):
        prior = "1" * 40
        self.run["head_sha"] = prior
        self.manifest["source_head_sha"] = prior
        with patch.object(disk, "source_is_ancestor", return_value=False):
            with self.assertRaises(disk.ContinuationError):
                disk.verify_migration_run(self.run, 101, 2, self.current)
        with patch.object(disk, "source_is_ancestor", return_value=True):
            disk.verify_migration_run(self.run, 101, 2, self.current)
        for key in ("libernt_manifest_sha256", "submodule_sha", "disk_size_bytes", "image_profile"):
            with self.subTest(key=key):
                changed = {**self.manifest, key: "wrong"}
                with self.assertRaises(disk.ContinuationError):
                    disk.verify_migration_manifest(changed, 101, 2, self.current, self.run)

    def test_old_source_without_hive_receipt_needs_unchanged_installed_hive(self):
        hive = self.root / "rust-micro/.tmp/hive.dat"
        hive.parent.mkdir(parents=True, exist_ok=True)
        hive.write_bytes(b"generated hive")
        self.enterContext(patch.object(disk, "ROOT", self.root))
        def read_hive(image, offset, name):
            self.assertEqual(name, "SYSTEM.DAT")
            return b"generated hive" if image == self.paths["DISK"] else b"advanced guest hive"
        with patch.object(disk, "esp_geometry", return_value=(1024, 4096)), \
             patch.object(disk, "esp_file", side_effect=read_hive), \
             self.assertRaises(disk.ContinuationError):
            disk.verify_hive_provenance(self.manifest, self.paths["IN"] / "disk.img")
        self.manifest["generated_hive_sha256"] = sha(b"generated hive")
        with patch.object(disk, "esp_geometry", return_value=(1024, 4096)), \
             patch.object(disk, "esp_file", side_effect=read_hive):
            disk.verify_hive_provenance(self.manifest, self.paths["IN"] / "disk.img")

    def test_migration_replaces_source_built_seh_linkage_with_receipt(self):
        staged = self.root / "rust-micro/.tmp/simpleboot-esp"
        (staged / "Windows/system32").mkdir(parents=True)
        (staged / "simpleboot.cfg").write_bytes(b"boot config")
        (staged / "Windows/system32/nt-seh-linkage.dll").write_bytes(b"new helper")
        for name in ("kernel", "initrd.tar", "Windows/system32/ntdll.dll", "IMPORTS.BIN"):
            target = staged / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"new " + name.encode())
        manifest = self.root / "rust-micro/vendor/libernt/manifest.txt"
        manifest.parent.mkdir(parents=True)
        manifest.write_text("acpi_sha256=" + sha(b"released acpi") + "\n")
        self.paths["IN"].joinpath("disk.img").write_bytes(b"\0" * 8192)
        self.enterContext(patch.object(disk, "ROOT", self.root))

        source = self.paths["IN"] / "disk.img"
        candidate = self.paths["MIGRATION_CANDIDATE"]
        source_files = {name: b"old " + name.encode() for name in disk.MIGRATED_FILES}
        source_files["Windows/system32/nt-seh-linkage.dll"] = b"old helper"
        candidate_files = source_files.copy()

        def read_file(image, offset, name):
            if name == disk.RELEASED_ACPI:
                return b"released acpi"
            if name == "simpleboot.cfg":
                return b"boot config"
            if image == self.paths["DISK"]:
                return (staged / name).read_bytes()
            if image == source:
                return source_files[name]
            if image == candidate:
                return candidate_files[name]
            raise AssertionError(name)

        with patch.object(disk, "esp_geometry", return_value=(1024, 4096)), \
             patch.object(disk, "esp_file", side_effect=read_file), \
             patch.object(disk, "driver_inventory", return_value={"acpi.sys"}), \
             patch.object(disk, "replace_esp_file", side_effect=lambda _image, _offset, name, path:
                          candidate_files.__setitem__(name, path.read_bytes())), \
             patch.object(disk, "region_digest", return_value="same"):
            changes = disk.patch_migration_esp(
                candidate, source, self.current, "production")
        self.assertEqual(changes["Windows/system32/nt-seh-linkage.dll"], {
            "source_sha256": sha(b"old helper"), "target_sha256": sha(b"new helper"),
        })
        self.assertEqual(candidate_files["Windows/system32/nt-seh-linkage.dll"], b"new helper")
        self.assertEqual(source_files["Windows/system32/nt-seh-linkage.dll"], b"old helper")

    def test_processor_probe_migration_requires_identical_staged_executable(self):
        self.current["image_profile"] = "processor-probe"
        staged = self.root / "rust-micro/.tmp/simpleboot-esp"
        (staged / "Windows/system32").mkdir(parents=True)
        (staged / "simpleboot.cfg").write_bytes(b"boot config")
        probe = "Windows/system32/processor_probe.exe"
        (staged / probe).write_bytes(b"verified processor probe")
        for name in disk.MIGRATED_FILES:
            target = staged / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"new " + name.encode())
        manifest = self.root / "rust-micro/vendor/libernt/manifest.txt"
        manifest.parent.mkdir(parents=True)
        manifest.write_text("acpi_sha256=" + sha(b"released acpi") + "\n")
        self.paths["IN"].joinpath("disk.img").write_bytes(b"\0" * 8192)
        self.enterContext(patch.object(disk, "ROOT", self.root))
        source = self.paths["IN"] / "disk.img"
        candidate = self.paths["MIGRATION_CANDIDATE"]
        source_probe = b"verified processor probe"
        generated_probe = b"verified processor probe"
        candidate_files = {name: b"old " + name.encode() for name in disk.MIGRATED_FILES}

        def read_file(image, offset, name):
            if name == disk.RELEASED_ACPI:
                return b"released acpi"
            if image == self.paths["DISK"]:
                if name == probe:
                    return generated_probe
                return (staged / name).read_bytes()
            if name == "simpleboot.cfg":
                return b"boot config"
            if name == probe:
                return source_probe
            if image == candidate:
                return candidate_files[name]
            if image == source:
                return b"old " + name.encode()
            raise AssertionError(name)

        with patch.object(disk, "esp_geometry", return_value=(1024, 4096)), \
             patch.object(disk, "esp_file", side_effect=read_file), \
             patch.object(disk, "driver_inventory", return_value={"acpi.sys"}), \
             patch.object(disk, "replace_esp_file", side_effect=lambda _image, _offset, name, path:
                          candidate_files.__setitem__(name, path.read_bytes())), \
             patch.object(disk, "region_digest", return_value="same"):
            # The unchanged source-built fixture is allowed to remain on the disk.
            disk.patch_migration_esp(
                candidate, source, self.current, "processor-probe")
            source_probe = b"stale processor probe"
            with self.assertRaisesRegex(disk.ContinuationError, "processor_probe.exe"):
                disk.patch_migration_esp(
                    candidate, source, self.current, "processor-probe")
            source_probe = b"verified processor probe"
            generated_probe = b"corrupt generated probe"
            with self.assertRaisesRegex(disk.ContinuationError, "processor_probe.exe"):
                disk.patch_migration_esp(
                    candidate, source, self.current, "processor-probe")

    def test_focus_observer_migration_checks_generated_pair_and_release_overlays(self):
        self.current["image_profile"] = "focus-observer"
        staged = self.root / "rust-micro/.tmp/simpleboot-esp"
        (staged / "Windows/system32").mkdir(parents=True)
        (staged / "simpleboot.cfg").write_bytes(b"boot config")
        observers = ("Windows/system32/focus_run_setup.exe",
                     "Windows/system32/focus_observer.exe")
        for name in observers:
            (staged / name).write_bytes(b"verified " + name.encode())
        for name in disk.MIGRATED_FILES:
            target = staged / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"new " + name.encode())
        manifest = self.root / "rust-micro/vendor/libernt/manifest.txt"
        manifest.parent.mkdir(parents=True)
        manifest.write_text("acpi_sha256=" + sha(b"released acpi") + "\n")
        self.paths["IN"].joinpath("disk.img").write_bytes(b"\0" * 8192)
        self.enterContext(patch.object(disk, "ROOT", self.root))
        source = self.paths["IN"] / "disk.img"
        candidate = self.paths["MIGRATION_CANDIDATE"]
        source_observers = {name: (staged / name).read_bytes() for name in observers}
        generated_observers = source_observers.copy()
        candidate_files = {name: b"old " + name.encode()
                           for name in (*disk.MIGRATED_FILES, *observers)}
        source_acpi = b"released acpi"
        source_drivers = {"acpi.sys"}
        candidate_tail_changed = False
        candidate_corrupt = None

        def read_file(image, offset, name):
            if name == disk.RELEASED_ACPI:
                return source_acpi if image == source else b"released acpi"
            if name == "simpleboot.cfg":
                return b"boot config"
            if image == self.paths["DISK"]:
                return generated_observers[name] if name in observers else (staged / name).read_bytes()
            if image == candidate:
                if name == candidate_corrupt:
                    return b"corrupt candidate readback"
                return candidate_files[name]
            if image == source:
                if name in observers:
                    return source_observers[name]
                return b"old " + name.encode()
            raise AssertionError(name)

        def inventory(image, offset):
            return source_drivers if image == source else {"acpi.sys"}

        def region(image, start, count):
            return "changed" if image == candidate and candidate_tail_changed else "same"

        with patch.object(disk, "esp_geometry", return_value=(1024, 4096)), \
             patch.object(disk, "esp_file", side_effect=read_file), \
             patch.object(disk, "driver_inventory", side_effect=inventory), \
             patch.object(disk, "replace_esp_file", side_effect=lambda _image, _offset, name, path:
                          candidate_files.__setitem__(name, path.read_bytes())), \
             patch.object(disk, "region_digest", side_effect=region):
            changes = disk.patch_migration_esp(
                candidate, source, self.current, "focus-observer")
            self.assertEqual(set(changes), set(disk.MIGRATED_FILES) | set(observers))
            self.assertEqual(source_observers,
                             {name: (staged / name).read_bytes() for name in observers})
            for name in observers:
                source_observers[name] = b"stale guest executable"
                changed = disk.patch_migration_esp(candidate, source, self.current, "focus-observer")
                self.assertEqual(changed[name]["source_sha256"], sha(source_observers[name]))
                source_observers[name] = (staged / name).read_bytes()
                generated_observers[name] = b"corrupt generated executable"
                with self.assertRaisesRegex(disk.ContinuationError, "current staged .*" + name.rsplit("/", 1)[-1]):
                    disk.patch_migration_esp(candidate, source, self.current, "focus-observer")
                generated_observers[name] = (staged / name).read_bytes()
                (staged / name).unlink()
                with self.assertRaisesRegex(disk.ContinuationError, name.rsplit("/", 1)[-1]):
                    disk.patch_migration_esp(candidate, source, self.current, "focus-observer")
                (staged / name).write_bytes(source_observers[name])
                candidate_corrupt = name
                with self.assertRaisesRegex(disk.ContinuationError, "failed ESP readback"):
                    disk.patch_migration_esp(candidate, source, self.current, "focus-observer")
                candidate_corrupt = None
            source_acpi = b"changed acpi"
            with self.assertRaisesRegex(disk.ContinuationError, "released acpi.sys"):
                disk.patch_migration_esp(candidate, source, self.current, "focus-observer")
            source_acpi = b"released acpi"
            source_drivers = {"acpi.sys", "source_only.sys"}
            with self.assertRaisesRegex(disk.ContinuationError, "driver inventory"):
                disk.patch_migration_esp(candidate, source, self.current, "focus-observer")
            source_drivers = {"acpi.sys"}
            candidate_tail_changed = True
            with self.assertRaisesRegex(disk.ContinuationError, "outside the ESP"):
                disk.patch_migration_esp(candidate, source, self.current, "focus-observer")

    def test_changed_same_profile_focus_observers_migrate_with_verified_hashes(self):
        self.current["image_profile"] = "focus-observer"
        staged = self.root / "rust-micro/.tmp/simpleboot-esp"
        observers = disk.FOCUS_OBSERVER_EXES
        for name in (*disk.MIGRATED_FILES, *observers, "simpleboot.cfg"):
            target = staged / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"new " + name.encode())
        manifest = self.root / "rust-micro/vendor/libernt/manifest.txt"
        manifest.parent.mkdir(parents=True)
        manifest.write_text("acpi_sha256=" + sha(b"released acpi") + "\n")
        source = self.paths["IN"] / "disk.img"
        source.write_bytes(b"\0" * 8192)
        source_hash = sha(source.read_bytes())
        self.paths["DISK"].write_bytes(b"B" * 8192)
        self.current["disk_size_bytes"] = 8192
        self.current["base_disk_sha256"] = sha(self.paths["DISK"].read_bytes())
        self.run["head_sha"] = "1" * 40
        self.manifest.update({
            "source_head_sha": self.run["head_sha"],
            "image_profile": "focus-observer",
            "disk_size_bytes": 8192,
            "disk_sha256": source_hash,
        })
        (self.paths["IN"] / "manifest.json").write_text(json.dumps(self.manifest))
        candidate = self.paths["MIGRATION_CANDIDATE"]
        source_files = {name: b"old " + name.encode()
                        for name in (*disk.MIGRATED_FILES, *observers)}
        candidate_files = source_files.copy()

        def read_file(image, _offset, name):
            if name == disk.RELEASED_ACPI:
                return b"released acpi"
            if name == "simpleboot.cfg":
                return (staged / name).read_bytes()
            if image == self.paths["DISK"]:
                return (staged / name).read_bytes()
            if image == source:
                return source_files[name]
            if image == candidate:
                return candidate_files[name]
            raise AssertionError(name)

        with patch.object(disk, "ROOT", self.root), \
             patch.object(disk, "expected_build", return_value=self.current), \
             patch.object(disk, "api_run", return_value=self.run), \
             patch.object(disk, "source_is_ancestor", return_value=True), \
             patch.object(disk, "verify_hive_provenance"), \
             patch.object(disk, "no_qemu_owner"), \
             patch.object(disk, "esp_geometry", return_value=(1024, 4096)), \
             patch.object(disk, "esp_file", side_effect=read_file), \
             patch.object(disk, "driver_inventory", return_value={"acpi.sys"}), \
             patch.object(disk, "replace_esp_file", side_effect=lambda _image, _offset, name, path:
                          candidate_files.__setitem__(name, path.read_bytes())), \
             patch.object(disk, "region_digest", return_value="same"):
            disk.migrate(101, 2, "test-token")

        self.assertEqual(sha(source.read_bytes()), source_hash)
        receipt = json.loads(self.paths["RECEIPT"].read_text())
        self.assertEqual(receipt["source_disk_sha256"], source_hash)
        self.assertEqual(receipt["source_image_profile"], "focus-observer")
        self.assertEqual(receipt["image_profile"], "focus-observer")
        changes = receipt["esp_file_changes"]
        self.assertEqual(set(changes), set(disk.MIGRATED_FILES) | set(observers))
        for name in observers:
            self.assertEqual(candidate_files[name], (staged / name).read_bytes())
            self.assertEqual(changes[name], {
                "source_sha256": sha(source_files[name]),
                "target_sha256": sha((staged / name).read_bytes()),
            })

    def prepare_class_output_migration(self):
        """An accepted production source has no isolated class-output executable."""
        probe = "Windows/system32/class_output_probe.exe"
        self.current["image_profile"] = "class-output-probe"
        self.current["ref"] = "refs/heads/main"
        self.run["head_sha"] = "1" * 40
        self.run["head_branch"] = "main"
        self.manifest["source_head_sha"] = self.run["head_sha"]
        self.manifest["source_ref"] = self.current["ref"]
        self.manifest["image_profile"] = "production"
        self.manifest["generated_hive_sha256"] = sha(b"generated hive")
        (self.paths["IN"] / "manifest.json").write_text(json.dumps(self.manifest))

        staged = self.root / "rust-micro/.tmp/simpleboot-esp"
        staged_probe = b"verified source-built class output probe"
        for name in (*disk.MIGRATED_FILES, "simpleboot.cfg", probe):
            target = staged / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(staged_probe if name == probe else b"new " + name.encode())
        manifest = self.root / "rust-micro/vendor/libernt/manifest.txt"
        manifest.parent.mkdir(parents=True)
        manifest.write_text("acpi_sha256=" + sha(b"released acpi") + "\n")

        source = self.paths["IN"] / "disk.img"
        candidate = self.paths["MIGRATION_CANDIDATE"]
        source_files = {name: b"old " + name.encode() for name in disk.MIGRATED_FILES}
        candidate_files = source_files.copy()
        generated = {probe: staged_probe}

        def read_file(image, _offset, name):
            if name == disk.RELEASED_ACPI:
                return b"released acpi"
            if name == "simpleboot.cfg":
                return (staged / name).read_bytes()
            if image == self.paths["DISK"]:
                return generated[name] if name == probe else (staged / name).read_bytes()
            files = source_files if image == source else candidate_files if image == candidate else None
            if files is None:
                raise AssertionError(image)
            if name not in files:
                raise disk.ContinuationError(f"cannot read ESP file {name}")
            return files[name]

        def replace_file(image, _offset, name, path):
            self.assertEqual(image, candidate)
            candidate_files[name] = path.read_bytes()
            contents = image.read_bytes()
            image.write_bytes(contents[:4] + b"M" + contents[5:])

        def directory_names(image, _offset, directory):
            self.assertEqual(image, source)
            self.assertEqual(directory, "Windows/system32")
            return {Path(name).name.casefold() for name in source_files
                    if name.startswith("Windows/system32/")}

        self.enterContext(patch.object(disk, "expected_build", return_value=self.current))
        self.enterContext(patch.object(disk, "ROOT", self.root))
        self.enterContext(patch.object(disk, "api_run", return_value=self.run))
        self.enterContext(patch.object(disk, "source_is_ancestor", return_value=True))
        self.enterContext(patch.object(disk, "verify_hive_provenance"))
        self.enterContext(patch.object(disk, "no_qemu_owner"))
        self.enterContext(patch.object(disk, "esp_geometry", return_value=(4, 8)))
        self.enterContext(patch.object(disk, "esp_file", side_effect=read_file))
        self.enterContext(patch.object(disk, "esp_directory_names",
                                       side_effect=directory_names))
        self.enterContext(patch.object(disk, "driver_inventory", return_value={"acpi.sys"}))
        self.enterContext(patch.object(disk, "replace_esp_file", side_effect=replace_file))
        self.enterContext(patch.object(disk, "region_digest", return_value="same"))
        return probe, staged, source, source_files, candidate_files, generated

    def test_accepted_production_disk_is_copied_to_verified_class_output_probe(self):
        probe, staged, source, source_files, candidate_files, _ = \
            self.prepare_class_output_migration()
        source_hash = sha(source.read_bytes())

        disk.migrate(101, 2, "test-token")

        self.assertEqual(sha(source.read_bytes()), source_hash)
        self.assertNotIn(probe, source_files)
        self.assertEqual(candidate_files[probe], (staged / probe).read_bytes())
        self.assertEqual(self.paths["BACKUP"].read_bytes(), self.baseline)
        self.assertNotEqual(self.paths["DISK"].read_bytes(), source.read_bytes())
        receipt = json.loads(self.paths["RECEIPT"].read_text())
        self.assertEqual(receipt["source_image_profile"], "production")
        self.assertEqual(receipt["image_profile"], "class-output-probe")
        self.assertEqual(receipt["source_disk_sha256"], source_hash)
        self.assertEqual(receipt["esp_file_changes"][probe]["target_sha256"],
                         sha((staged / probe).read_bytes()))

    def test_class_output_migration_refuses_missing_or_mismatched_probe(self):
        probe, staged, source, source_files, _, generated = \
            self.prepare_class_output_migration()
        source_hash = sha(source.read_bytes())
        for problem in ("missing staged", "generated mismatch", "source contains probe"):
            with self.subTest(problem=problem):
                if problem == "missing staged":
                    (staged / probe).unlink()
                elif problem == "generated mismatch":
                    generated[probe] = b"different generated executable"
                else:
                    source_files[probe] = b"unexpected source executable"
                with self.assertRaisesRegex(disk.ContinuationError, "class_output_probe.exe"):
                    disk.migrate(101, 2, "test-token")
                self.assertEqual(sha(source.read_bytes()), source_hash)
                self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)
                self.assertFalse(self.paths["BACKUP"].exists())
                self.assertFalse(self.paths["RECEIPT"].exists())
                if problem == "missing staged":
                    (staged / probe).write_bytes(b"verified source-built class output probe")
                elif problem == "generated mismatch":
                    generated[probe] = b"verified source-built class output probe"
                else:
                    del source_files[probe]

    def test_class_output_migration_requires_an_authenticated_production_source(self):
        self.prepare_class_output_migration()
        self.manifest["image_profile"] = "processor-probe"
        (self.paths["IN"] / "manifest.json").write_text(json.dumps(self.manifest))
        source = self.paths["IN"] / "disk.img"
        source_hash = sha(source.read_bytes())
        with self.assertRaisesRegex(disk.ContinuationError, "image_profile"):
            disk.migrate(101, 2, "test-token")
        self.assertEqual(sha(source.read_bytes()), source_hash)
        self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)
        self.assertFalse(self.paths["MIGRATION_CANDIDATE"].exists())
        self.assertFalse(self.paths["RECEIPT"].exists())

    def test_migration_refuses_source_only_ancestor_driver(self):
        manifest = self.root / "rust-micro/vendor/libernt/manifest.txt"
        manifest.parent.mkdir(parents=True)
        manifest.write_text("acpi_sha256=" + sha(b"released acpi") + "\n")
        self.enterContext(patch.object(disk, "ROOT", self.root))

        def inventory(image, offset):
            if image == self.paths["IN"] / "disk.img":
                return {"acpi.sys", "removed_fixture.sys"}
            return {"acpi.sys"}

        with patch.object(disk, "esp_geometry", return_value=(1024, 4096)), \
             patch.object(disk, "esp_file", return_value=b"released acpi"), \
             patch.object(disk, "driver_inventory", side_effect=inventory), \
             self.assertRaisesRegex(disk.ContinuationError, "driver inventory"):
            disk.patch_migration_esp(self.paths["MIGRATION_CANDIDATE"],
                                     self.paths["IN"] / "disk.img", self.current,
                                     "production")

    def test_migration_transaction_preserves_source_and_generated_baseline(self):
        prior = "1" * 40
        self.run["head_sha"] = prior
        self.manifest["source_head_sha"] = prior
        self.paths["IN"].joinpath("manifest.json").write_text(json.dumps(self.manifest))

        def patch_candidate(candidate, source, current, source_profile):
            self.assertEqual(source_profile, "production")
            self.assertEqual(candidate.read_bytes(), self.advanced)
            self.assertEqual(source.read_bytes(), self.advanced)
            candidate.write_bytes(b"M" + self.advanced[1:])
            return {"kernel": {"source_sha256": "a" * 64, "target_sha256": "b" * 64}}

        with patch.object(disk, "expected_build", return_value=self.current), \
             patch.object(disk, "ROOT", self.root), \
             patch.object(disk, "api_run", return_value=self.run), \
             patch.object(disk, "source_is_ancestor", return_value=True), \
             patch.object(disk, "verify_hive_provenance"), \
             patch.object(disk, "no_qemu_owner"), \
             patch.object(disk, "patch_migration_esp", side_effect=patch_candidate):
            disk.migrate(101, 2, "test-token")
        self.assertEqual(self.paths["IN"].joinpath("disk.img").read_bytes(), self.advanced)
        self.assertEqual(self.paths["DISK"].read_bytes(), b"M" + self.advanced[1:])
        self.assertEqual(self.paths["BACKUP"].read_bytes(), self.baseline)
        receipt = json.loads(self.paths["RECEIPT"].read_text())
        self.assertEqual(receipt["mode"], "migration")
        self.assertEqual(receipt["source_head_sha"], prior)
        self.assertEqual(receipt["target_head_sha"], self.current["head_sha"])

    def prepare_expanding_migration(self):
        mib = 1024 * 1024
        prefix = bytearray(bytes(range(256)) * 256)
        prefix[512:520] = b"EFI PART"
        prefix[536:544] = (1).to_bytes(8, "little")
        prefix[544:552] = (len(prefix) // 512 - 1).to_bytes(8, "little")
        prefix = bytes(prefix)
        old_slot0 = bytes(range(256)) * (8 * mib // 256)
        old_slot1 = bytes(reversed(range(256))) * (8 * mib // 256)
        wal = b"WAL!" * (16 * mib // 4)
        source = self.paths["IN"] / "disk.img"
        source.write_bytes(prefix + old_slot0 + old_slot1 + wal)
        source_size = source.stat().st_size
        target_size = len(prefix) + 96 * mib
        self.assertEqual(source_size, len(prefix) + 32 * mib)
        with self.paths["DISK"].open("wb") as generated:
            generated.write(b"G" + prefix[1:])
            generated.truncate(target_size)
        self.current["disk_size_bytes"] = target_size
        self.current["base_disk_sha256"] = disk.digest(self.paths["DISK"])
        prior = "1" * 40
        self.run["head_sha"] = prior
        self.manifest.update(source_head_sha=prior, disk_size_bytes=source_size,
                             disk_sha256=disk.digest(source))
        (self.paths["IN"] / "manifest.json").write_text(json.dumps(self.manifest))
        self.enterContext(patch.object(disk, "expected_build", return_value=self.current))
        self.enterContext(patch.object(disk, "ROOT", self.root))
        self.enterContext(patch.object(disk, "api_run", return_value=self.run))
        self.enterContext(patch.object(disk, "source_is_ancestor", return_value=True))
        self.enterContext(patch.object(disk, "verify_hive_provenance"))
        self.enterContext(patch.object(disk, "no_qemu_owner"))
        return prefix, old_slot0, old_slot1, wal, source, target_size

    def test_migration_expands_snapshot_tail_without_changing_source_or_wal(self):
        mib = 1024 * 1024
        prefix, old_slot0, old_slot1, wal, source, target_size = \
            self.prepare_expanding_migration()

        def patch_candidate(candidate, original, current, source_profile):
            self.assertEqual(source_profile, "production")
            self.assertEqual(original, source)
            # Stand in only for the independent ESP code overlay. The tail migration
            # must preserve every other source byte and create the larger slots.
            with candidate.open("r+b") as image:
                image.write(b"N")
            return {"kernel": {"source_sha256": "a" * 64,
                               "target_sha256": "b" * 64}}

        with patch.object(disk, "patch_migration_esp", side_effect=patch_candidate):
            try:
                disk.migrate(101, 2, "test-token")
            except disk.ContinuationError as error:
                self.fail(f"verified 32 MiB to 96 MiB migration refused: {error}")

        def read_at(path, offset, length):
            with path.open("rb") as image:
                image.seek(offset)
                return image.read(length)

        migrated = self.paths["DISK"]
        self.assertEqual(migrated.stat().st_size, target_size)
        self.assertEqual(read_at(migrated, 0, len(prefix)), b"N" + prefix[1:])
        self.assertEqual(read_at(migrated, len(prefix), 32 * mib),
                         old_slot0 + old_slot1 + wal)
        self.assertEqual(read_at(migrated, len(prefix) + 32 * mib, 8 * mib), old_slot0)
        self.assertEqual(read_at(migrated, len(prefix) + 40 * mib, 24 * mib),
                         bytes(24 * mib))
        self.assertEqual(read_at(migrated, len(prefix) + 64 * mib, 8 * mib), old_slot1)
        self.assertEqual(read_at(migrated, len(prefix) + 72 * mib, 24 * mib),
                         bytes(24 * mib))
        self.assertEqual(disk.digest(source), self.manifest["disk_sha256"])
        self.assertEqual(read_at(source, 0, len(prefix)), prefix)
        self.assertEqual(self.paths["BACKUP"].stat().st_size, target_size)
        self.assertEqual(disk.digest(self.paths["BACKUP"]),
                         self.current["base_disk_sha256"])

    def test_expanding_migration_rejects_wrong_source_hash_and_gpt_base(self):
        prefix, _, _, _, source, _ = self.prepare_expanding_migration()
        generated_hash = self.current["base_disk_sha256"]
        source_hash = self.manifest["disk_sha256"]
        self.manifest["disk_sha256"] = "0" * 64
        (self.paths["IN"] / "manifest.json").write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(disk.ContinuationError, "source disk SHA-256 mismatch"):
            disk.migrate(101, 2, "test-token")
        self.manifest["disk_sha256"] = source_hash
        (self.paths["IN"] / "manifest.json").write_text(json.dumps(self.manifest))
        with source.open("r+b") as incoming:
            incoming.seek(544)
            incoming.write((len(prefix) // 512).to_bytes(8, "little"))
        self.manifest["disk_sha256"] = disk.digest(source)
        (self.paths["IN"] / "manifest.json").write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(disk.ContinuationError, "32-to-96 MiB geometry"):
            disk.migrate(101, 2, "test-token")
        self.assertEqual(disk.digest(self.paths["DISK"]), generated_hash)
        self.assertEqual(disk.digest(source), self.manifest["disk_sha256"])
        self.assertFalse(self.paths["BACKUP"].exists())
        self.assertFalse(self.paths["RECEIPT"].exists())

    def test_expanding_migration_rejects_corrupt_slot_copy_or_nonzero_slack(self):
        prefix, _, _, _, source, _ = self.prepare_expanding_migration()
        generated_hash = self.current["base_disk_sha256"]
        for offset, reason in ((32 * 1024 * 1024, "snapshot slot copy"),
                               (40 * 1024 * 1024, "snapshot slot slack")):
            with self.subTest(reason=reason):
                def corrupt_candidate(candidate, original, current, source_profile):
                    self.assertEqual(source_profile, "production")
                    self.assertEqual(original, source)
                    with candidate.open("r+b") as image:
                        image.seek(len(prefix) + offset)
                        image.write(b"!")
                    return {}

                with patch.object(disk, "patch_migration_esp", side_effect=corrupt_candidate), \
                     self.assertRaisesRegex(disk.ContinuationError, reason):
                    disk.migrate(101, 2, "test-token")
                self.assertEqual(disk.digest(self.paths["DISK"]), generated_hash)
                self.assertEqual(disk.digest(source), self.manifest["disk_sha256"])
                self.assertFalse(self.paths["BACKUP"].exists())
                self.assertFalse(self.paths["RECEIPT"].exists())
                self.assertFalse(self.paths["MIGRATION_CANDIDATE"].exists())

    def test_migration_patch_failure_does_not_replace_generated_disk(self):
        prior = "1" * 40
        self.run["head_sha"] = prior
        self.manifest["source_head_sha"] = prior
        self.paths["IN"].joinpath("manifest.json").write_text(json.dumps(self.manifest))
        with patch.object(disk, "expected_build", return_value=self.current), \
             patch.object(disk, "ROOT", self.root), \
             patch.object(disk, "api_run", return_value=self.run), \
             patch.object(disk, "source_is_ancestor", return_value=True), \
             patch.object(disk, "verify_hive_provenance"), \
             patch.object(disk, "no_qemu_owner"), \
             patch.object(disk, "patch_migration_esp", side_effect=disk.ContinuationError("write failed")), \
             self.assertRaises(disk.ContinuationError):
            disk.migrate(101, 2, "test-token")
        self.assertEqual(self.paths["DISK"].read_bytes(), self.baseline)
        self.assertFalse(self.paths["BACKUP"].exists())
        self.assertFalse(self.paths["RECEIPT"].exists())
        self.assertEqual(self.paths["IN"].joinpath("disk.img").read_bytes(), self.advanced)

    @unittest.skipUnless(shutil.which("mcopy") and shutil.which("mmd") and
                         shutil.which("mdir") and shutil.which("mkfs.fat"),
                         "FAT image tools are unavailable")
    def test_fat_replacement_reads_back_only_the_selected_file(self):
        image = self.root / "fat.img"
        with image.open("wb") as output:
            output.truncate(64 * 1024 * 1024)
        subprocess.run(["mkfs.fat", "-F", "32", str(image)], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        old = self.root / "old"
        new = self.root / "new"
        acpi = self.root / "acpi"
        old.write_bytes(b"old kernel")
        new.write_bytes(b"new kernel")
        acpi.write_bytes(b"released acpi")
        subprocess.run(["mcopy", "-i", str(image), str(old), "::/kernel"], check=True)
        subprocess.run(["mcopy", "-i", str(image), str(acpi), "::/acpi.sys"], check=True)
        for name in ("Windows", "Windows/system32", "Windows/system32/drivers"):
            subprocess.run(["mmd", "-i", str(image), f"::/{name}"], check=True)
        subprocess.run(["mcopy", "-i", str(image), str(acpi),
                        "::/Windows/system32/drivers/acpi.sys"], check=True)
        self.assertEqual(disk.esp_file(image, 0, "kernel"), b"old kernel")
        disk.replace_esp_file(image, 0, "kernel", new)
        self.assertEqual(disk.esp_file(image, 0, "kernel"), b"new kernel")
        self.assertEqual(disk.esp_file(image, 0, "acpi.sys"), b"released acpi")
        self.assertEqual(disk.driver_inventory(image, 0), {"acpi.sys"})


if __name__ == "__main__":
    unittest.main()
