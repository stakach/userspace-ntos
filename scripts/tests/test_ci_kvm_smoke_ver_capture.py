"""The desktop gate must use the ver frame captured by this interaction attempt."""

import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import ci_kvm_smoke
from scripts.ci_kvm_interaction import load_script, screenshot_name


ROOT = Path(__file__).resolve().parents[2]
FRAME = "native-kvm-interact-07-ver-rearm-1.ppm"
FRAME_SHA = "357165dde98a88b2b2c365db03bb41da54c6e397a62602b111d8a82726990a24"
VER_OCR = ("C:\\Users\\User>ver\n"
           "Microsoft Windows [Version 10.0.26100.1]\n"
           "C:\\Users\\User>\n")


class RecordedVerCaptureTests(unittest.TestCase):
    def setUp(self):
        self.script = load_script(ROOT / "scripts/kvm_interaction_steps.json")
        self.runner = SimpleNamespace(index=len(self.script.steps), failures=0)

    def prove(self, root, log):
        select = getattr(ci_kvm_smoke, "prove_recorded_ver_result", None)
        if select is None:
            # The pre-fix production gate recomputed the base filename and
            # ignored the successful rearmed capture's immutable receipt.
            step = next((index, step) for index, step in
                        enumerate(self.script.steps, 1) if step.name == "ver")
            return ci_kvm_smoke.prove_ver_result(root / screenshot_name(*step))
        return select(self.runner, self.script, log, root)

    @staticmethod
    def receipt(log, frame=FRAME, *, step=7, name="ver", action=True):
        rows = []
        if action:
            rows.append({"elapsed_seconds": 211.22, "event": "action", "step": step,
                         "name": name, "action": 1, "kind": "type", "argument": "ver\n",
                         "serial_bytes": 8842719})
        rows.append({"elapsed_seconds": 231.38, "event": "screenshot", "step": step,
                     "name": name, "file": frame, "serial_bytes": 8924033})
        log.write_text("".join(json.dumps(row) + "\n" for row in rows))

    def test_recorded_rearmed_ver_frame_proves_visible_result(self):
        raw = gzip.decompress((ROOT / "scripts/tests/fixtures/ver_rearm_47501291280.ppm.gz")
                              .read_bytes())
        self.assertEqual(hashlib.sha256(raw).hexdigest(), FRAME_SHA)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / FRAME
            image.write_bytes(raw)
            log = root / "native-kvm-interact.jsonl"
            self.receipt(log)
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess([], 0, VER_OCR, "")
                proof = self.prove(root, log)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.image_name, FRAME)
            self.assertEqual(proof.image_sha256, FRAME_SHA)
            self.assertEqual(ocr.call_args.kwargs["input"], raw)

    def test_wrong_step_or_unrecorded_rearmed_frame_cannot_prove_ver(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / FRAME).write_bytes(b"P6\n1 1\n255\n\0\0\0")
            log = root / "native-kvm-interact.jsonl"
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess([], 0, VER_OCR, "")
                for kwargs in ({"step": 6}, {"name": "command-prompt"},
                               {"action": False}, {"frame": "../" + FRAME}):
                    with self.subTest(receipt=kwargs):
                        self.receipt(log, **kwargs)
                        self.assertFalse(self.prove(root, log).passed)
                self.assertEqual(ocr.call_count, 0)

    def test_incomplete_step_or_changed_image_hash_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / FRAME
            image.write_bytes(b"P6\n1 1\n255\n\0\0\0")
            log = root / "native-kvm-interact.jsonl"
            self.receipt(log)
            self.runner.index = 6
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess([], 0, VER_OCR, "")
                self.assertFalse(self.prove(root, log).passed)
                self.runner.index = 7
                with patch("scripts.ci_kvm_smoke.prove_ver_result") as proof:
                    proof.return_value = SimpleNamespace(
                        passed=True, image_name=FRAME, image_sha256="wrong", error="")
                    self.assertFalse(self.prove(root, log).passed)

    def test_capture_before_latest_action_is_stale(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / FRAME).write_bytes(b"P6\n1 1\n255\n\0\0\0")
            log = root / "native-kvm-interact.jsonl"
            self.receipt(log)
            with log.open("a") as output:
                output.write(json.dumps({"event": "action", "step": 7, "name": "ver",
                                         "action": 1, "kind": "type",
                                         "argument": "ver\n"}) + "\n")
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess([], 0, VER_OCR, "")
                self.assertFalse(self.prove(root, log).passed)
                ocr.assert_not_called()


if __name__ == "__main__":
    unittest.main()
