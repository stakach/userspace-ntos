"""A visible prompt must echo the exact command before Return is sent."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess

from scripts import ci_kvm_visual_proof
from scripts.ci_kvm_interaction import (DEFAULT_SCRIPT, InteractionRunner, Script,
                                        load_script)
from scripts.ci_kvm_visual_proof import VisualProof


class VerInputGateTests(unittest.TestCase):
    def test_desktop_script_separates_text_proof_from_return(self):
        for profile in (DEFAULT_SCRIPT,
                        DEFAULT_SCRIPT.with_name("kvm_filebasic_interaction_steps.json"),
                        DEFAULT_SCRIPT.with_name("kvm_class_output_interaction_steps.json"),
                        DEFAULT_SCRIPT.with_name("kvm_processor_route_interaction_steps.json")):
            with self.subTest(profile=profile.name):
                steps = load_script(profile).steps
                input_step = next(i for i, step in enumerate(steps)
                                  if step.name == "ver-input")
                self.assertIn("command-prompt", [step.name for step in steps[:input_step]])
                self.assertEqual([step.name for step in steps[input_step:input_step + 2]],
                                 ["ver-input", "ver"])
                self.assertEqual(steps[input_step].actions, (("type", "ver"),))
                self.assertEqual(steps[input_step + 1].actions, (("key", ("ret",)),))
                self.assertIsNotNone(steps[input_step].readiness_poll_seconds)
                self.assertGreater(steps[input_step].wait_seconds, 0)

    def test_missing_echo_halts_before_return(self):
        steps = load_script(DEFAULT_SCRIPT).steps
        script = Script((1024, 768), 0, steps[-2:])

        class Clock:
            now = 0

            def __call__(self):
                return self.now

        clock = Clock()
        performed = []
        with tempfile.TemporaryDirectory() as directory:
            receipts = Path(directory) / "interact.jsonl"
            runner = InteractionRunner(
                script, performed.append, lambda name: None, receipts, clock,
                checks={"ver-input": lambda name: VisualProof(
                    False, "Command Prompt\nC:\\Users\\User>\n",
                    "exact ver input line not visible", name, "frame-sha"),
                    "ver": lambda name: VisualProof(True, image_name=name,
                                                    image_sha256="frame-sha")})
            runner.arm(0)
            runner.advance(0)
            clock.now = script.steps[0].wait_seconds + 1
            runner.advance(clock.now)
            self.assertTrue(runner.finished)
            self.assertEqual(runner.index, 0)
            self.assertEqual(len(performed), 1)
            recorded = [json.loads(line) for line in receipts.read_text().splitlines()]
            self.assertFalse(any(entry["event"] == "action" and entry.get("name") == "ver"
                                 for entry in recorded))

    def test_ver_input_requires_last_unreturned_exact_line(self):
        contains = getattr(ci_kvm_visual_proof, "contains_ver_input", None)
        self.assertIsNotNone(contains)
        prefix = "Command Prompt\nLiberNT [Version 0.4]\n"
        self.assertTrue(contains(prefix + "C:\\Users\\User>ver\n"))
        self.assertTrue(contains(prefix + "C:\\Users\\User>ver,\n"))
        self.assertTrue(contains(prefix + "C:\\Users\\User>ver,,\n"))
        for text in (
            prefix + "C:\\Users\\User>ve\n",
            prefix + "C:\\Users\\User>vermore\n",
            prefix + "C:\\Users\\User>ver,,,\n",
            prefix + "C:\\Users\\User>ver,more\n",
            prefix + "C:\\Users\\User>ver\nC:\\Users\\User>\n",
            prefix + "C:\\Users\\User>ver\nMicrosoft Windows [Version 10.0.1]\n",
            prefix + "C:\\Users\\User>ver\nunrelated output\n",
            "C:\\Users\\User>ver\n",
        ):
            with self.subTest(text=text):
                self.assertFalse(contains(text))

    def test_mixed_full_frame_cannot_authorize_return_without_one_console_crop(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "native-kvm-interact-07-ver-input-probe-01.ppm"
            image.write_bytes(b"P6\n1 1\n255\n\0\0\0")
            full = VisualProof(True, "Command Prompt\nLiberNT [Version 0.4]\n"
                               "C:\\Users\\User>ver\n", image_name=image.name,
                               image_sha256="fresh-frame-sha")
            with patch("scripts.ci_kvm_visual_proof._prove_image", return_value=full), \
                 patch("scripts.ci_kvm_visual_proof._title_anchored_console_crops",
                       return_value=()), \
                 patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=b"crop"), \
                 patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess(
                    [], 0, b"Command Prompt\nLiberNT [Version 0.4]\n"
                           b"C:\\Users\\User>\n", b"")
                self.assertFalse(ci_kvm_visual_proof.prove_ver_input(image).passed)
                ocr.return_value = subprocess.CompletedProcess(
                    [], 0, b"Command Prompt\nLiberNT [Version 0.4]\n"
                           b"C:\\Users\\User>ver\n", b"")
                proof = ci_kvm_visual_proof.prove_ver_input(image)
                self.assertTrue(proof.passed)
                self.assertEqual((proof.image_name, proof.image_sha256),
                                 (image.name, "fresh-frame-sha"))


if __name__ == "__main__":
    unittest.main()
