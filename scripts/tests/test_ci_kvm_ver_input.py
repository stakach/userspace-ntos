"""A visible prompt must echo the exact command before Return is sent."""

import json
import gzip
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess

from scripts import ci_kvm_visual_proof
from scripts.ci_kvm_ppm import read_ppm
from scripts.ci_kvm_interaction import (DEFAULT_SCRIPT, InteractionRunner, Script,
                                        load_script)
from scripts.ci_kvm_visual_proof import VisualProof


RECORDED_VER_INPUT = Path(__file__).parent / "fixtures" / "ver_input_49887663001"
RECORDED_SHA256 = {
    "probe02": "984cc6c19a5cc1185d9ee427b4930bbfa8030eaf53274161e07f216341ab1db5",
    "probe05": "d5c84c04d6befb5c3d4c072ea8083f3c70f37efba9c7615c90ea217cfcf63d14",
}


class VerInputGateTests(unittest.TestCase):
    def test_recorded_pre_enter_frames_prove_the_rendered_command(self):
        with tempfile.TemporaryDirectory() as directory:
            for label, digest in RECORDED_SHA256.items():
                with self.subTest(frame=label):
                    raw = gzip.decompress((RECORDED_VER_INPUT / f"{label}.ppm.gz").read_bytes())
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                    image = Path(directory) / f"{label}.ppm"
                    image.write_bytes(raw)
                    proof = ci_kvm_visual_proof.prove_ver_input(image)
                    self.assertTrue(proof.passed, proof.ocr_text)
                    self.assertEqual(proof.image_sha256, digest)

    def test_recorded_prompt_hidden_by_foreground_pixels_refuses_return(self):
        raw = gzip.decompress((RECORDED_VER_INPUT / "probe02.ppm.gz").read_bytes())
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "covered.ppm"
            image.write_bytes(raw)
            width, _, pixels = read_ppm(image)
            header = len(raw) - len(pixels)
            covered = bytearray(raw)
            for y in range(154, 181):
                for x in range(70, 350):
                    offset = header + (y * width + x) * 3
                    covered[offset:offset + 3] = b"\0\0\0"
            image.write_bytes(covered)
            self.assertFalse(ci_kvm_visual_proof.prove_ver_input(image).passed)

    def test_desktop_script_separates_text_proof_from_return(self):
        for profile in (DEFAULT_SCRIPT,
                        DEFAULT_SCRIPT.with_name("kvm_filebasic_interaction_steps.json"),
                        DEFAULT_SCRIPT.with_name("kvm_class_output_interaction_steps.json"),
                        DEFAULT_SCRIPT.with_name("kvm_loopback_ping_interaction_steps.json"),
                        DEFAULT_SCRIPT.with_name("kvm_restart_interaction_steps.json"),
                        DEFAULT_SCRIPT.with_name("kvm_processor_route_interaction_steps.json")):
            with self.subTest(profile=profile.name):
                steps = load_script(profile).steps
                input_step = next(i for i, step in enumerate(steps)
                                  if step.name == "ver-input")
                # The proof reads the first console lines, so nothing may be typed before it.
                self.assertEqual(steps[input_step - 1].name, "command-prompt")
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
        # KVM run 51745059305: the window's edge below the prompt read as "|" in all five probes.
        self.assertTrue(contains(prefix + "C:\\Users\\User>ver,,\n|\n"))
        for text in (
            prefix + "C:\\Users\\User>ver\n|1\n",
            prefix + "C:\\Users\\User>ver\n||||\n",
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
                ocr.return_value = subprocess.CompletedProcess(
                    [], 0, b"LiberNT [Version 0.4]\n"
                           b"C:\\Users\\User>ver,\n", b"")
                self.assertFalse(ci_kvm_visual_proof.prove_ver_input(image).passed)
                ocr.return_value = subprocess.CompletedProcess(
                    [], 0, b"LiberNT [Version 0.4]\n"
                           b"C:\\Users\\User>ver.\n", b"")
                self.assertFalse(ci_kvm_visual_proof.prove_ver_input(image).passed)

    def test_the_cursor_may_end_one_row_above_the_text_box(self):
        # KVM run 51958337026: the text box reached one pixel row below the cursor, and the
        # window's left border read as "|".
        width, height = 200, 60
        left, bottom, right = 20, 40, 160
        crop = (0, 0, width, height)
        header = f"P6\n{width} {height}\n255\n".encode()

        def frame(cursor_bottom):
            pixels = bytearray(width * height * 3)
            for y in range(cursor_bottom - 4, cursor_bottom):
                for x in range(right - 8, right):
                    pixels[(y * width + x) * 3:(y * width + x) * 3 + 3] = b"\xff\xff\xff"
            return header + bytes(pixels)

        columns = ("level", "left", "top", "width", "height", "text")
        row = ("5", left, bottom - 15, right - left, 15, "C:\\Users\\User>ver,")
        boxes = "\n".join("\t".join(map(str, line)) for line in (columns, row)).encode()

        def ocr(arguments, **_):
            output = boxes if arguments[-1] == "tsv" else b"| C:\\Users\\User=ver\n"
            return subprocess.CompletedProcess(arguments, 0, output, b"")

        with tempfile.TemporaryDirectory() as directory, \
             patch("scripts.ci_kvm_visual_proof.subprocess.run", side_effect=ocr):
            image = Path(directory) / "frame.ppm"
            for above, accepted in ((0, True), (1, True), (2, False)):
                with self.subTest(rows_above=above):
                    image.write_bytes(frame(bottom - above))
                    self.assertEqual(ci_kvm_visual_proof._block_cursor_after_ver(
                        image, crop, image.read_bytes()), accepted)


if __name__ == "__main__":
    unittest.main()
