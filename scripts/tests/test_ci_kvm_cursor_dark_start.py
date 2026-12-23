"""KVM 50947153667 boot1, real dark Start arrow and late taskbar button repaint."""

import base64
from dataclasses import replace
import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import ci_kvm_cursor as cursor
from scripts.ci_kvm_interaction import InteractionRunner, neutral_cursor_point, parse_script
from scripts.ci_kvm_ppm import read_ppm


FIXTURE = Path(__file__).parent / "fixtures" / "cursor_50947153667" / "manifest.json"
TARGET = (28, 133)  # Actual x=28/y=743, crop starts at y=610.


class DarkStartArrowTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        manifest = json.loads(FIXTURE.read_text())
        self.assertEqual(manifest["source_target"], [28, 743])
        self.frames = {}
        for name, receipt in manifest["frames"].items():
            raw = gzip.decompress(base64.b64decode(receipt["crop_ppm_gzip_base64"]))
            self.assertEqual(hashlib.sha256(raw).hexdigest(), receipt["crop_sha256"])
            self.frames[name] = self.root / f"{name}.ppm"
            self.frames[name].write_bytes(raw)

    def actual_exact_prior(self):
        # The independently existing silhouette predicate already proves the
        # dark arrow in aim1; the public normalization used to reject the
        # two-pixel displacement of the compact difference rectangle.
        width, height, neutral = read_ppm(self.frames["neutral"])
        _, _, prior = read_ppm(self.frames["aim-1"])
        measured = cursor._hover_arrow_from_shape(width, height, neutral, prior, TARGET)
        self.assertEqual(measured, (TARGET, (11, 20), 82))
        position, footprint, achromatic = measured
        frame = self.frames["aim-1"]
        return cursor.CursorProof(position, frame.name,
                                  hashlib.sha256(frame.read_bytes()).hexdigest(),
                                  footprint, achromatic)

    def test_first_dark_start_diff_normalizes_to_exact_unique_arrow(self):
        proof = cursor.prove_cursor_position(
            self.frames["neutral"], self.frames["aim-1"], TARGET)
        self.assertEqual(proof, self.actual_exact_prior())
        self.assertTrue(cursor.cursor_is_at_target(proof.position, TARGET))

    def test_later_unrelated_task_button_repaint_retains_exact_prior_arrow(self):
        prior = self.actual_exact_prior()
        for label in ("aim-2", "aim-24"):
            frame = self.frames[label]
            self.assertIsNone(cursor.prove_cursor_position(
                self.frames["neutral"], frame, TARGET).position,
                "full neutral diff alone cannot authorize a click after scene change")
            proof = cursor.prove_stable_hover_arrow(
                self.frames["neutral"], self.frames["aim-1"], frame, TARGET, prior)
            self.assertEqual(proof.position, TARGET)
            self.assertEqual(proof.footprint, (11, 20))
            self.assertEqual(proof.image_sha256, hashlib.sha256(frame.read_bytes()).hexdigest())

    def test_low_contrast_history_rejects_changed_local_target_and_wrong_image(self):
        prior = self.actual_exact_prior()
        frame = self.frames["aim-24"]
        width, height, pixels = read_ppm(frame)
        changed = bytearray(pixels)
        # Leave every white arrow pixel intact, but alter the underlying
        # target-local scene outside the pointer box.
        x, y = 15, 133
        at = (y * width + x) * 3
        changed[at:at + 3] = bytes(255 - value for value in changed[at:at + 3])
        covered = self.root / "changed-target.ppm"
        covered.write_bytes(f"P6\n{width} {height}\n255\n".encode() + changed)
        self.assertIsNone(cursor.prove_stable_hover_arrow(
            self.frames["neutral"], self.frames["aim-1"], covered, TARGET, prior).position)
        self.assertIsNone(cursor.prove_stable_hover_arrow(
            self.frames["neutral"], self.frames["aim-1"], frame, TARGET,
            replace(prior, image_sha256="wrong-image")).position)
        self.assertIsNone(cursor.prove_stable_hover_arrow(
            self.frames["neutral"], frame, frame, TARGET, prior).position)
        self.assertIsNone(cursor.prove_stable_hover_arrow(
            self.frames["neutral"], self.frames["aim-1"], frame,
            (TARGET[0] + 10, TARGET[1]), prior).position)
        self.assertIsNone(cursor.prove_stable_hover_arrow(
            self.frames["neutral"], self.frames["aim-1"], frame, TARGET,
            replace(prior, achromatic_pixels=prior.achromatic_pixels + 1)).position)
        self.assertIsNone(cursor.prove_moved_hover_arrow(
            self.frames["neutral"], self.frames["aim-1"], frame, TARGET, prior).position,
            "low contrast only proves a stable target, never motion")

    def test_runner_requires_two_fresh_actual_measured_frames_before_button(self):
        self.run_start_sequence(("aim-1", "aim-24"), click_at=2)

    def test_one_missing_frame_requires_two_new_verified_frames(self):
        self.run_start_sequence(("aim-1", "neutral", "aim-24", "aim-24"), click_at=4)

    def test_two_missing_frames_discard_the_arrow(self):
        self.run_start_sequence(("aim-1", "neutral", "neutral", "aim-24"), click_at=None)

    def test_one_recovered_frame_cannot_authorize_a_click(self):
        self.run_start_sequence(("aim-1", "neutral", "aim-24", "neutral"), click_at=None)

    def test_hover_match_does_not_renew_the_missing_frame_allowance(self):
        self.run_start_sequence(("aim-1", "neutral", "aim-24", "neutral", "aim-24"), click_at=None)

    def run_start_sequence(self, sequence, *, click_at):
        # Put the verified crop back at its original coordinates in a constant
        # black padding. The crop hashes above prove the recorded evidence; the
        # padding is a controlled unchanged screen area for the runner's real
        # neutral-motion geometry, not another recorded screenshot.
        source_target = (28, 743)
        screen = (1024, 768)
        script = parse_script({
            "screen": list(screen), "settle_seconds": 0,
            "steps": [
                {"name": "baseline", "actions": [], "wait_seconds": 0},
                {"name": "start-menu", "actions": [{"verified_click": list(source_target)}],
                 "wait_seconds": 0},
            ],
        })
        time = [0.0]
        aims = []
        buttons = []
        trace = self.root / "interaction.jsonl"

        def perform(batches):
            for events, pause in batches:
                buttons.extend((len(aims), event) for event in events if event["type"] == "btn")
                time[0] += pause

        def capture(name):
            if "-aim-" in name:
                aims.append(name)
                source = self.frames[sequence[min(len(aims), len(sequence))-1]]
            else:
                source = self.frames["neutral"]
            width, height, pixels = read_ppm(source)
            self.assertEqual((width, height), (160, 158))
            padded = bytearray(screen[0] * screen[1] * 3)
            for y in range(height):
                start = (y + 610) * screen[0] * 3
                padded[start:start + width * 3] = pixels[y * width * 3:(y + 1) * width * 3]
            (self.root / name).write_bytes(b"P6\n1024 768\n255\n" + padded)

        def probe(before, after, target):
            return cursor.prove_cursor_position(self.root / before, self.root / after, target,
                                                neutral_cursor_point(target, screen))

        def stable(before, prior, after, target, proof):
            return cursor.prove_stable_hover_arrow(
                self.root / before, self.root / prior, self.root / after, target, proof)

        runner = InteractionRunner(script, perform, capture, trace, lambda: time[0],
                                   cursor_probe=probe)
        runner.arm(0)
        with mock.patch("scripts.ci_kvm_interaction.prove_stable_hover_arrow", side_effect=stable):
            runner.advance(0)
        self.assertTrue(runner.finished, runner.summary())
        receipts = [json.loads(line) for line in trace.read_text().splitlines()]
        if click_at is None:
            self.assertEqual(runner.failures, 1, trace.read_text())
            self.assertIn("did not settle", receipts[-1]["error"])
            self.assertEqual(buttons, [])
            return
        self.assertEqual(runner.failures, 0, trace.read_text())
        self.assertEqual([sample for sample, _event in buttons], [click_at, click_at])
        expected = [None if item == "neutral" else list(source_target) for item in sequence]
        self.assertEqual([r["position"] for r in receipts if r["event"] == "cursor-aim"], expected)
        self.assertFalse(any(r["event"] == "cursor-rebaseline" for r in receipts))


if __name__ == "__main__":
    unittest.main()
