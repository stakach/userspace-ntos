"""Exact #614 KVM frames: Start hover must not hide a recovered arrow."""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_cursor import prove_cursor_position, read_ppm
from scripts.ci_kvm_interaction import InteractionRunner, parse_script


FIXTURE = Path(__file__).parent / "fixtures" / "start_hover_47537663747"
TARGET = (28, 743)
NEUTRAL = (1023, 0)


def recorded_frames(root):
    manifest = json.loads((FIXTURE / "manifest.json").read_text())
    assert manifest["target"] == list(TARGET)
    frames = {}
    for label, entry in manifest["frames"].items():
        raw = gzip.decompress((FIXTURE / f"{label}.ppm.gz").read_bytes())
        assert hashlib.sha256(raw).hexdigest() == entry["source_sha256"]
        frame = root / f"{label}.ppm"
        frame.write_bytes(raw)
        frames[label] = frame
    return frames


def altered_frame(root, source, name, edits):
    width, height, original = read_ppm(source)
    pixels = bytearray(original)
    for x, y, rgb in edits:
        offset = (y * width + x) * 3
        pixels[offset:offset + 3] = rgb
    frame = root / f"{name}.ppm"
    frame.write_bytes(f"P6\n{width} {height}\n255\n".encode() + pixels)
    return frame


class StartHoverRecoveryTests(unittest.TestCase):
    def test_recorded_busy_ring_recovers_exact_target_arrow_after_hover_repaint(self):
        with tempfile.TemporaryDirectory() as directory:
            frames = recorded_frames(Path(directory))
            baseline = frames["rebaseline_neutral"]
            busy = prove_cursor_position(baseline, frames["busy"], TARGET, NEUTRAL)
            self.assertEqual(busy.position, (17, 732))
            self.assertEqual(busy.footprint, (22, 22))
            self.assertEqual(busy.achromatic_pixels, 0)
            width, _height, off_target = read_ppm(frames["off_target"])
            _width, _height, recovered = read_ppm(frames["recovered"])
            def white_ink(frame, x, y):
                return {(dx, dy) for dy in range(21) for dx in range(11)
                        if frame[((y + dy) * width + x + dx) * 3:
                                 ((y + dy) * width + x + dx) * 3 + 3]
                        == b"\xff\xff\xff"}
            self.assertEqual(white_ink(off_target, 999, 18),
                             white_ink(recovered, *TARGET),
                             "the recovered pointer is the recorded 11x21 arrow")
            for label in ("recovered", "stable"):
                proof = prove_cursor_position(baseline, frames[label], TARGET, NEUTRAL)
                self.assertEqual(proof.position, TARGET)
                # The dark hover tile masks the bottom outline, so the exact
                # newly drawn white silhouette proves a visible 11x20 region.
                self.assertEqual(proof.footprint, (11, 20))
                self.assertGreaterEqual(proof.achromatic_pixels, 45)
                self.assertEqual(proof.image_sha256,
                                 hashlib.sha256(frames[label].read_bytes()).hexdigest())

    def test_foreign_repaint_duplicate_and_off_target_do_not_prove_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_frames(root)
            baseline = frames["rebaseline_neutral"]
            self.assertNotEqual(prove_cursor_position(
                baseline, frames["off_target"], TARGET, NEUTRAL).position, TARGET)
            width, _height, pixels = read_ppm(frames["recovered"])
            arrow = [(dx, dy, pixels[((TARGET[1] + dy) * width + TARGET[0] + dx) * 3:
                                     ((TARGET[1] + dy) * width + TARGET[0] + dx) * 3 + 3])
                     for dy in range(21) for dx in range(11)]
            foreign = altered_frame(root, frames["recovered"], "foreign-repaint", [
                (TARGET[0] + dx, TARGET[1] + dy, b"\x0e\x0e\x0e")
                for dx, dy, _rgb in arrow])
            self.assertIsNone(prove_cursor_position(
                baseline, foreign, TARGET, NEUTRAL).position)
            duplicate = altered_frame(root, frames["recovered"], "two-arrows", [
                (TARGET[0] + 22 + dx, TARGET[1] + dy, rgb)
                for dx, dy, rgb in arrow])
            self.assertIsNone(prove_cursor_position(
                baseline, duplicate, TARGET, NEUTRAL).position)

    def test_near_neutral_full_arrow_is_measured_without_accepting_clipped_corner(self):
        with tempfile.TemporaryDirectory() as directory:
            frames = recorded_frames(Path(directory))
            proof = prove_cursor_position(frames["neutral"], frames["corner"],
                                          TARGET, NEUTRAL)
            self.assertEqual(proof.position, (983, 36))
            self.assertEqual(proof.footprint, (11, 21))
            self.assertNotEqual(proof.position, TARGET)
            self.assertIsNone(prove_cursor_position(
                frames["neutral"], frames["clipped"], TARGET, NEUTRAL).position)

    def test_runner_clicks_only_after_second_stable_recovered_frame(self):
        for sequence, expect_click in ((["busy", "recovered", "stable"], True),
                                       (["recovered"] + ["busy"] * 50, False)):
            with self.subTest(expect_click=expect_click), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                frames = recorded_frames(root)
                script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                                       "steps": [{"name": "start-menu", "actions": [
                                           {"verified_click": list(TARGET)}],
                                           "wait_seconds": 60}]})
                clock = [0.0]
                buttons = []
                aims = []

                def perform(batches):
                    buttons.extend((len(aims), event) for events, _pause in batches
                                   for event in events if event["type"] == "btn")
                    clock[0] += sum(pause for _events, pause in batches)

                def capture(name):
                    if name.endswith("-neutral.ppm"):
                        source = frames["rebaseline_neutral"]
                    else:
                        source = frames[sequence[min(len(aims), len(sequence) - 1)]]
                        aims.append(name)
                    (root / name).write_bytes(source.read_bytes())
                    clock[0] += 0.05

                runner = InteractionRunner(
                    script, perform, capture, root / "interaction.jsonl",
                    clock=lambda: clock[0],
                    cursor_probe=lambda before, after, target: prove_cursor_position(
                        root / before, root / after, target, NEUTRAL))
                runner.last_capture = "prior.ppm"
                if expect_click:
                    self.assertTrue(runner._verified_click(script.steps[0], TARGET))
                    self.assertEqual(len(aims), 3)
                    self.assertEqual([index for index, _event in buttons], [3, 3])
                else:
                    with self.assertRaisesRegex(RuntimeError, "bounded time|bounded samples"):
                        runner._verified_click(script.steps[0], TARGET)
                    self.assertEqual(buttons, [])


if __name__ == "__main__":
    unittest.main()
