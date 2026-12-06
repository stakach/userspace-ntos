"""KVM 47615119686: a removed neutral arrow masked the new Start arrow."""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_cursor import (HOVER_ARROW_WHITE_INK,
                                   prove_cursor_position, read_ppm)
from scripts.ci_kvm_interaction import InteractionRunner, parse_script


FIXTURE = Path(__file__).parent / "fixtures" / "start_old_arrow_hover_47615119686"
TARGET = (28, 143)  # source screen (28, 743), cropped at y=600
NEUTRAL = (197, 79)  # source requested neutral (197, 679)


def frames_from_fixture(root):
    manifest = json.loads((FIXTURE / "manifest.json").read_text())
    assert manifest["crop"] == [0, 600, 220, 768]
    assert manifest["target"] == [28, 743]
    assert manifest["neutral_requested"] == [197, 679]
    assert manifest["old_arrow"] == [126, 711]
    frames = {}
    for label, entry in manifest["frames"].items():
        raw = gzip.decompress((FIXTURE / f"{label}.ppm.gz").read_bytes())
        assert hashlib.sha256(raw).hexdigest() == entry["crop_sha256"]
        path = root / f"{label}.ppm"
        path.write_bytes(raw)
        frames[label] = path
    return frames


def replace_rectangle(root, source, replacement, name, x, y, width, height):
    frame_width, frame_height, current = read_ppm(source)
    other_width, other_height, previous = read_ppm(replacement)
    assert (frame_width, frame_height) == (other_width, other_height)
    current = bytearray(current)
    for row in range(y, y + height):
        start = (row * frame_width + x) * 3
        current[start:start + width * 3] = previous[start:start + width * 3]
    path = root / f"{name}.ppm"
    path.write_bytes(f"P6\n{frame_width} {frame_height}\n255\n".encode() + current)
    return path


class OldArrowHoverTests(unittest.TestCase):
    def test_new_exact_arrow_survives_removal_of_old_neutral_arrow(self):
        with tempfile.TemporaryDirectory() as directory:
            frames = frames_from_fixture(Path(directory))
            width, _height, old = read_ppm(frames["neutral"])
            for label in ("arrow", "hover"):
                with self.subTest(label=label):
                    _width, _height, new = read_ppm(frames[label])
                    for dx, dy in HOVER_ARROW_WHITE_INK:
                        offset = ((TARGET[1] + dy) * width + TARGET[0] + dx) * 3
                        self.assertEqual(new[offset:offset + 3], b"\xff\xff\xff")
                        self.assertNotEqual(old[offset:offset + 3], b"\xff\xff\xff")
                    proof = prove_cursor_position(frames["neutral"], frames[label],
                                                  TARGET, NEUTRAL)
                    self.assertEqual(proof.position, TARGET)
                    self.assertEqual(proof.footprint, (11, 20))
                    self.assertGreaterEqual(proof.achromatic_pixels, len(HOVER_ARROW_WHITE_INK))

    def test_start_click_waits_for_two_exact_arrow_receipts_after_ring(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = frames_from_fixture(root)
            script = parse_script({"screen": [220, 168], "settle_seconds": 0,
                                   "steps": [{"name": "start-menu", "actions": [
                                       {"verified_click": list(TARGET)}],
                                       "wait_seconds": 60}]})
            clock = [0.0]
            aims = []
            buttons = []

            def perform(batches):
                buttons.extend((len(aims), event) for events, _pause in batches
                               for event in events if event["type"] == "btn")
                clock[0] += sum(pause for _events, pause in batches)

            def capture(name):
                if name.endswith("-neutral.ppm"):
                    source = frames["neutral"]
                else:
                    source = frames[("busy", "arrow", "hover")[min(len(aims), 2)]]
                    aims.append(name)
                (root / name).write_bytes(source.read_bytes())
                clock[0] += 0.05

            runner = InteractionRunner(
                script, perform, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                cursor_probe=lambda before, after, target: prove_cursor_position(
                    root / before, root / after, target, NEUTRAL))
            runner.last_capture = "prior.ppm"
            self.assertTrue(runner._verified_click(script.steps[0], TARGET))
            self.assertEqual(len(aims), 3)
            self.assertEqual([index for index, _event in buttons], [3, 3])
            self.assertEqual([receipt["position"] for receipt in runner.cursor_receipts],
                             [[17, 132], list(TARGET), list(TARGET)])

    def test_removed_only_ring_and_ambiguous_arrows_do_not_authorize_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = frames_from_fixture(root)
            ring = prove_cursor_position(frames["neutral"], frames["busy"], TARGET, NEUTRAL)
            self.assertEqual((ring.position, ring.footprint, ring.achromatic_pixels),
                             ((17, 132), (22, 22), 0))

            lost_only = replace_rectangle(root, frames["arrow"], frames["neutral"],
                                          "lost-only", *TARGET, 11, 20)
            self.assertIsNone(prove_cursor_position(
                frames["neutral"], lost_only, TARGET, NEUTRAL).position)

            width, height, current = read_ppm(frames["arrow"])
            pixels = bytearray(current)
            for dy in range(20):
                start = ((TARGET[1] + dy) * width + TARGET[0]) * 3
                duplicate = ((TARGET[1] + dy) * width + 51) * 3
                pixels[duplicate:duplicate + 11 * 3] = current[start:start + 11 * 3]
            ambiguous = root / "ambiguous.ppm"
            ambiguous.write_bytes(f"P6\n{width} {height}\n255\n".encode() + pixels)
            self.assertIsNone(prove_cursor_position(
                frames["neutral"], ambiguous, TARGET, NEUTRAL).position)

            broad = bytearray(current)
            for y in range(30, 50):
                for x in range(80, 170):
                    offset = (y * width + x) * 3
                    broad[offset:offset + 3] = b"\x20\x80\x20"
            scene_change = root / "broad-scene-change.ppm"
            scene_change.write_bytes(f"P6\n{width} {height}\n255\n".encode() + broad)
            self.assertIsNone(prove_cursor_position(
                frames["neutral"], scene_change, TARGET, NEUTRAL).position)


if __name__ == "__main__":
    unittest.main()
