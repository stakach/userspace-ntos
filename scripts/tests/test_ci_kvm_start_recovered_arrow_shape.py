"""#605: a recorded Start arrow is valid when its dark outline masks a diff column."""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_cursor import (
    HOVER_ARROW_FOOTPRINT,
    HOVER_ARROW_WHITE_INK,
    _local_hover_repaint,
    _unique_white_arrow,
    prove_cursor_position,
    read_ppm,
)
from scripts.ci_kvm_interaction import InteractionRunner, parse_script


FIXTURE = Path(__file__).parent / "fixtures" / "start_busy_recovered_47643792935"
TARGET = (28, 103)  # original (28,743) in the recorded y=640 crop


def recorded_frames(root):
    manifest = json.loads((FIXTURE / "manifest.json").read_text())
    assert manifest["run_id"] == 47643792935
    assert manifest["crop"] == [0, 640, 232, 128]
    assert manifest["local_target"] == list(TARGET)
    frames = {}
    for label, entry in manifest["frames"].items():
        raw = gzip.decompress((FIXTURE / f"{label}.ppm.gz").read_bytes())
        assert hashlib.sha256(raw).hexdigest() == entry["crop_sha256"]
        path = root / f"{label}.ppm"
        path.write_bytes(raw)
        frames[label] = path
    return frames


def altered_frame(root, source, label, edits):
    width, height, pixels = read_ppm(source)
    changed = bytearray(pixels)
    for x, y, rgb in edits:
        offset = (y * width + x) * 3
        changed[offset:offset + 3] = rgb
    path = root / f"{label}.ppm"
    path.write_bytes(f"P6\n{width} {height}\n255\n".encode() + changed)
    return path


class RecordedStartRecoveredArrowTests(unittest.TestCase):
    def test_exact_white_silhouette_recovers_after_ring_without_weakening_refusals(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_frames(root)
            baseline = frames["neutral"]
            ring = prove_cursor_position(baseline, frames["busy"], TARGET)
            self.assertEqual((ring.position, ring.footprint, ring.achromatic_pixels),
                             ((17, 92), (22, 22), 0))
            recovered = prove_cursor_position(baseline, frames["recovered"], TARGET)
            self.assertEqual(recovered.position, TARGET)
            self.assertEqual(recovered.footprint, HOVER_ARROW_FOOTPRINT)
            self.assertGreaterEqual(recovered.achromatic_pixels, 84)

            width, height, old = read_ppm(baseline)
            _width, _height, new = read_ppm(frames["recovered"])
            self.assertEqual(_unique_white_arrow(width, height, new, TARGET,
                             HOVER_ARROW_FOOTPRINT, HOVER_ARROW_WHITE_INK, old=old), TARGET)
            self.assertTrue(_local_hover_repaint(width, height, old, new, TARGET, TARGET))

            # Removing the neutral arrow cannot become target pointer proof.
            removed = altered_frame(root, baseline, "removed-only", [
                (x, y, new[(y * width + x) * 3:(y * width + x) * 3 + 3])
                for y in range(39, 60) for x in range(197, 208)
            ])
            self.assertIsNone(prove_cursor_position(baseline, removed, TARGET).position)

            # Move a copy of the recorded pointer away from the requested Start pixel.
            shifted = altered_frame(root, baseline, "off-target", [
                (85 + dx, 72 + dy,
                 new[((TARGET[1] + dy) * width + TARGET[0] + dx) * 3:
                     ((TARGET[1] + dy) * width + TARGET[0] + dx) * 3 + 3])
                for dy in range(20) for dx in range(11)
            ])
            self.assertNotEqual(prove_cursor_position(baseline, shifted, TARGET).position, TARGET)

            # A second exact white silhouette or a broad scene change is ambiguous.
            duplicate = altered_frame(root, frames["recovered"], "duplicate", [
                (85 + dx, 72 + dy,
                 new[((TARGET[1] + dy) * width + TARGET[0] + dx) * 3:
                     ((TARGET[1] + dy) * width + TARGET[0] + dx) * 3 + 3])
                for dy in range(20) for dx in range(11)
            ])
            self.assertIsNone(prove_cursor_position(baseline, duplicate, TARGET).position)
            broad = altered_frame(root, frames["recovered"], "broad-repaint", [
                (x, y, b"\xff\xff\xff")
                for y in range(70, 92) for x in range(110, 145)
            ])
            self.assertIsNone(prove_cursor_position(baseline, broad, TARGET).position)

    def test_runner_requires_two_fresh_target_arrow_captures_after_busy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_frames(root)
            script = parse_script({"screen": [232, 128], "settle_seconds": 0,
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
                    source = frames["busy" if not aims else "recovered"]
                    aims.append(name)
                (root / name).write_bytes(source.read_bytes())
                clock[0] += 0.05

            runner = InteractionRunner(
                script, perform, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                cursor_probe=lambda before, after, target: prove_cursor_position(
                    root / before, root / after, target))
            runner.last_capture = "prior.ppm"
            self.assertTrue(runner._verified_click(script.steps[0], TARGET))
            self.assertEqual(len(aims), 3)
            self.assertEqual([index for index, _event in buttons], [3, 3])


if __name__ == "__main__":
    unittest.main()
