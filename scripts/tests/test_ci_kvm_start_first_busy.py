"""A recorded Start busy cursor may outlive the ordinary arrow settle budget."""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_cursor import prove_cursor_position
from scripts.ci_kvm_interaction import BUSY_CURSOR_SETTLE_SECONDS, InteractionRunner, parse_script


FIXTURE = Path(__file__).parent / "fixtures" / "start_first_busy_47569587353"
RECOVERY_FIXTURE = Path(__file__).parent / "fixtures" / "start_hover_47537663747"
TARGET = (28, 743)


def recorded_frames(root, fixture, labels):
    manifest = json.loads((fixture / "manifest.json").read_text())
    frames = {}
    for label in labels:
        raw = gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes())
        assert hashlib.sha256(raw).hexdigest() == manifest["frames"][label]["source_sha256"]
        frame = root / f"{fixture.name}-{label}.ppm"
        frame.write_bytes(raw)
        frames[label] = frame
    return manifest, frames


class StartFirstBusyTests(unittest.TestCase):
    def test_recorded_start_ring_stays_near_target_without_becoming_an_arrow(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest, frames = recorded_frames(Path(directory), FIXTURE, ("neutral", "busy"))
            self.assertEqual(manifest["target"], list(TARGET))
            proof = prove_cursor_position(frames["neutral"], frames["busy"], TARGET)
            self.assertEqual(proof.position, (17, 732))
            self.assertEqual(proof.footprint, (22, 22))
            self.assertEqual(proof.achromatic_pixels, 0)

    def test_recorded_busy_never_authorizes_a_start_click(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, frames = recorded_frames(root, FIXTURE, ("neutral", "busy"))
            clock = [0.0]
            buttons = []
            aims = []

            def perform(batches):
                buttons.extend(event for events, _pause in batches
                               for event in events if event["type"] == "btn")

            def capture(name):
                source = frames["neutral" if name.endswith("-neutral.ppm") else "busy"]
                if source == frames["busy"]:
                    aims.append(name)
                    clock[0] += 1.0
                (root / name).write_bytes(source.read_bytes())

            script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                                   "steps": [{"name": "start-menu", "actions": [
                                       {"verified_click": list(TARGET)}],
                                       "wait_seconds": 60}]})
            runner = InteractionRunner(
                script, perform, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                cursor_probe=lambda before, after, target: prove_cursor_position(
                    root / before, root / after, target, (197, 679)))
            runner.last_capture = "prior.ppm"
            with self.assertRaisesRegex(RuntimeError, "bounded time"):
                runner._verified_click(script.steps[0], TARGET)
            self.assertGreater(len(aims), 37)
            self.assertLessEqual(clock[0], BUSY_CURSOR_SETTLE_SECONDS + 1)
            self.assertEqual(buttons, [])

    def test_start_passively_waits_for_recorded_busy_then_requires_two_arrows(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, frames = recorded_frames(root, RECOVERY_FIXTURE,
                                        ("rebaseline_neutral", "busy", "recovered", "stable"))
            clock = [0.0]
            aims = []
            buttons = []

            def perform(batches):
                buttons.extend((len(aims), event) for events, _pause in batches
                               for event in events if event["type"] == "btn")

            def capture(name):
                if name.endswith("-neutral.ppm"):
                    source = frames["rebaseline_neutral"]
                else:
                    index = len(aims)
                    source = frames["busy" if index < 35 else
                                    "recovered" if index == 35 else "stable"]
                    aims.append(name)
                    clock[0] += 1.0
                (root / name).write_bytes(source.read_bytes())

            script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                                   "steps": [{"name": "start-menu", "actions": [
                                       {"verified_click": list(TARGET)}],
                                       "wait_seconds": 60}]})
            runner = InteractionRunner(
                script, perform, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                cursor_probe=lambda before, after, target: prove_cursor_position(
                    root / before, root / after, target, (1023, 0)))
            runner.last_capture = "prior.ppm"
            self.assertTrue(runner._verified_click(script.steps[0], TARGET))
            self.assertEqual(len(aims), 37)
            self.assertEqual([index for index, _event in buttons], [37, 37])
            receipts = [json.loads(line) for line in (root / "interaction.jsonl").read_text().splitlines()]
            self.assertEqual(sum(entry.get("busy_wait", False) for entry in receipts), 35)
            self.assertFalse(any(entry["event"] == "cursor-correction" for entry in receipts))


if __name__ == "__main__":
    unittest.main()
