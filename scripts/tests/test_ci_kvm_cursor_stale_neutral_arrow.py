"""Recorded Start cursor: old arrow removal must not mask a new busy ring."""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_cursor import prove_cursor_position
from scripts.ci_kvm_interaction import BUSY_CURSOR_SETTLE_SECONDS, InteractionRunner, parse_script


FIXTURE = Path(__file__).parent / "fixtures" / "start_stale_neutral_47573413935"
OFF_TARGET = Path(__file__).parent / "fixtures" / "start_hover_47537663747"
TARGET = (28, 743)
RECORDED_NEUTRAL = (197, 679)
OLDER_FIXTURE_NEUTRAL = (1023, 0)


def frames_from_fixture(root, fixture, labels):
    manifest = json.loads((fixture / "manifest.json").read_text())
    frames = {}
    for label in labels:
        raw = gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes())
        assert hashlib.sha256(raw).hexdigest() == manifest["frames"][label]["source_sha256"]
        path = root / f"{fixture.name}-{label}.ppm"
        path.write_bytes(raw)
        frames[label] = path
    return frames


class StaleNeutralArrowTests(unittest.TestCase):
    def test_removed_arrow_is_not_pointing_and_new_ring_is_measured(self):
        with tempfile.TemporaryDirectory() as directory:
            frames = frames_from_fixture(Path(directory), FIXTURE,
                                         ("neutral", "lost_arrow", "busy_ring"))
            lost = prove_cursor_position(frames["neutral"], frames["lost_arrow"],
                                         TARGET, RECORDED_NEUTRAL)
            self.assertIsNone(lost.position,
                              "37 white pixels vanished from the prior arrow at [126,711]")
            ring = prove_cursor_position(frames["neutral"], frames["busy_ring"],
                                         TARGET, RECORDED_NEUTRAL)
            self.assertEqual(ring.position, (17, 732))
            self.assertEqual(ring.footprint, (22, 22))
            self.assertEqual(ring.achromatic_pixels, 0)

    def test_genuine_off_target_arrow_still_has_a_correction_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            frames = frames_from_fixture(Path(directory), OFF_TARGET,
                                         ("rebaseline_neutral", "off_target"))
            arrow = prove_cursor_position(frames["rebaseline_neutral"],
                                          frames["off_target"], TARGET, OLDER_FIXTURE_NEUTRAL)
            self.assertEqual(arrow.position, (999, 18))
            self.assertEqual(arrow.footprint, (11, 21))
            self.assertGreaterEqual(arrow.achromatic_pixels, 100)

    def test_removed_arrow_and_busy_ring_never_authorize_a_start_click(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = frames_from_fixture(root, FIXTURE,
                                         ("neutral", "lost_arrow", "busy_ring"))
            clock = [0.0]
            aims = []
            buttons = []

            def perform(batches):
                buttons.extend(event for events, _pause in batches
                               for event in events if event["type"] == "btn")

            def capture(name):
                if name.endswith("-neutral.ppm"):
                    source = frames["neutral"]
                else:
                    source = frames["lost_arrow" if not aims else "busy_ring"]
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
                    root / before, root / after, target, RECORDED_NEUTRAL))
            runner.last_capture = "prior.ppm"
            with self.assertRaisesRegex(RuntimeError, "bounded time"):
                runner._verified_click(script.steps[0], TARGET)
            self.assertGreater(len(aims), 37)
            self.assertLessEqual(clock[0], BUSY_CURSOR_SETTLE_SECONDS + 1)
            self.assertEqual(buttons, [])
            receipts = [json.loads(line) for line in (root / "interaction.jsonl").read_text().splitlines()]
            self.assertGreater(sum(entry.get("busy_wait", False) for entry in receipts), 0)


if __name__ == "__main__":
    unittest.main()
