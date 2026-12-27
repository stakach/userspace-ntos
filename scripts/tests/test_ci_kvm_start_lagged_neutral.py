"""#660: a lagging guest pointer must not leave the Start neutral cursor in the probe.

In KVM 47760803220 and 47779513615, mouclass had consumed every packet, but the
drawn pointer still lagged by seconds. The neutral capture caught the cursor (usually the
IDC_WAIT ring) on its bottom-left route, inside the Start probe window. The
vanished neutral cursor then hid a measurable arrow or ring at the target.
"""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_cursor import (SEARCH_RADIUS, CursorProof, cursor_is_at_target,
                                   prove_cursor_position, read_ppm)
from scripts.ci_kvm_interaction import (BUSY_CURSOR_SETTLE_SECONDS, InteractionRunner, neutral_cursor_point,
                                        parse_script)


FIXTURES = Path(__file__).parent / "fixtures"
ARROW_FIXTURE = FIXTURES / "start_lagged_neutral_arrow_47760803220"
RING_FIXTURE = FIXTURES / "start_lagged_neutral_ring_47779513615"
RECOVERY_FIXTURE = FIXTURES / "start_hover_47537663747"
SCREEN = (1024, 768)
TARGET = (28, 743)
CROP_TOP = 560
CROP_TARGET = (28, 743 - CROP_TOP)
DESKTOP_POINTER_TARGET = (925, 100)  # where step 2 leaves the cursor before Start


def cropped_frames(root, fixture):
    manifest = json.loads((fixture / "manifest.json").read_text())
    assert manifest["crop"] == [0, CROP_TOP, 160, 768]
    assert manifest["target"] == list(TARGET)
    frames = {}
    for label, entry in manifest["frames"].items():
        raw = gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes())
        assert hashlib.sha256(raw).hexdigest() == entry["crop_sha256"]
        path = root / f"{fixture.name}-{label}.ppm"
        path.write_bytes(raw)
        frames[label] = path
    return frames


def recorded_frames(root, fixture, labels):
    manifest = json.loads((fixture / "manifest.json").read_text())
    frames = {}
    for label in labels:
        raw = gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes())
        assert hashlib.sha256(raw).hexdigest() == manifest["frames"][label]["source_sha256"]
        path = root / f"{fixture.name}-{label}.ppm"
        path.write_bytes(raw)
        frames[label] = path
    return frames


def parked_neutral(root, neutral, aim, old_cursor):
    """Remove only the recorded in-window neutral cursor, using the aim frame's background."""
    width, height, old = read_ppm(neutral)
    _width, _height, new = read_ppm(aim)
    pixels = bytearray(old)
    x, y, size_x, size_y = old_cursor
    for row in range(y, y + size_y):
        start = (row * width + x) * 3
        pixels[start:start + size_x * 3] = new[start:start + size_x * 3]
    path = root / f"parked-{neutral.name}"
    path.write_bytes(f"P6\n{width} {height}\n255\n".encode() + pixels)
    return path


def in_probe_window(point, target):
    return max(abs(point[0] - target[0]), abs(point[1] - target[1])) <= SEARCH_RADIUS


def route_positions(start, batches, gain):
    """Every clamped pointer position a lagging or low-gain guest could draw."""
    x, y = start
    positions = [(x, y)]
    for events, _pause in batches:
        for event in events:
            if event["type"] != "rel":
                continue
            delta = round(event["data"]["value"] * gain)
            if event["data"]["axis"] == "x":
                x = min(SCREEN[0] - 1, max(0, x + delta))
            else:
                y = min(SCREEN[1] - 1, max(0, y + delta))
        positions.append((x, y))
    return positions


def start_runner(root, capture, probe, clock, inputs):
    script = parse_script({"screen": list(SCREEN), "settle_seconds": 0,
                           "steps": [{"name": "start-menu", "actions": [
                               {"verified_click": list(TARGET)}],
                               "wait_seconds": 60}]})

    def perform(batches):
        inputs.append(list(batches))

    runner = InteractionRunner(script, perform, capture, root / "interaction.jsonl",
                               clock=lambda: clock[0], cursor_probe=probe)
    runner.last_capture = "prior.ppm"
    return runner, script.steps[0]


class LaggedNeutralFrameTests(unittest.TestCase):
    def test_recorded_lagged_neutral_hides_target_arrow_until_parked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = cropped_frames(root, ARROW_FIXTURE)
            # The neutral ring vanished at (135,691) inside the probe window.
            recorded = prove_cursor_position(frames["neutral"], frames["arrow"], CROP_TARGET)
            self.assertIsNone(recorded.position)
            parked = parked_neutral(root, frames["neutral"], frames["arrow"],
                                    (135, 691 - CROP_TOP, 22, 22))
            proof = prove_cursor_position(parked, frames["arrow"], CROP_TARGET)
            # The dark-tile compact difference starts two pixels below the
            # authenticated pointer tip. Require the exact tip and shape.
            self.assertEqual(proof.position, (28, 743 - CROP_TOP))
            self.assertTrue(cursor_is_at_target(proof.position, CROP_TARGET))
            self.assertEqual(proof.footprint, (11, 20))
            self.assertEqual(proof.achromatic_pixels, 82)

    def test_recorded_lagged_neutral_hides_target_ring_until_parked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = cropped_frames(root, RING_FIXTURE)
            # The neutral ring vanished at (91,710) inside the ±64 busy search.
            recorded = prove_cursor_position(frames["neutral"], frames["ring"], CROP_TARGET)
            self.assertIsNone(recorded.position)
            parked = parked_neutral(root, frames["neutral"], frames["ring"],
                                    (91, 710 - CROP_TOP, 22, 22))
            proof = prove_cursor_position(parked, frames["ring"], CROP_TARGET)
            self.assertEqual(proof.position, (17, 732 - CROP_TOP))
            self.assertEqual(proof.footprint, (22, 22))
            self.assertEqual(proof.achromatic_pixels, 0)

    def test_neutral_corridor_keeps_recorded_start_proofs(self):
        with tempfile.TemporaryDirectory() as directory:
            frames = recorded_frames(Path(directory), RECOVERY_FIXTURE,
                                     ("rebaseline_neutral", "busy", "stable"))
            neutral = neutral_cursor_point(TARGET, SCREEN)
            for label in ("busy", "stable"):
                with self.subTest(label=label):
                    production = prove_cursor_position(
                        frames["rebaseline_neutral"], frames[label], TARGET, neutral)
                    recorded = prove_cursor_position(
                        frames["rebaseline_neutral"], frames[label], TARGET, (1023, 0))
                    self.assertIsNotNone(production.position)
                    self.assertEqual(
                        (production.position, production.footprint,
                         production.achromatic_pixels),
                        (recorded.position, recorded.footprint, recorded.achromatic_pixels))


class LaggedNeutralRouteTests(unittest.TestCase):
    def neutral_route(self):
        """Return the first input a Start verified click sends: its neutral move."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            clock = [0.0]
            inputs = []

            def capture(name):
                clock[0] += 1.0

            def probe(_before, after, _target):
                return CursorProof(TARGET, after, "arrow-sha", (11, 21), 110)

            runner, step = start_runner(root, capture, probe, clock, inputs)
            self.assertTrue(runner._verified_click(step, TARGET))
            return inputs[0]

    def test_neutral_route_never_enters_start_probe_window_under_lag_or_gain(self):
        route = self.neutral_route()
        for start in (DESKTOP_POINTER_TARGET, (1023, 0), (1023, 767), (512, 384)):
            for gain in (0.25, 0.5, 0.75, 1.0, 1.5):
                with self.subTest(start=start, gain=gain):
                    inside = [point for point in route_positions(start, route, gain)
                              if in_probe_window(point, TARGET)]
                    self.assertEqual(inside, [])

    def test_neutral_route_ends_at_a_visible_probe_safe_point(self):
        route = self.neutral_route()
        neutral = neutral_cursor_point(TARGET, SCREEN)
        self.assertEqual(route_positions(DESKTOP_POINTER_TARGET, route, 1.0)[-1], neutral)
        self.assertLessEqual(len(route), 90)
        self.assertTrue(0 <= neutral[0] <= SCREEN[0] - 11)
        self.assertTrue(0 <= neutral[1] <= SCREEN[1] - 21)
        self.assertGreater(max(abs(a - b) for a, b in zip(TARGET, neutral)),
                           SEARCH_RADIUS + 40)


class BusyAfterRebaselineTests(unittest.TestCase):
    def test_busy_first_seen_after_rebaseline_keeps_bounded_busy_allowance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_frames(root, RECOVERY_FIXTURE,
                                     ("rebaseline_neutral", "busy", "recovered", "stable"))
            clock = [0.0]
            inputs = []
            aims = []
            rebaseline_aims = []

            def capture(name):
                if name.endswith("-neutral.ppm"):
                    source = frames["rebaseline_neutral"]
                elif "-rebaseline-1-aim-" not in name:
                    # KVM 47765792247: the lagging first epoch drew nothing measurable.
                    source = frames["rebaseline_neutral"]
                    aims.append(name)
                    clock[0] += 1.0
                else:
                    index = len(rebaseline_aims)
                    source = frames["busy" if index < 40 else
                                    "recovered" if index == 40 else "stable"]
                    rebaseline_aims.append(name)
                    aims.append(name)
                    clock[0] += 1.0
                (root / name).write_bytes(source.read_bytes())

            runner, step = start_runner(
                root, capture,
                lambda before, after, target: prove_cursor_position(
                    root / before, root / after, target, (1023, 0)),
                clock, inputs)
            self.assertTrue(runner._verified_click(step, TARGET))
            receipts = [json.loads(line) for line in
                        (root / "interaction.jsonl").read_text().splitlines()]
            self.assertEqual(sum(entry["event"] == "cursor-rebaseline"
                                 for entry in receipts), 1)
            self.assertEqual(len(rebaseline_aims), 42)
            self.assertGreater(clock[0], 30)
            self.assertLessEqual(clock[0], BUSY_CURSOR_SETTLE_SECONDS + 1)
            self.assertEqual(sum(entry.get("busy_wait", False) for entry in receipts), 40)
            buttons = [index for index, batches in enumerate(inputs)
                       if any(event["type"] == "btn" for events, _pause in batches
                              for event in events)]
            self.assertEqual(len(buttons), 1)
            self.assertEqual(buttons[0], len(inputs) - 1)

    def test_persistent_busy_after_rebaseline_stays_bounded_without_click(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_frames(root, RECOVERY_FIXTURE, ("rebaseline_neutral", "busy"))
            clock = [0.0]
            inputs = []

            def capture(name):
                if name.endswith("-neutral.ppm") or "-rebaseline-1-aim-" not in name:
                    source = frames["rebaseline_neutral"]
                else:
                    source = frames["busy"]
                if not name.endswith("-neutral.ppm"):
                    clock[0] += 1.0
                (root / name).write_bytes(source.read_bytes())

            runner, step = start_runner(
                root, capture,
                lambda before, after, target: prove_cursor_position(
                    root / before, root / after, target, (1023, 0)),
                clock, inputs)
            with self.assertRaisesRegex(RuntimeError, "bounded"):
                runner._verified_click(step, TARGET)
            self.assertLessEqual(clock[0], BUSY_CURSOR_SETTLE_SECONDS + 1)
            self.assertFalse(any(event["type"] == "btn" for batches in inputs
                                 for events, _pause in batches for event in events))


if __name__ == "__main__":
    unittest.main()
