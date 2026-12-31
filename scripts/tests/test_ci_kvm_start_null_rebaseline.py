"""Recorded Start cursor loss across a foreground console repaint."""

import contextlib
import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_cursor import CursorProof, prove_cursor_position, read_ppm
from scripts.ci_kvm_interaction import BUSY_CURSOR_SETTLE_SECONDS, InteractionRunner, neutral_cursor_point, parse_script


FIXTURE = Path(__file__).parent / "fixtures" / "start_null_rebaseline_47517655014"
FRAMES = {
    "neutral": "1182bd16ab0ed1499b8d5d09ab5df5f97595901a573a59a2a469bc55b631f7b3",
    "aim1": "fc0f84f95bbfbf261399606a489719254c7f84dd2d78fbfd0f1b22b00be883a0",
    "aim4": "14b6299e378bd6f89ea3d0309afc4f7289effcca3cea6bc42f164fb3880584fe",
    "aim5": "14b6299e378bd6f89ea3d0309afc4f7289effcca3cea6bc42f164fb3880584fe",
}


def recorded_frames(root):
    frames = {}
    for label, digest in FRAMES.items():
        source_label = "aim4" if label == "aim5" else label
        data = gzip.decompress((FIXTURE / f"{source_label}.ppm.gz").read_bytes())
        assert hashlib.sha256(data).hexdigest() == digest
        frame = root / f"{label}.ppm"
        frame.write_bytes(data)
        frames[label] = frame
    return frames


def fresh_neutral_after_repaint(root, frames):
    """Model a fresh neutral move after the recorded console has settled."""
    width, height, old = read_ppm(frames["neutral"])
    new = bytearray(read_ppm(frames["aim5"])[2])
    for y in range(739, 767):
        for x in range(20, 48):
            offset = (y * width + x) * 3
            new[offset:offset + 3] = old[offset:offset + 3]
    frame = root / "fresh-neutral.ppm"
    frame.write_bytes(f"P6\n{width} {height}\n255\n".encode() + new)
    return frame


def second_repaint(root, frames, *, pointer):
    """The settled console after one more window was drawn, with or without the Start arrow."""
    width, height, old = read_ppm(frames["aim5" if pointer else "neutral"])
    new = bytearray(read_ppm(frames["aim5"])[2])
    for y in range(739, 767):
        for x in range(20, 48):
            offset = (y * width + x) * 3
            new[offset:offset + 3] = old[offset:offset + 3]
    for y in range(500, 700):
        start = (y * width + 300) * 3
        new[start:start + 400 * 3] = bytes(400 * 3)
    frame = root / f"second-{'aim' if pointer else 'neutral'}.ppm"
    frame.write_bytes(f"P6\n{width} {height}\n255\n".encode() + new)
    return frame


class StartNullRebaselineTests(unittest.TestCase):
    def replay(self, root, *, fresh=False, foreign=False, stale=False,
               unstable=False, expire=False, repaint_again=False, lose_arrow=False,
               clock_scale=1.0, step_name="start-menu"):
        target = (28, 743)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": step_name, "actions": [
                                   {"verified_click": list(target)}],
                                   "wait_seconds": 60}]})
        frames = recorded_frames(root)
        fresh_frame = fresh_neutral_after_repaint(root, frames)
        second_neutral = second_repaint(root, frames, pointer=False)
        second_aim = second_repaint(root, frames, pointer=True)
        clock = [0.0]
        inputs = []
        captures = []

        def perform(batches):
            inputs.extend(event for events, _pause in batches for event in events)
            clock[0] += max(0.001, clock_scale * sum(pause for _events, pause in batches))

        def capture(name):
            captures.append(name)
            if repaint_again and "-rebaseline-2-" in name:
                source = second_neutral if name.endswith("-neutral.ppm") else second_aim
            elif repaint_again and "-rebaseline-1-aim-" in name:
                source = second_aim
            elif lose_arrow and "-rebaseline-2-" in name:
                source = fresh_frame if name.endswith("-neutral.ppm") else frames["aim5"]
            elif name.endswith("-rebaseline-1-neutral.ppm"):
                source = fresh_frame if fresh else frames["neutral"]
                if expire:
                    clock[0] += 31
            elif name.endswith("-neutral.ppm"):
                source = frames["neutral"]
            elif "-rebaseline-1-aim-" in name:
                source = frames["aim5"]
            else:
                attempt = int(name.rsplit("-aim-", 1)[1].removesuffix(".ppm"))
                source = (frames["aim1" if attempt % 2 else "aim4"] if unstable
                          else frames["aim1" if attempt == 1 else
                                      "aim4" if attempt == 2 else "aim5"])
            (root / name).write_bytes(source.read_bytes())
            clock[0] += 0.05 * clock_scale

        def probe(before, after, point):
            measured = prove_cursor_position(root / before, root / after, point)
            if lose_arrow and "-rebaseline-1-aim-" in after:
                attempt = int(after.rsplit("-aim-", 1)[1].removesuffix(".ppm"))
                return (CursorProof((point[0] - 20, point[1] + 14), after, measured.image_sha256,
                                    (11, 20), 110)
                        if attempt <= 2 else CursorProof(None, after, measured.image_sha256))
            if foreign and "-rebaseline-" not in after:
                return CursorProof(None, "foreign.ppm", measured.image_sha256)
            if stale and "-rebaseline-" not in after:
                return CursorProof(None, after, "0" * 64)
            return measured

        runner = InteractionRunner(script, perform, capture, root / "interaction.jsonl",
                                   clock=lambda: clock[0], cursor_probe=probe)
        runner.last_capture = "prior.ppm"
        return runner, script.steps[0], target, frames, inputs, captures, clock

    def test_recorded_repaint_reacquires_neutral_before_any_button(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, step, target, frames, inputs, captures, _clock = self.replay(root)
            for label in ("aim1", "aim4", "aim5"):
                self.assertIsNone(prove_cursor_position(
                    frames["neutral"], frames[label], target).position)
            self.assertEqual(frames["aim4"].read_bytes(), frames["aim5"].read_bytes())
            with self.assertRaisesRegex(RuntimeError, "bounded time"):
                runner._verified_click(step, target)
            entries = [json.loads(line) for line in
                       (root / "interaction.jsonl").read_text().splitlines()]
            self.assertEqual(sum(item["event"] == "cursor-rebaseline"
                                 for item in entries), 1)
            self.assertIn("-rebaseline-1-neutral.ppm", " ".join(captures))
            self.assertFalse(any(event["type"] == "btn" for event in inputs))

    def test_fresh_measured_pointer_clicks_only_after_stable_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, step, target, frames, inputs, captures, _clock = self.replay(
                root, fresh=True)
            fresh = root / "fresh-neutral.ppm"
            proof = prove_cursor_position(fresh, frames["aim5"], target)
            self.assertEqual(proof.position, (28, 743))
            self.assertEqual(proof.footprint, (11, 20))
            self.assertGreaterEqual(proof.achromatic_pixels, 8)
            self.assertTrue(runner._verified_click(step, target))
            self.assertEqual(sum(event["type"] == "btn" for event in inputs), 2)
            self.assertIn("-rebaseline-1-neutral.ppm", " ".join(captures))
            aims = [entry for entry in map(json.loads,
                    (root / "interaction.jsonl").read_text().splitlines())
                    if entry["event"] == "cursor-aim" and
                    "-rebaseline-1-aim-" in entry["file"]]
            self.assertEqual(len(aims), 2)
            self.assertTrue(all(entry["position"] == [28, 743] for entry in aims))

    def test_a_window_over_the_first_desktop_picture_reacquires_neutral(self):
        """KVM 52801500326: a first-run console opened after the neutral picture of the first
        step, and the arrow lay on its target for 30 seconds without being measured."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, step, target, _frames, inputs, captures, _clock = self.replay(
                root, fresh=True, step_name="desktop-pointer")
            self.assertTrue(runner._verified_click(step, target))
            self.assertEqual(sum(event["type"] == "btn" for event in inputs), 2)
            self.assertIn("-rebaseline-1-neutral.ppm", " ".join(captures))

    def test_a_second_repaint_reacquires_neutral_again(self):
        """KVM 51582434192: the console was drawn just after the first fresh neutral."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, step, target, _frames, inputs, captures, _clock = self.replay(
                root, repaint_again=True)
            self.assertTrue(runner._verified_click(step, target))
            self.assertIn("-rebaseline-2-neutral.ppm", " ".join(captures))
            self.assertNotIn("-rebaseline-3-", " ".join(captures))
            self.assertEqual(sum(event["type"] == "btn" for event in inputs), 2)
            entries = [json.loads(line) for line in
                       (root / "interaction.jsonl").read_text().splitlines()]
            self.assertEqual(len({entry["stable_frame_sha256"] for entry in entries
                                  if entry["event"] == "cursor-rebaseline"}), 2)

    def test_a_window_that_closes_after_the_retake_does_not_lose_the_arrow_for_good(self):
        """KVM 52848794044: a console opened before the first desktop picture was replaced, and
        closed while the arrow was being corrected."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, step, target, _frames, inputs, captures, _clock = self.replay(
                root, lose_arrow=True, step_name="desktop-pointer")
            with contextlib.chdir(root):  # as in a run
                self.assertTrue(runner._verified_click(step, target))
            self.assertIn("-rebaseline-2-neutral.ppm", " ".join(captures))
            self.assertNotIn("-rebaseline-3-", " ".join(captures))
            self.assertEqual(sum(event["type"] == "btn" for event in inputs), 2)

    def test_foreign_or_stale_null_receipts_cannot_trigger_rebaseline_or_button(self):
        for variant in ("foreign", "stale"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                runner, step, target, _frames, inputs, captures, _clock = self.replay(
                    root, **{variant: True})
                with self.assertRaisesRegex(RuntimeError, "bounded time"):
                    runner._verified_click(step, target)
                self.assertFalse(any("-rebaseline-" in name for name in captures))
                self.assertFalse(any(event["type"] == "btn" for event in inputs))

    def test_changing_null_frames_do_not_trigger_rebaseline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, step, target, _frames, inputs, captures, _clock = self.replay(
                root, unstable=True)
            with self.assertRaisesRegex(RuntimeError, "bounded time"):
                runner._verified_click(step, target)
            self.assertFalse(any("-rebaseline-" in name for name in captures))
            self.assertFalse(any(event["type"] == "btn" for event in inputs))

    def test_rebaseline_does_not_extend_first_aim_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, step, target, _frames, inputs, captures, _clock = self.replay(
                root, fresh=True, expire=True)
            with self.assertRaisesRegex(RuntimeError, "bounded time"):
                runner._verified_click(step, target)
            self.assertIn("-rebaseline-1-neutral.ppm", " ".join(captures))
            self.assertFalse(any("-rebaseline-1-aim-" in name for name in captures))
            self.assertFalse(any(event["type"] == "btn" for event in inputs))

    def test_rebaseline_shares_total_sample_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, step, target, _frames, inputs, _captures, clock = self.replay(
                root, clock_scale=0.01)
            with self.assertRaisesRegex(RuntimeError, "bounded samples"):
                runner._verified_click(step, target)
            aims = [entry for entry in map(json.loads,
                    (root / "interaction.jsonl").read_text().splitlines())
                    if entry["event"] == "cursor-aim"]
            self.assertEqual(len(aims), 48)
            self.assertLess(clock[0], 30)
            self.assertFalse(any(event["type"] == "btn" for event in inputs))

    def test_existing_low_gain_rebaseline_keeps_its_original_extended_budget(self):
        target = (28, 743)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu", "actions": [
                                   {"verified_click": list(target)}],
                                   "wait_seconds": 60}]})
        neutral = neutral_cursor_point(target, script.screen)
        low_gain = tuple(round(start + (end - start) * 0.2)
                         for start, end in zip(neutral, target))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            clock = [0.0]
            inputs = []
            samples = [0]

            def perform(batches):
                inputs.extend(event for events, _pause in batches for event in events)
                clock[0] += max(0.001, sum(pause for _events, pause in batches) * 0.001)

            def capture(_name):
                clock[0] += 0.01

            def probe(_before, after, _point):
                samples[0] += 1
                if "-rebaseline-1-" in after:
                    return CursorProof(target, after, "fresh-sha", (11, 21), 110)
                if samples[0] <= 2:
                    return CursorProof(low_gain, after, "low-gain-sha", (11, 21), 110)
                if samples[0] == 3:
                    clock[0] = 35.0
                return CursorProof(None, after, "lost-sha")

            runner = InteractionRunner(script, perform, capture, root / "interaction.jsonl",
                                       clock=lambda: clock[0], cursor_probe=probe)
            runner.last_capture = "prior.ppm"
            self.assertTrue(runner._verified_click(script.steps[0], target))
            self.assertGreater(clock[0], 30)
            self.assertLess(clock[0], 65)
            self.assertEqual(sum(event["type"] == "btn" for event in inputs), 2)

    def replay_busy_then_repaint(self, root, scenes, *, sample_seconds=0.9):
        """KVM 52049651714: Explorer drew its Start button while its busy ring was shown.

        `scenes` names what every aim after the ring shows: the arrow over a scene the
        neutral frame of that epoch does not hold is unmeasurable.
        """
        target = (28, 743)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu", "actions": [
                                   {"verified_click": list(target)}],
                                   "wait_seconds": 60}]})
        clock, inputs, captures, aims = [0.0], [], [], [0]
        shown = {}

        def perform(batches):
            inputs.extend(event for events, _pause in batches for event in events)
            clock[0] += max(0.001, sum(pause for _events, pause in batches) * 0.001)

        def capture(name):
            captures.append(name)
            clock[0] += sample_seconds
            if not name.endswith("-neutral.ppm"):
                aims[0] += 1
            scene = "bare" if not aims[0] else scenes(aims[0])
            shown[name] = "bare" if scene == "busy" else scene
            (root / name).write_text(scene)

        def probe(before, after, _point):
            digest = hashlib.sha256((root / after).read_bytes()).hexdigest()
            if (root / after).read_text() == "busy":
                return CursorProof((17, 732), after, digest, (22, 22), 0)
            if shown[before] != shown[after]:
                return CursorProof(None, after, digest)
            return CursorProof(target, after, digest, (11, 21), 110)

        runner = InteractionRunner(script, perform, capture, root / "interaction.jsonl",
                                   clock=lambda: clock[0], cursor_probe=probe)
        runner.last_capture = "prior.ppm"
        return runner, script.steps[0], target, inputs, captures, clock

    def test_a_repaint_under_the_busy_ring_reacquires_neutral(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, step, target, inputs, captures, clock = self.replay_busy_then_repaint(
                root, lambda aim: "busy" if aim <= 22 else "start button")
            self.assertTrue(runner._verified_click(step, target))
            self.assertEqual(sum("-neutral.ppm" in name for name in captures), 2)
            self.assertEqual(sum(event["type"] == "btn" for event in inputs), 2)
            self.assertLess(clock[0], 30)

    def test_a_repaint_after_a_long_busy_ring_keeps_the_busy_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, step, target, inputs, _captures, clock = self.replay_busy_then_repaint(
                root, lambda aim: "busy" if aim <= 60 else "start button")
            self.assertTrue(runner._verified_click(step, target))
            self.assertEqual(sum(event["type"] == "btn" for event in inputs), 2)
            self.assertLess(clock[0], 90)

    def test_changing_scenes_after_the_busy_ring_never_press(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, step, target, inputs, captures, clock = self.replay_busy_then_repaint(
                root, lambda aim: "busy" if aim <= 22 else f"scene {aim}")
            with self.assertRaisesRegex(RuntimeError, "bounded time"):
                runner._verified_click(step, target)
            self.assertFalse(any("-rebaseline-" in name for name in captures))
            self.assertFalse(any(event["type"] == "btn" for event in inputs))
            self.assertLess(clock[0], BUSY_CURSOR_SETTLE_SECONDS + 3)


if __name__ == "__main__":
    unittest.main()
