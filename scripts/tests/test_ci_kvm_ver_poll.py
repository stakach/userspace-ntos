"""#666: the desktop `ver` result must be polled, not read from one early frame.

In KVM 47830493355 boot 1, cmd.exe had read the whole `ver` line within about a second,
yet the console painted it more than 20 s later. The single +20 s capture showed only
`C:\\Users\\User>v`; the boot's stop frame shows the command, its result and a prompt.
"""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts import ci_kvm_smoke
from scripts.ci_kvm_interaction import DEFAULT_SCRIPT, InteractionRunner, parse_script
from scripts.ci_kvm_visual_proof import prove_ver_result


FIXTURE = Path(__file__).parent / "fixtures" / "ver_late_paint_47830493355"


def recorded_frames(root):
    manifest = json.loads((FIXTURE / "manifest.json").read_text())
    assert manifest["crop"] == [0, 40, 1024, 260]
    frames = {}
    for label, entry in manifest["frames"].items():
        raw = gzip.decompress((FIXTURE / f"{label}.ppm.gz").read_bytes())
        assert hashlib.sha256(raw).hexdigest() == entry["crop_sha256"]
        path = root / f"recorded-{label}.ppm"
        path.write_bytes(raw)
        frames[label] = path
    return frames


def shipped_ver_step():
    document = json.loads(DEFAULT_SCRIPT.read_text())
    return next(step for step in document["steps"] if step["name"] == "ver")


class VerPollTests(unittest.TestCase):
    def test_recorded_early_frame_fails_and_late_frame_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            frames = recorded_frames(Path(directory))
            early = prove_ver_result(frames["early"])
            self.assertFalse(early.passed)
            self.assertEqual(early.error, "typed ver and response not both visible")
            self.assertTrue(prove_ver_result(frames["late"]).passed)

    def test_result_beside_desktop_icons_passes(self):
        """KVM 51838090283: the caption-anchored crop kept a strip of the icon labels
        beside the window, and OCR then read `User>ver` as `Userover`."""
        raw = gzip.decompress(
            (FIXTURE.parent / "ver_beside_icons_51838090283.ppm.gz").read_bytes())
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(),
            "6e6f86fd1e2c6d6088cff5ac788ce78d3f237b9b1c7162a091138158768d94bc")
        with tempfile.TemporaryDirectory() as directory:
            frame = Path(directory) / "frame.ppm"
            frame.write_bytes(raw)
            self.assertTrue(prove_ver_result(frame).passed)

    def test_shipped_ver_step_is_a_bounded_poll(self):
        step = shipped_ver_step()
        self.assertIn("readiness_poll_seconds", step)
        self.assertLessEqual(step["wait_seconds"], 180)
        self.assertGreater(step["wait_seconds"], 20)

    def test_poll_finds_late_painted_result_and_recorded_proof_accepts_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_frames(root)
            script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                                   "steps": [shipped_ver_step()]})
            clock = [0.0]
            captures = []

            def capture(name):
                # The first three probes precede the guest's late console paint.
                source = frames["early" if len(captures) < 3 else "late"]
                captures.append(name)
                (root / name).write_bytes(source.read_bytes())

            runner = InteractionRunner(
                script, lambda _batches: None, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                checks={"ver": lambda name: prove_ver_result(root / name)})
            runner.arm(0.0)
            while not runner.finished and clock[0] < 600:
                runner.advance(clock[0])
                clock[0] += 1.0
            self.assertEqual(runner.failures, 0)
            self.assertEqual(runner.index, 1)
            self.assertEqual(len(captures), 4)
            self.assertTrue(runner.checkpoints["ver"].passed)
            proof = ci_kvm_smoke.prove_recorded_ver_result(
                runner, script, root / "interaction.jsonl", root)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.image_name, captures[-1])
            self.assertTrue(proof.image_name.endswith("-probe-04.ppm"))

    def test_result_never_painted_fails_at_the_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_frames(root)
            step = shipped_ver_step()
            script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                                   "steps": [step]})
            clock = [0.0]

            def capture(name):
                (root / name).write_bytes(frames["early"].read_bytes())

            runner = InteractionRunner(
                script, lambda _batches: None, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                checks={"ver": lambda name: prove_ver_result(root / name)})
            runner.arm(0.0)
            while not runner.finished and clock[0] < 600:
                runner.advance(clock[0])
                clock[0] += 1.0
            self.assertTrue(runner.halted)
            self.assertEqual(runner.failures, 1)
            self.assertLessEqual(clock[0], step["wait_seconds"] + 10)
            self.assertFalse(runner.checkpoints["ver"].passed)
            self.assertFalse(ci_kvm_smoke.prove_recorded_ver_result(
                runner, script, root / "interaction.jsonl", root).passed)


if __name__ == "__main__":
    unittest.main()
