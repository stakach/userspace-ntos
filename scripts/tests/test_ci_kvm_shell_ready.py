"""#666: desktop interaction starts on visible shell readiness, not on the seal alone.

In KVM 47830493355 boot 2 the runner clicked Start 37 s after the seal, while
Explorer had not yet painted its desktop icons (about +81 s), and the AppLauncher
console painted its title only by +98 s. Start stayed unresponsive for the whole
60 s poll.
"""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_interaction import (DEFAULT_SCRIPT, InteractionRunner, load_script,
                                        parse_script)
from scripts.ci_kvm_ppm import read_ppm
from scripts.ci_kvm_shell_ready import (SHELL_CONSOLE_BODY_CROP, SHELL_CONSOLE_TITLE_CROP,
                                       SHELL_ICON_CROP, SHELL_READY_SECONDS,
                                       prove_shell_ready, shell_frames_stable)
from scripts.ci_kvm_verdict import InteractionOutcome, boot_verdict


FIXTURE = Path(__file__).parent / "fixtures" / "shell_ready_47830493355"
SCREEN = (1024, 768)
SEALED = b"[quiesce] Explorer runtime paint milestones complete; boot-progress epoch sealed\n"


def write_ppm(path, width, height, pixels):
    path.write_bytes(f"P6\n{width} {height}\n255\n".encode() + bytes(pixels))
    return path


def recorded_frames(root):
    """Rebuild each frame's original crops on a uniform canvas of the pinned screen.

    Every readiness read is confined to these crops, so the OCR input is the original
    pixels. Between frames, only the recorded crops differ.
    """
    manifest = json.loads((FIXTURE / "manifest.json").read_text())
    crops = {"icons": SHELL_ICON_CROP, "title": SHELL_CONSOLE_TITLE_CROP,
             "body": SHELL_CONSOLE_BODY_CROP}
    assert {name: tuple(box) for name, box in manifest["crops"].items()} == crops
    frames = {}
    for label, entry in manifest["frames"].items():
        canvas = bytearray(b"\x10\x20\x50" * SCREEN[0] * SCREEN[1])
        for name, (left, top, right, bottom) in crops.items():
            raw = gzip.decompress((FIXTURE / f"{label}-{name}.ppm.gz").read_bytes())
            assert hashlib.sha256(raw).hexdigest() == entry["crops"][name]
            crop_path = write_ppm(root / f"{label}-{name}.ppm", 1, 1, b"\0\0\0")
            crop_path.write_bytes(raw)
            width, height, pixels = read_ppm(crop_path)
            assert (width, height) == (right - left, bottom - top)
            for row in range(height):
                start = ((top + row) * SCREEN[0] + left) * 3
                canvas[start:start + width * 3] = pixels[row * width * 3:(row + 1) * width * 3]
        frames[label] = write_ppm(root / f"frame-{label}.ppm", *SCREEN, canvas)
    return frames


def desktop_runner(root, frames, sequence, clock, captures):
    script = parse_script({"screen": list(SCREEN), "arm": "shell", "settle_seconds": 10,
                           "steps": [{"name": "baseline", "actions": [],
                                      "wait_seconds": 0}]})

    def capture(name):
        label = sequence[min(len([c for c in captures if "shell-ready" in c]),
                             len(sequence) - 1)] if "shell-ready" in name else "launcher_done"
        captures.append(name)
        (root / name).write_bytes(frames[label].read_bytes())

    runner = InteractionRunner(
        script, lambda _batches: None, capture, root / "interaction.jsonl",
        clock=lambda: clock[0],
        shell_ready=lambda name: prove_shell_ready(root / name),
        shell_stable=lambda before, after: shell_frames_stable(root / before, root / after))
    return runner


def drive(runner, clock, limit=1000):
    runner.arm(clock[0])
    while not runner.finished and clock[0] < limit:
        runner.advance(clock[0])
        clock[0] += 1.0


class ShellReadyFrameTests(unittest.TestCase):
    def test_recorded_frames_classify_desktop_and_launcher_console(self):
        with tempfile.TemporaryDirectory() as directory:
            frames = recorded_frames(Path(directory))
            expected = {
                "baseline": "desktop icons not painted",
                "icons_only": "",
                "console_unpainted": "",
                "console_blank": "AppLauncher console not finished",
                "launcher_done": "",
            }
            for label, error in expected.items():
                with self.subTest(label=label):
                    proof = prove_shell_ready(frames[label])
                    self.assertEqual(proof.passed, not error)
                    self.assertEqual(proof.error, error)
                    self.assertEqual(proof.image_name, frames[label].name)

    def test_stability_ignores_one_cursor_sized_change_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_frames(root)
            self.assertTrue(shell_frames_stable(frames["launcher_done"],
                                                frames["launcher_done"]))
            # The console window's arrival changes far more than a cursor.
            self.assertFalse(shell_frames_stable(frames["icons_only"],
                                                 frames["console_unpainted"]))
            width, height, pixels = read_ppm(frames["launcher_done"])
            for size, stable in (((22, 22), True), ((60, 60), False)):
                with self.subTest(size=size):
                    changed = bytearray(pixels)
                    for row in range(400, 400 + size[1]):
                        for column in range(800, 800 + size[0]):
                            offset = (row * width + column) * 3
                            changed[offset:offset + 3] = b"\xff\xff\xff"
                    after = write_ppm(root / f"changed-{size[0]}.ppm", width, height, changed)
                    self.assertEqual(shell_frames_stable(frames["launcher_done"], after),
                                     stable)
            # The taskbar clock may change while the shell is otherwise still.
            clock_changed = bytearray(pixels)
            for row in range(height - 40, height - 10):
                for column in range(900, 1000):
                    offset = (row * width + column) * 3
                    clock_changed[offset:offset + 3] = b"\xff\xff\xff"
            after = write_ppm(root / "clock.ppm", width, height, clock_changed)
            self.assertTrue(shell_frames_stable(frames["launcher_done"], after))


class ShellReadyRunnerTests(unittest.TestCase):
    def test_shipped_desktop_script_arms_on_shell_readiness(self):
        self.assertEqual(load_script(DEFAULT_SCRIPT).arm, "shell")

    def test_first_step_waits_for_two_stable_ready_frames(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_frames(root)
            clock = [0.0]
            captures = []
            runner = desktop_runner(root, frames, (
                "baseline", "icons_only", "console_unpainted", "console_blank",
                "console_blank", "launcher_done", "launcher_done"), clock, captures)
            drive(runner, clock)
            self.assertEqual(runner.failures, 0)
            self.assertTrue(runner.finished)
            probes = [name for name in captures if "shell-ready" in name]
            self.assertEqual(len(probes), 7)
            self.assertEqual(captures[-1], "native-kvm-interact-01-baseline.ppm")
            self.assertEqual(runner.shell_ready_seconds, 30.0)
            receipts = [json.loads(line) for line in
                        (root / "interaction.jsonl").read_text().splitlines()]
            ready = [entry for entry in receipts if entry["event"] == "shell-ready"]
            self.assertEqual(len(ready), 1)
            self.assertEqual(ready[0]["shell_ready_seconds"], 30.0)
            self.assertEqual(ready[0]["file"], probes[-1])
            step = next(entry for entry in receipts if entry["event"] == "screenshot"
                        and entry.get("step") == 1)
            self.assertGreaterEqual(step["elapsed_seconds"], 40.0)

    def test_unready_shell_is_a_named_guest_latency_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_frames(root)
            clock = [0.0]
            captures = []
            runner = desktop_runner(root, frames, ("console_blank",), clock, captures)
            drive(runner, clock)
            self.assertTrue(runner.halted)
            self.assertEqual(runner.failures, 1)
            self.assertEqual(runner.index, 0)
            self.assertIsNone(runner.shell_ready_seconds)
            self.assertLessEqual(clock[0], SHELL_READY_SECONDS + 10)
            self.assertFalse(any("shell-ready" not in name for name in captures))
            outcome = InteractionOutcome(
                requested=True, armed=True, completed=runner.index,
                total=len(runner.script.steps), errors=runner.failures,
                checkpoints=runner.checkpoints,
                shell_ready_seconds=runner.shell_ready_seconds)
            verdict = boot_verdict(SEALED, outcome)
            self.assertFalse(verdict.passed)
            reason = " ".join(verdict.reasons)
            self.assertIn(f"Explorer shell not ready {SHELL_READY_SECONDS}s after seal "
                          "(guest latency): AppLauncher console not finished", reason)
            self.assertIsNone(verdict.to_json()["interaction"]["shell_ready_seconds"])

    def test_verdict_records_shell_ready_seconds(self):
        outcome = InteractionOutcome(requested=True, armed=True, shell_ready_seconds=42.5)
        self.assertEqual(boot_verdict(SEALED, outcome).to_json()["interaction"]
                         ["shell_ready_seconds"], 42.5)


if __name__ == "__main__":
    unittest.main()
