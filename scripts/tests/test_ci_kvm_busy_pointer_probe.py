"""Recorded boot-1 busy cursor diagnostic contract from KVM run 46848652232."""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from scripts.ci_kvm_cursor import prove_cursor_position
from scripts.ci_kvm_interaction import InteractionRunner, parse_script


FIXTURE = Path(__file__).parent / "fixtures" / "busy_pointer_46848652232"


def recorded_frames(root):
    manifest = json.loads((FIXTURE / "manifest.json").read_text())
    frames = {}
    for label, receipt in manifest["frames"].items():
        frame = root / f"{label}.ppm"
        frame.write_bytes(gzip.decompress((FIXTURE / f"{label}.ppm.gz").read_bytes()))
        assert hashlib.sha256(frame.read_bytes()).hexdigest() == receipt["source_sha256"]
        frames[label] = frame
    return manifest, frames


class RecordedBusyPointerObservationTests(unittest.TestCase):
    def test_diagnostic_log_oserror_finishes_without_interrupting_runner_cleanup(self):
        # The live runner writes the failed interaction verdict only after its
        # QEMU try/finally. A diagnostic I/O failure must return to that path.
        from scripts.ci_kvm_busy_pointer_probe import BusyPointerObservation
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, frames = recorded_frames(root)
            target = manifest["target_full"]
            runner = SimpleNamespace(
                halted=True, index=1, armed_at=0.0,
                script=SimpleNamespace(steps=[SimpleNamespace(name="baseline"),
                                              SimpleNamespace(name="desktop-pointer")]),
                last_failure={"step": 2, "name": "desktop-pointer",
                              "what": "action 1 verified_click",
                              "error": "guest cursor did not settle within bounded time"},
                cursor_probe=lambda before, after, point:
                    prove_cursor_position(root / before, root / after, point),
                cursor_receipts=[{"step": 2, "target": target,
                                  "baseline_file": frames["neutral"].name,
                                  "position": [915, 89], "footprint": [21, 16],
                                  "achromatic_pixels": 0}])
            captures = []
            def capture(name):
                captures.append(name)
                (root / name).write_bytes(frames["busy_early"].read_bytes())
            probe = BusyPointerObservation.from_failed_interaction(
                runner, capture,
                lambda: {"serial_bytes": 5966513, "host": {"group_cpu_seconds": 100}},
                root, clock=lambda: 0.0, max_seconds=90)
            self.assertIsNotNone(probe)
            probe.advance(0.0)  # `root` is a directory; appending JSONL raises OSError.
            self.assertTrue(probe.finished)
            self.assertTrue(probe.last_log_error)
            self.assertEqual(len(captures), 1)

    def test_step2_no_arrow_failure_passively_observes_at_most_90_seconds(self):
        # Exact full 1024x768 QMP frames from run 46848652232 preserve the
        # blue ring, neutral corner, target and complete motion corridor.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, frames = recorded_frames(root)
            target = tuple(manifest["target_full"])
            early = prove_cursor_position(frames["neutral"], frames["busy_early"], target)
            late = prove_cursor_position(frames["neutral"], frames["busy_late"], target)
            self.assertEqual(early.achromatic_pixels, 0)
            self.assertEqual(late.achromatic_pixels, 0)
            self.assertIsNotNone(early.position, "recorded cursor must be measurable as busy")
            self.assertIsNotNone(late.position, "recorded cursor must remain busy")

            clock = [0.0]
            inputs = []
            captured = []
            def perform(batches):
                inputs.extend(event for events, _pause in batches for event in events)
            def capture(name):
                captured.append(name)
                label = "neutral" if (name.endswith("-neutral.ppm")
                                      or name.endswith("-baseline.ppm")) else (
                    "busy_early" if len(captured) % 2 else "busy_late")
                (root / name).write_bytes(frames[label].read_bytes())
                clock[0] += 1.0

            script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                                   "steps": [
                                       {"name": "baseline", "actions": [], "wait_seconds": 0},
                                       {"name": "desktop-pointer", "actions": [
                                           {"verified_click": list(target)}],
                                        "wait_seconds": 0}]})
            runner = InteractionRunner(script, perform, capture, root / "interact.jsonl",
                                       clock=lambda: clock[0],
                                       cursor_probe=lambda before, after, point:
                                           prove_cursor_position(root / before,
                                                                 root / after, point))
            runner.arm(0)
            runner.advance(0)
            self.assertTrue(runner.halted)
            self.assertEqual(runner.index, 1)
            self.assertEqual(runner.failures, 1)
            self.assertIn("guest cursor did not settle within bounded time",
                          (root / "interact.jsonl").read_text())
            self.assertFalse(any(event["type"] == "btn" for event in inputs))
            inputs_after_refusal = list(inputs)

            # The diagnostic starts only after the strict interaction failure.
            # It samples the same real busy shape and never sends new input.
            from scripts.ci_kvm_busy_pointer_probe import BusyPointerObservation
            observed = []
            def sample():
                sequence = len(observed) + 1
                observed.append(sequence)
                return {"qemu_pid": 6436, "qemu_alive": True,
                        "serial_bytes": 5960338 + sequence * 1000,
                        "host": {"group_cpu_seconds": 100 + sequence,
                                 "group_members": 2},
                        "vcpu_host": {"0": {"cpu_seconds": 50 + sequence}},
                        "state": {"cpus": [{"cpu-index": 0}],
                                  "registers": {"0": "RIP=123 HLT=0"}}}

            probe = BusyPointerObservation.from_failed_interaction(
                runner, capture, sample, root / "interact.jsonl",
                clock=lambda: clock[0], max_seconds=90)
            self.assertIsNotNone(probe)
            started = clock[0]
            for delta in range(0, 101, 10):
                clock[0] = started + delta
                probe.advance(clock[0])
            self.assertTrue(probe.finished)
            self.assertLessEqual(probe.finished_at - started, 90)
            self.assertEqual(inputs, inputs_after_refusal,
                             "passive observation must send neither movement nor buttons")
            self.assertFalse(any(event["type"] == "btn" for event in inputs))
            receipts = [json.loads(line) for line in (root / "interact.jsonl").read_text().splitlines()
                        if '"event": "busy-pointer-probe"' in line]
            self.assertGreaterEqual(len(receipts), 2)
            self.assertTrue(all(entry["after_failure_seconds"] <= 90 for entry in receipts))
            self.assertTrue(all(entry["file"] in captured and entry["image_sha256"]
                                and entry["qemu_pid"] == 6436 and entry["qemu_alive"]
                                and entry["serial_bytes"] > 5960338
                                and entry["host"]["group_cpu_seconds"] > 100
                                and entry["vcpu_host"]["0"]["cpu_seconds"] > 50
                                for entry in receipts))
