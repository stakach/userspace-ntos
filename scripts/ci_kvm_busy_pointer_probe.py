"""Passive, bounded evidence after the sealed desktop's first busy-cursor refusal.

This diagnostic cannot send guest input and never changes interaction success. It
retains exact framebuffer, serial, CPU and host-owner receipts so the next change
can distinguish shell work from a stationary guest.
"""

import json
from pathlib import Path
import sys
import time


MAX_OBSERVATION_SECONDS = 90
OBSERVATION_INTERVAL_SECONDS = 10
POINTING_INK_PIXELS = 8
ELIGIBLE_STEPS = {(2, "desktop-pointer"), (3, "start-menu")}


class BusyPointerObservation:
    def __init__(self, runner, capture, sample, log_path, clock, max_seconds,
                 baseline, target, step, step_name):
        self.capture = capture
        self.sample = sample
        self.cursor_probe = runner.cursor_probe
        self.log_path = Path(log_path)
        self.clock = clock
        self.armed_at = runner.armed_at
        self.baseline = baseline
        self.target = target
        self.step = step
        self.step_name = step_name
        self.started_at = clock()
        self.deadline = self.started_at + min(MAX_OBSERVATION_SECONDS, max_seconds)
        self.next_at = self.started_at
        self.attempt = 0
        self.finished = False
        self.finished_at = None
        self.last_log_error = None

    @classmethod
    def from_failed_interaction(cls, runner, capture, sample, log_path,
                                clock=time.monotonic, max_seconds=90):
        """Only an exact early desktop or Start no-arrow timeout admits observation."""
        failure = runner.last_failure
        step = runner.index + 1
        if (not runner.halted or len(runner.script.steps) <= runner.index
                or runner.index < 0):
            return None
        step_name = runner.script.steps[runner.index].name
        if ((step, step_name) not in ELIGIBLE_STEPS
                or failure != {"step": step, "name": step_name,
                               "what": "action 1 verified_click",
                               "error": "guest cursor did not settle within bounded time"}
                or runner.cursor_probe is None or max_seconds <= 0):
            return None
        receipts = [receipt for receipt in runner.cursor_receipts
                    if receipt.get("step") == step]
        if (not receipts or any(receipt.get("position") is not None
                                and receipt.get("footprint") is not None
                                and receipt.get("achromatic_pixels", 0)
                                >= POINTING_INK_PIXELS for receipt in receipts)):
            return None
        baseline = receipts[0].get("baseline_file")
        target = receipts[0].get("target")
        if (not isinstance(baseline, str) or not baseline
                or not isinstance(target, list) or len(target) != 2
                or any(receipt.get("baseline_file") != baseline
                       or receipt.get("target") != target for receipt in receipts)):
            return None
        return cls(runner, capture, sample, log_path, clock, max_seconds,
                   baseline, tuple(target), step, step_name)

    def _record(self, receipt):
        try:
            with self.log_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(receipt, sort_keys=True) + "\n")
        except OSError as error:
            if self.last_log_error is None:
                print(f"Passive busy-pointer receipt unavailable: {error}",
                      file=sys.stderr, flush=True)
            self.last_log_error = str(error)
            return False
        return True

    def _finish(self, reason, at):
        self.finished = True
        self.finished_at = min(at, self.deadline)
        self._record({"event": "busy-pointer-probe-end", "reason": reason,
                      "step": self.step, "name": self.step_name,
                      "after_failure_seconds": round(self.finished_at - self.started_at, 2),
                      "frames": self.attempt})

    def advance(self, now):
        """Take one read-only sample when due; never wait or send guest input."""
        if self.finished or now < self.next_at:
            return
        if now >= self.deadline:
            self._finish("deadline", now)
            return
        self.attempt += 1
        name = (f"native-kvm-interact-{self.step:02d}-{self.step_name}-busy-probe-"
                f"{self.attempt:02d}.ppm")
        try:
            self.capture(name)
            proof = self.cursor_probe(self.baseline, name, self.target)
            if proof.image_name != name or not proof.image_sha256:
                raise RuntimeError("busy pointer probe has no exact captured-frame identity")
            owner = self.sample()
            if not isinstance(owner, dict):
                raise RuntimeError("busy pointer owner sample unavailable")
            frame_at = self.clock()
            recorded = self._record({"event": "busy-pointer-probe",
                          "step": self.step, "name": self.step_name,
                          "elapsed_seconds": round(frame_at - self.armed_at, 2),
                          "after_failure_seconds": round(frame_at - self.started_at, 2),
                          "attempt": self.attempt, "file": name,
                          "baseline_file": self.baseline,
                          "target": list(self.target),
                          "image_sha256": proof.image_sha256,
                          "position": list(proof.position) if proof.position else None,
                          "footprint": list(proof.footprint) if proof.footprint else None,
                          "achromatic_pixels": proof.achromatic_pixels,
                          "pointing": (proof.position is not None
                                       and proof.footprint is not None
                                       and proof.achromatic_pixels >= POINTING_INK_PIXELS),
                          "qemu_pid": owner.get("qemu_pid"),
                          "qemu_alive": owner.get("qemu_alive"),
                          "serial_bytes": owner.get("serial_bytes"),
                          "state": owner.get("state"),
                          "vcpu_host": owner.get("vcpu_host"),
                          "host": owner.get("host")})
            if not recorded:
                self._finish("log-error", self.clock())
                return
        except (OSError, RuntimeError, ValueError, KeyError) as error:
            self._record({"event": "busy-pointer-probe-error", "step": self.step,
                          "name": self.step_name, "attempt": self.attempt,
                          "error": str(error)})
            self._finish("probe-error", self.clock())
            return
        self.next_at = self.started_at + self.attempt * OBSERVATION_INTERVAL_SECONDS
