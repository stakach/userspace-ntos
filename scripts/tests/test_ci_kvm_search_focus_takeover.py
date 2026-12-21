"""Replay the exact focus loss before the first LiberNT search click."""

from pathlib import Path
import gzip
import hashlib
import json
import tempfile
import unittest

from scripts.ci_kvm_cursor import CursorProof
from scripts.ci_kvm_interaction import InteractionRunner, parse_script
from scripts.ci_kvm_visual_proof import (VisualProof, prove_search_focus,
                                         prove_same_start_search_surface,
                                         prove_start_menu_dismissed)


FIXTURE = Path(__file__).parent / "fixtures" / "search_focus_takeover_47515118501"
# Lossless x=[0,450) crop SHA-256s; original full-frame hashes are recorded in
# KVM 47515118501 artifact 15931755434. The inert right side is reconstructed.
CROPS = {
    "precheck3": "6ef65fedce4560ddd573ad2b6da4e28daad64ae7aebaa549df9b1478c44b7c23",
    "probe1": "978ef6936fb463448104d835c385491eeaeb024d53ab8ea219aa8a2e9937ccbc",
    "probe2": "7b0a8295a0712361bfa43662256d88250d043aaa4f45f43a1b0fea02634c531a",
}


def recorded_frames(root):
    frames = {}
    for label, digest in CROPS.items():
        crop = gzip.decompress((FIXTURE / f"{label}-left450.ppm.gz").read_bytes())
        assert hashlib.sha256(crop).hexdigest() == digest
        pixels = crop.split(b"\n", 3)[3]
        rows = [pixels[y * 450 * 3:(y + 1) * 450 * 3] + b"\0" * (574 * 3)
                for y in range(768)]
        frame = root / f"{label}.ppm"
        frame.write_bytes(b"P6\n1024 768\n255\n" + b"".join(rows))
        frames[label] = frame
    return frames


class SearchFocusTakeoverTests(unittest.TestCase):
    def runner(self, root, *, second_surface="probe2", retry_no_caret=False):
        frames = recorded_frames(root)
        sha = hashlib.sha256(frames["precheck3"].read_bytes()).hexdigest()
        self.assertTrue(prove_search_focus(frames["precheck3"]).passed)
        self.assertFalse(prove_search_focus(frames["probe1"]).passed)
        self.assertTrue(prove_same_start_search_surface(
            frames["precheck3"], sha, frames["probe1"]).passed)
        self.assertFalse(prove_same_start_search_surface(
            frames["precheck3"], sha, frames["probe2"]).passed)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [
                                       {"verified_click": [28, 743]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2},
                                   {"name": "search-focus", "actions": [
                                       {"verified_text_click": [100, 690]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 1.5}]})
        clock = [90.0]
        input_events = []

        def perform(batches):
            input_events.extend(event for events, _pause in batches for event in events)

        def capture(name):
            if retry_no_caret and runner._search_focus_retry_deadline is not None:
                source = "probe1"
                clock[0] += 0.6
            elif name.endswith("-focus-precheck-3.ppm"):
                source, clock[0] = "precheck3", 91.25
            elif name.endswith("-focus-precheck-2.ppm"):
                source, clock[0] = "probe1", 90.64
            elif name.endswith("-probe-01.ppm"):
                source, clock[0] = "probe1", 93.31
            elif name.endswith("-probe-02.ppm"):
                source, clock[0] = second_surface, 95.32
            else:
                source, clock[0] = "probe1", 90.01
            (root / name).write_bytes(frames[source].read_bytes())

        def start_proof(name):
            frame = root / name
            rect = prove_search_focus(frame).search_rect
            return VisualProof(rect is not None, image_name=name,
                               image_sha256=hashlib.sha256(frame.read_bytes()).hexdigest(),
                               search_rect=rect)

        runner = InteractionRunner(
            script, perform, capture, root / "interaction.jsonl",
            clock=lambda: clock[0],
            checks={"start-menu": start_proof,
                    "start-menu-dismissed": lambda name: prove_start_menu_dismissed(root / name),
                    "search-focus": lambda name: prove_search_focus(root / name)},
            search_surface=lambda before, digest, after:
                prove_same_start_search_surface(root / before, digest, root / after),
            cursor_probe=lambda _before, after, target:
                CursorProof(target, after, "synthetic", (11, 21), 110),
            text_cursor_probe=lambda _before, _first, after, target:
                CursorProof(target, after, "synthetic", (11, 21), 110))
        runner.arm(0.0)
        runner.index = 1
        runner.next_at = 90.0
        runner.last_capture = frames["precheck3"].name
        return runner, clock, input_events

    def test_recorded_blink_then_console_takeover_rearms_before_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, clock, events = self.runner(root)
            runner.advance(clock[0])
            self.assertEqual(runner.index, 1)
            self.assertEqual(runner.step_deadline, 151.25)
            self.assertFalse(runner.halted)
            self.assertFalse(any(event["type"] == "btn" for event in events))
            clock[0] = 93.31
            runner.advance(clock[0])
            self.assertEqual(runner.index, 1)  # One absent caret may be a blink.
            self.assertEqual(runner.search_result_rearms, 0)
            self.assertFalse(runner.halted)
            clock[0] = 95.32
            runner.advance(clock[0])
            self.assertEqual(runner.index, 0)  # Second frame loses the edit.
            self.assertEqual(runner.search_result_rearms, 1)
            self.assertEqual(runner._search_focus_retry_deadline, 151.25)
            self.assertFalse(runner.halted)
            self.assertFalse(any(event["type"] == "btn" for event in events))
            receipts = [json.loads(line) for line in
                        (root / "interaction.jsonl").read_text().splitlines()]
            self.assertEqual([r["to"] for r in receipts if r["event"] == "rearm"],
                             ["start-menu"])
            clock[0] = 151.26
            runner.next_at = clock[0]
            runner.advance(clock[0])
            self.assertTrue(runner.halted)
            self.assertFalse(any(event["type"] == "btn" for event in events))

    def test_two_caret_absences_on_same_surface_remeasure_edit_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, clock, events = self.runner(
                root, second_surface="probe1", retry_no_caret=True)
            runner.advance(clock[0])
            clock[0] = 93.31
            runner.advance(clock[0])
            clock[0] = 95.32
            runner.advance(clock[0])
            self.assertEqual(runner.index, 1)
            self.assertEqual(runner.search_result_rearms, 0)
            self.assertEqual(runner._search_focus_retry_deadline, 151.25)
            self.assertFalse(runner.halted)
            self.assertFalse(any(event["type"] == "btn" for event in events))
            receipts = [json.loads(line) for line in
                        (root / "interaction.jsonl").read_text().splitlines()]
            self.assertEqual([r["to"] for r in receipts if r["event"] == "rearm"],
                             ["search-focus"])
            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertEqual(runner.index, 1)
            self.assertFalse(runner.halted)
            self.assertTrue(runner.acted)
            self.assertEqual(runner.step_deadline, 151.25)
            self.assertEqual(sum(event["type"] == "btn" for event in events), 2)
            # The measured reclick is still only an input. Query input remains
            # forbidden until a later framebuffer proves the caret again.
            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertEqual(runner.index, 1)
            self.assertFalse(runner.checkpoints["search-focus"].passed)

    def _rearmed_start(self, root):
        runner, clock, events = self.runner(root)
        runner.advance(clock[0])
        for moment in (93.31, 95.32):
            clock[0] = moment
            runner.advance(moment)
        self.assertEqual(runner.index, 0)
        self.assertEqual(runner.search_result_rearms, 1)
        self.assertFalse(runner.acted)
        self.assertEqual(runner._search_focus_retry_deadline, 151.25)
        self.assertFalse(any(event["type"] == "btn" for event in events))
        return runner, clock, events

    def _install_dismissal_proof(self, runner, root):
        # The runner's new gate must consume a positively proved fresh frame.
        # These are exact archived pixels, not a heuristic that any digest
        # change, missing caret, or covered edit means the menu was dismissed.
        desktop = (Path(__file__).parent / "fixtures" /
                   "foreground_console_48726361502" / "desktop.ppm.gz")
        cleared = gzip.decompress(desktop.read_bytes())
        self.assertEqual(hashlib.sha256(cleared).hexdigest(),
                         "b68694dda0cd5d0a10d09252f26d8eff9dfd02a977a475f33858cbce162355aa")
        observed = []

        def check(name):
            frame = (root / name).read_bytes()
            passed = frame == cleared
            observed.append((name, passed, hashlib.sha256(frame).hexdigest()))
            return VisualProof(passed,
                               error="" if passed else "Start menu dismissal unproved",
                               image_name=name, image_sha256=observed[-1][2])

        runner.checks["start-menu-dismissed"] = check
        return cleared, observed

    def test_stale_visible_menu_after_escape_cannot_authorize_a_rearm_click(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, clock, events = self._rearmed_start(root)
            deadline = runner._search_focus_retry_deadline
            # Both real frames show the very same menu surface, in different
            # caret phases. A fresh filename or different SHA is not proof of
            # the intervening Escape dismissal.
            visible = [(root / name).read_bytes()
                       for name in ("precheck3.ppm", "probe1.ppm")]
            self.assertNotEqual(visible[0], visible[1])
            self._install_dismissal_proof(runner, root)
            captures = []

            def capture(name):
                (root / name).write_bytes(visible[len(captures) % 2])
                captures.append(name)
                clock[0] += 0.6

            runner.capture = capture
            for _ in range(2):
                clock[0] = max(clock[0], runner.next_at)
                runner.advance(clock[0])
                self.assertFalse(any(event["type"] == "btn" for event in events),
                                 "old visible menu must not admit a fresh Start/search click")
                self.assertFalse(runner.acted)
                self.assertFalse(runner.halted)
                self.assertEqual(runner.index, 0)
                self.assertEqual(runner._search_focus_retry_deadline, deadline)
            before_deadline = list(events)
            clock[0] = deadline + 0.01
            runner.next_at = clock[0]
            runner.advance(clock[0])
            self.assertTrue(runner.halted)
            self.assertEqual(events, before_deadline,
                             "expired dismissal wait cannot send another chord or click")

    def test_observed_dismissal_allows_one_rearm_with_original_focus_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, clock, events = self._rearmed_start(root)
            original_deadline = runner._search_focus_retry_deadline
            cleared, observed = self._install_dismissal_proof(runner, root)

            def capture(name):
                (root / name).write_bytes(cleared)
                clock[0] += 0.6

            runner.capture = capture
            for _ in range(4):
                if runner.acted:
                    break
                clock[0] = max(clock[0], runner.next_at)
                runner.advance(clock[0])
            self.assertEqual(runner.index, 0)
            self.assertFalse(runner.halted)
            self.assertTrue(runner.acted)
            self.assertEqual(runner.step_deadline, original_deadline)
            self.assertEqual(sum(event["type"] == "btn" for event in events), 2)
            self.assertTrue(any(passed for _, passed, _ in observed),
                            "rearm must consume an exact positive dismissal proof")

    def test_missing_dismissal_proof_refuses_rearm_without_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            runner, clock, events = self.runner(Path(directory))
            del runner.checks["start-menu-dismissed"]
            runner.advance(clock[0])
            for moment in (93.31, 95.32):
                clock[0] = moment
                runner.advance(moment)
            self.assertTrue(runner.halted)
            self.assertEqual(runner.search_result_rearms, 0)
            self.assertFalse(any(event["type"] in ("btn", "key") for event in events))
            self.assertIn("no visual dismissal check", runner.last_failure["error"])

    def test_uncertain_prior_click_cannot_replay_focus_input(self):
        with tempfile.TemporaryDirectory() as directory:
            runner, clock, events = self.runner(Path(directory))
            runner.advance(clock[0])
            runner._search_focus_click_skipped = False
            for moment in (93.31, 95.32):
                clock[0] = moment
                runner.advance(moment)
            self.assertEqual(runner.search_result_rearms, 0)
            self.assertEqual(runner.index, 1)
            self.assertFalse(any(event["type"] == "btn" for event in events))

    def test_changed_surface_receipt_refuses_rearm(self):
        with tempfile.TemporaryDirectory() as directory:
            runner, clock, events = self.runner(Path(directory))
            runner.advance(clock[0])
            runner.search_surface = lambda _before, _sha, after: VisualProof(
                False, image_name=after, image_sha256="0" * 64)
            for moment in (93.31, 95.32):
                clock[0] = moment
                runner.advance(moment)
            self.assertTrue(runner.halted)
            self.assertEqual(runner.search_result_rearms, 0)
            self.assertFalse(any(event["type"] == "btn" for event in events))


if __name__ == "__main__":
    unittest.main()
