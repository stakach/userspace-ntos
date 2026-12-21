"""Reproduce the exact skipped-focus search geometry reflow from KVM 50849479031."""

from pathlib import Path
import gzip
import hashlib
import json
import tempfile
import unittest

from scripts.ci_kvm_cursor import CursorProof
from scripts.ci_kvm_interaction import InteractionRunner, parse_script
from scripts.ci_kvm_visual_proof import (
    VisualProof, prove_same_start_search_surface, prove_search_focus,
)


FIXTURE = Path(__file__).parent / "fixtures" / "search_focus_reflow_50849479031"
# Lossless crops of x=[0,430), y=[224,768) from the actual recorded PPMs.
# The omitted portion is inert for these Start-panel/geometry/focus predicates.
# Full original frame hashes: neutral 4aec561ad854aa466a8b4e4f2b748c8f2d8b1b8b1ede0396af81482d662bf495,
# probe01 b6d3767ed7e837420fd390679fa857ff71f9820c289476df3fc635503eaed1c2,
# probe02 da1754525805f9670afde5618dc48a7b466063dbf599d014fc83c77f57ac326c.
# Probe01 and probe02 have byte-identical retained crops despite distinct full frames.
CROPS = {
    "precheck": "0a1f8ca0678f8282a4a8c66b7bd7e51659ee46f2cd637d0f141c14f7e10d11c7",
    "shifted": "b9ebf3ff2973894122b45c90c50a6dbf690d55d51a1c8234e83267283b14f801",
}


def recorded_frames(root):
    frames = {}
    for label, digest in CROPS.items():
        crop = gzip.decompress((FIXTURE / f"{label}-left430-bottom544.ppm.gz").read_bytes())
        assert hashlib.sha256(crop).hexdigest() == digest
        pixels = crop.split(b"\n", 3)[3]
        assert len(pixels) == 430 * 544 * 3
        rows = [pixels[y * 430 * 3:(y + 1) * 430 * 3] + bytes((1024 - 430) * 3)
                for y in range(544)]
        frame = root / f"{label}.ppm"
        frame.write_bytes(b"P6\n1024 768\n255\n" + bytes(224 * 1024 * 3) + b"".join(rows))
        frames[label] = frame
    return frames


class SearchFocusReflowTests(unittest.TestCase):
    def test_recorded_skipped_focus_reproves_shifted_edit_without_dismissing_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_frames(root)
            precheck = prove_search_focus(frames["precheck"])
            shifted = prove_search_focus(frames["shifted"])
            self.assertTrue(precheck.passed)
            self.assertEqual(precheck.search_rect, (12, 694, 239, 724))
            self.assertFalse(shifted.passed)
            self.assertEqual(shifted.search_rect, (12, 678, 239, 708))
            self.assertFalse(prove_same_start_search_surface(
                frames["precheck"], precheck.image_sha256, frames["shifted"]).passed)
            script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                                   "steps": [
                                       {"name": "start-menu", "actions": [
                                           {"verified_click": [28, 743]}],
                                        "wait_seconds": 60, "readiness_poll_seconds": 2},
                                       {"name": "search-focus", "actions": [
                                           {"verified_text_click": [100, 690]}],
                                        "wait_seconds": 60, "readiness_poll_seconds": 1.5}]})
            clock = [90.0]
            events = []

            def perform(batches):
                for batch, pause in batches:
                    events.extend(batch)
                    clock[0] += pause

            def capture(name):
                # Both post-skip probes and the reflow confirmation have the
                # same observed panel/edit geometry. No focus is synthesized.
                label = "shifted" if ("-probe-" in name or "reflow" in name
                                      or runner._search_focus_retry_deadline is not None) else "precheck"
                (root / name).write_bytes(frames[label].read_bytes())
                clock[0] += 0.01

            def start_proof(name):
                # Start OCR was genuinely accepted on this scene in the recorded
                # run. Re-evaluate the exact pixel geometry, without an OCR binary.
                proof = prove_search_focus(root / name)
                return VisualProof(proof.search_rect is not None, image_name=name,
                                   image_sha256=proof.image_sha256,
                                   search_rect=proof.search_rect)

            runner = InteractionRunner(
                script, perform, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                checks={"start-menu": start_proof,
                        "search-focus": lambda name: prove_search_focus(root / name)},
                search_surface=lambda before, digest, after:
                    prove_same_start_search_surface(root / before, digest, root / after),
                cursor_probe=lambda _before, after, target:
                    CursorProof(target, after, "synthetic", (11, 21), 110),
                text_cursor_probe=lambda _before, _first, after, target:
                    CursorProof(target, after, "synthetic", (11, 21), 110))
            runner.arm(0.0)
            runner.index = 1
            runner.next_at = clock[0]
            runner.last_capture = frames["precheck"].name
            runner.checkpoints["start-menu"] = start_proof(frames["precheck"].name)
            runner.advance(clock[0])
            self.assertEqual(runner.index, 1)
            self.assertTrue(runner._search_focus_click_skipped)
            self.assertFalse(any(event["type"] == "btn" for event in events))
            original_deadline = runner.step_deadline
            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertEqual(runner.index, 1)  # One absence can be a blink.
            self.assertFalse(runner.halted)
            clock[0] = runner.next_at
            runner.advance(clock[0])
            # The known 16px reflow requires its own fresh frame proof. It should
            # invalidate only focus, not spend the Start scene/console recovery.
            self.assertEqual(runner.index, 1)
            self.assertEqual(runner.search_result_rearms, 0)
            self.assertEqual(runner._search_focus_retry_deadline, original_deadline)
            self.assertEqual(runner.checkpoints["start-menu"].search_rect, shifted.search_rect)
            self.assertFalse(any(event["type"] in ("btn", "key") for event in events))
            receipts = [json.loads(line) for line in
                        (root / "interaction.jsonl").read_text().splitlines()]
            self.assertEqual([r["to"] for r in receipts if r["event"] == "rearm"], ["search-focus"])
            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertEqual(runner.index, 1)
            self.assertTrue(runner.acted)
            self.assertEqual(runner.step_deadline, original_deadline)
            self.assertEqual(sum(event["type"] == "btn" for event in events), 2)
            self.assertFalse(any(event["type"] == "key" for event in events))
            # This one measured click does not authorize query text until the
            # next exact frame proves caret focus. No second automatic rearm.
            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertEqual(runner.index, 1)
            self.assertFalse(runner.checkpoints["search-focus"].passed)
            self.assertEqual(sum(event["type"] == "btn" for event in events), 2)
