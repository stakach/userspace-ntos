"""The diagnostic focus observer must be ready before the Start-menu input."""

import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_focus_observer import FocusObserverTracker
from scripts.ci_kvm_interaction import InteractionRunner, parse_script


READY = b"[focus-observer] READY pid=41\n"
SAMPLE = (b"[focus-observer] SAMPLE seq=1 active=0x30100 focus=0x300fe "
          b"capture=0x0 caret=0x300fe target=0x300fe text_hwnd=0x300fe tid=120 pid=7 "
          b"text=ok len=7 exact=1 gui=ok focus_tid=120 focus_pid=7\n")


def script():
    return parse_script({
        "screen": [1024, 768], "settle_seconds": 0,
        "steps": [
            {"name": "baseline", "actions": [], "wait_seconds": 0},
            {"name": "desktop-pointer", "actions": [], "wait_seconds": 0},
            {"name": "start-menu", "actions": [{"click": [28, 743]}],
             "wait_seconds": 0},
        ],
    })


class FocusObserverReceiptTests(unittest.TestCase):
    def test_incremental_ready_and_bounded_sample_keep_exact_identity(self):
        tracker = FocusObserverTracker()
        tracker.feed(b"other serial line\n" + READY[:-3])
        self.assertIsNone(tracker.ready_pid)
        tracker.feed(READY[-3:] + SAMPLE)
        self.assertEqual(tracker.ready_pid, 41)
        self.assertEqual(len(tracker.samples), 1)
        sample = tracker.samples[0]
        self.assertEqual((sample.seq, sample.focus, sample.target, sample.text_hwnd),
                         (1, 0x300fe, 0x300fe, 0x300fe))
        self.assertEqual((sample.tid, sample.pid, sample.focus_tid, sample.focus_pid),
                         (120, 7, 120, 7))
        self.assertEqual((sample.text, sample.length, sample.exact, sample.gui),
                         ("ok", 7, True, "ok"))
        self.assertGreater(sample.serial_end, tracker.ready_serial_end)

    def test_api_error_and_timeout_are_distinct_from_empty_text(self):
        tracker = FocusObserverTracker()
        tracker.feed(READY + SAMPLE.replace(b"text=ok len=7 exact=1 gui=ok",
                                            b"text=timeout len=0 exact=0 gui=error"))
        self.assertEqual(tracker.samples[0].text, "timeout")
        self.assertEqual(tracker.samples[0].gui, "error")
        self.assertFalse(tracker.samples[0].exact)

    def test_guest_text_contents_are_not_an_accepted_receipt_field(self):
        tracker = FocusObserverTracker()
        with self.assertRaisesRegex(ValueError, "unexpected focus observer field"):
            tracker.feed(READY + SAMPLE.replace(b" exact=1", b" value=command exact=1"))

    def test_malformed_or_duplicate_ready_does_not_authorize_input(self):
        for receipt in (b"[focus-observer] READY pid=0\n",
                        b"[focus-observer] READY pid=41 extra=x\n",
                        READY + READY,
                        SAMPLE):
            with self.subTest(receipt=receipt):
                tracker = FocusObserverTracker()
                with self.assertRaises(ValueError):
                    tracker.feed(receipt)
                if receipt != READY + READY:
                    self.assertIsNone(tracker.ready_pid)

    def test_ready_without_sample_is_not_a_diagnostic_witness(self):
        tracker = FocusObserverTracker()
        tracker.feed(READY)
        with self.assertRaisesRegex(ValueError, "SAMPLE absent"):
            tracker.summary()

    def test_bounded_observer_end_is_recorded_after_samples(self):
        tracker = FocusObserverTracker()
        tracker.feed(READY + SAMPLE + b"[focus-observer] END SAMPLE-LIMIT\n")
        self.assertTrue(tracker.summary()["sample_limit_reached"])


class FocusObserverInputGateTests(unittest.TestCase):
    def test_absent_ready_refuses_start_click_after_a_bounded_wait(self):
        with tempfile.TemporaryDirectory() as directory:
            clock = [0.0]
            input_batches = []
            runner = InteractionRunner(
                script(), input_batches.append, lambda name: None,
                Path(directory) / "interaction.jsonl", clock=lambda: clock[0],
                focus_observer_ready=lambda: None)
            runner.arm(0.0)
            runner.advance(0.0)
            self.assertEqual(runner.index, 2)
            self.assertFalse(input_batches)
            clock[0] = 31.0
            runner.advance(clock[0])
            self.assertTrue(runner.halted)
            self.assertFalse(input_batches)
            self.assertEqual(runner.last_failure["name"], "start-menu")
            self.assertIn("focus observer", runner.last_failure["error"])

    def test_exact_ready_authorizes_start_click_once(self):
        with tempfile.TemporaryDirectory() as directory:
            clock = [0.0]
            input_batches = []
            ready = [None]
            path = Path(directory) / "interaction.jsonl"
            runner = InteractionRunner(
                script(), input_batches.append, lambda name: None,
                path, clock=lambda: clock[0],
                focus_observer_ready=lambda: ready[0])
            runner.arm(0.0)
            runner.advance(0.0)
            self.assertEqual(runner.index, 2)
            self.assertFalse(input_batches)
            ready[0] = 41
            clock[0] = 1.0
            runner.advance(clock[0])
            self.assertEqual(len(input_batches), 1)
            entries = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual([entry["pid"] for entry in entries
                              if entry["event"] == "focus-observer-ready"], [41])


if __name__ == "__main__":
    unittest.main()
