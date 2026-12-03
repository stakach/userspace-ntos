"""The diagnostic focus observer must be ready before the Start-menu input."""

import json
from pathlib import Path
import tempfile
import time
import unittest

from scripts.ci_kvm_focus_observer import FocusObserverTracker
from scripts.ci_kvm_interaction import InteractionRunner, parse_script


READY = b"[focus-observer] READY pid=41\n"
SAMPLE = (b"[focus-observer] SAMPLE seq=1 active=0x30100 focus=0x300fe "
          b"capture=0x0 caret=0x300fe target=0x300fe text_hwnd=0x300fe tid=120 pid=7 "
          b"text=ok len=7 exact=1 gui=ok focus_tid=120 focus_pid=7 "
          b"shell=0x30000 shell_pid=7 auth=stable\n")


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
    def test_boot_sized_serial_is_scanned_once_before_start_input(self):
        # A real desktop boot has tens of thousands of unrelated serial lines before READY.
        # The runner polls the whole existing file at Start, so per-line tail copies would
        # delay input quadratically despite the observer publishing only two receipts.
        line = b"[kernel] " + b"x" * 110 + b"\n"
        before_ready = line * 60_000
        before_sample = line * 60_000
        contents = before_ready + READY + before_sample + SAMPLE
        expected_ready_end = len(before_ready) + len(READY)
        expected_sample_end = len(contents)
        with tempfile.TemporaryDirectory() as directory:
            serial = Path(directory) / "boot.log"
            serial.write_bytes(contents)
            tracker = FocusObserverTracker()
            start = time.perf_counter()
            self.assertEqual(tracker.poll(serial), 41)
            elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 3.0,
                        "boot-sized serial must not copy the remaining tail for every line")
        self.assertEqual(tracker.ready_serial_end, expected_ready_end)
        self.assertEqual(len(tracker.samples), 1)
        self.assertEqual(tracker.samples[0].serial_end, expected_sample_end)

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
        self.assertEqual((sample.shell, sample.shell_pid, sample.auth),
                         (0x30000, 7, "stable"))
        self.assertGreater(sample.serial_end, tracker.ready_serial_end)

    def test_exact_text_refuses_unowned_or_changed_focus_receipt(self):
        for field in (b"shell_pid=8", b"pid=8", b"focus_pid=8",
                      b"text_hwnd=0x300ff", b"auth=invalid", b"auth=changed"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                tracker = FocusObserverTracker()
                key = field.split(b"=", 1)[0] + b"="
                original = next(token for token in SAMPLE.split() if token.startswith(key))
                receipt = b" ".join(field if token == original else token
                                     for token in SAMPLE.split()) + b"\n"
                tracker.feed(READY + receipt)

    def test_api_error_and_timeout_are_distinct_from_empty_text(self):
        tracker = FocusObserverTracker()
        tracker.feed(READY + SAMPLE.replace(b"text=ok len=7 exact=1 gui=ok",
                                            b"text=timeout len=0 exact=0 gui=error"))
        self.assertEqual(tracker.samples[0].text, "timeout")
        self.assertEqual(tracker.samples[0].gui, "error")
        self.assertFalse(tracker.samples[0].exact)

    def test_skipped_text_request_is_distinct_from_empty_error_and_timeout(self):
        observed = {}
        for text in ("skipped", "ok", "error", "timeout"):
            with self.subTest(text=text):
                tracker = FocusObserverTracker()
                receipt = SAMPLE.replace(b"text=ok len=7 exact=1",
                                         f"text={text} len=0 exact=0".encode("ascii"))
                tracker.feed(READY + receipt)
                sample = tracker.samples[0]
                self.assertEqual((sample.text, sample.length, sample.exact),
                                 (text, 0, False))
                observed[text] = sample.text
        self.assertEqual(len(set(observed.values())), 4)
        for value in (b"text=skipped len=1 exact=0",
                      b"text=skipped len=7 exact=1"):
            with self.subTest(invalid=value), self.assertRaisesRegex(
                    ValueError, "invalid focus observer text witness"):
                tracker = FocusObserverTracker()
                tracker.feed(READY + SAMPLE.replace(b"text=ok len=7 exact=1", value))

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

    def test_unterminated_sample_tail_preserves_complete_receipts(self):
        tracker = FocusObserverTracker()
        tracker.feed(READY + SAMPLE +
                     b"[focus-observer] SAMPLE seq=2 active=0x300")
        summary = tracker.summary()
        self.assertEqual(summary["sample_count"], 1)
        self.assertNotIn("truncated_terminal_sample", summary)

    def test_joined_host_footer_is_a_malformed_complete_receipt(self):
        tracker = FocusObserverTracker()
        with self.assertRaises(ValueError):
            tracker.feed(READY + SAMPLE +
                         b"[focus-observer] SAMPLE seq=2 active=0x300"
                         b"error: QEMU exited without the successful guest completion verdict\n")

    def test_prior_observer_receipts_remain_diagnostic_without_owner_authentication(self):
        legacy = SAMPLE.replace(b" shell=0x30000 shell_pid=7 auth=stable", b"")
        tracker = FocusObserverTracker()
        tracker.feed(READY + legacy)
        sample = tracker.samples[0]
        self.assertEqual((sample.text, sample.length, sample.exact), ("ok", 7, True))
        self.assertEqual((sample.auth, sample.shell, sample.shell_pid), ("legacy", 0, 0))

    def test_complete_malformed_sample_still_refused(self):
        tracker = FocusObserverTracker()
        with self.assertRaises(ValueError):
            tracker.feed(READY + SAMPLE +
                         b"[focus-observer] SAMPLE seq=2 active=0x300 garbage\n")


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
            clock[0] = 46.0
            runner.advance(clock[0])
            self.assertFalse(runner.halted)
            self.assertFalse(input_batches)
            clock[0] = 301.0
            runner.advance(clock[0])
            self.assertTrue(runner.halted)
            self.assertFalse(input_batches)
            self.assertEqual(runner.last_failure["name"], "start-menu")
            self.assertIn("focus observer", runner.last_failure["error"])

    def test_delayed_ready_authorizes_start_click_after_run_once_startup(self):
        with tempfile.TemporaryDirectory() as directory:
            clock = [0.0]
            input_batches = []
            ready = [None]
            runner = InteractionRunner(
                script(), input_batches.append, lambda name: None,
                Path(directory) / "interaction.jsonl", clock=lambda: clock[0],
                focus_observer_ready=lambda: ready[0])
            runner.arm(0.0)
            runner.advance(0.0)
            for now in (46.0, 100.0):
                clock[0] = now
                runner.advance(now)
                self.assertFalse(runner.halted)
                self.assertFalse(input_batches)
            ready[0] = 41
            clock[0] = 101.0
            runner.advance(clock[0])
            self.assertEqual(len(input_batches), 1)

    def test_invalid_ready_identity_refuses_start_click(self):
        for identity in (0, -1, True, "41"):
            with self.subTest(identity=identity), tempfile.TemporaryDirectory() as directory:
                input_batches = []
                runner = InteractionRunner(
                    script(), input_batches.append, lambda name: None,
                    Path(directory) / "interaction.jsonl", clock=lambda: 0.0,
                    focus_observer_ready=lambda: identity)
                runner.arm(0.0)
                runner.advance(0.0)
                self.assertTrue(runner.halted)
                self.assertFalse(input_batches)
                self.assertIn("invalid READY process identity", runner.last_failure["error"])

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
