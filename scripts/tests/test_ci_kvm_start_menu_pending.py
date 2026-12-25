"""A Start menu that Explorer is still opening is waited for, not clicked shut (#1052)."""

from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_interaction import InteractionRunner, parse_script
from scripts.ci_kvm_start_dispatch import start_menu_pending
from scripts.ci_kvm_visual_proof import VisualProof


# KVM 51688596260, boot 2: the first click's menu opened 23.3 s after its request.
REQUEST = ("[start-menu-phase] request pi/pgen/tid/tgen/badge/hwnd/dispatch/now-100ns="
           "16/21/672/1/38/393460/25668/6869578592\n")
POSITION = ("[start-menu-phase] position pi/pgen/tid/tgen/source-hwnd/positioned-hwnd/"
            "request-dispatch/position-dispatch/request-100ns/position-100ns/elapsed-ms="
            "16/21/672/1/393460/196856/25668/27188/6869578592/7102717729/23313\n")
LATER_REQUEST = REQUEST.replace("/25668/6869578592", "/27734/7117287712")


class StartMenuPendingLogTests(unittest.TestCase):
    def pending(self, text, start=0, through=None):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_text(text)
            return start_menu_pending(log, start, len(text) if through is None else through)

    def test_a_request_without_a_position_is_pending(self):
        self.assertTrue(self.pending(REQUEST))
        self.assertFalse(self.pending(REQUEST + POSITION))
        self.assertFalse(self.pending("no request\n"))

    def test_only_the_last_request_of_this_click_counts(self):
        self.assertFalse(self.pending(REQUEST, start=len(REQUEST)))
        self.assertTrue(self.pending(REQUEST + POSITION + LATER_REQUEST))
        self.assertTrue(self.pending(REQUEST + LATER_REQUEST + POSITION))

    def test_records_after_the_frame_are_not_used(self):
        self.assertTrue(self.pending(REQUEST + POSITION, through=len(REQUEST)))
        self.assertTrue(self.pending(REQUEST + POSITION, through=len(REQUEST + POSITION) - 3))

    def test_a_malformed_request_is_not_pending(self):
        self.assertFalse(self.pending(REQUEST.replace("/25668/", "/?/")))


class StartMenuPendingRunnerTests(unittest.TestCase):
    def run_wait(self, *, positioned_at, visible_at=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0, "steps": [
            {"name": "start-menu", "actions": [{"verified_click": [28, 743]}],
             "wait_seconds": 60, "readiness_poll_seconds": 2},
            {"name": "search-focus", "actions": [{"verified_text_click": [100, 690]}],
             "wait_seconds": 60, "readiness_poll_seconds": 1.5}]})
        clock = [5.0]
        asked = []

        def menu(name):
            seen = visible_at is not None and clock[0] >= visible_at
            title = r"C:\Windows\system32\cmd.exe" if name == "console.ppm" else ""
            return VisualProof(seen, title, "" if seen else "Start menu search box not visible",
                               name, "menu" if seen else name,
                               search_rect=(12, 678, 239, 708) if seen else None)

        def pending(start, through):
            asked.append((start, through))
            return clock[0] < positioned_at

        runner = InteractionRunner(
            script, lambda _batches: None, lambda _name: None,
            Path(directory.name) / "interaction.jsonl", clock=lambda: clock[0],
            serial_offset=lambda: 900, start_menu_pending=pending,
            checks={"start-menu": menu,
                    "foreground-console-cleared": lambda _before, _digest, after:
                        VisualProof(True, "", "", after, menu(after).image_sha256)})
        runner.arm(0)
        runner.acted = True
        runner._start_click_from = 400
        self.assertTrue(runner._begin_foreground_transient("console.ppm", "console.ppm"))
        while runner._pending_foreground_transient is not None and clock[0] < 60:
            clock[0] = runner.next_at
            runner._probe_pending_foreground_transient(script.steps[0])
        self.assertFalse(runner.halted)
        self.assertTrue(all(call == (400, 900) for call in asked), asked)
        return runner, clock[0]

    def test_the_late_menu_is_found_without_a_second_click(self):
        runner, _ = self.run_wait(positioned_at=24, visible_at=24)
        self.assertEqual(runner.index, 1)
        self.assertTrue(runner.checkpoints["start-menu"].passed)

    def test_a_menu_that_opened_and_closed_is_clicked_again(self):
        runner, at = self.run_wait(positioned_at=24)
        self.assertGreaterEqual(at, 24)
        self.assertEqual(runner.index, 0)
        self.assertFalse(runner.acted)


if __name__ == "__main__":
    unittest.main()
