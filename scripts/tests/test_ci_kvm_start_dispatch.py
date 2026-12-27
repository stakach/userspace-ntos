"""A delayed Start dispatch gets only the unused portion of the original input budget."""

from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_cursor import CursorProof
from scripts.ci_kvm_interaction import InteractionRunner, parse_script
from scripts.ci_kvm_visual_proof import VisualProof


POINT = (28, 743)
# KVM 51309636489, boot 1. Preserve serial order and exact fields, omitting
# unrelated records. The copied-back down arrives after the physical release.
OWNER = """\
[pm-dynamic] allocated hosted process pi=23 pid=668 parent=600 image=explorer.exe token=58 inherited pgen=21 at_100ns=10209238924
[initial-thread-created] pid=668 tid=672 thread-generation=1 suspended=1
"""
BUTTONS = """\
[mouse-class-record] sequence=376 buttons=0x00000001 last-x=0x00000000 last-y=0x00000000 index=0 batch=1 consumed=1
[win32k-mouse-read] sequence=3 token=2893 file=1099511627901 device=1099511627856 index=0 count=1 flags=0x00000000 buttons=0x00000001
[mouse-class-record] sequence=377 buttons=0x00000002 last-x=0x00000000 last-y=0x00000000 index=0 batch=1 consumed=1
[win32k-mouse-read] sequence=4 token=2901 file=1099511627901 device=1099511627856 index=0 count=1 flags=0x00000000 buttons=0x00000002
"""
ACTIVATION = """\
[user-callback-mouse-route] phase=selected dispatch/callback/pi/pid/pgen/tid/badge/hwnd/owner-known/owner-pi/msg/wparam/lparam=17094/3/23/668/21/672/0x000000000000002d/0x00000000000200f6/1/23/0x00000021/0x00000000000600f4/0x0000000002010001
[user-callback-mouse-route] phase=returned dispatch/callback/pi/pid/pgen/tid/hwnd/msg/result/status=17094/3/23/668/21/672/0x00000000000200f6/0x00000021/0x0000000000000001/0x00000000
"""
DOWN = """\
[gui-left-button-message] sequence=1 pi/tid/badge/dispatch/ssn/hwnd/message/wparam/lparam/time/pt=23/672/0x000000000000002d/17094/0x0000000000001006/0x00000000000200f6/0x00000201/0x0000000000000001/0x000000000017001c/1127240/0x0000001c/0x000002e7 stage=retained
"""
REQUEST = """\
[start-menu-phase] request pi/pgen/tid/tgen/badge/hwnd/dispatch/now-100ns=23/21/672/1/45/393460/17207/11661440816
"""
DESKTOP = """\
[user-callback-mouse-route] phase=selected dispatch/callback/pi/pid/pgen/tid/badge/hwnd/owner-known/owner-pi/msg/wparam/lparam=17523/4/23/668/21/700/0x00000000000004da/0x0000000000020150/1/23/0x00000021/0x0000000000020146/0x0000000002010001
[user-callback-mouse-route] phase=returned dispatch/callback/pi/pid/pgen/tid/hwnd/msg/result/status=17523/4/23/668/21/700/0x0000000000020150/0x00000021/0x0000000000000001/0x00000000
[gui-left-button-message] sequence=2 pi/tid/badge/dispatch/ssn/hwnd/message/wparam/lparam/time/pt=23/700/0x00000000000004da/17523/0x0000000000001006/0x0000000000020150/0x00000201/0x0000000000000001/0x000000000064039d/1121349/0x0000039d/0x00000064 stage=retained
[gui-left-button-message] sequence=3 pi/tid/badge/dispatch/ssn/hwnd/message/wparam/lparam/time/pt=23/700/0x00000000000004da/17556/0x0000000000001006/0x0000000000020150/0x00000202/0x0000000000000000/0x000000000064039d/1121425/0x0000039d/0x00000064 stage=retained
"""


class StartDispatchRunnerTests(unittest.TestCase):
    def run_start(self, *, receipt_after=39, aim_seconds=0, visible_after=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0, "steps": [
            {"name": "start-menu", "actions": [{"verified_click": list(POINT)}],
             "wait_seconds": 60, "readiness_poll_seconds": 2}]})
        clock = [0.0]
        buttons = []
        offset = [len(OWNER)]
        end = len(OWNER + BUTTONS)
        through = end + len(ACTIVATION + DOWN + REQUEST + DESKTOP)

        def perform(batches):
            for events, _pause in batches:
                for event in events:
                    if event["type"] == "btn":
                        buttons.append(event["data"]["down"])
                        offset[0] = end

        def cursor(before, after, target):
            if aim_seconds and after.endswith("-aim-1.ppm"):
                return CursorProof((17, 732), after, "a" * 64, (22, 22), 0)
            clock[0] = aim_seconds
            return CursorProof(target, after, "b" * 64, (11, 20), 82)

        def capture(name):
            if (buttons and receipt_after is not None
                    and clock[0] - aim_seconds >= receipt_after):
                offset[0] = through

        def check(name):
            passed = visible_after is not None and clock[0] - aim_seconds >= visible_after
            return VisualProof(passed, image_name=name, image_sha256="c" * 64,
                               error="" if passed else "Start menu search box not visible")

        def receive(first, last, observed, position):
            self.assertEqual((first, last, tuple(position)), (len(OWNER), end, POINT))
            if observed == through:
                return {"delay_ms": 38904, "dispatch": 17207}
            return None

        runner = InteractionRunner(
            script, perform, capture, Path(directory.name) / "interaction.jsonl",
            clock=lambda: clock[0], cursor_probe=cursor, checks={"start-menu": check},
            serial_offset=lambda: offset[0])
        # Assign after construction so this regression also runs on the old runner.
        runner.start_dispatch_receiver = receive
        runner.last_capture = "previous.ppm"
        runner.arm(0)
        for _ in range(40):
            if runner.finished:
                break
            clock[0] = runner.next_at
            runner.advance(clock[0])
        self.assertTrue(runner.finished)
        self.assertEqual(buttons, [True, False])
        return runner, clock[0] - aim_seconds

    def test_late_dispatch_waits_for_a_fresh_visible_menu_without_replaying(self):
        # The recorded boot stopped without a visible menu at +60.51s.
        # Model a subsequent successful paint, keeping the visual check required.
        runner, elapsed = self.run_start(visible_after=80)
        self.assertEqual(runner.failures, 0)
        self.assertEqual(runner.index, 1)
        self.assertTrue(runner.checkpoints["start-menu"].passed)
        self.assertGreaterEqual(elapsed, 80)

    def test_one_receipt_cannot_renew_the_deadline_or_replace_visual_evidence(self):
        runner, elapsed = self.run_start()
        self.assertTrue(runner.halted)
        self.assertFalse(runner.checkpoints["start-menu"].passed)
        self.assertAlmostEqual(elapsed, 98.904)

    def test_unobserved_request_leaves_original_deadline_intact(self):
        runner, elapsed = self.run_start(receipt_after=None)
        self.assertTrue(runner.halted)
        self.assertEqual(elapsed, 60)

    def test_first_observation_limits_credit_to_elapsed_host_time(self):
        runner, elapsed = self.run_start(receipt_after=2)
        self.assertTrue(runner.halted)
        self.assertEqual(elapsed, 62)

    def test_slow_busy_cursor_recovery_consumes_the_same_aim_budget(self):
        runner, elapsed = self.run_start(aim_seconds=170)
        self.assertTrue(runner.halted)
        self.assertEqual(elapsed, 70)


class StartDispatchReceiptTests(unittest.TestCase):
    def receive(self, *, buttons=BUTTONS, activation=ACTIVATION, down=DOWN,
                request=REQUEST, tail=DESKTOP, position=POINT, cut=0):
        from scripts.ci_kvm_start_dispatch import prove_start_dispatch

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "serial.log"
            log = OWNER + buttons + activation + down + request + tail
            path.write_bytes(log.encode("ascii"))
            return prove_start_dispatch(path, len(OWNER), len(OWNER + buttons),
                                        len(log) - cut, position)

    def test_recorded_dispatch_matches_exact_start_owner_despite_other_desktop_messages(self):
        receipt = self.receive()
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt["delay_ms"], 38904)
        self.assertEqual(receipt["dispatch"], 17207)

    def test_unrelated_partial_and_ambiguous_evidence_is_refused(self):
        for label, edits in (
                ("wrong point", {"position": (29, 743)}),
                ("missing activation", {"activation": ""}),
                ("wrong generation", {"request": REQUEST.replace("23/21/", "23/22/")}),
                ("wrong window", {"request": REQUEST.replace("/393460/", "/393461/")}),
                ("foreign callback", {"activation": ACTIVATION.replace("17094/3/", "17095/3/")}),
                ("failed activation", {"activation": ACTIVATION.replace("/0x00000000\n",
                                                                        "/0xc0000001\n")}),
                ("wrong thread", {"down": DOWN.replace("23/672/", "23/700/")}),
                ("stale time", {"request": REQUEST.replace("11661440816", "10000000000")}),
                ("repeated dispatch", {"request": REQUEST * 2}),
                ("duplicate down", {"down": DOWN * 2}),
                ("unconsumed input", {"buttons": BUTTONS.replace("consumed=1", "consumed=0")}),
                ("missing release", {"buttons": "".join(BUTTONS.splitlines(True)[:2])}),
                ("partial request", {"cut": len(DESKTOP) + 1})):
            with self.subTest(label=label):
                self.assertIsNone(self.receive(**edits))
