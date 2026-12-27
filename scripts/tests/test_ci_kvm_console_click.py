"""#844: the recorded #50179799432 result click belonged to startup conhost.

These are exact serial lines from boot 1. Their positions in the compact fixture
stand in for the runner's byte offsets; the proof may read only through its
supplied snapshot and may never infer ownership from a title or a lone edge.
"""

import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_console_click import prove_preexisting_console_click


CMD = ("[pm-dynamic] allocated hosted process pi=16 pid=712 parent=636 "
       "image=cmd.exe token=64 inherited pgen=22 at_100ns=11536230510\n")
CONHOST = ("[pm-dynamic] allocated hosted process pi=25 pid=728 parent=712 "
           "image=conhost.exe token=66 inherited pgen=24 at_100ns=11596794511\n")
THREAD = "[initial-thread-created] pid=728 tid=732 thread-generation=1 suspended=1\n"
CLASS_DOWN = ("[mouse-class-record] sequence=666 buttons=0x00000001 "
              "last-x=0x00000000 last-y=0x00000000 index=0 batch=1 consumed=1\n")
READ_DOWN = ("[win32k-mouse-read] sequence=7 token=4599 file=1099511627901 "
             "device=1099511627858 index=0 count=1 flags=0x00000000 buttons=0x00000001\n")
CLASS_UP = ("[mouse-class-record] sequence=667 buttons=0x00000002 "
            "last-x=0x00000000 last-y=0x00000000 index=0 batch=1 consumed=1\n")
READ_UP = ("[win32k-mouse-read] sequence=8 token=4692 file=1099511627901 "
           "device=1099511627858 index=0 count=1 flags=0x00000000 buttons=0x00000002\n")
MSG_DOWN = ("[gui-left-button-message] sequence=5 "
            "pi/tid/badge/dispatch/ssn/hwnd/message/wparam/lparam/time/pt="
            "25/732/0x000000000000002f/28191/0x0000000000001001/"
            "0x000000000003017a/0x00000201/0x0000000000000001/"
            "0x0000000000bf0031/1189467/0x00000064/0x00000105 stage=retained\n")
MSG_UP = ("[gui-left-button-message] sequence=6 "
          "pi/tid/badge/dispatch/ssn/hwnd/message/wparam/lparam/time/pt="
          "25/732/0x000000000000002f/28214/0x0000000000001001/"
          "0x000000000003017a/0x00000202/0x0000000000000000/"
          "0x0000000000bf0031/1189581/0x00000064/0x00000105 stage=direct\n")
TERMINAL = ("[process-terminal-committed] pi=25 pid=728 generation=24 "
            "exit-status=0x00000000 signaled=1\n")
NEW_CMD = ("[pm-dynamic] allocated hosted process pi=30 pid=744 parent=636 "
           "image=cmd.exe token=88 inherited pgen=30 at_100ns=11895000000\n")


class RecordedConsoleClickTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.log = Path(self.temporary.name) / "serial.log"

    def proof(self, *, before=(CMD, CONHOST, THREAD), click=(CLASS_DOWN, READ_DOWN,
              CLASS_UP, READ_UP), after=(MSG_DOWN, MSG_UP), position=(100, 261),
              observed=None):
        pre = "".join(before).encode()
        pressed = "".join(click).encode()
        post = "".join(after).encode()
        self.log.write_bytes(pre + pressed + post)
        start, end = len(pre), len(pre) + len(pressed)
        through = len(pre + pressed + post) if observed is None else observed
        return prove_preexisting_console_click(self.log, start, end, through, position)

    def test_recorded_click_proves_both_edges_and_preexisting_generation(self):
        receipt = self.proof()
        self.assertIsNotNone(receipt)
        self.assertEqual((receipt["class_down_sequence"], receipt["class_up_sequence"]),
                         (666, 667))
        self.assertEqual((receipt["win32k_down_token"], receipt["win32k_up_token"]),
                         (4599, 4692))
        self.assertEqual((receipt["conhost_pid"], receipt["conhost_generation"],
                          receipt["conhost_tid"], receipt["conhost_thread_generation"]),
                         (728, 24, 732, 1))
        self.assertEqual((receipt["cmd_pid"], receipt["cmd_generation"],
                          receipt["hwnd"], receipt["down_dispatch"],
                          receipt["up_dispatch"]),
                         (712, 22, 0x3017a, 28191, 28214))
        self.assertEqual((receipt["down_stage"], receipt["up_stage"]),
                         ("retained", "direct"))
        json.dumps(receipt)

    def test_archived_split_class_up_requires_standalone_writer_framing(self):
        # KVM 50561698647 boot 2: button bytes 10329058..10337610.
        # Only unrelated serial lines were omitted; process, MSG and edge
        # payloads are identical to the saved archive.
        cmd = '[pm-dynamic] allocated hosted process pi=17 pid=684 parent=612 image=cmd.exe token=64 inherited pgen=22 at_100ns=9820435087\n'
        conhost = '[pm-dynamic] allocated hosted process pi=25 pid=700 parent=684 image=conhost.exe token=66 inherited pgen=24 at_100ns=9877664085\n'
        thread = '[initial-thread-created] pid=700 tid=704 thread-generation=1 suspended=1\n'
        down = '[mouse-class-record] sequence=607 buttons=0x00000001 last-x=0x00000000 last-y=0x00000000 index=0 batch=1 consumed=1\n'
        read_down = '[win32k-mouse-read] sequence=5 token=4358 file=1099511627901 device=1099511627856 index=0 count=1 flags=0x00000000 buttons=0x00000001\n'
        mixed_up = '[win32k-init-phase] cal[mouse-class-record] sequence=608 buttons=0x00000002 last-x=0x00000000 last-y=0x00000000 index=0 batch=1 consumed=1\n'
        fragment_tail = 'lback pi/tid/pti=24/668/0x000001000x0a145950\n'
        read_up = '[win32k-mouse-read] sequence=6 token=4443 file=1099511627901 device=1099511627856 index=0 count=1 flags=0x00000000 buttons=0x00000002\n'
        msg_down = '[gui-left-button-message] sequence=3 pi/tid/badge/dispatch/ssn/hwnd/message/wparam/lparam/time/pt=25/704/0x000000000000002f/27229/0x0000000000001001/0x00000000000e0104/0x00000201/0x0000000000000001/0x0000000000bf0031/1013712/0x00000064/0x00000105 stage=retained\n'
        msg_up = '[gui-left-button-message] sequence=4 pi/tid/badge/dispatch/ssn/hwnd/message/wparam/lparam/time/pt=25/704/0x000000000000002f/27249/0x0000000000001001/0x00000000000e0104/0x00000202/0x0000000000000000/0x0000000000bf0031/1013870/0x00000064/0x00000105 stage=direct\n'
        before = (cmd, conhost, thread)
        after = (msg_down, msg_up)
        self.assertIsNone(self.proof(before=before, after=after,
                            click=(down, read_down, mixed_up, fragment_tail, read_up)))
        # Counterfactual complete producer record, not parser recovery of a
        # malformed line. Both other-domain fragments remain in the stream.
        framed_up = mixed_up.replace("[mouse-class-record]", "\n[mouse-class-record]", 1)
        receipt = self.proof(before=before, after=after,
                             click=(down, read_down, framed_up, fragment_tail, read_up))
        self.assertIsNotNone(receipt)
        self.assertEqual((receipt["class_down_sequence"], receipt["class_up_sequence"]), (607, 608))
        self.assertEqual((receipt["conhost_pid"], receipt["conhost_generation"],
                          receipt["conhost_tid"], receipt["hwnd"]), (700, 24, 704, 0xe0104))
        self.assertEqual((receipt["win32k_down_token"], receipt["win32k_up_token"]), (4358, 4443))

    def test_a_release_the_console_took_from_a_closing_menu_is_a_receipt(self):
        # KVM 52156056998 boot 1: the console was activated between the press and the release.
        # The menu went away with the press still in its queue.
        receipt = self.proof(after=(MSG_UP,))
        self.assertIsNotNone(receipt)
        self.assertEqual((receipt["down_message_sequence"], receipt["down_dispatch"],
                          receipt["down_offset"], receipt["down_stage"]), (None,) * 4)
        self.assertEqual((receipt["up_message_sequence"], receipt["up_dispatch"],
                          receipt["conhost_pid"], receipt["hwnd"]), (6, 28214, 728, 0x3017a))
        json.dumps(receipt)
        # A press alone, a release elsewhere, or a program that did start prove nothing.
        self.assertIsNone(self.proof(after=(MSG_DOWN,)))
        self.assertIsNone(self.proof(after=(MSG_UP,), position=(101, 261)))
        self.assertIsNone(self.proof(after=(MSG_UP.replace("=25/732/", "=23/656/"),)))
        self.assertIsNone(self.proof(after=(MSG_UP, NEW_CMD)))
        self.assertIsNone(self.proof(after=(
            MSG_DOWN.replace("25/732/", "23/656/", 1), MSG_UP)))

    def test_proof_waits_for_both_complete_copyouts(self):
        pre = (CMD + CONHOST + THREAD).encode()
        click = (CLASS_DOWN + READ_DOWN + CLASS_UP + READ_UP).encode()
        self.assertIsNone(self.proof(observed=len(pre + click)))
        self.assertIsNone(self.proof(after=(MSG_DOWN,)))

    def test_copyout_can_interleave_with_qmp_release_and_precede_action_receipt(self):
        receipt = self.proof(click=(CLASS_DOWN, READ_DOWN, MSG_DOWN,
                                    CLASS_UP, READ_UP, MSG_UP), after=())
        self.assertIsNotNone(receipt)
        self.assertLess(receipt["down_offset"], receipt["click_end"])
        self.assertLess(receipt["up_offset"], receipt["click_end"])

    def test_uncertain_or_competing_delivery_cannot_rearm(self):
        explorer_up = MSG_UP.replace("25/732/", "24/640/")
        for after in ((MSG_DOWN, explorer_up), (MSG_DOWN, MSG_UP, explorer_up),
                      (MSG_DOWN, NEW_CMD, MSG_UP), (TERMINAL, MSG_DOWN, MSG_UP),
                      (CONHOST, MSG_DOWN, MSG_UP)):
            with self.subTest(after=after):
                self.assertIsNone(self.proof(after=after))

    def test_exact_input_and_owner_are_required(self):
        for before, click, after, position in (
            ((CMD, THREAD), (CLASS_DOWN, READ_DOWN, CLASS_UP, READ_UP),
             (MSG_DOWN, MSG_UP), (100, 261)),
            ((CMD, CONHOST, THREAD), (CLASS_DOWN, CLASS_UP, READ_UP, READ_DOWN),
             (MSG_DOWN, MSG_UP), (100, 261)),
            ((CMD, CONHOST, THREAD), (CLASS_DOWN, READ_DOWN, CLASS_UP,
                                     READ_UP.replace("flags=0x00000000", "flags=0x00000001")),
             (MSG_DOWN, MSG_UP), (100, 261)),
            ((CMD, CONHOST, THREAD), (CLASS_DOWN, READ_DOWN, CLASS_UP,
                                     READ_UP.replace("buttons=0x00000002", "buttons=0x00000001")),
             (MSG_DOWN, MSG_UP), (100, 261)),
            ((CMD, CONHOST, THREAD), (CLASS_DOWN, READ_DOWN, CLASS_UP, READ_UP),
             (MSG_DOWN, MSG_UP.replace("0x00000105", "0x00000106")), (100, 261)),
            ((CMD, CONHOST, THREAD), (CLASS_DOWN, READ_DOWN, CLASS_UP, READ_UP),
             (MSG_DOWN, MSG_UP.replace("0x000000000003017a", "0x00000000000300f6")),
             (100, 261)),
            ((CMD, CONHOST, THREAD), (CLASS_DOWN, READ_DOWN, CLASS_UP, READ_UP),
             (MSG_DOWN, MSG_UP), (101, 261)),
            ((CMD, CONHOST, THREAD), (CLASS_DOWN, READ_DOWN, CLASS_UP, READ_UP),
             (MSG_DOWN, MSG_UP, CLASS_DOWN), (100, 261)),
            ((CONHOST, THREAD), (CLASS_DOWN, READ_DOWN, CLASS_UP, READ_UP),
             (CMD, MSG_DOWN, MSG_UP), (100, 261)),
        ):
            with self.subTest(before=before, click=click, after=after, position=position):
                self.assertIsNone(self.proof(before=before, click=click,
                                             after=after, position=position))

    def test_invalid_or_unbounded_serial_snapshots_fail_closed(self):
        pre = (CMD + CONHOST + THREAD).encode()
        click = (CLASS_DOWN + READ_DOWN + CLASS_UP + READ_UP).encode()
        post = (MSG_DOWN + MSG_UP).encode()
        self.log.write_bytes(pre + click + post)
        start, end, through = len(pre), len(pre + click), len(pre + click + post)
        for values in ((start, end, through + 1), (end, start, through),
                       (start, end, start + 2 * 1024 * 1024 + 1),
                       (True, end, through)):
            with self.subTest(offsets=values):
                self.assertIsNone(prove_preexisting_console_click(
                    self.log, *values, (100, 261)))


if __name__ == "__main__":
    unittest.main()
