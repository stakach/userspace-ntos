"""The input runner waits for guest class ownership, not QMP acceptance."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import ci_kvm_smoke
from scripts.ci_kvm_interaction import (InteractionRunner, action_batches,
                                        chord_batches, load_script)
from scripts.ci_kvm_keyboard_receipt import KeyboardClassReceipt, SCAN_CODES


class KeyboardClassReceiptTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.serial = Path(self.directory.name) / "serial.log"
        self.serial.write_bytes(b"boot noise\n")
        self.receipt = KeyboardClassReceipt(self.serial)

    def tearDown(self):
        self.directory.cleanup()

    def append(self, sequence, code, flags, *, index=0, batch=1, consumed=1):
        with self.serial.open("ab") as serial:
            serial.write((f"[kbd-class-record] sequence={sequence} code=0x0x{code:08x} "
                          f"flags=0x0x{flags:08x} index={index} batch={batch} "
                          f"consumed={consumed}\n").encode())

    def test_reads_exact_make_and_break_after_starting_offset(self):
        make = {"type": "key", "data": {"down": True,
                "key": {"type": "qcode", "data": "m"}}}
        release = {"type": "key", "data": {"down": False,
                   "key": {"type": "qcode", "data": "m"}}}
        self.append(25, 0x32, 0)
        self.assertEqual(self.receipt.wait_for(make, 0.01), 25)
        self.append(26, 0x32, 1)
        self.assertEqual(self.receipt.wait_for(release, 0.01), 26)

    def test_wrong_scan_code_fails_instead_of_acking_next_key(self):
        event = {"type": "key", "data": {"down": False,
                 "key": {"type": "qcode", "data": "r"}}}
        self.append(43, 0x13, 0, index=15, batch=16, consumed=16)
        with self.assertRaisesRegex(RuntimeError, "r break.*class receipt mismatch"):
            self.receipt.wait_for(event, 0.01)

    def test_unconsumed_class_record_does_not_ack_input(self):
        event = {"type": "key", "data": {"down": True,
                 "key": {"type": "qcode", "data": "m"}}}
        self.append(1, 0x32, 0, index=1, batch=2, consumed=1)
        with self.assertRaisesRegex(RuntimeError, "class receipt invalid"):
            self.receipt.wait_for(event, 0.01)

    def test_search_rearm_escape_waits_for_exact_class_make_and_break(self):
        # KVM 46864233113 reached the step-6 rearm, then refused its first Esc
        # before any result click because the runtime qcode lacked a receipt map.
        script = load_script(Path(__file__).parents[1] / "kvm_interaction_steps.json")
        receipts = []

        def perform(batches):
            for events, _pause in batches:
                for event in events:
                    self.assertEqual(event["type"], "key")
                    self.assertEqual(event["data"]["key"]["data"], "esc")
                    flags = 0 if event["data"]["down"] else 1
                    sequence = len(receipts) + 1
                    # ReactOS kbd101/kbdus places VK_ESCAPE at scan code 01.
                    self.append(sequence, 0x01, flags)
                    self.assertEqual(self.receipt.wait_for(event, 0.01), sequence)
                    receipts.append((event["data"]["down"], flags))

        runner = InteractionRunner(
            script, perform, lambda _name: None,
            self.serial.parent / "interaction.jsonl", clock=lambda: 0.0)
        runner.index = next(index for index, step in enumerate(script.steps)
                            if step.name == "command-prompt")
        runner._rearm_command_prompt_search("step-6-neutral.ppm")

        self.assertEqual(receipts, [(True, 0), (False, 1)])
        self.assertEqual(script.steps[runner.index].name, "start-menu")
        self.assertEqual(runner.search_result_rearms, 1)

    def test_console_close_alt_f4_prevalidates_and_waits_for_exact_class_sequence(self):
        # KVM 48709017271: the console-close rearm must pass the same QMP
        # preflight and consumed-class receipt gate as every other key.
        batches = chord_batches(("alt", "f4"))
        with patch.object(ci_kvm_smoke, "LOG", self.serial), patch.object(
                ci_kvm_smoke.socket, "socket",
                side_effect=RuntimeError("QMP reached after key preflight")):
            with self.assertRaisesRegex(RuntimeError, "QMP reached after key preflight"):
                ci_kvm_smoke.send_input_batches(batches)
        receipts = []
        for events, _pause in batches:
            for event in events:
                code, flags, _label = self.receipt.expected(event)
                sequence = len(receipts) + 1
                self.append(sequence, code, flags)
                self.assertEqual(self.receipt.wait_for(event, 0.01), sequence)
                receipts.append((event["data"]["key"]["data"], code, flags))
        self.assertEqual(receipts, [("alt", 0x38, 0), ("f4", 0x3e, 0),
                                    ("f4", 0x3e, 1), ("alt", 0x38, 1)])

    def test_both_desktop_scripts_use_mapped_keyboard_qcodes(self):
        for name in ("kvm_interaction_steps.json", "kvm_filebasic_interaction_steps.json",
                     "kvm_processor_route_interaction_steps.json"):
            script = load_script(Path(__file__).parents[1] / name)
            qcodes = [event["data"]["key"]["data"]
                      for step in script.steps for action in step.actions
                      if action[0] not in ("verified_click", "verified_text_click",
                                           "verified_click_if_needed")
                      for events, _pause in action_batches(action, script.screen)
                      for event in events if event["type"] == "key"]
            self.assertTrue(set(qcodes) <= SCAN_CODES.keys())
            if name == "kvm_filebasic_interaction_steps.json":
                # Search types seven letters. The result is launched by a
                # measured click, so no unbound Enter goes to a late console.
                search = next(step for step in script.steps
                              if step.name == "command-prompt-search")
                search_qcodes = [event["data"]["key"]["data"]
                                 for action in search.actions
                                 for events, _pause in action_batches(action, script.screen)
                                 for event in events if event["type"] == "key"]
                self.assertEqual(len(search_qcodes), 14)
                self.assertNotIn("ret", search_qcodes)


if __name__ == "__main__":
    unittest.main()
