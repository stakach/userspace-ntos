"""The input runner waits for guest class ownership, not QMP acceptance."""

from pathlib import Path
import tempfile
import json
import unittest
from unittest.mock import patch

from scripts import ci_kvm_smoke
from scripts.ci_kvm_interaction import (InteractionRunner, action_batches,
                                        chord_batches, load_script)
from scripts.ci_kvm_interaction import text_chords
from scripts.ci_kvm_keyboard_receipt import KeyboardClassReceipt, SCAN_CODES
from scripts.ci_kvm_visual_proof import prove_start_menu_dismissed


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

    def test_every_shipped_interaction_types_only_keys_with_a_receipt(self):
        scripts = sorted(Path("scripts").glob("kvm_*_interaction_steps.json"))
        self.assertTrue(scripts)
        for path in scripts:
            for step in json.loads(path.read_text())["steps"]:
                for action in step["actions"]:
                    chords = [action["key"]] if "key" in action else text_chords(action.get("type", ""))
                    for chord in chords:
                        for qcode in chord:
                            with self.subTest(script=path.name, step=step["name"], qcode=qcode):
                                self.assertIn(qcode, SCAN_CODES)

    def test_reads_exact_make_and_break_after_starting_offset(self):
        make = {"type": "key", "data": {"down": True,
                "key": {"type": "qcode", "data": "m"}}}
        release = {"type": "key", "data": {"down": False,
                   "key": {"type": "qcode", "data": "m"}}}
        self.append(25, 0x32, 0)
        self.assertEqual(self.receipt.wait_for(make, 0.01), 25)
        self.append(26, 0x32, 1)
        self.assertEqual(self.receipt.wait_for(release, 0.01), 26)

    def test_the_windows_key_is_reported_as_an_extended_key(self):
        def event(down):
            return {"type": "key", "data": {"down": down,
                    "key": {"type": "qcode", "data": "meta_l"}}}
        self.append(7, 0x5b, 2)
        self.assertEqual(self.receipt.wait_for(event(True), 0.01), 7)
        self.append(8, 0x5b, 3)
        self.assertEqual(self.receipt.wait_for(event(False), 0.01), 8)
        self.append(9, 0x5b, 0)
        with self.assertRaisesRegex(RuntimeError, "meta_l make.*class receipt mismatch"):
            self.receipt.wait_for(event(True), 0.01)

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
            self.serial.parent / "interaction.jsonl", clock=lambda: 0.0,
            checks={"start-menu-dismissed": prove_start_menu_dismissed})
        runner.index = next(index for index, step in enumerate(script.steps)
                            if step.name == "command-prompt")
        runner._rearm_command_prompt_search("step-6-neutral.ppm")

        # The first Esc clears the typed query, the second closes the menu.
        self.assertEqual(receipts, [(True, 0), (False, 1)] * 2)
        self.assertEqual(script.steps[runner.index].name, "start-menu")
        self.assertEqual(runner.search_result_rearms, 1)

    def test_desktop_scripts_use_mapped_keyboard_qcodes(self):
        for name in ("kvm_interaction_steps.json", "kvm_filebasic_interaction_steps.json",
                     "kvm_processor_route_interaction_steps.json",
                     "kvm_class_output_interaction_steps.json",
                     "kvm_loopback_ping_interaction_steps.json",
                     "kvm_driver_start_interaction_steps.json",
                     "kvm_restart_interaction_steps.json"):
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
                self.assertEqual(len(search_qcodes), 18)
                self.assertNotIn("ret", search_qcodes)

    def test_search_query_replacement_prevalidates_exact_ctrl_a(self):
        # A foreground takeover may leave a partial old query in the Start
        # edit. Once the caret is reproved, replace that text before typing.
        for name in ("kvm_interaction_steps.json", "kvm_filebasic_interaction_steps.json",
                     "kvm_processor_route_interaction_steps.json",
                     "kvm_class_output_interaction_steps.json",
                     "kvm_loopback_ping_interaction_steps.json",
                     "kvm_driver_start_interaction_steps.json",
                     "kvm_restart_interaction_steps.json"):
            script = load_script(Path(__file__).parents[1] / name)
            search = next(step for step in script.steps
                          if step.name == "command-prompt-search")
            self.assertEqual(search.actions[0], ("key", ("ctrl", "a")), name)
            self.assertEqual(search.actions[1][0], "type", name)
        receipts = [self.receipt.expected(event)[0:2]
                    for events, _pause in chord_batches(("ctrl", "a"))
                    for event in events]
        self.assertEqual(receipts, [(0x1d, 0), (0x1e, 0),
                                    (0x1e, 1), (0x1d, 1)])


if __name__ == "__main__":
    unittest.main()
