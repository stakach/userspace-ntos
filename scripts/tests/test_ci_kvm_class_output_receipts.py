"""A parked win32k class output needs one exact provider-to-caller receipt chain."""

import json
from pathlib import Path
import re
import unittest

from scripts.ci_kvm_class_output_receipts import verify_class_output_receipts
from scripts.ci_kvm_interaction import text_chords


CLIENT = "dispatch=91 ssn=0x107c pi=3 pid=42 pgen=7 tid=512 lane=1/4"
DIGEST = "0x1234567890abcdef"
BEGIN = b"[class-output-probe] BEGIN pid=42\n"
CALL = b"[class-output-probe] CALL pid=42 ssn=0x107c sentinel=0x5a\n"
AFTER = (b"[class-output-probe] AFTER-CALL pid=42 chars=7 length=14 "
         b"changed=1 hash=0x1234567890abcdef\n")
PASS = b"[class-output-probe] PASS pid=42\n"


def native(stage, *, client=CLIENT, **fields):
    suffix = " ".join(f"{name}={value}" for name, value in fields.items())
    return (f"[win32k-class-output] stage={stage} {client}"
            + (f" {suffix}" if suffix else "") + "\n").encode()


PARK = native("park", kind="class-name", wait="provider")
# The provider's physical return is authenticated before its staged output is captured.
# Copyback includes the UTF-16 terminator; the returned descriptor Length does not.
TERMINAL = native("handler-return", result=7, returned="HandlerReturned(7)")
CAPTURE = native("capture", bytes=16, hash=DIGEST, outcome="accepted")
COPYBACK = native("copyback", result=7, bytes=16, hash=DIGEST, effect="Settled")
REPLY = native("reply", result=7, outcome="ack")
STAGES = (PARK, TERMINAL, CAPTURE, COPYBACK, REPLY)


def complete(stages=STAGES, *, after=AFTER, passed=PASS):
    return BEGIN + CALL + b"".join(stages) + after + passed


class ClassOutputReceiptTests(unittest.TestCase):
    def test_accepts_one_parked_provider_class_name_and_matching_guest_bytes(self):
        self.assertEqual(verify_class_output_receipts(complete()), [])

    def test_every_parked_call_of_the_repeated_probe_must_complete(self):
        # The probe repeats its call, so several dispatches of the process can park.
        again = tuple(stage.replace(b"dispatch=91", b"dispatch=140") for stage in STAGES)
        self.assertEqual(verify_class_output_receipts(complete(STAGES + again)), [])
        for index in range(1, len(again)):
            with self.subTest(missing=index):
                self.assertTrue(verify_class_output_receipts(
                    complete(STAGES + again[:index] + again[index + 1:])))
        for old, new in ((DIGEST.encode(), b"0x1234567890abcdee"),
                         (b"pgen=7", b"pgen=8")):
            altered = tuple(stage.replace(old, new) for stage in again)
            with self.subTest(altered=new):
                self.assertTrue(verify_class_output_receipts(complete(STAGES + altered)))

    def test_parks_of_other_processes_are_not_the_probe(self):
        other = tuple(stage.replace(b"pid=42", b"pid=43").replace(b"dispatch=91", b"dispatch=9")
                      for stage in STAGES)
        self.assertTrue(verify_class_output_receipts(complete(other)))
        self.assertEqual(verify_class_output_receipts(complete(STAGES + other)), [])

    def test_accepts_actual_ntdisplaystring_serial_prefix(self):
        log = complete().replace(b"[class-output-probe] ",
                                 b"[smss] [class-output-probe] ")
        self.assertEqual(verify_class_output_receipts(log), [])

    def test_direct_or_session_fast_path_cannot_substitute_for_a_park(self):
        direct = native("direct", kind="class-name", wait="none")
        session = (b"[win32k-session] explorer.exe NtUserGetAtomName "
                   b"atom=0x00008002 chars=6\n")
        for log in (
            complete((direct, *STAGES[1:])),
            BEGIN + CALL + session + AFTER + PASS,
        ):
            with self.subTest(log=log):
                self.assertTrue(verify_class_output_receipts(log))

    def test_missing_or_reordered_native_receipt_is_not_completion(self):
        for index in range(len(STAGES)):
            with self.subTest(missing=index):
                self.assertTrue(verify_class_output_receipts(
                    complete(STAGES[:index] + STAGES[index + 1:])))
        for index in range(len(STAGES) - 1):
            reordered = list(STAGES)
            reordered[index], reordered[index + 1] = reordered[index + 1], reordered[index]
            with self.subTest(reordered=index):
                self.assertTrue(verify_class_output_receipts(complete(reordered)))

    def test_dispatch_client_lane_and_service_must_match_across_all_stages(self):
        for altered in (
            CAPTURE.replace(b"dispatch=91", b"dispatch=92"),
            CAPTURE.replace(b"pid=42", b"pid=43"),
            CAPTURE.replace(b"pgen=7", b"pgen=8"),
            CAPTURE.replace(b"tid=512", b"tid=513"),
            CAPTURE.replace(b"lane=1/4", b"lane=1/5"),
            CAPTURE.replace(b"ssn=0x107c", b"ssn=0x10ad"),
        ):
            with self.subTest(altered=altered):
                self.assertTrue(verify_class_output_receipts(
                    complete((PARK, TERMINAL, altered, COPYBACK, REPLY))))

    def test_wrong_result_duplicate_terminal_and_failure_are_fatal(self):
        for stages in (
            (PARK, TERMINAL.replace(b"HandlerReturned(7)", b"HandlerReturned(8)"),
             CAPTURE, COPYBACK, REPLY),
            (PARK, TERMINAL, TERMINAL, CAPTURE, COPYBACK, REPLY),
            (PARK, TERMINAL, CAPTURE, COPYBACK, REPLY, REPLY),
            (PARK, TERMINAL, CAPTURE, COPYBACK,
             native("failure", reason="provider-refused"), REPLY),
            (PARK, TERMINAL, CAPTURE,
             COPYBACK.replace(b"effect=Settled", b"effect=Quarantine"), REPLY),
        ):
            with self.subTest(stages=stages):
                self.assertTrue(verify_class_output_receipts(complete(stages)))
        self.assertTrue(verify_class_output_receipts(
            complete() + native("failure", reason="late-terminal-contradiction")))

    def test_guest_must_observe_the_copied_bytes_after_one_reply(self):
        for after, passed in (
            (AFTER.replace(b"chars=7 length=14 changed=1",
                           b"chars=0 length=0 changed=0"), PASS),
            (AFTER.replace(b"changed=1", b"changed=0"), PASS),
            (AFTER.replace(DIGEST.encode(), b"0x0000000000000000"), PASS),
            (AFTER.replace(b"pid=42", b"pid=43"), PASS),
            (AFTER, b""),
        ):
            with self.subTest(after=after, passed=passed):
                self.assertTrue(verify_class_output_receipts(
                    complete(after=after, passed=passed)))

    def test_wrong_copyback_length_or_hash_cannot_be_reported_as_settled(self):
        for index, altered in (
            (2, CAPTURE.replace(b"bytes=16", b"bytes=0")),
            (3, COPYBACK.replace(b"bytes=16", b"bytes=12")),
            (3, COPYBACK.replace(DIGEST.encode(), b"0x0000000000000000")),
            (4, REPLY.replace(b"outcome=ack", b"outcome=uncertain")),
        ):
            with self.subTest(altered=altered):
                stages = list(STAGES)
                stages[index] = altered
                self.assertTrue(verify_class_output_receipts(complete(stages)))


class ProbeStepTests(unittest.TestCase):
    def test_the_console_step_outlasts_the_probes_loop(self):
        """This is the last step, and the end of its wait ends the boot."""
        root = Path(__file__).resolve().parents[2]
        source = (root / "tests/native/class_output_probe/class_output_probe.c").read_text()
        limit = int(re.search(r"LIMIT_100NS \(INT64_C\((\d+)\) \* 10000000\)", source)[1])
        steps = json.loads(
            (root / "scripts/kvm_class_output_interaction_steps.json").read_text())["steps"]
        wait = next(step["wait_seconds"] for step in steps if step["name"] == "class-output-probe")
        self.assertGreaterEqual(wait, limit + 30)

    def test_the_probe_does_not_share_the_prompts_console_input(self):
        """cmd does not wait for a GUI program: it reads its console input again, and a query of
        that file waits for the read."""
        root = Path(__file__).resolve().parents[2]
        steps = json.loads(
            (root / "scripts/kvm_class_output_interaction_steps.json").read_text())["steps"]
        typed = steps[-1]["actions"][0]["type"]
        self.assertEqual(typed, "class_output_probe.exe <nul\n")
        self.assertIn(("shift", "comma"), text_chords(typed))


if __name__ == "__main__":
    unittest.main()
