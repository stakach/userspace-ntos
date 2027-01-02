import re
import unittest
from pathlib import Path

from verify_log import AFTER_EXIT, REQUIRED, REPEATED, TOKEN_REQUIRED, verify


def record(case, field, actual, expected=None):
    if expected is None:
        expected = actual
    return f"[file-acceptance] case={case} field={field} actual=0x{actual:016x} expected=0x{expected:016x}"


def accepted_log():
    lines = [record("BEGIN", "version", 1), record("identity", "pid", 413)]
    for (case, field), value in REQUIRED.items():
        if case not in {"BEGIN", "PASS", "EXIT-REQUEST"}:
            if (case, field) == ("keyed-b-release", "status"):
                lines.extend([
                    "[keyed] NtWaitForKeyedEvent key=0x0000000078607860 object=0x00000000000000a1 pid=413 generation=7 hosted=1 -> PARK caller",
                    "[keyed] NtReleaseKeyedEvent key=0x0000000078607860 object=0x00000000000000b2 pid=413 generation=7 hosted=1 -> PARK releaser",
                ])
            if (case, field) == ("keyed-a-release", "status"):
                lines.append("[keyed] NtReleaseKeyedEvent key=0x0000000078607860 object=0x00000000000000a1 pid=413 generation=7 hosted=1 -> WAKE one")
            lines.append(record(case, field, value))
    receipts = {
        ("parent-open", "status"): 0,
        ("write", "status"): 0,
        ("write", "information"): 16,
        ("relative-read", "status"): 0,
        ("file-all", "status"): 0,
        ("file-all", "name-bytes"): 60,
        ("file-all", "information"): 160,
    }
    for (case, field), value in receipts.items():
        if (case, field) not in REQUIRED:
            lines.append(record(case, field, value))
    for (case, field), (count, value) in REPEATED.items():
        lines.extend(record(case, field, value) for _ in range(count))
    lines += [record("PASS", "cases", 73), record("EXIT-REQUEST", "status", 0),
              "[process-terminal-committed] pi=23 pid=413 generation=7 exit-status=0x00000000 signaled=1",
              "[process-delete] object retired pi=23 pid=413 generation=7 threads=2"]
    lines += [record(case, field, value) for (case, field), value in AFTER_EXIT.items()]
    return "\n".join(lines)


class AcceptanceParserTests(unittest.TestCase):
    def test_the_values_are_the_ones_that_the_program_compares_with(self):
        source = Path(__file__).with_name("file_acceptance.c").read_text()
        checks = re.findall(r'^ *eq\("([^"]+)", "([^"]+)", .*, (0x[0-9a-fA-F]+|\d+)u?\);$', source, re.M)
        compared = [(case, field, int(value, 0)) for case, field, value in checks
                    if (case, field) in REQUIRED]
        self.assertGreater(len(compared), 100)
        self.assertEqual([check for check in compared if REQUIRED[check[:2]] != check[2]], [])

    def test_keyed_cross_object_exchange_requires_live_park_and_wake_receipts(self):
        baseline = accepted_log()
        self.assertEqual(verify(baseline), (413, 7))
        for receipt in ("PARK caller", "PARK releaser", "WAKE one"):
            with self.subTest(receipt=receipt):
                missing = "\n".join(line for line in baseline.splitlines()
                                    if not ("[keyed]" in line and receipt in line))
                with self.assertRaisesRegex(ValueError, "keyed.*receipt"):
                    verify(missing)
        with self.assertRaisesRegex(ValueError, "keyed.*receipt"):
            verify(baseline.replace("object=0x00000000000000b2", "object=0x00000000000000a1"))
        with self.assertRaisesRegex(ValueError, "keyed.*receipt"):
            verify(baseline.replace("pid=413 generation=7 hosted=1 -> PARK releaser",
                                    "pid=413 generation=8 hosted=1 -> PARK releaser"))
        lines = baseline.splitlines()
        b_park = next(i for i, line in enumerate(lines) if "[keyed]" in line and "PARK releaser" in line)
        b_timeout = next(i for i, line in enumerate(lines) if "case=keyed-b-release " in line)
        lines[b_park], lines[b_timeout] = lines[b_timeout], lines[b_park]
        with self.assertRaisesRegex(ValueError, "keyed.*receipt"):
            verify("\n".join(lines))

    def test_the_accepted_boot_is_required_after_the_fixture(self):
        baseline = accepted_log()
        self.assertEqual(verify(baseline), (413, 7))
        for (case, field), value in AFTER_EXIT.items():
            with self.subTest(case=case, field=field):
                line = record(case, field, value)
                with self.assertRaises(ValueError):
                    verify(baseline.replace(line, ""))
                moved = baseline.replace(line, "").replace(
                    record("PASS", "cases", 73), line + "\n" + record("PASS", "cases", 73))
                with self.assertRaisesRegex(ValueError, "before the fixture ended"):
                    verify(moved)

    def test_named_token_live_receipts_are_required_exactly_once(self):
        baseline = accepted_log()
        self.assertEqual(verify(baseline), (413, 7))
        for (case, field), value in TOKEN_REQUIRED.items():
            with self.subTest(case=case, field=field):
                line = record(case, field, value)
                with self.assertRaises(ValueError):
                    verify(baseline.replace(line, "", 1))
                with self.assertRaises(ValueError):
                    verify(baseline.replace(line, record(case, field, value ^ 1, value), 1))
                with self.assertRaises(ValueError):
                    verify(baseline.replace(line, record(case, field, value ^ 1), 1))
                with self.assertRaises(ValueError):
                    verify(baseline + "\n" + line)

    def test_named_token_lifecycle_order_and_unexpected_receipts_fail(self):
        lines = accepted_log().splitlines()
        first = next(i for i, line in enumerate(lines) if "case=token-temp-first-close " in line)
        last = next(i for i, line in enumerate(lines) if "case=token-temp-last-close " in line)
        lines[first], lines[last] = lines[last], lines[first]
        with self.assertRaisesRegex(ValueError, "lifecycle receipts out of order"):
            verify("\n".join(lines))
        with self.assertRaisesRegex(ValueError, "unexpected named Token receipt"):
            verify(accepted_log() + "\n" + record("token-forged", "status", 0))

    def test_permanent_event_denial_requires_real_status_and_untouched_output(self):
        for case, field, value in [
            ("permanent-event-privilege-disable", "status", 0),
            ("permanent-event-denied", "status", 0xC0000061),
            ("permanent-event-denied", "handle-unchanged", 0xABABABABABABABAB),
            ("permanent-event-nonpermanent", "status", 0),
            ("permanent-event-control-close", "status", 0),
            ("permanent-event-privilege-restore", "status", 0),
            ("permanent-event-privilege-restore", "prior-state", 0),
        ]:
            with self.subTest(case=case, field=field):
                missing = accepted_log().replace(record(case, field, value), "")
                with self.assertRaises(ValueError):
                    verify(missing)
                wrong = accepted_log().replace(
                    record(case, field, value), record(case, field, value ^ 1, value)
                )
                with self.assertRaises(ValueError):
                    verify(wrong)

    def test_direct_create_outputs_and_probe_order_receipts_are_required(self):
        cases = {"direct-create-open", "direct-create-close", "direct-create-collision",
                 "create-handle-before-iosb", "create-iosb-before-attributes",
                 "create-options-before-handle", "create-allocation-before-attributes",
                 "create-ea-before-attributes"}
        for (case, field), expected in REQUIRED.items():
            if case not in cases:
                continue
            with self.subTest(case=case, field=field):
                text = "\n".join(line for line in accepted_log().splitlines()
                                 if not (f"case={case} " in line and f"field={field} " in line))
                with self.assertRaises(ValueError): verify(text)
                wrong = accepted_log().replace(record(case, field, expected),
                                                record(case, field, expected ^ 1, expected))
                with self.assertRaises(ValueError): verify(wrong)

    def test_named_pipe_and_mailslot_receipts_are_required(self):
        endpoints = [key for key in REQUIRED if key[0].startswith(("pipe-", "mailslot-"))]
        self.assertEqual(len(endpoints), 27 + 6 + 11 + 16)
        for case, field in endpoints:
            with self.subTest(case=case, field=field):
                value = REQUIRED[(case, field)]
                line = record(case, field, value)
                with self.assertRaises(ValueError):
                    verify(accepted_log().replace(line, "", 1))
                with self.assertRaises(ValueError):
                    verify(accepted_log().replace(line, record(case, field, value ^ 1), 1))

    def test_write_guard_and_early_scalar_signal_receipts_are_required(self):
        cases = ("write-input-guard", "write-offset-noaccess", "write-key-guard")
        for case in cases:
            for field in ("status", "iosb-status", "iosb-information", "old-protection", "position"):
                with self.subTest(case=case, field=field):
                    text = "\n".join(line for line in accepted_log().splitlines()
                                     if not (f"case={case} " in line and f"field={field} " in line))
                    with self.assertRaises(ValueError): verify(text)
        for case in ("write-input-guard-event-wait", "write-input-guard-file-wait",
                     "write-offset-event-wait", "write-offset-file-wait",
                     "write-key-event-wait", "write-key-file-wait"):
            with self.subTest(case=case):
                text = "\n".join(line for line in accepted_log().splitlines()
                                 if f"case={case} " not in line)
                with self.assertRaises(ValueError): verify(text)

    def test_write_fault_reset_and_early_read_signal_receipts_are_required(self):
        for case in ["write-fault-event-create", "write-input-fault-file-wait",
                     "write-fault-event-close", "read-output-fault-file-wait"]:
            with self.subTest(case=case):
                text = "\n".join(line for line in accepted_log().splitlines()
                                 if f"case={case} " not in line)
                with self.assertRaises(ValueError):
                    verify(text)

    def test_open_output_probe_order_and_unchanged_outputs_are_required(self):
        cases = ("open-handle-before-iosb", "open-iosb-before-attributes",
                 "open-attributes-after-outputs", "open-missing-child")
        for (case, field), expected in REQUIRED.items():
            if case not in cases:
                continue
            with self.subTest(case=case, field=field):
                text = "\n".join(line for line in accepted_log().splitlines()
                                 if not (f"case={case} " in line and f"field={field} " in line))
                with self.assertRaises(ValueError):
                    verify(text)
                wrong = accepted_log().replace(record(case, field, expected),
                                                record(case, field, expected ^ 1, expected))
                with self.assertRaises(ValueError):
                    verify(wrong)

    def test_exact_dynamic_identity_and_retirement(self):
        self.assertEqual(verify(accepted_log()), (413, 7))
        with self.assertRaisesRegex(ValueError, "exact-generation process/thread resource retirement"):
            verify(accepted_log().replace("[process-delete] object retired", "[process-delete] retired"))

    def test_actual_display_transport_prefix_and_empty_final_thread_inventory(self):
        text = accepted_log().replace("[file-acceptance]", "[smss] [file-acceptance]")
        self.assertEqual(verify(text.replace("threads=2", "threads=0")), (413, 7))
        for malformed in [text.replace("[smss] [file-acceptance]", "junk [file-acceptance]", 1),
                          text.replace("expected=0x000000000000001c", "expected=0x000000000000001c.")]:
            with self.subTest(log=malformed), self.assertRaises(ValueError):
                verify(malformed)

    def test_desktop_alone_is_not_fixture_proof(self):
        with self.assertRaises(ValueError):
            verify("PASS exec_explorer_shell_chrome_painted\n[microtest sentinel matched -- exiting QEMU]")

    def test_status_store_must_preserve_amd64_padding(self):
        for text in [accepted_log().replace(record("file-all", "iosb-padding", 0xABABABAB), ""),
                     accepted_log().replace(record("file-all", "iosb-padding", 0xABABABAB),
                                            record("file-all", "iosb-padding", 0, 0xABABABAB))]:
            with self.subTest(log=text), self.assertRaises(ValueError):
                verify(text)

    def test_missing_worker_and_actual_mismatch_fail(self):
        for log in [accepted_log().replace(record("registry-worker-wait", "completed", 1), ""),
                    accepted_log().replace(record("relative-read", "bytes", 1), record("relative-read", "bytes", 0, 1)),
                    accepted_log() + "\n" + record("FAIL-EXIT-RETURNED", "status", 0)]:
            with self.subTest(log=log), self.assertRaises(ValueError):
                verify(log)

    def test_mode_full_span_failures_and_no_mutation_are_required(self):
        for case, refusal in (("mode-noaccess-span", 0xC0000005),
                              ("mode-guard-span", 0x80000001)):
            for text in [accepted_log().replace(record(case, "status", refusal), ""),
                         accepted_log().replace(record(case, "status", refusal),
                                                record(case, "status", 0, refusal)),
                         accepted_log().replace(record(case, "mode", 0x1020), ""),
                         accepted_log().replace(record(case, "iosb-information", 0xABABABABABABABAB), "")]:
                with self.subTest(case=case, log=text), self.assertRaises(ValueError):
                    verify(text)

    def test_successful_file_operation_receipts_cannot_be_omitted(self):
        for case, field, value in [
            ("parent-open", "status", 0),
            ("write", "status", 0),
            ("write", "information", 16),
            ("relative-read", "status", 0),
            ("file-all", "status", 0),
            ("file-all", "information", 160),
        ]:
            with self.subTest(case=case, field=field), self.assertRaises(ValueError):
                verify(accepted_log().replace(record(case, field, value), ""))

    def test_file_all_extent_requires_nonempty_utf16_within_actual_buffer(self):
        # All altered records are internally equal actual/expected. Only the independent
        # FileAll extent contract can reject them, not the generic mismatch guard.
        for name_bytes, information in [
            (0, 100),
            (1, 101),
            (60, 159),
            (60, 161),
            (390, 490),
            (0xFFFFFFA4, 8),
        ]:
            malformed = accepted_log().replace(
                record("file-all", "name-bytes", 60),
                record("file-all", "name-bytes", name_bytes),
            ).replace(
                record("file-all", "information", 160),
                record("file-all", "information", information),
            )
            with self.subTest(name_bytes=name_bytes, information=information), self.assertRaises(ValueError):
                verify(malformed)
        with self.assertRaises(ValueError):
            verify(accepted_log().replace(record("file-all", "name-bytes", 60), ""))

    def test_actual_file_name_suffix_proof_is_required(self):
        for text in [accepted_log().replace(record("file-all", "name-suffix", 1), ""),
                     accepted_log().replace(record("file-all", "name-suffix", 1),
                                            record("file-all", "name-suffix", 0))]:
            with self.subTest(log=text), self.assertRaises(ValueError):
                verify(text)

    def test_exit_status_generation_order_and_resource_retirement_fail(self):
        for old, new in [("exit-status=0x00000000", "exit-status=0xc0000001"),
                         ("retired pi=23 pid=413 generation=7", "retired pi=23 pid=413 generation=8"),
                         ("retired pi=23", "retired pi=24"),
                         ("pid=413 generation=7 exit-status", "pid=414 generation=7 exit-status")]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                verify(accepted_log().replace(old, new))
        lines = accepted_log().splitlines()
        terminal = next(at for at, line in enumerate(lines) if "[process-terminal-committed]" in line)
        lines[terminal], lines[terminal + 1] = lines[terminal + 1], lines[terminal]
        with self.assertRaises(ValueError):
            verify("\n".join(lines))

    def test_replayed_or_truncated_receipts_fail(self):
        text = accepted_log()
        for log in [text + "\n" + text.splitlines()[-1],
                    text + "\n" + record("PASS", "cases", 73),
                    text.replace("signaled=1", "signaled=0"),
                    text.replace(" expected=0x000000000000001c", "")]:
            with self.subTest(log=log), self.assertRaises(ValueError):
                verify(log)


if __name__ == "__main__":
    unittest.main()
