import unittest

from verify_log import verify, verify_primary_execution


SOURCE = "file=0x0000010003000100 generation=0x0000000000000007"
PROVIDER = "file=0x0000010007000200 generation=0x0000000000000007"


def inline_mpr_lines():
    return [
        "[inline-mpr-begin]",
        "[inline-mpr-held] count=1",
        "[inline-mpr-dispatch-return] call=0x00000000 event=0x00000102 iosb-and-output-unchanged=1 count=1",
        "[inline-mpr-resume] count=1",
        "[inline-mpr-terminal] wait=0x00000000 iosb=0x00000000 info=10 bytes-match=1 count=1",
    ]


def primary_lines():
    return [*inline_mpr_lines(), "[source-primary-probe] entered", *accepted_lines(),
            "[source-primary-probe] terminal-intent status=0x00000000",
            "[source-primary-probe] delivered call=0x00000000 iosb=0x00000000 info=0 output-unchanged=1"]


def accepted_lines():
    lines = [
        f"[mup-terminal-failure-identity] {PROVIDER} status=0x00000000 info=8",
        f"[terminal-failure-identity] {SOURCE} call=0x00000000 wait=0x00000000 iosb=0x00000000 info=8",
    ]
    for operation in range(3):
        lines += [
            f"[mup-terminal-failure-pending] operation={operation} {PROVIDER} status=0x00000103",
            f"[terminal-failure-retained] operation={operation} {SOURCE} event=0x00000102 iosb-and-output-unchanged=1",
            f"[mup-terminal-failure-release] operation={operation} {PROVIDER}",
            f"[mup-terminal-failure-terminal-intent] operation={operation} {PROVIDER} status=0xc0000185 info=0 ownership-unchanged=1",
            f"[terminal-failure-result] operation={operation} {SOURCE} call=0x00000103 release=0x00000000 wait=0x00000000 iosb=0xc0000185 info=0 output-unchanged=1",
            f"[terminal-failure-verified] operation={operation} {SOURCE}",
        ]
    lines += [
        f"[terminal-failure-handle-close-begin] {SOURCE}",
        f"[mup-terminal-failure-cleanup] {PROVIDER} count=1",
        f"[terminal-failure-handle-close-return] {SOURCE} status=0x00000000",
        f"[terminal-failure-pointer-release-begin] {SOURCE}",
        f"[mup-terminal-failure-close] {PROVIDER} count=1",
        f"[terminal-failure-pointer-release-return] {SOURCE}",
    ]
    return lines


class MupFailureLogTests(unittest.TestCase):
    def test_worker_only_failure_proof_is_not_primary_execution_proof(self):
        with self.assertRaises(ValueError):
            verify_primary_execution("\n".join(accepted_lines()))

    def test_primary_execution_requires_causal_entry_terminal_and_delivered_result(self):
        lines = primary_lines()
        self.assertEqual(verify_primary_execution("\n".join(lines)),
                         (0x10003000100, 0x10007000200, 7))
        entered = len(inline_mpr_lines())
        for index in (entered, len(lines) - 2, len(lines) - 1):
            with self.subTest(missing=index), self.assertRaises(ValueError):
                verify_primary_execution("\n".join(lines[:index] + lines[index + 1:]))
        with self.assertRaises(ValueError):
            verify_primary_execution("\n".join([*lines[:entered], *lines[entered + 1:], lines[entered]]))
        for marker in (lines[entered], lines[-2], lines[-1]):
            with self.subTest(duplicate=marker), self.assertRaises(ValueError):
                verify_primary_execution("\n".join([*lines, marker]))
        with self.assertRaises(ValueError):
            verify_primary_execution("\n".join(lines).replace(
                "terminal-intent status=0x00000000", "terminal-intent status=0xc0000001"))
        with self.assertRaises(ValueError):
            verify_primary_execution("\n".join(lines).replace(
                "info=0 output-unchanged=1", "info=1 output-unchanged=1"))

    def test_inline_mpr_requires_every_ordered_unique_receipt(self):
        lines = primary_lines()
        for index in range(len(inline_mpr_lines())):
            with self.subTest(missing=index), self.assertRaises(ValueError):
                verify_primary_execution("\n".join(lines[:index] + lines[index + 1:]))
            with self.subTest(duplicate=index), self.assertRaises(ValueError):
                verify_primary_execution("\n".join([*lines, lines[index]]))
        for left, right in [(0, 1), (1, 2), (2, 3), (3, 4)]:
            changed = lines.copy()
            changed[left], changed[right] = changed[right], changed[left]
            with self.subTest(order=(left, right)), self.assertRaises(ValueError):
                verify_primary_execution("\n".join(changed))

    def test_inline_mpr_rejects_early_publication_and_reexecuted_callback(self):
        text = "\n".join(primary_lines())
        for before, after in [
            ("event=0x00000102", "event=0x00000000"),
            ("iosb-and-output-unchanged=1", "iosb-and-output-unchanged=0"),
            ("[inline-mpr-held] count=1", "[inline-mpr-held] count=2"),
            ("call=0x00000000 event", "call=0x00000103 event"),
            ("[inline-mpr-resume] count=1", "[inline-mpr-resume] count=2"),
            ("info=10 bytes-match=1 count=1", "info=10 bytes-match=1 count=2"),
            ("info=10 bytes-match=1 count=1", "info=9 bytes-match=1 count=1"),
            ("info=10 bytes-match=1 count=1", "info=10 bytes-match=0 count=1"),
        ]:
            with self.subTest(result=after), self.assertRaises(ValueError):
                verify_primary_execution(text.replace(before, after, 1))

    def test_cross_domain_addresses_are_distinct_but_actual_generation_matches(self):
        self.assertEqual(verify("\n".join(accepted_lines())), (0x10003000100, 0x10007000200, 7))

    def test_every_receipt_is_required_and_duplicates_are_rejected(self):
        lines = accepted_lines()
        for index in range(len(lines)):
            with self.subTest(missing=index), self.assertRaises(ValueError):
                verify("\n".join(lines[:index] + lines[index + 1:]))
            with self.subTest(duplicate=index), self.assertRaises(ValueError):
                verify("\n".join(lines + [lines[index]]))

    def test_wrong_identity_generation_or_terminal_effect_is_rejected(self):
        text = "\n".join(accepted_lines())
        for before, after in [
            ("generation=0x0000000000000007", "generation=0x0000000000000008"),
            ("file=0x0000010003000100", "file=0x0000010003000200"),
            ("file=0x0000010007000200", "file=0x0000010007000300"),
            ("event=0x00000102", "event=0x00000000"),
            ("iosb-and-output-unchanged=1", "iosb-and-output-unchanged=0"),
            ("ownership-unchanged=1", "ownership-unchanged=0"),
            ("output-unchanged=1", "output-unchanged=0"),
            ("iosb=0xc0000185", "iosb=0x00000000"),
            ("release=0x00000000", "release=0xc000000d"),
            ("info=0", "info=10"),
        ]:
            with self.subTest(after=after), self.assertRaises(ValueError):
                verify(text.replace(before, after, 1))

    def test_pending_completion_and_lifecycle_order_is_enforced(self):
        lines = accepted_lines()
        for first, second in [(2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (20, 19), (23, 22)]:
            changed = lines.copy()
            changed[first], changed[second] = changed[second], changed[first]
            with self.subTest(swapped=(first, second)), self.assertRaises(ValueError):
                verify("\n".join(changed))

    def test_async_cleanup_or_close_after_call_return_is_allowed(self):
        lines = accepted_lines()
        lines = lines[:20] + [lines[20], lines[22], lines[23], lines[25], lines[21], lines[24]]
        self.assertEqual(verify("\n".join(lines)), (0x10003000100, 0x10007000200, 7))

    def test_malformed_or_unframed_failure_records_are_not_evidence(self):
        text = "\n".join(accepted_lines())
        for altered in [text.replace("[terminal-failure-result]", "junk [terminal-failure-result]", 1),
                        text.replace("status=0xc0000185", "status=0x0xc0000185", 1),
                        text + "\n[read-forward-fail] status=0xc0000001"]:
            with self.subTest(text=altered), self.assertRaises(ValueError):
                verify(altered)


    def test_kernel_gate_requires_ordered_real_thread_wait_and_close_receipts(self):
        # Drive the same CLI as run_kernel_only.sh, retaining its existing MUP
        # primary-execution proof for every case.
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        thread = "handle=0x000000000000012c"
        exact = [
            f"[thread-wait-probe] {thread} poll=0x00000102 timeout=0x00000102",
            f"[thread-wait-child] {thread} event=0x00000000",
            f"[thread-wait-joined] {thread} wait=0x00000000 poll=0x00000000",
            f"[thread-wait-closed] {thread} close=0x00000000",
        ]
        legacy = primary_lines()
        identity = "table=4 caller-pid=4 caller-tid=20 caller-gen=2 target-pid=4 target-tid=21 target-gen=3"
        kernel_park = (
            f"[native-thread-wait-park] {thread} token=17 route=21 epoch=30 "
            f"reply=40 timeout=-1000000 {identity}"
        )
        kernel_close = f"[native-thread-close] {thread} {identity} removed=1"
        kernel_ack = ("[native-thread-wait-ack] token=17 route=21 epoch=30 "
                      "reply=40 status=0x00000102")

        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "native.log"
            def gate(lines):
                log.write_text("\n".join(lines))
                return subprocess.run(
                    [sys.executable, str(Path(__file__).with_name("verify_log.py")),
                     "--verify-log", str(log)], capture_output=True, text=True)

            def insert_close(lines, receipt=kernel_close):
                at = next((i for i, line in enumerate(lines) if "[thread-wait-closed]" in line), len(lines))
                return [*lines[:at], receipt, *lines[at:]]

            result = gate([kernel_park, *insert_close(exact), kernel_ack, *legacy])
            with self.subTest(proof="exact canonical close"):
                self.assertEqual(result.returncode, 0, result.stderr)
            invalid = [
                legacy,
                [*legacy, *exact],
                [exact[1], exact[0], *exact[2:], *legacy],
                [exact[0], *exact[2:], exact[1], *legacy],
                [*exact, *legacy, "[read-forward-fail] status=0xc0000001"],
            ]
            for index in range(len(exact)):
                invalid.append([*exact[:index], *exact[index + 1:], *legacy])
                invalid.append([*exact, exact[index], *legacy])
            for index, before, after in [
                (0, "timeout=0x00000102", "timeout=0x00000000"),
                (0, "poll=0x00000102", "poll=0x00000000"),
                (0, thread, "handle=0x0000000000000000"),
                (1, "event=0x00000000", "event=0xc0000001"),
                (2, thread, "handle=0x000000000000012d"),
                (2, "wait=0x00000000", "wait=0x00000102"),
                (2, "poll=0x00000000", "poll=0x00000102"),
                (3, "close=0x00000000", "close=0xc0000008"),
                (3, "[thread-wait-closed]", "junk [thread-wait-closed]"),
            ]:
                altered = exact.copy()
                altered[index] = altered[index].replace(before, after)
                invalid.append([*altered, *legacy])
            for lines in invalid:
                with self.subTest(lines=lines[:4]):
                    result = gate([kernel_park, *insert_close(lines), kernel_ack])
                    self.assertNotEqual(result.returncode, 0, result.stdout)
            for park, ack in [
                ([], [kernel_ack]),
                ([kernel_park], []),
                ([kernel_park, kernel_park], [kernel_ack]),
                ([kernel_park], [kernel_ack, kernel_ack]),
                ([kernel_park.replace(thread, "handle=0x000000000000012d")], [kernel_ack]),
                ([kernel_park.replace("timeout=-1000000", "timeout=-100000000")], [kernel_ack]),
                ([kernel_park], [kernel_ack.replace("token=17", "token=18")]),
                ([kernel_park], [kernel_ack.replace("route=21", "route=22")]),
                ([kernel_park], [kernel_ack.replace("epoch=30", "epoch=31")]),
                ([kernel_park], [kernel_ack.replace("reply=40", "reply=41")]),
                ([kernel_park], [kernel_ack.replace("status=0x00000102", "status=0x00000000")]),
            ]:
                with self.subTest(park=park, ack=ack):
                    result = gate([*park, *insert_close(exact), *ack, *legacy])
                    self.assertNotEqual(result.returncode, 0, result.stdout)
            result = gate([*insert_close(exact), kernel_park, kernel_ack, *legacy])
            self.assertNotEqual(result.returncode, 0, result.stdout)
            result = gate([kernel_ack, kernel_park, *insert_close(exact), *legacy])
            self.assertNotEqual(result.returncode, 0, result.stdout)
            # Unrelated well-formed root records are not a second proof of
            # this selected handle's finite wait.
            unrelated_park = kernel_park.replace(thread, "handle=0x0000000000000180").replace("token=17", "token=18")
            unrelated_ack = kernel_ack.replace("token=17", "token=18")
            result = gate([unrelated_park, kernel_park, *insert_close(exact), kernel_ack, unrelated_ack, *legacy])
            with self.subTest(proof="unrelated records"):
                self.assertEqual(result.returncode, 0, result.stderr)

            invalid_close = [
                exact,
                [*insert_close(exact), kernel_close],
                [kernel_close, *exact],
                [*exact, kernel_close],
            ]
            for before, after in [
                ("removed=1", "removed=0"),
                ("table=4", "table=5"),
                ("caller-tid=20", "caller-tid=22"),
                ("caller-gen=2", "caller-gen=3"),
                ("target-pid=4", "target-pid=5"),
                ("target-tid=21", "target-tid=22"),
                ("target-gen=3", "target-gen=4"),
                (thread, "handle=0x000000000000012d"),
            ]:
                invalid_close.append(insert_close(exact, kernel_close.replace(before, after)))
            for lines in invalid_close:
                with self.subTest(close=lines):
                    result = gate([kernel_park, *lines, kernel_ack, *legacy])
                    self.assertNotEqual(result.returncode, 0, result.stdout)
            # The previous log format could claim invalid rewait without a
            # canonical closure witness or a matching retained Thread lifetime.
            previous_park = kernel_park.removesuffix(" " + identity)
            previous_exact = [*exact[:3], exact[3] + " rewait=0xc0000008"]
            result = gate([previous_park, *previous_exact, kernel_ack, *legacy])
            self.assertNotEqual(result.returncode, 0, result.stdout)


if __name__ == "__main__":
    unittest.main()
