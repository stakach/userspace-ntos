import re
import unittest
from pathlib import Path

from verify_log import verify, verify_primary_execution


SOURCE = "file=0x0000010003000100 generation=0x0000000000000007"
PROVIDER = "file=0x0000010007000200 generation=0x0000000000000007"


def target_receipts(thread):
    process = "0xffffffff80000128"
    return [
        f"[thread-target-created] process={process} thread={thread.removeprefix('handle=')} "
        "status=0x00000000 pid=0x0000000000000004 tid=0x0000000000000018",
        f"[native-process-close] handle={process} table=4 target-pid=4 removed=1",
        f"[thread-target-closed] process={process} close=0x00000000",
        f"[thread-entry] {thread} pid=0x0000000000000004 tid=0x0000000000000018 "
        "reference=0x00000000 grant=0x00100000 attributes=0x00000002 self=1",
    ]


def invalid_entry_attributes(entry):
    # A tagged handle and case-insensitive lookup must not leak their flags
    # into OBJECT_HANDLE_INFORMATION. Require only OBJ_INHERIT, at full width.
    field = "attributes=0x00000002"
    yield entry.replace(field + " ", "")
    for value in ("0x00000000", "0x00000001", "0x00000042", "0x00000202",
                  "0x00000242", "0x80000002", "0x2"):
        yield entry.replace(field, f"attributes={value}")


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

    def test_strict_source_receipts_start_on_their_own_line(self):
        # Kernel-only native MUP run af5751d3d emitted the full intended
        # receipt while a root [post-hook-connect-completion] record was
        # partway through its multi-print line. Exercise the actual DbgPrint
        # format prefixes against a similarly interrupted diagnostic. The
        # parser still rejects every malformed or combined receipt.
        lines = primary_lines()
        tags = {line.split("]", 1)[0][1:] for line in lines}
        prefixes = {tag: [] for tag in tags}
        for filename in ("read_forward.c", "mup_provider.c"):
            source = Path(__file__).with_name(filename).read_text()
            for prefix, tag in re.findall(r'\bDbgPrint\s*\(\s*"([^"\r\n]*?)\[([a-z-]+)\]', source):
                if tag in prefixes:
                    prefixes[tag].append(prefix)
        self.assertEqual({tag for tag, values in prefixes.items() if values}, tags)
        self.assertEqual(
            {tag: values for tag, values in prefixes.items()
             if any(prefix != r"\n" for prefix in values)},
            {},
            "all strict source receipts must terminate an interrupted root diagnostic first",
        )
        interrupted = "[post-hook-connect-completion] stage/raw/canonical/detail=2/0x000001000e843e50/0x00000"
        self.assertEqual(
            verify_primary_execution("\n".join(
                interrupted + prefixes[line.split("]", 1)[0][1:]][0].replace(r"\n", "\n") + line
                for line in lines
            )),
            (0x10003000100, 0x10007000200, 7),
        )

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

        thread = "handle=0xffffffff8000012c"
        exact = [
            f"[thread-wait-probe] {thread} poll=0x00000102 timeout=0x00000102",
            f"[thread-wait-child] {thread} event=0x00000000",
            f"[thread-wait-joined] {thread} wait=0x00000000 poll=0x00000000",
            f"[thread-wait-closed] {thread} close=0x00000000",
        ]
        legacy = primary_lines()
        identity = "table=4 caller-pid=4 caller-tid=20 caller-gen=2 target-pid=4 target-tid=24 target-gen=3"
        kernel_park = (
            f"[native-thread-wait-park] {thread} token=17 route=21 epoch=30 "
            f"reply=40 timeout=-1000000 {identity}"
        )
        kernel_close = f"[native-thread-close] {thread} {identity} removed=1"
        kernel_ack = ("[native-thread-wait-ack] token=17 route=21 epoch=30 "
                      "reply=40 status=0x00000102")

        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "native.log"
            targets = target_receipts(thread)

            def gate(lines, prefix=targets):
                log.write_text("\n".join([*prefix, *lines]))
                return subprocess.run(
                    [sys.executable, str(Path(__file__).with_name("verify_log.py")),
                     "--verify-log", str(log)], capture_output=True, text=True)

            def insert_close(lines, receipt=kernel_close):
                at = next((i for i, line in enumerate(lines) if "[thread-wait-closed]" in line), len(lines))
                return [*lines[:at], receipt, *lines[at:]]

            result = gate([kernel_park, *insert_close(exact), kernel_ack, *legacy])
            with self.subTest(proof="exact canonical close"):
                self.assertEqual(result.returncode, 0, result.stderr)
            proof = [kernel_park, *insert_close(exact), kernel_ack, *legacy]
            prefix, entry = targets[:-1], targets[-1]
            # Creator-only output is insufficient. The child can run before
            # CREATE returns or after the timeout, but must sample before waiting.
            self.assertNotEqual(gate(proof, prefix).returncode, 0)
            self.assertNotEqual(gate(proof, [*targets, entry]).returncode, 0)
            for at in (0, 2, len(prefix) + 2, len(prefix) + 3):
                lines = [*prefix, *proof]
                lines.insert(at, entry)
                with self.subTest(entry_position=at):
                    result = gate(lines, [])
                    self.assertEqual(result.returncode == 0, at < len(prefix) + 3, result.stderr)
            for bad in [
                *invalid_entry_attributes(entry),
                entry.replace(thread, "handle=0x0000000000000000"),
                entry.replace(thread, "handle=0xffffffff80000128"),
                entry.replace("pid=0x0000000000000004", "pid=0xffffffffffffffff"),
                entry.replace("tid=0x0000000000000018", "tid=0x0000000000000014"),
                entry.replace("tid=0x0000000000000018", "tid=0x00000018"),
                entry.replace("reference=0x00000000", "reference=0xc0000008"),
                entry.replace("grant=0x00100000", "grant=0x00000000"),
                entry.replace("self=1", "self=0"),
                "junk " + entry, entry + " junk",
            ]:
                with self.subTest(invalid_child_entry=bad):
                    self.assertNotEqual(gate(proof, [*prefix, bad]).returncode, 0)
            # The old proof contained no CLIENT_ID. A complete handle lifecycle
            # alone cannot prove both caller-owned output fields were populated.
            old = targets.copy()
            old[0] = old[0].split(" pid=")[0]
            self.assertNotEqual(gate(proof, old).returncode, 0)
            for field, value in [
                ("pid", "0x0000000000000000"),
                ("pid", "0x0000000000000008"),
                ("pid", "0x0000000100000004"),
                ("tid", "0x0000000000000000"),
                ("tid", "0x0000000000000014"),  # waiting caller, not the child
                ("tid", "0x0000000000000004"),
                ("tid", "0xffffffff8000012c"),
                ("tid", "0x0000000100000018"),
                ("tid", "0x00000018"),
            ]:
                changed = targets.copy()
                changed[0] = re.sub(rf"{field}=0x[0-9a-f]+", f"{field}={value}", changed[0])
                with self.subTest(invalid_client_id=(field, value)):
                    self.assertNotEqual(gate(proof, changed).returncode, 0)
            # Mutate ALL native witnesses and the driver together. Matching
            # malformed or colliding IDs are not canonical PM identities.
            for tid, accepted in [(4, False), (20, False), (25, False),
                                  (0x100000018, False), (0x12345678, True)]:
                changed = [line.replace("tid=0x0000000000000018", f"tid=0x{tid:016x}")
                           for line in targets]
                changed_proof = [line.replace("target-tid=24", f"target-tid={tid}") for line in proof]
                with self.subTest(consistent_target_id=tid):
                    result = gate(changed_proof, changed)
                    self.assertEqual(result.returncode == 0, accepted, result.stderr)
            for prefix in ([], targets[::-1], [*targets, targets[0]],
                           [targets[0], targets[2]], [*targets[:2], *targets[1:]]):
                with self.subTest(invalid_process_receipts=prefix):
                    self.assertNotEqual(gate(proof, prefix).returncode, 0)
            for index, before, after in [
                (0, "status=0x00000000", "status=0xc0000008"),
                (0, "8000012c", "80000130"),
                (1, "removed=1", "removed=0"),
                (1, "table=4", "table=5"),
                (1, "target-pid=4", "target-pid=5"),
                (1, "80000128", "80000124"),
                (2, "80000128", "80000124"),
                (2, "close=0x00000000", "close=0xc0000008"),
            ]:
                changed = targets.copy()
                changed[index] = changed[index].replace(before, after)
                with self.subTest(invalid_process_receipt=changed[index]):
                    self.assertNotEqual(gate(proof, changed).returncode, 0)
            for wrong in ("0000000000000128", "ffffffff80000000", "ffffffff8000012c",
                          "ffffffff80000129", "fffffffffffffffe"):
                changed = [line.replace("ffffffff80000128", wrong) for line in targets]
                with self.subTest(invalid_process_handle=wrong):
                    self.assertNotEqual(gate(proof, changed).returncode, 0)
            with self.subTest(proof="late Process close after Thread wait entry"):
                self.assertNotEqual(gate([kernel_park, *targets, *proof[1:]], []).returncode, 0)
            with self.subTest(proof="consistent foreign table for tagged System worker"):
                result = gate([line.replace("table=4 ", "table=5 ")
                               for line in [kernel_park, *insert_close(exact), kernel_ack, *legacy]])
                self.assertNotEqual(result.returncode, 0, result.stdout)
            for wrong in ("handle=0x000000000000012c", "handle=0xffffffff80000000",
                          "handle=0xffffffffffffffff", "handle=0xfffffffffffffffe",
                          "handle=0xffffffff8000012d"):
                with self.subTest(proof="uniformly incorrect scope", handle=wrong):
                    result = gate([line.replace(thread, wrong)
                                   for line in [kernel_park, *insert_close(exact), kernel_ack, *legacy]])
                    self.assertNotEqual(result.returncode, 0, result.stdout)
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
                (2, thread, "handle=0xffffffff8000012d"),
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
                ([kernel_park.replace(thread, "handle=0xffffffff8000012d")], [kernel_ack]),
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
                ("target-tid=24", "target-tid=28"),
                ("target-gen=3", "target-gen=4"),
                (thread, "handle=0xffffffff8000012d"),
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


    def test_focused_kernel_gate_requires_thread_and_exact_registration_proof(self):
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        thread = "handle=0xffffffff8000012c"
        identity = "table=4 caller-pid=4 caller-tid=20 caller-gen=2 target-pid=4 target-tid=24 target-gen=3"
        kernel_only = "[mup-provider-gate] kernel-only native service loop; win32k admission deferred"
        probe = f"[thread-wait-probe] {thread} poll=0x00000102 timeout=0x00000102"
        child = f"[thread-wait-child] {thread} event=0x00000000"
        joined = f"[thread-wait-joined] {thread} wait=0x00000000 poll=0x00000000"
        closed = f"[thread-wait-closed] {thread} close=0x00000000"
        park = (f"[native-thread-wait-park] {thread} token=17 route=21 epoch=30 "
                f"reply=40 timeout=-1000000 {identity}")
        ack = "[native-thread-wait-ack] token=17 route=21 epoch=30 reply=40 status=0x00000102"
        join_park = (f"[native-thread-wait-park] {thread} token=18 route=21 epoch=31 "
                     f"reply=41 timeout=-100000000 {identity}")
        join_ack = "[native-thread-wait-ack] token=18 route=21 epoch=31 reply=41 status=0x00000000"
        close = f"[native-thread-close] {thread} {identity} removed=1"
        reg_identity = ("handle=0x0000000000000180 code=0x00100004 file=90 "
                        "token=19 route=22 epoch=33 reply=42")
        reg_park = f"[native-mup-registration-park] {reg_identity}"
        reg_ack = f"[native-mup-registration-ack] {reg_identity} status=0x00000000 info=0"
        reg_result = "[mup-provider-register] status=0x00000000 device=1 open=1 sent=1"
        reg_source = "[mup-registration-proof] handle=0x0000000000000180 status=0x00000000 iosb=0x00000000"
        complete = [kernel_only, *target_receipts(thread), park, probe, ack, join_park, child, reg_park,
                    joined, close, closed, join_ack, reg_result, reg_source, reg_ack]

        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "native.log"
            verifier = Path(__file__).with_name("verify_log.py")
            def gate(lines, focused=True):
                log.write_text("\n".join(lines) + "\n")
                args = [sys.executable, str(verifier), "--verify-log", str(log)]
                if focused:
                    args.append("--thread-registration")
                return subprocess.run(args, capture_output=True, text=True)

            result = gate(complete)
            with self.subTest(proof="focused acceptance"):
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Thread wait/close and Mup registration", result.stdout)
                self.assertNotIn("Mup pending failure delivery/File reference proof", result.stdout)
            entry = next(line for line in complete if line.startswith("[thread-entry]"))
            for bad in invalid_entry_attributes(entry):
                with self.subTest(focused_entry=bad):
                    self.assertNotEqual(gate([bad if line == entry else line
                                              for line in complete]).returncode, 0)
            self.assertNotEqual(gate(complete, focused=False).returncode, 0,
                                "the default full gate still requires all File/IRP receipts")
            for index in range(len(complete)):
                # A join that really parked requires its ACK; an immediate join
                # may instead have neither root park nor root ACK.
                with self.subTest(missing=complete[index]):
                    self.assertNotEqual(gate(complete[:index] + complete[index + 1:]).returncode, 0)
                with self.subTest(duplicate=complete[index]):
                    self.assertNotEqual(gate([*complete, complete[index]]).returncode, 0)
            immediate = [line for line in complete if line not in (join_park, join_ack)]
            with self.subTest(proof="immediate join"):
                result = gate(immediate)
                self.assertEqual(result.returncode, 0, result.stderr)
            for bad in [
                reg_ack.replace("route=22", "route=23"),
                reg_ack.replace("token=19", "token=20"),
                reg_ack.replace("file=90", "file=91"),
                reg_ack.replace("reply=42", "reply=43"),
                reg_ack.replace("epoch=33", "epoch=34"),
                reg_ack.replace("handle=0x0000000000000180", "handle=0x0000000000000184"),
                reg_ack.replace("status=0x00000000", "status=0xc0000001"),
                reg_ack.replace("code=0x00100004", "code=0x00100008"),
                "junk " + reg_ack,
            ]:
                with self.subTest(wrong_registration_ack=bad):
                    self.assertNotEqual(gate([*complete[:-1], bad]).returncode, 0)
            for marker in ["[read-forward-fail] status=0xc0000001",
                           "[mup-provider-stage] registration-failed status=0xc0000001",
                           "[provider-bugcheck] terminal",
                           "[mup-provider-gate] terminal service-loop failure",
                           "[win32k-import] reject image",
                           "!@src/component_scheduler.rs:"]:
                self.assertNotEqual(gate([*complete, marker]).returncode, 0)
            for before, after in [(reg_park, reg_ack), (reg_park, reg_source)]:
                swapped = complete.copy()
                first, second = swapped.index(before), swapped.index(after)
                swapped[first], swapped[second] = swapped[second], swapped[first]
                self.assertNotEqual(gate(swapped).returncode, 0)
            self.assertNotEqual(gate([line if line != probe else "partial " + probe
                                      for line in complete]).returncode, 0)

            # Exercise the actual strict observer used by the runner. A final
            # exact ACK without its line terminator is still incomplete.
            ready = Path(directory) / "ready"
            args = [sys.executable, str(verifier), "--verify-log", str(log),
                    "--thread-registration", "--await-ready-file", str(ready)]
            log.write_text("\n".join(complete))
            with self.subTest(proof="partial final line"):
                with self.assertRaises(subprocess.TimeoutExpired):
                    subprocess.run(args, capture_output=True, timeout=0.5)
                self.assertFalse(ready.exists())
            log.write_text("\n".join(complete) + "\n")
            with self.subTest(proof="observer ready"):
                result = subprocess.run(args, capture_output=True, text=True, timeout=3)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(ready.read_text(), "thread-registration-ready\n")



if __name__ == "__main__":
    unittest.main()
