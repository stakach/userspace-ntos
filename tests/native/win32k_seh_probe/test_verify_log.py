"""Behavioral acceptance cases for a real win32k probe fault and caught return."""

import unittest

from verify_log import verify


PHYSICAL = ("domain/gen=4/2 lane/gen=8/3 dispatch=19 tcb=419545 "
            "reply=348 badge=262147 rip=0x00000100094a8710 "
            "address=0x0000000000000008 code=0xc0000005")
FAULT = f"[win32k-seh-probe] phase=accepted-cpu-fault token=17 {PHYSICAL}"
RESTORE = (f"[win32k-seh-probe] phase=handled-restore-intent token=17 {PHYSICAL} "
           "context=0x0000000000109000")

READ_PROBE = "[win32k-seh-probe] READ-PROBE valid=1 kernel-input=0 output=unchanged"


def successful_lines():
    return [
        "[win32k-seh-setup] PID-QUERY actual=0x00000000 expected=0x00000000",
        "[win32k-seh-setup] BEGIN pid=40",
        "[win32k-seh-setup] CREATE-RUN actual=0x00000000 expected=0x00000000",
        "[win32k-seh-setup] SET-RUN actual=0x00000000 expected=0x00000000",
        "[win32k-seh-setup] READBACK-RUN actual=0x00000000 expected=0x00000000",
        "[win32k-seh-setup] CLOSE-RUN actual=0x00000000 expected=0x00000000",
        "[win32k-seh-setup] PASS RUN-REGISTERED",
        "[win32k-seh-setup] EXIT-REQUEST status=0x00000000",
        "[process-terminal-committed] pi=20 pid=40 generation=2 exit-status=0x00000000 signaled=1",
        "[process-delete] object retired pi=20 pid=40 generation=2 threads=1",
        "[win32k-seh-probe] PID-QUERY actual=0x00000000 expected=0x00000000",
        "[win32k-seh-probe] BEGIN pid=80",
        READ_PROBE,
        "[win32k-seh-probe] CALL output=0x8",
        FAULT,
        RESTORE,
        "[win32k-seh-probe] POST-CALL-PID-QUERY actual=0x00000000 expected=0x00000000",
        "[win32k-seh-probe] AFTER-CALL pid=80 result=0",
        "[win32k-seh-probe] PASS HANDLED-RETURN",
        "[win32k-seh-probe] EXIT-REQUEST status=0x00000000",
        "[process-terminal-committed] pi=25 pid=80 generation=5 exit-status=0x00000000 signaled=1",
        "[process-delete] object retired pi=25 pid=80 generation=5 threads=1",
    ]


def successful_log():
    return "\n".join(successful_lines())


class Win32kSehProbeLogTests(unittest.TestCase):
    def test_exact_fault_handler_and_same_process_return(self):
        self.assertEqual(verify(successful_log()), (80, 5, 17, 8, 3))

    def test_missing_or_duplicate_fault_and_restore_cannot_pass(self):
        for marker in (FAULT, RESTORE):
            lines = successful_lines()
            lines.remove(marker)
            with self.subTest(missing=marker), self.assertRaises(ValueError):
                verify("\n".join(lines))
            with self.subTest(duplicate=marker), self.assertRaises(ValueError):
                verify(successful_log() + "\n" + marker)

    def test_other_lane_fault_outside_fixture_call_is_not_fixture_evidence(self):
        lines = successful_lines()
        prior_fault = FAULT.replace("token=17", "token=9")
        prior_restore = RESTORE.replace("token=17", "token=9")
        index = lines.index("[win32k-seh-probe] BEGIN pid=80")
        lines[index:index] = [prior_fault, prior_restore]
        self.assertEqual(verify("\n".join(lines)), (80, 5, 17, 8, 3))
        lines.remove(FAULT)
        lines.remove(RESTORE)
        with self.assertRaises(ValueError):
            verify("\n".join(lines))

    def test_wrong_token_or_physical_identity_cannot_join_receipts(self):
        for old, new in (
            ("token=17", "token=18"),
            ("domain/gen=4/2", "domain/gen=4/3"),
            ("lane/gen=8/3", "lane/gen=8/4"),
            ("dispatch=19", "dispatch=20"),
            ("tcb=419545", "tcb=419546"),
            ("reply=348", "reply=349"),
            ("badge=262147", "badge=262148"),
            ("rip=0x00000100094a8710", "rip=0x00000100094a8720"),
        ):
            lines = successful_lines()
            index = lines.index(RESTORE)
            lines[index] = RESTORE.replace(old, new)
            with self.subTest(change=new), self.assertRaises(ValueError):
                verify("\n".join(lines))

    def test_wrong_fault_address_or_status_cannot_pass(self):
        for old, new in (
            ("address=0x0000000000000008", "address=0x0000000000000000"),
            ("code=0xc0000005", "code=0xc000001d"),
        ):
            for marker in (FAULT, RESTORE):
                lines = successful_lines()
                lines[lines.index(marker)] = marker.replace(old, new)
                with self.subTest(change=new, phase=marker), self.assertRaises(ValueError):
                    verify("\n".join(lines))

    def test_fault_must_follow_call_and_restore_must_precede_postcall(self):
        for marker, other in ((FAULT, RESTORE),
                              ("[win32k-seh-probe] CALL output=0x8", FAULT),
                              (RESTORE, "[win32k-seh-probe] AFTER-CALL pid=80 result=0")):
            lines = successful_lines()
            first, second = lines.index(marker), lines.index(other)
            lines[first], lines[second] = lines[second], lines[first]
            with self.subTest(reversed=(marker, other)), self.assertRaises(ValueError):
                verify("\n".join(lines))

    def test_false_return_without_handled_restore_is_not_recovery(self):
        lines = successful_lines()
        lines.remove(RESTORE)
        self.assertIn("AFTER-CALL pid=80 result=0", "\n".join(lines))
        with self.assertRaises(ValueError):
            verify("\n".join(lines))

    def test_read_probe_refuses_kernel_input_before_the_fault_call(self):
        """win32k can read that input itself, so only ProbeForRead's raise refuses it (#568)."""
        lines = successful_lines()
        lines.remove(READ_PROBE)
        late = lines[:-3] + [READ_PROBE] + lines[-3:]
        for case, altered in (
                ("missing", lines), ("late", late),
                ("copied", [line.replace("kernel-input=0", "kernel-input=1")
                            for line in successful_lines()]),
                ("written", [line.replace("output=unchanged", "output=changed")
                             for line in successful_lines()]),
                ("always refused", [line.replace("valid=1", "valid=0")
                                    for line in successful_lines()])):
            with self.subTest(case=case), self.assertRaises(ValueError):
                verify("\n".join(altered))

    def test_postcall_pid_must_match_the_same_canonical_process(self):
        for old, new in (("AFTER-CALL pid=80", "AFTER-CALL pid=81"),
                         ("pi=25 pid=80 generation=5", "pi=25 pid=81 generation=5"),
                         ("POST-CALL-PID-QUERY actual=0x00000000",
                          "POST-CALL-PID-QUERY actual=0xc0000001")):
            lines = successful_lines()
            index = next(i for i, line in enumerate(lines) if old in line)
            lines[index] = lines[index].replace(old, new)
            with self.subTest(change=new), self.assertRaises(ValueError):
                verify("\n".join(lines))

    def test_old_reused_pid_is_not_the_fixture_terminal(self):
        lines = successful_lines()
        index = lines.index("[win32k-seh-probe] PID-QUERY actual=0x00000000 expected=0x00000000")
        lines[index:index] = [
            "[process-terminal-committed] pi=11 pid=80 generation=3 exit-status=0x00000000 signaled=1",
            "[process-delete] object retired pi=11 pid=80 generation=3 threads=1",
        ]
        self.assertEqual(verify("\n".join(lines)), (80, 5, 17, 8, 3))

    def test_stale_generation_delete_or_second_terminal_cannot_pass(self):
        lines = successful_lines()
        index = next(i for i, line in enumerate(lines)
                     if line.startswith("[process-delete] object retired pi=25"))
        lines[index] = lines[index].replace("generation=5", "generation=4")
        with self.assertRaises(ValueError):
            verify("\n".join(lines))
        lines = successful_lines()
        lines.append("[process-terminal-committed] pi=25 pid=80 generation=6 "
                     "exit-status=0x00000000 signaled=1")
        with self.assertRaises(ValueError):
            verify("\n".join(lines))

    def test_fixture_begin_call_after_and_exit_are_required(self):
        required = ("[win32k-seh-probe] BEGIN pid=80",
                    "[win32k-seh-probe] CALL output=0x8",
                    "[win32k-seh-probe] AFTER-CALL pid=80 result=0",
                    "[win32k-seh-probe] PASS HANDLED-RETURN",
                    "[win32k-seh-probe] EXIT-REQUEST status=0x00000000")
        for marker in required:
            lines = successful_lines()
            lines.remove(marker)
            with self.subTest(missing=marker), self.assertRaises(ValueError):
                verify("\n".join(lines))

    def test_failure_or_root_panic_rejects_even_complete_receipts(self):
        for fatal in ("[win32k-seh-probe] FAIL HANDLED-RETURN",
                      "[win32k-seh-probe] TERMINATE-RETURNED actual=0xc0000001 expected=0xc0000001",
                      "[provider-bugcheck] terminal",
                      "thread 'main' panicked at components/ntos-executive/src/spawn_hosts.rs:1"):
            with self.subTest(fatal=fatal), self.assertRaises(ValueError):
                verify(successful_log() + "\n" + fatal)


if __name__ == "__main__":
    unittest.main()
