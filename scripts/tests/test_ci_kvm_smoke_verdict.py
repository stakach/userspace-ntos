"""A KVM boot passes the desktop gate exactly when its desktop, interaction and log are clean."""

import unittest

from scripts.ci_kvm_verdict import InteractionOutcome, boot_verdict
from scripts.ci_kvm_visual_proof import VisualProof

SEALED = (b"[quiesce] Explorer runtime paint milestones complete; "
          b"boot-progress epoch sealed\r\n")
BOOT = b"boot: reading Simpleboot memory map\r\n[pm-dynamic] allocated hosted process\r\n"
COMPLETE = InteractionOutcome(requested=True, armed=True, completed=5, total=5, errors=0,
                              visual_proof=VisualProof(True, "C:\\Users\\User>ver\nMicrosoft Windows [Version 10.0.26100.1]"))


class DesktopGateTests(unittest.TestCase):
    def test_completed_input_receipts_without_visible_command_result_fail(self):
        # KVM 45151572631 boot 2 sent every QMP action and captured every image,
        # but Applications Manager covered the prompt and no `ver` result was visible.
        receipts_only = InteractionOutcome(requested=True, armed=True, completed=5,
                                           total=5, errors=0)
        verdict = boot_verdict(BOOT + SEALED, receipts_only)
        self.assertFalse(verdict.passed)
        self.assertIn("visible command result missing", verdict.reasons)

    def test_a_sealed_desktop_with_a_complete_interaction_and_a_clean_log_passes(self):
        verdict = boot_verdict(BOOT + SEALED + b"[user-callback] B completed\r\n", COMPLETE)
        self.assertTrue(verdict.passed, verdict.reasons)
        self.assertTrue(verdict.sealed)
        self.assertEqual(verdict.faults, [])

    def test_a_boot_that_never_seals_fails_even_when_it_ran_its_whole_bound(self):
        verdict = boot_verdict(BOOT, InteractionOutcome(requested=True, total=5))
        self.assertFalse(verdict.passed)
        self.assertIn("Explorer desktop never sealed", verdict.reasons)

    def test_seal_is_retained_when_the_bound_expires_before_idle_arms_interaction(self):
        verdict = boot_verdict(BOOT + SEALED, InteractionOutcome(requested=True, total=5))
        self.assertTrue(verdict.sealed)
        self.assertFalse(verdict.passed)
        self.assertEqual(verdict.reasons, ["scripted interaction never armed"])
        self.assertFalse(verdict.to_json()["interaction"]["armed"])

    def test_the_interaction_must_run_every_step_without_an_input_error(self):
        for outcome in (
            InteractionOutcome(requested=False),
            InteractionOutcome(requested=True, armed=True, completed=4, total=5),
            InteractionOutcome(requested=True, armed=True, completed=5, total=5, errors=1),
            InteractionOutcome(requested=True, armed=True, completed=0, total=0),
        ):
            with self.subTest(outcome=outcome):
                verdict = boot_verdict(BOOT + SEALED, outcome)
                self.assertFalse(verdict.passed)
                self.assertIn(outcome.describe(), verdict.reasons)

    def test_every_guest_fault_fails_a_sealed_desktop(self):
        faults = {
            "win32k retired": (b"[w32disp] win32k WALLED (label=6) -> component RETIRED; "
                               b"terminal cancellation requested, transport owners retained\r\n"),
            "main spawn quarantine": b"[sec-image-main] fatal construction identity; retaining Reply/TCB/SC/VSpace pi=5\r\n",
            "primary publication refusal": b"[sec-init] primary publication refused stage=runtime status=0xc000009a\r\n",
            "executive panic": b"!@src/win32k_subsystem.rs:3938\r\n",
            "provider bugcheck": b"[provider-bugcheck] code=0x0x000000c4 parameter=0x785\r\n",
            "driver bugcheck": b"[fsd-bugcheck] code=0x0x000000c4 p1=0x0x4d444c53\r\n",
            # KVM run 52805635755: ndis never learned tcpip's answer, and the card had no adapter.
            "driver callback lost": b"[provider-callback-busy] n/provider/dependent/kind/offset=1/5/14/2/24/\r\n",
            "kernel job lost": b"[kernel-job-stop] stage=run stop=walled\r\n",
            # KVM run 53102832772: the picture stood still for three minutes, and the run passed.
            "component worker lost": (b"[component-terminal] delivery retained after failure lane=23 "
                                      b"generation=1 reason=repark-rejected\r\n"),
            "pool free refused": b"[pool-free-refused] address=0x0x1000e80d910\r\n",
            # KVM run 53076786685: the display stopped for good soon after this.
            "kernel heap exhausted": b"[alloc-oom] size=9306112 align=8 cur=110379928\r\n",
            "unwind information missing": b"[seh-unwind-gap] walk=unwind frame=5 module=ntdll rva=0x2fe70\r\n",
            "service-loop exit": b"[service-loop-exit] reason=add-device-parent-retained site=483\r\n",
            "kernel panic": b"PANIC: src/arch/x86_64/exceptions.rs:412 boom\r\n",
            # KVM run 44981790454 boot 1: the kernel halted on a user #DE after the seal.
            "kernel halt": (b"EXCEPTION: Divide by zero error\r\nException number: 0x14001E108\r\n"
                            b"System halted due to unrecoverable error\r\n"),
        }
        for kind, record in faults.items():
            with self.subTest(kind=kind):
                verdict = boot_verdict(BOOT + SEALED + record, COMPLETE)
                self.assertFalse(verdict.passed)
                self.assertEqual(len(verdict.faults), 1)
                self.assertTrue(verdict.faults[0].startswith(kind + ": "), verdict.faults)

    def test_a_refused_paging_file_fails_the_boot(self):
        # KVM 51826856144 passed twice without a paging file.
        refused = (rb"[dbg] pid=12 tid=24 (base\system\smss\pagefile.c:536) SMSS:PFILE: "
                   rb"NtCreatePagingFile(\??\C:\pagefile.sys, 0x7DC0A00, 0x7DC0A00) failed with C00000A3")
        verdict = boot_verdict(BOOT + refused + b"\r\n" + SEALED, COMPLETE)
        self.assertEqual(verdict.faults, [
            r"paging file refused: NtCreatePagingFile(\??\C:\pagefile.sys, 0x7DC0A00, 0x7DC0A00) "
            "failed with C00000A3"])

    def test_an_exited_process_that_is_never_released_fails_the_boot(self):
        # KVM 51823586657 boot 2 passed with an exited console's window still on the desktop.
        clock = b"[w32-clock] dispatches=1 t_ms=%d hpet=1 period_fs=10000000\r\n"
        exited = (b"[process-terminal-committed] pi=27 pid=%d generation=24 "
                  b"exit-status=0x00000000 signaled=1\r\n")
        released = b"[process-execution-retired] pi=27 pid=700 generation=24\r\n"
        for name, tail, expected in (
            ("never released", clock % 420000 + clock % 430000, True),
            ("the boot ended first", clock % 420000 + clock % 429999, False),
            ("released", clock % 420000 + released + clock % 520000, False),
            ("no clock", b"", False),
        ):
            with self.subTest(name):
                verdict = boot_verdict(BOOT + SEALED + clock % 1 + exited % 700 + tail, COMPLETE)
                self.assertEqual(verdict.passed, not expected, verdict.reasons)
                if expected:
                    self.assertEqual(verdict.faults, [
                        "exited process never released: pi=27 pid=700 generation=24"])
        # A later process in the same slot does not answer for the first.
        verdict = boot_verdict(BOOT + SEALED + exited % 680 + exited % 700 + clock % 1
                               + released + clock % 20000, COMPLETE)
        self.assertEqual(verdict.faults, [
            "exited process never released: pi=27 pid=680 generation=24"])

    def test_a_fault_before_the_seal_is_reported_with_the_missing_desktop(self):
        verdict = boot_verdict(BOOT + b"[provider-bugcheck] terminal\r\n", COMPLETE)
        self.assertFalse(verdict.passed)
        self.assertEqual(verdict.reasons, ["provider bugcheck: [provider-bugcheck] terminal",
                                           "Explorer desktop never sealed"])

    def test_each_retained_main_runtime_refusal_fails_even_a_sealed_desktop(self):
        for record in (
            b"[sec-image-main] fatal runtime admission; retaining original Reply/TCB/SC pi=5\r\n",
            b"[sec-image-main] fatal retained runtime admission pi/tid/tcb/sc/status=5/9/10/11/12\r\n",
            b"[sec-image-main] fatal routed runtime admission pi/tid/tcb/sc/status=5/9/10/11/12\r\n",
            b"[sec-image-main] fatal retained routed runtime admission pi/tid/tcb/sc/status=5/9/10/11/12\r\n",
        ):
            with self.subTest(record=record):
                verdict = boot_verdict(BOOT + SEALED + record, COMPLETE)
                self.assertFalse(verdict.passed)
                self.assertTrue(verdict.faults[0].startswith("main spawn quarantine: "))

    def test_quoted_or_malformed_panic_markers_are_not_faults(self):
        noise = (b"guest mentioned !@src/foo.rs:0\r\n[dbg] service loop exit pending\r\n"
                 b"[provider-bugcheck-diag]\r\n"
                 b"trace: [sec-image-main] fatal construction identity; retaining Reply/TCB/SC/VSpace pi=5\r\n"
                 b"trace: [sec-init] primary publication refused stage=runtime status=0xc000009a\r\n")
        self.assertTrue(boot_verdict(BOOT + SEALED + noise, COMPLETE).passed)

    def test_runner_stops_fail_the_boot(self):
        verdict = boot_verdict(BOOT + SEALED, COMPLETE,
                               ["guest terminal reset (triple fault or reset request)"])
        self.assertFalse(verdict.passed)
        self.assertEqual(verdict.reasons, ["guest terminal reset (triple fault or reset request)"])

    def test_the_verdict_record_names_its_interaction(self):
        document = boot_verdict(BOOT + SEALED, COMPLETE).to_json()
        self.assertEqual(document["interaction"]["summary"],
                         "scripted interaction 5/5 steps, 0 input/capture/checkpoint errors")
        self.assertTrue(document["passed"])


if __name__ == "__main__":
    unittest.main()
