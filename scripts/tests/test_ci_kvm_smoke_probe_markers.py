"""Native executor probe markers are part of each requested boot's acceptance gate."""

import unittest

from scripts.ci_kvm_probe_markers import verify_probe_markers


PASSIVE = b"[executor-passive-worker-probe] PASS"
SUPERVISOR = b"[executor-fault-supervisor-probe] PASS"
PRODUCTION = b"[executor-production-worker] PASS"


class ExecutorProbeMarkerTests(unittest.TestCase):
    def test_processor_route_requires_checked_real_syscall_on_each_boot(self):
        route = (b"[executor-processor-route] pi=3 pid=42 tid=512 "
                 b"badge=68 result=0x0000000000000002")
        launch = (b"[pm-dynamic] allocated hosted process pi=3 pid=42 parent=9 "
                  b"image=processor_probe.exe token=1 inherited pgen=7 at_100ns=10")
        call = b"[smss] [processor-probe] call"
        display_return = b"[smss] [processor-probe] display-return"
        processor_return = b"[smss] [processor-probe] result=0x00000002"
        complete = b"\n".join((PRODUCTION, launch, call, display_return,
                                route, processor_return)) + b"\n"
        self.assertEqual(verify_probe_markers(complete,
                                              require_processor_route=True), [])
        self.assertTrue(verify_probe_markers(PRODUCTION + b"\n" + launch + b"\n"
                                             + call + b"\n", require_processor_route=True))
        self.assertTrue(verify_probe_markers(PRODUCTION + b"\n" + route + b"\n",
                                            require_processor_route=True))
        self.assertTrue(verify_probe_markers(PRODUCTION + b"\n" + launch + b"\n"
                                             + call + b"\n" + route + b"\n"
                                             + processor_return + b"\n",
                                             require_processor_route=True))
        self.assertTrue(verify_probe_markers(b"\n".join((PRODUCTION, launch, call,
                                             route, display_return, processor_return)) + b"\n",
                                             require_processor_route=True))
        wrong_pid = route.replace(b"pid=42", b"pid=43")
        self.assertTrue(verify_probe_markers(b"\n".join((PRODUCTION, launch, call,
                                             display_return, wrong_pid, processor_return)) + b"\n",
                                             require_processor_route=True))
        wrong_result = processor_return.replace(b"00000002", b"00000003")
        self.assertTrue(verify_probe_markers(b"\n".join((PRODUCTION, launch, call,
                                             display_return, route, wrong_result)) + b"\n",
                                             require_processor_route=True))
        self.assertTrue(verify_probe_markers(b"\n".join((launch, call, display_return,
                                             route, PRODUCTION, processor_return)) + b"\n",
                                             require_processor_route=True))
        self.assertTrue(verify_probe_markers(PRODUCTION + b"\n", require_processor_route=True))
        self.assertTrue(verify_probe_markers(
            route + b"\n" + PRODUCTION + b"\n", require_processor_route=True,
        ))
        self.assertTrue(verify_probe_markers(
            route + b"\n[executor-processor-route] FAIL stage=precall-reply\n",
            require_processor_route=True,
        ))
        self.assertTrue(verify_probe_markers(
            PRODUCTION + b"\n" + route + b"\n"
            + b"[executor-processor-route] FAIL stage=selector-retained\n",
            require_processor_route=True,
        ))

    def test_unflagged_desktop_boot_has_no_probe_requirement(self):
        self.assertEqual(verify_probe_markers(b"ordinary desktop log\n"), [])

    def test_passive_only_requires_its_checked_bootstrap(self):
        self.assertEqual(verify_probe_markers(PASSIVE + b"\n", require_passive=True), [])
        self.assertIn("passive worker", " ".join(
            verify_probe_markers(b"ordinary desktop log\n", require_passive=True)))

    def test_supervisor_probe_requires_all_three_distinct_workers_in_order(self):
        full = b"\n".join((PASSIVE, SUPERVISOR, PRODUCTION)) + b"\n"
        self.assertEqual(verify_probe_markers(full, require_supervisor=True), [])
        self.assertTrue(verify_probe_markers(
            b"\n".join((PASSIVE, PRODUCTION, SUPERVISOR)) + b"\n",
            require_supervisor=True))
        self.assertTrue(verify_probe_markers(
            b"\n".join((PASSIVE, SUPERVISOR)) + b"\n",
            require_supervisor=True))

    def test_production_refusal_stays_fatal_even_if_pass_appears_later(self):
        log = b"\n".join((PASSIVE, SUPERVISOR,
                          b"[executor-production-worker] FAIL stage=ingress-admission",
                          PRODUCTION)) + b"\n"
        self.assertIn("production worker", " ".join(
            verify_probe_markers(log, require_supervisor=True)))

    def test_passive_or_supervisor_refusal_stays_fatal(self):
        for failing in (b"[executor-passive-worker-probe] FAIL stage=reply",
                        b"[executor-fault-supervisor-probe] FAIL stage=terminal"):
            with self.subTest(failing=failing):
                log = b"\n".join((failing, PASSIVE, SUPERVISOR, PRODUCTION)) + b"\n"
                self.assertTrue(verify_probe_markers(log, require_supervisor=True))


if __name__ == "__main__":
    unittest.main()
