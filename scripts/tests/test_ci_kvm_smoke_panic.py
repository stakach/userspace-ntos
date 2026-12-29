"""A parked executive panic must end a bounded boot without losing serial evidence."""

from pathlib import Path
import tempfile
import threading
import unittest

import scripts.ci_kvm_smoke as smoke
from scripts.ci_kvm_smoke import SerialPanicDetector


class BoundedInteractionTests(unittest.TestCase):
    class Interaction:
        def __init__(self, during=None, error=None):
            self.calls = []
            self.during = during
            self.error = error
            self.halted = False
            self.finished = False

        def advance(self, now):
            self.calls.append(now)
            if self.during is not None:
                self.during()
            if self.error is not None:
                try:
                    raise self.error
                except ConnectionResetError:
                    self.halted = True
                    return []
            return ["start-menu"]

    def test_late_seal_does_not_start_a_click_inside_the_soft_stop_reserve(self):
        stop = threading.Event()
        interaction = self.Interaction()
        names, incomplete = smoke.advance_interaction_within_bound(
            interaction, 571, 600, stop)
        self.assertEqual(names, ())
        self.assertTrue(incomplete)
        self.assertEqual(interaction.calls, [], "the next guest action must not be sent")
        self.assertFalse(stop.is_set(), "preflight must not move the original stop timer")

    def test_soft_stop_during_click_is_incomplete_even_when_click_halts(self):
        stop = threading.Event()
        interaction = self.Interaction(stop.set, ConnectionResetError(104, "QMP reset"))
        names, incomplete = smoke.advance_interaction_within_bound(
            interaction, 569, 600, stop)
        self.assertEqual(names, ())
        self.assertTrue(incomplete)
        self.assertEqual(interaction.calls, [569])
        self.assertTrue(interaction.halted)
        self.assertFalse(interaction.finished)
        self.assertEqual(smoke.interaction_stop_kind(
            incomplete, interaction.halted, None, None), "bound")

    def test_independent_checkpoint_failure_is_not_reclassified_as_timeout(self):
        stop = threading.Event()
        interaction = self.Interaction(error=ConnectionResetError(104, "QMP reset"))
        names, incomplete = smoke.advance_interaction_within_bound(
            interaction, 300, 600, stop)
        self.assertEqual(names, ())
        self.assertFalse(incomplete)
        self.assertTrue(interaction.halted)
        self.assertEqual(smoke.interaction_stop_kind(
            incomplete, interaction.halted, None, None), "checkpoint")

    def test_fatal_serial_receipt_wins_over_soft_stop_collision(self):
        self.assertEqual(smoke.interaction_stop_kind(
            True, True, "src/driver.rs:19", "reset"), "panic")
        self.assertEqual(smoke.interaction_stop_kind(
            True, True, None, "reset"), "terminal")

    def test_already_stopped_guest_never_receives_another_action(self):
        stop = threading.Event()
        stop.set()
        interaction = self.Interaction()
        names, incomplete = smoke.advance_interaction_within_bound(
            interaction, 300, 600, stop)
        self.assertEqual(names, ())
        self.assertTrue(incomplete)
        self.assertEqual(interaction.calls, [])

    def test_bounded_incomplete_disk_receipt_requires_clean_guest_evidence(self):
        receipt = smoke.bound_reached_without_guest_failure
        clean = dict(stopped=False, interaction_incomplete=True, panic_site=None,
                     terminal_reason=None, stationary_reason=None,
                     startup_seen=True, captured=True, runner_failures=[])
        self.assertTrue(receipt(**clean))
        for field, value in (("panic_site", "src/driver.rs:19"),
                             ("terminal_reason", "reset"),
                             ("stationary_reason", "all vCPUs halted"),
                             ("startup_seen", False), ("captured", False)):
            with self.subTest(field=field):
                self.assertFalse(receipt(**{**clean, field: value}))
        self.assertFalse(receipt(**{**clean, "interaction_incomplete": False}))
        self.assertFalse(receipt(**{**clean, "runner_failures": ["unrelated runner error"]}))
        self.assertTrue(receipt(**{**clean, "stopped": True,
                                   "interaction_incomplete": False,
                                   "captured": True}))


def terminal_detector(log):
    # Before the terminal detector exists, exercise the live serial scanner and fail on its
    # missing outcome instead of failing test collection at import time.
    detector = getattr(smoke, "SerialTerminalDetector", SerialPanicDetector)
    return detector(log)


class SerialPanicDetectorTests(unittest.TestCase):
    def test_detects_executive_panic_across_fragmented_serial_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(b"[receive-child] phase=parked\n!@src/win32k_")
            detector = SerialPanicDetector(log)
            self.assertIsNone(detector.poll())

            with log.open("ab") as stream:
                stream.write(b"pending_dispatch.rs:1")
            self.assertIsNone(detector.poll())

            with log.open("ab") as stream:
                stream.write(b"66\n")
            self.assertEqual(detector.poll(), "src/win32k_pending_dispatch.rs:166")

    def test_ignores_bare_and_quoted_or_malformed_markers(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(
                b"!\n"
                b"guest mentioned !@src/foo.rs:23 in a status message\n"
                b"!@src/foo.rs:0\n"
                b"!@src/foo.rs:abc\n"
                b"!@src/foo.c:23\n"
            )
            detector = SerialPanicDetector(log)
            self.assertIsNone(detector.poll())

            with log.open("ab") as stream:
                stream.write(b"!@src/foo.rs:23\n")
            self.assertEqual(detector.poll(), "src/foo.rs:23")

    def test_reads_only_new_serial_bytes_after_a_large_progress_log(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(b"progress\n" * 131072)
            detector = SerialPanicDetector(log)
            self.assertIsNone(detector.poll())

            with log.open("ab") as stream:
                stream.write(b"!@src/win32k_receive.rs:477\n")
            self.assertEqual(detector.poll(), "src/win32k_receive.rs:477")


class SerialTerminalDetectorTests(unittest.TestCase):
    def test_win32k_retirement_stops_even_during_cursor_wait(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(b"[pump] WALL label=6 unrelated provider\n"
                            b"[w32disp] win32k WALLED (label=6) -> component RETIRED; ")
            detector = terminal_detector(log)
            self.assertIsNone(detector.poll())
            with log.open("ab") as stream:
                stream.write(b"terminal cancellation requested, transport owners retained\r\n")
            self.assertEqual(detector.poll(), "win32k-retired")

    def test_retained_main_spawn_failure_stops_boot_without_waiting_for_bound(self):
        for record, expected in (
            (b"[sec-image-main] fatal construction identity; retaining Reply/TCB/SC/VSpace pi=5 tid=9\n",
             "main-spawn-quarantined"),
            (b"[sec-image-main] fatal routed construction identity; retaining Reply/TCB/SC/VSpace pi=5 tid=9\n",
             "main-spawn-quarantined"),
            (b"[sec-image-main] fatal runtime admission; retaining original Reply/TCB/SC pi=5\n",
             "main-spawn-quarantined"),
            (b"[sec-image-main] fatal retained runtime admission pi/tid/tcb/sc/status=5/9/10/11/12\n",
             "main-spawn-quarantined"),
            (b"[sec-image-main] fatal routed runtime admission pi/tid/tcb/sc/status=5/9/10/11/12\n",
             "main-spawn-quarantined"),
            (b"[sec-image-main] fatal retained routed runtime admission pi/tid/tcb/sc/status=5/9/10/11/12\n",
             "main-spawn-quarantined"),
            (b"[sec-init] primary publication refused stage=runtime status=0xc000009a\n",
             "primary-publication-refused"),
        ):
            with self.subTest(record=record), tempfile.TemporaryDirectory() as directory:
                log = Path(directory) / "serial.log"
                log.write_bytes(record)
                self.assertEqual(terminal_detector(log).poll(), expected)

    def test_unhandled_rootserver_page_fault_is_terminal_across_split_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(
                b"[user #PF: tcb=1 cr2=0x00000100014e8eb0 "
                b"err=0x0000000000000006 rip=0x0000010000a9c6cd]\n"
                b"[no fault handler \xe2\x80\x94 suspending"
            )
            detector = terminal_detector(log)
            self.assertIsNone(detector.poll())

            with log.open("ab") as stream:
                stream.write(b" thread]\n")
            self.assertEqual(detector.poll(), "rootserver-page-fault")
            self.assertIsNone(detector.poll())

    def test_supervised_root_fault_record_is_terminal(self):
        # #703: with the root fault supervisor installed the kernel no longer logs the root
        # fault; the supervisor's one record is the terminal line, whatever the fault kind.
        for record, expected in (
            (b"[root-fault] kind=vm ip=0x1000085d256 cr2=0x100019b8518 err=0x6 fetch=0 "
             b"cr2-site=guard stack=0x100019b9000-0x10001ab9000 guard=0x100019b8000 "
             b"rip=0x1000085d256 rsp=0x100019b8518 rsp-site=guard rbp=0x100019c9040 "
             b"frames=2 stop=chain-end ret=0x10000812345,0x100009abcde\n",
             "rootserver-page-fault"),
            (b"[root-fault] kind=exception vector=13 code=0x0 ip=0x1 sp=0x2 flags=0x3 "
             b"stack=0x1000-0x2000 guard=0x0 registers=unread frames=0\n",
             "rootserver-fault"),
        ):
            with self.subTest(record=record), tempfile.TemporaryDirectory() as directory:
                log = Path(directory) / "serial.log"
                log.write_bytes(record[:40])
                detector = terminal_detector(log)
                self.assertIsNone(detector.poll(), "a partial record is not yet terminal")
                with log.open("ab") as stream:
                    stream.write(record[40:])
                self.assertEqual(detector.poll(), expected)

    def test_root_fault_supervisor_install_lines_do_not_stop_smoke(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(
                b"[root-fault-supervisor] PASS stack=0x100019b9000-0x10001ab9000 "
                b"guard=0x100019b8000\n"
                b"[root-fault-supervisor] FAIL stage=supervisor-sc status=0x3\n"
            )
            self.assertIsNone(terminal_detector(log).poll())

    def test_handled_or_non_root_page_fault_does_not_stop_smoke(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(
                b"[user #PF: tcb=1 cr2=0x0000000000001000 "
                b"err=0x0000000000000004 rip=0x0000010000001000]\n"
                b"[fault delivered to handler]\n"
                b"[user #PF: tcb=12 cr2=0x0000000000001000 "
                b"err=0x0000000000000004 rip=0x0000010000001000]\n"
                b"[no fault handler \xe2\x80\x94 suspending thread]\n"
            )
            self.assertIsNone(terminal_detector(log).poll())

    def test_provider_bugcheck_is_terminal_across_split_serial_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(b"[provider-bugcheck] code=0x0000001e\n[provider-bugcheck] term")
            detector = terminal_detector(log)
            self.assertIsNone(detector.poll())

            with log.open("ab") as stream:
                stream.write(b"inal\n")
            self.assertEqual(detector.poll(), "provider-bugcheck")
            self.assertIsNone(detector.poll())

    def test_quiesce_gate_is_terminal_across_split_serial_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(b"[quiesce] every live process parked/waiting (no sig")
            detector = terminal_detector(log)
            self.assertIsNone(detector.poll())

            with log.open("ab") as stream:
                stream.write(b"naler left) -> run gate\r")
            self.assertIsNone(detector.poll())

            with log.open("ab") as stream:
                stream.write(b"\n")
            self.assertEqual(detector.poll(), "quiesce")
            self.assertIsNone(detector.poll())

    def test_durability_refusal_is_terminal_across_split_serial_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(b"[cm-flush] shutdown hive durability ref")
            detector = terminal_detector(log)
            self.assertIsNone(detector.poll())

            with log.open("ab") as stream:
                stream.write(b"used status=0xc00000a3\n")
            self.assertEqual(detector.poll(), "durability-refused")
            self.assertIsNone(detector.poll())

    def test_no_boot_milestone_run_gate_is_terminal(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(b"[quiesce] no boot milestone for ~180s wall-clock -> run gate\n")
            self.assertEqual(terminal_detector(log).poll(), "quiesce")

    def test_double_prefixed_durability_refusal_is_terminal(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(
                b"[cm-flush] quiesce boot hive checkpoint failed status=0x0x80000011\n"
                b"[cm-flush] shutdown hive durability refused status=0x0x80000011\n"
            )
            self.assertEqual(terminal_detector(log).poll(), "durability-refused")

    def test_winlogon_gina_initialization_failure_is_terminal(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(
                b"[dbg] err:(base\\system\\winlogon\\winlogon.c:538) "
                b"WL: Failed to initialize Gina\n"
            )
            self.assertEqual(terminal_detector(log).poll(), "gina-load-failed")

    def test_partial_or_quoted_quiesce_is_not_terminal(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(
                b"trace: [quiesce] every live process parked/waiting (no signaler left) -> run gate\n"
                b"[quiesce] every live process parked/waiting (no signaler left) -> run gate?\n"
                b"[cm-flush] shutdown hive durability refused status=unknown\n"
            )
            self.assertIsNone(terminal_detector(log).poll())


class QuiesceDurabilityFenceTests(unittest.TestCase):
    """#422: the quiesce gate line precedes the post-loop hive durability fence."""

    @staticmethod
    def fence(log, gated_at=0):
        fence = getattr(smoke, "QuiesceDurabilityFence", None)
        if fence is None:
            raise AssertionError("the runner stops at the gate line, before the verdict")
        return fence(log, gated_at, grace_seconds=60)

    def test_the_gate_waits_for_the_proven_verdict_across_split_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(
                b"[quiesce] every live process parked/waiting (no signaler left) -> run gate\n"
                b"[cm-flush] quiesce v2 boot hive WAL proof dirty-cells=3\n"
                b"[cm-flush] shutdown hive durability pro"
            )
            fence = self.fence(log)
            self.assertIsNone(fence.poll(5))
            with log.open("ab") as stream:
                stream.write(b"ven\n")
            self.assertEqual(fence.poll(6), "proven")

    def test_a_refused_fence_is_reported_as_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(b"[cm-flush] shutdown hive durability refused status=0x0xc0000001\n")
            self.assertEqual(self.fence(log).poll(1), "refused")

    def test_a_missing_verdict_ends_the_wait_unproven_at_the_grace_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(b"[quiesce] no boot milestone for ~180s wall-clock -> run gate\n")
            fence = self.fence(log, gated_at=100)
            self.assertIsNone(fence.poll(159))
            self.assertEqual(fence.poll(160), "unproven")

    def test_quoted_verdicts_do_not_end_the_wait(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "serial.log"
            log.write_bytes(
                b"trace: [cm-flush] shutdown hive durability proven\n"
                b"[cm-flush] shutdown hive durability proven?\n"
            )
            self.assertIsNone(self.fence(log).poll(1))


class BootProgressWatchdogTests(unittest.TestCase):
    """Only finite boot milestones and bounded completed disk I/O buy more time."""

    @staticmethod
    def watchdog():
        watchdog = smoke.BootProgressWatchdog(
            started=0, idle_seconds=180, max_disk_extensions=2
        )
        watchdog.observe_serial(b"boot: reading Simpleboot memory map\n", 0)
        return watchdog

    @staticmethod
    def blockstats(read_bytes, written_bytes, *, device="bootdisk"):
        return {"return": [{
            "device": device,
            "stats": {"rd_bytes": read_bytes, "wr_bytes": written_bytes},
        }]}

    def test_a_guest_that_was_told_to_end_gets_time_for_it(self):
        # Run 52455983668: the script took longer than the idle limit, and the machine was
        # stopped 1.5 s after the last step had typed the shutdown command.
        watchdog = smoke.BootProgressWatchdog(started=0, idle_seconds=180)
        watchdog.armed = True
        self.assertIsNotNone(watchdog.idle_reason(312))
        watchdog.end_requested(311)
        self.assertIsNone(watchdog.idle_reason(490))
        self.assertIn("asked the guest to end", watchdog.idle_reason(491))

    def test_duplicate_milestone_and_serial_chatter_do_not_reset_idle_clock(self):
        watchdog = self.watchdog()
        self.assertEqual(
            watchdog.observe_serial(b"[setup-provision] phase=network-end detail=0\n", 10),
            ["setup-provision:network-end"],
        )
        for at in (40, 100, 179, 189):
            self.assertEqual(
                watchdog.observe_serial(
                    b"[setup-provision] phase=network-end detail=0\n"
                    b"[hosted-irq] serviced event=3 claimed=1\n"
                    b"[registry-interface-retry] id=28 count=4 phase=durable\n",
                    at,
                ),
                [],
            )
        self.assertIsNone(watchdog.idle_reason(189))
        self.assertIsNotNone(watchdog.idle_reason(190))

    def test_distinct_completed_milestone_resets_180_second_window(self):
        watchdog = self.watchdog()
        self.assertEqual(
            watchdog.observe_serial(b"[setup-provision] phase=network-end detail=0\n", 20),
            ["setup-provision:network-end"],
        )
        self.assertEqual(
            watchdog.observe_serial(b"[setup-provision] phase=print-end detail=0\n", 170),
            ["setup-provision:print-end"],
        )
        self.assertIsNone(watchdog.idle_reason(349))
        self.assertIsNotNone(watchdog.idle_reason(350))

    def test_unique_successful_install_pipe_open_is_finite_progress(self):
        watchdog = self.watchdog()
        opened = (
            b'[pnp-install-pipe] stage=provider-result pi=22 generation=19 '
            b'status=0x0x00000000 name="\\??\\pipe\\PNP_Device_Install_Pipe_0.'
            b'{01D83B47-1730-444D-B08D-317F68C8205E}"\n'
        )
        failed = opened.replace(b'0x0x00000000', b'0x0xc0000034')
        malformed = opened.replace(b'01D83B47-1730-444D-B08D-317F68C8205E', b'not-a-guid')
        self.assertEqual(watchdog.observe_serial(failed + malformed, 100), [])
        self.assertEqual(
            watchdog.observe_serial(opened, 170),
            ['install-pipe-open:22:19:01D83B47-1730-444D-B08D-317F68C8205E'],
        )
        self.assertEqual(watchdog.observe_serial(opened, 300), [])
        self.assertIsNone(watchdog.idle_reason(349))
        self.assertIsNotNone(watchdog.idle_reason(350))

    def test_unique_successful_file_backed_font_map_refreshes_boot_progress(self):
        # KVM 42063049874 completed 29 file-backed font maps while the old
        # watchdog exhausted two disk graces and stopped a progressing guest.
        watchdog = self.watchdog()
        watchdog.disk_extensions = 2
        font_map = (
            b"[kernel-section-map] pointer=0x000001000a020f20 native-generation=152 "
            b"view-generation=3 provider-domain=1 provider-generation=1 "
            b"base=0x0000010023c00000 section-index=6 section-generation=49 "
            b"backing-kind=4 file-present=1 file-mount=3 file-id=5118939591868512 "
            b"initiator=hosted initiator-pi=7 initiator-pid=80 initiator-generation=2 "
            b"initiator-tid=84 initiator-thread-generation=1 bytes=78052 pages=20\n"
        )
        font_return = (
            b"[font-next-broker-return] ordinal=1 reply-info=0x0x0000000000000004 "
            b"status=0x0x0000000000000000\n"
        )
        self.assertEqual(watchdog.observe_serial(font_map, 500), [])
        self.assertEqual(
            watchdog.observe_serial(font_return, 501),
            ["font-section-map:5118939591868512"],
        )
        self.assertEqual(watchdog.disk_extensions, 0)
        self.assertIsNone(watchdog.idle_reason(680))
        self.assertIsNotNone(watchdog.idle_reason(681))
        self.assertEqual(watchdog.observe_serial(font_map + font_return, 700), [])
        self.assertIsNotNone(watchdog.idle_reason(700))

    def test_font_map_requires_successful_file_backing_and_real_broker_completion(self):
        watchdog = self.watchdog()
        font_return = (
            b"[font-next-broker-return] ordinal=1 reply-info=0x0x0000000000000004 "
            b"status=0x0x0000000000000000\n"
        )
        self.assertEqual(watchdog.observe_serial(font_return, 10), [])
        self.assertEqual(watchdog.observe_serial(
            b"[kernel-section-map] section-index=6 section-generation=49 "
            b"backing-kind=1 file-present=0 bytes=78052 pages=20\n" + font_return,
            20,
        ), [])
        self.assertIsNotNone(watchdog.idle_reason(180))

    def test_timed_font_broker_return_refreshes_real_completed_map(self):
        # Boot 42348162454 completed font #16, but the watchdog missed its
        # timing fields and stopped a guest that was still mapping fonts.
        watchdog = self.watchdog()
        watchdog.observe_serial(b"[pm-dynamic] allocated hosted process pi=8 pid=80 parent=24 image=csrss.exe token=3 inherited\n", 10)
        mapped = (
            b"[kernel-section-map] pointer=0x000001000a02e670 native-generation=696 "
            b"view-generation=18 provider-domain=1 provider-generation=1 "
            b"base=0x0000010025a00000 section-index=21 section-generation=64 "
            b"backing-kind=4 file-present=1 file-mount=3 file-id=5122835127207008 "
            b"initiator=hosted initiator-pi=8 initiator-pid=80 initiator-generation=2 "
            b"initiator-tid=84 initiator-thread-generation=1 bytes=159032 pages=39\n"
        )
        completed = (
            b"[font-next-broker-return] ordinal=16 reply-info=0x0x0000000000000004 "
            b"status=0x0x0000000000000000 start-tsc=695632178448 "
            b"end-tsc=695632683628\n"
        )
        self.assertEqual(watchdog.observe_serial(mapped, 340), [])
        self.assertEqual(
            watchdog.observe_serial(completed, 341),
            ["font-section-map:5122835127207008"],
        )
        self.assertIsNone(watchdog.idle_reason(350))

    def test_completed_bootdisk_bytes_allow_only_two_bounded_extensions(self):
        watchdog = self.watchdog()
        self.assertFalse(watchdog.observe_blockstats(self.blockstats(0, 0), 0))
        self.assertFalse(watchdog.observe_blockstats(self.blockstats(0, 0), 170))
        self.assertTrue(watchdog.observe_blockstats(self.blockstats(4096, 0), 180))
        self.assertIsNone(watchdog.idle_reason(359))
        self.assertFalse(watchdog.observe_blockstats(self.blockstats(4096, 0), 350))
        self.assertTrue(watchdog.observe_blockstats(self.blockstats(8192, 0), 360))
        self.assertIsNone(watchdog.idle_reason(539))
        self.assertFalse(watchdog.observe_blockstats(self.blockstats(8192, 0), 530))
        self.assertFalse(watchdog.observe_blockstats(self.blockstats(12288, 0), 540))
        self.assertIsNotNone(watchdog.idle_reason(540))

    def test_fresh_substantial_disk_work_is_not_stationary_after_two_small_graces(self):
        # Boot 42452498180 stopped at 1,563s with 1.42 MiB newly completed in its final
        # ten seconds. The outer boot deadline remains the absolute run bound.
        watchdog = self.watchdog()
        watchdog.observe_blockstats(self.blockstats(0, 0), 0)
        watchdog.observe_blockstats(self.blockstats(0, 0), 170)
        self.assertTrue(watchdog.observe_blockstats(self.blockstats(4096, 0), 180))
        watchdog.observe_blockstats(self.blockstats(4096, 0), 350)
        self.assertTrue(watchdog.observe_blockstats(self.blockstats(8192, 0), 360))
        watchdog.observe_blockstats(self.blockstats(8192, 0), 530)
        self.assertTrue(watchdog.observe_blockstats(self.blockstats(8192 + 2 * 1024 * 1024, 0), 540))
        self.assertIsNone(watchdog.idle_reason(540))
        watchdog.observe_blockstats(self.blockstats(8192 + 2 * 1024 * 1024, 0), 710)
        self.assertIsNotNone(watchdog.idle_reason(720), "old bytes cannot keep a flat guest alive")

    def test_old_disk_bytes_cannot_extend_a_stationary_boot(self):
        # KVM 41608161520: a 36 s driver milestone was followed by a final write
        # near 40 s. The 210 s sample was flat, yet the old watchdog credited
        # those stale bytes at the 216 s idle boundary.
        watchdog = self.watchdog()
        watchdog.observe_blockstats(self.blockstats(0, 0), 30)
        watchdog.observe_serial(b"[setup-provision] phase=network-end detail=0\n", 36)
        watchdog.observe_blockstats(self.blockstats(4096, 0), 40)
        watchdog.observe_blockstats(self.blockstats(4096, 0), 210)
        reason = smoke.refresh_idle_progress(
            watchdog, 216, lambda: self.blockstats(4096, 0),
        )
        self.assertIsNotNone(reason, "completed bytes from 176 seconds ago are not live progress")
        self.assertEqual(watchdog.last_progress, 36)
        self.assertEqual(watchdog.disk_extensions, 0)

    def test_long_qmp_gap_cannot_date_accumulated_disk_bytes(self):
        watchdog = self.watchdog()
        watchdog.observe_blockstats(self.blockstats(0, 0), 0)
        reason = smoke.refresh_idle_progress(
            watchdog, 180, lambda: self.blockstats(4096, 0),
        )
        self.assertIsNotNone(reason, "an unsampled 180-second interval is not fresh disk proof")
        self.assertEqual(watchdog.disk_extensions, 0)

    def test_recent_disk_change_survives_one_flat_threshold_sample(self):
        watchdog = self.watchdog()
        watchdog.observe_blockstats(self.blockstats(0, 0), 0)
        watchdog.observe_blockstats(self.blockstats(0, 0), 170)
        watchdog.observe_blockstats(self.blockstats(4096, 0), 175)
        reason = smoke.refresh_idle_progress(
            watchdog, 180, lambda: self.blockstats(4096, 0),
        )
        self.assertIsNone(reason)
        self.assertEqual(watchdog.disk_extensions, 1)

    def test_frequent_early_disk_polls_do_not_spend_grace_before_idle_window(self):
        watchdog = self.watchdog()
        self.assertFalse(watchdog.observe_blockstats(self.blockstats(0, 0), 0))
        for at in range(10, 180, 10):
            self.assertFalse(
                watchdog.observe_blockstats(self.blockstats(at * 4096, 0), at),
                f"bootdisk bytes at {at}s are real but the milestone is not yet idle",
            )
        self.assertIsNone(watchdog.idle_reason(179))
        self.assertTrue(watchdog.observe_blockstats(self.blockstats(180 * 4096, 0), 180))
        for at in range(190, 360, 10):
            self.assertFalse(watchdog.observe_blockstats(self.blockstats(at * 4096, 0), at))
        self.assertTrue(watchdog.observe_blockstats(self.blockstats(360 * 4096, 0), 360))
        for at in range(370, 540, 10):
            self.assertFalse(watchdog.observe_blockstats(self.blockstats(at * 4096, 0), at))
        self.assertFalse(watchdog.observe_blockstats(self.blockstats(540 * 4096, 0), 540))
        self.assertIsNotNone(watchdog.idle_reason(540))

    def test_missing_or_ambiguous_bootdisk_statistics_are_not_progress(self):
        watchdog = self.watchdog()
        self.assertFalse(watchdog.observe_blockstats(self.blockstats(4096, 0, device="pflash0"), 90))
        self.assertFalse(watchdog.observe_blockstats({"return": []}, 100))
        self.assertFalse(watchdog.observe_blockstats({"error": "QMP disconnected"}, 110))
        ambiguous = {"return": [
            self.blockstats(4096, 0)["return"][0],
            self.blockstats(8192, 0)["return"][0],
        ]}
        self.assertFalse(watchdog.observe_blockstats(ambiguous, 120))
        self.assertIsNotNone(watchdog.idle_reason(180))

    def test_split_serial_milestone_is_counted_once_when_line_completes(self):
        watchdog = self.watchdog()
        self.assertEqual(watchdog.observe_serial(b"[setup-provision] phase=profile-shell-", 100), [])
        self.assertEqual(watchdog.observe_serial(b"end detail=0\r", 110), [])
        self.assertEqual(
            watchdog.observe_serial(b"\n", 120),
            ["setup-provision:profile-shell-end"],
        )
        self.assertEqual(
            watchdog.observe_serial(b"[setup-provision] phase=profile-shell-end detail=0\n", 130),
            [],
        )
        self.assertIsNone(watchdog.idle_reason(299))
        self.assertIsNotNone(watchdog.idle_reason(300))

    def test_no_progress_for_180_seconds_is_a_stop_even_with_serial_output(self):
        watchdog = self.watchdog()
        for at in (30, 60, 90, 120, 150):
            watchdog.observe_serial(b"[hosted-irq] serviced event=3 claimed=1\n", at)
        self.assertIsNone(watchdog.idle_reason(179))
        self.assertIsNotNone(watchdog.idle_reason(180))

    def test_real_indented_pass_records_are_unique_milestones(self):
        watchdog = self.watchdog()
        self.assertEqual(watchdog.observe_serial(b"  PASS exec_ob_ping\n", 30), ["PASS exec_ob_ping"])
        self.assertEqual(watchdog.observe_serial(b"  PASS exec_ob_ping\n", 60), [])
        self.assertEqual(
            watchdog.observe_serial(b"  PASS exec_ob_create_directory\n", 170),
            ["PASS exec_ob_create_directory"],
        )
        self.assertIsNone(watchdog.idle_reason(349))
        self.assertIsNotNone(watchdog.idle_reason(350))

    def test_directory_publication_counts_only_successful_reply_for_new_token(self):
        watchdog = self.watchdog()
        self.assertEqual(
            watchdog.observe_serial(b"[directory-publish] token=1 stage=poll status=0x0000000000000000\n", 10),
            [],
        )
        self.assertEqual(
            watchdog.observe_serial(b"[directory-publish] token=1 stage=reply status=0x0000000000000000\n", 20),
            ["directory-publish:1"],
        )
        self.assertEqual(
            watchdog.observe_serial(b"[directory-publish] token=1 stage=reply status=0x0000000000000000\n", 60),
            [],
        )
        self.assertEqual(
            watchdog.observe_serial(b"[directory-publish] token=2 stage=reply status=0xc000000d\n", 90),
            [],
        )
        self.assertEqual(
            watchdog.observe_serial(b"[directory-publish] token=2 stage=reply status=0x0000000000000000\n", 170),
            ["directory-publish:2"],
        )

    def test_new_hosted_process_is_progress_but_repeated_census_is_not(self):
        watchdog = self.watchdog()
        allocation = (
            b"[pm-dynamic] allocated hosted process pi=18 pid=388 parent=100 "
            b"image=diagdata.exe token=22 inherited\n"
        )
        self.assertEqual(watchdog.observe_serial(allocation, 170), ["process:388:diagdata.exe"])
        self.assertEqual(watchdog.observe_serial(allocation, 200), [])
        self.assertIsNone(watchdog.idle_reason(349))
        self.assertIsNotNone(watchdog.idle_reason(350))

    def test_successful_win32k_desktop_switch_is_one_shot_milestone(self):
        watchdog = self.watchdog()
        switch = (
            b"[win32k-desktop-switch] pi/ret/target/active/info/wnd/hwnd/style/resolved="
            b"/0x000000000x00000008/0x000000000x00000001/0x000001000x0a09b370"
            b"/0x000001000x0a09b370/0x000001000x07802730/0x000001000x078028b0"
            b"/0x000000000x00020026/0x000000000x96000000/0x000001000x078028b0\n"
        )
        self.assertEqual(
            watchdog.observe_serial(switch, 90), ["win32k-desktop-switch"]
        )
        self.assertEqual(watchdog.observe_serial(switch, 170), [])
        self.assertIsNone(watchdog.idle_reason(269))
        self.assertIsNotNone(watchdog.idle_reason(270))


if __name__ == "__main__":
    unittest.main()
