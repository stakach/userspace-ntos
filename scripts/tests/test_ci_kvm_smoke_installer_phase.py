"""Installer phase receipts must never infer ownership from serial adjacency."""

import unittest

from scripts.ci_kvm_installer_phase import parse_installer_phases


def birth(pid, generation, tick):
    return (f"[pm-dynamic] allocated hosted process pi=17 pid={pid} parent=248 "
            f"image=rundll32.exe token=1 inherited pgen={generation} at_100ns={tick}")


def loader_pair(pid, start, end):
    return (f"[dbg] nt-ntdll: snap resolved=400 missing=0 spot=0x1 pid=0x{pid:x} "
            f"tsc=0x1 qpc-start=0x{start:x} qpc-end=0x{end:x}")


def runtime_begin(pid, ordinal, tick, name="newdev.dll"):
    return (f'[dbg] [ldr-runtime] begin n={ordinal} pid=0x{pid:016x} '
            f'qpc=0x{tick:016x} name="{name}"')


def runtime_phase(pid, ordinal, tick, stage, duration):
    return (f"[dbg] [ldr-runtime] phase n={ordinal} pid=0x{pid:016x} "
            f"qpc=0x{tick:016x} stage={stage} phase-ms={duration}")


def runtime_end(pid, ordinal, tick, durations=(2, 7, 2, 5, 21), status=0):
    return (f"[dbg] [ldr-runtime] end n={ordinal} pid=0x{pid:016x} "
            f"qpc=0x{tick:016x} status=0x{status:016x} map/snap/book/attach/elapsed-ms="
            + "/".join(map(str, durations)))


def runtime_load(pid, ordinal=1, start=120_000, name="newdev.dll"):
    return [
        runtime_begin(pid, ordinal, start, name),
        runtime_phase(pid, ordinal, start + 30_000, "map", 2),
        runtime_phase(pid, ordinal, start + 110_000, "snap", 7),
        runtime_phase(pid, ordinal, start + 140_000, "book", 2),
        runtime_phase(pid, ordinal, start + 200_000, "attach", 5),
        runtime_end(pid, ordinal, start + 220_000),
    ]


def snap_timing(pid, ordinal=1, start=151_000, end=230_000, *, status=0, result="ok",
                calls=(1, 2, 2), ticks=(30_000, 25_000, 24_000)):
    receipt = (f"[dbg] [ldr-snap-timing] n={ordinal} pid=0x{pid:016x} "
               f"start=0x{start:016x} end=0x{end:016x} status=0x{status:016x} "
               f"result={result}")
    if result == "ok":
        receipt += " calls=" + "/".join(map(str, calls))
        receipt += " ticks=" + "/".join(f"0x{tick:x}" for tick in ticks)
    return receipt


def dependency_timing(pid=356, ordinal=1, end=230_000, *, result="ok",
                      calls=(1, 2), ticks=(10_000, 15_000, 5_000)):
    receipt = (f"[dbg] [ldr-dependency-timing] n={ordinal} pid=0x{pid:016x} "
               f"end=0x{end:016x} result={result}")
    if result == "ok":
        receipt += " calls=" + "/".join(map(str, calls))
        receipt += " ticks=" + "/".join(f"0x{tick:x}" for tick in ticks)
    return receipt


def sc_interval(pid, generation, prev_start, prev_end, start, end, *, pi=17,
                signature=123456, threads=2, bound_us=1200, donated_us=200):
    values = (pi, pid, generation, prev_start, prev_end, start, end,
              signature, threads, bound_us, donated_us)
    return ("[native-process-time-interval] pi/pid/gen/prev-start-100ns/"
            "prev-end-100ns/start-100ns/end-100ns/signature/threads/bound-us/donated-us="
            + "/".join(map(str, values)))


def assignment(pid, generation, tick, ordinal=1, total=1, client_file=1):
    return (f"[pnp-install-batch] child-pid/gen/file/ordinal/total="
            f"{pid}/{generation}/0x{client_file:x}/{ordinal}/{total} "
            f"server-file=0x2 device=\"ACPI\\PNP0C0F\\1\" owner-pid/gen=248/9 "
            f"at_100ns={tick}")


def attach(pid, generation, tick):
    return ("[pnp-install-child] child-pid/gen/owner-pid/gen/client-file/server-file="
            f"{pid}/{generation}/248/9/1/2 at_100ns={tick}")


def enum_open(pid, generation, tick):
    return (f"[pnp-install-enum-open] child-pid/gen/server-file/ordinal/status="
            f"{pid}/{generation}/0x2/1/0x0x00000000 at_100ns={tick}")


def terminal(pid, generation, tick):
    return (f"[pnp-install-batch] child-terminal pid/gen/server-file/client-file/status="
            f"{pid}/{generation}/0x2/0x1/0x0x00000000 at_100ns={tick}")


class InstallerPhaseTests(unittest.TestCase):
    def test_pid_reuse_keeps_loader_receipts_with_the_exact_generation(self):
        lines = [
            birth(356, 12, 100_000), attach(356, 12, 115_000),
            assignment(356, 12, 120_000),
            loader_pair(356, 110_000, 130_000),
            enum_open(356, 12, 140_000), terminal(356, 12, 200_000),
            birth(356, 13, 300_000), assignment(356, 13, 320_000, client_file=3),
            loader_pair(356, 310_000, 350_000),
            enum_open(356, 13, 360_000), terminal(356, 13, 400_000),
        ]
        rows = parse_installer_phases(lines)["rows"]
        self.assertEqual([(row["pid"], row["generation"]) for row in rows],
                         [(356, 12), (356, 13)])
        self.assertEqual([row["loader_start_100ns"] for row in rows], [110_000, 310_000])
        self.assertEqual([row["loader_end_100ns"] for row in rows], [130_000, 350_000])
        self.assertEqual([row["enum_open_100ns"] for row in rows], [140_000, 360_000])
        self.assertEqual([row["attach_100ns"] for row in rows], [115_000, None])
        self.assertEqual([row["terminal_100ns"] for row in rows], [200_000, 400_000])
        self.assertEqual([(row["owner_pid"], row["owner_generation"]) for row in rows],
                         [(248, 9), (248, 9)])

    def test_distinct_batch_ordinals_preserve_first_assignment_tick(self):
        row = parse_installer_phases([
            birth(356, 12, 100_000),
            assignment(356, 12, 120_000, 1, 3),
            assignment(356, 12, 130_000, 2, 3),
            assignment(356, 12, 140_000, 3, 3),
            terminal(356, 12, 200_000),
        ])["rows"][0]
        self.assertEqual(row["assignment_100ns"], 120_000)
        self.assertEqual(row["invalid"], [])

    def test_repeated_ordinal_is_ambiguous_even_at_the_same_tick(self):
        row = parse_installer_phases([
            birth(356, 12, 100_000),
            assignment(356, 12, 120_000, 1, 3),
            assignment(356, 12, 130_000, 2, 3),
            assignment(356, 12, 130_000, 2, 3),
        ])["rows"][0]
        self.assertIn("duplicate-assignment", row["invalid"])

    def test_changed_batch_total_and_client_file_are_refused(self):
        row = parse_installer_phases([
            birth(356, 12, 100_000),
            assignment(356, 12, 120_000, 1, 3),
            assignment(356, 12, 130_000, 2, 4),
            assignment(356, 12, 140_000, 3, 3, client_file=2),
        ])["rows"][0]
        self.assertIn("assignment-total-conflict", row["invalid"])
        self.assertIn("assignment-file-conflict", row["invalid"])

    def test_same_client_file_cannot_cross_child_generation(self):
        rows = parse_installer_phases([
            birth(356, 12, 100_000), assignment(356, 12, 120_000),
            terminal(356, 12, 200_000),
            birth(356, 13, 300_000), assignment(356, 13, 320_000),
        ])["rows"]
        self.assertEqual(len(rows), 2)
        self.assertTrue(all("assignment-file-conflict" in row["invalid"] for row in rows))

    def test_batch_ordinal_and_total_are_bounded(self):
        invalid_ordinal = parse_installer_phases([
            birth(356, 12, 100_000), assignment(356, 12, 120_000, 0, 3),
        ])["rows"][0]
        self.assertIn("assignment-ordinal-out-of-range", invalid_ordinal["invalid"])
        excessive_total = parse_installer_phases([
            birth(356, 12, 100_000), assignment(356, 12, 120_000, 1, 513),
        ])["rows"][0]
        self.assertIn("assignment-total-out-of-range", excessive_total["invalid"])

    def test_malformed_assignment_still_marks_exact_child_observed(self):
        malformed = assignment(356, 12, 120_000).replace("/0x1/1/1", "/oops/1/1")
        row = parse_installer_phases([birth(356, 12, 100_000), malformed])["rows"][0]
        self.assertTrue(row["installer_observed"])
        self.assertIn("malformed-assignment", row["invalid"])

    def test_batch_timestamps_must_advance_and_stay_within_lifetime(self):
        row = parse_installer_phases([
            birth(356, 12, 100_000),
            assignment(356, 12, 120_000, 1, 3),
            assignment(356, 12, 110_000, 2, 3),
        ])["rows"][0]
        self.assertIn("nonmonotonic-assignment", row["invalid"])
        row = parse_installer_phases([
            birth(356, 12, 100_000),
            assignment(356, 12, 120_000, 1, 3),
            terminal(356, 12, 200_000),
            assignment(356, 12, 210_000, 2, 3),
        ])["rows"][0]
        self.assertIsNone(row["assignment_100ns"])
        self.assertIn("outside-lifetime-assignment", row["invalid"])

    def test_nonmonotonic_phase_is_unknown_instead_of_negative_duration(self):
        lines = [birth(356, 12, 100_000), loader_pair(356, 140_000, 130_000),
                 enum_open(356, 12, 150_000),
                 terminal(356, 12, 200_000)]
        row = parse_installer_phases(lines)["rows"][0]
        self.assertIsNone(row["loader_end_100ns"])
        self.assertIn("nonmonotonic-loader", row["invalid"])
        self.assertIsNone(row["loader_ms"])

    def test_overlapping_pid_lifetimes_do_not_claim_a_loader_marker(self):
        lines = [birth(356, 12, 100_000), birth(356, 13, 110_000),
                 loader_pair(356, 120_000, 130_000), terminal(356, 12, 200_000),
                 terminal(356, 13, 210_000)]
        rows = parse_installer_phases(lines)["rows"]
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["loader_start_100ns"] is None for row in rows))

    def test_loader_pair_must_be_wholly_inside_one_lifetime(self):
        row = parse_installer_phases([
            birth(356, 12, 100_000), loader_pair(356, 210_000, 190_000),
            terminal(356, 12, 200_000),
        ])["rows"][0]
        self.assertIsNone(row["loader_start_100ns"])
        self.assertIsNone(row["loader_end_100ns"])

    def test_third_loader_pair_cannot_clear_duplicate_ambiguity(self):
        row = parse_installer_phases([
            birth(356, 12, 100_000), loader_pair(356, 110_000, 120_000),
            loader_pair(356, 130_000, 140_000), loader_pair(356, 150_000, 160_000),
            terminal(356, 12, 200_000),
        ])["rows"][0]
        self.assertIsNone(row["loader_start_100ns"])
        self.assertIn("duplicate-loader", row["invalid"])

    def test_root_phase_timestamps_outside_lifetime_are_unknown(self):
        row = parse_installer_phases([
            birth(356, 12, 100_000), attach(356, 12, 90_000),
            assignment(356, 12, 210_000), terminal(356, 12, 200_000),
        ])["rows"][0]
        self.assertIsNone(row["attach_100ns"])
        self.assertIsNone(row["assignment_100ns"])

    def test_receipt_is_bounded(self):
        result = parse_installer_phases([birth(356, 12, 1), birth(480, 17, 2)], max_rows=1)
        self.assertEqual(len(result["rows"]), 1)
        self.assertEqual(result["overflow"], 1)

    def test_overflow_cannot_leave_a_false_exact_loader_duration(self):
        row = parse_installer_phases([
            birth(356, 12, 100_000), loader_pair(356, 110_000, 120_000),
            birth(356, 13, 105_000),
        ], max_rows=1)["rows"][0]
        self.assertIsNone(row["loader_start_100ns"])
        self.assertIsNone(row["loader_ms"])
        self.assertIn("truncated", row["invalid"])

    def test_conflicting_exact_parent_identity_is_not_accepted(self):
        other_owner = assignment(356, 12, 130_000).replace(
            "owner-pid/gen=248/9", "owner-pid/gen=249/10")
        row = parse_installer_phases([
            birth(356, 12, 100_000), attach(356, 12, 110_000),
            other_owner, terminal(356, 12, 200_000),
        ])["rows"][0]
        self.assertIsNone(row["owner_pid"])
        self.assertIn("owner-conflict", row["invalid"])

    def test_invalid_installer_event_still_marks_the_child_as_observed(self):
        row = parse_installer_phases([
            birth(356, 12, 100_000), attach(356, 12, 90_000),
            terminal(356, 12, 200_000),
        ])["rows"][0]
        self.assertTrue(row["installer_observed"])
        self.assertIsNone(row["attach_100ns"])

    def test_uncertain_lifetime_never_claims_pid_only_loader_time(self):
        cases = (
            [birth(356, 12, 100_000), loader_pair(356, 110_000, 120_000)],
            [birth(356, 12, 100_000), birth(356, 12, 100_000),
             loader_pair(356, 110_000, 120_000), terminal(356, 12, 200_000)],
            [birth(356, 12, 100_000), loader_pair(356, 110_000, 120_000),
             terminal(356, 12, 90_000)],
            [birth(356, 12, 100_000), loader_pair(356, 110_000, 120_000),
             terminal(356, 12, 200_000), terminal(356, 12, 210_000)],
        )
        for lines in cases:
            with self.subTest(lines=lines):
                row = parse_installer_phases(lines)["rows"][0]
                self.assertIsNone(row["loader_start_100ns"])
                self.assertIsNone(row["loader_end_100ns"])
                self.assertIsNone(row["loader_ms"])

    def test_runtime_load_before_enum_joins_exact_installer_child(self):
        result = parse_installer_phases([
            birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
            *runtime_load(356),
            attach(356, 12, 350_000), assignment(356, 12, 360_000),
            enum_open(356, 12, 370_000), terminal(356, 12, 500_000),
        ])
        row, = result["rows"]
        self.assertTrue(row["installer_observed"])
        self.assertEqual(row["runtime_loads"], [{
            "ordinal": 1, "name": "newdev.dll", "start_100ns": 120_000,
            "end_100ns": 340_000, "status": 0, "map_ms": 2, "snap_ms": 7,
            "book_ms": 2, "attach_ms": 5, "elapsed_ms": 21,
        }])
        self.assertEqual(row["runtime_loader_invalid"], [])
        self.assertEqual(result["runtime_loader_overflow"], 0)
        self.assertEqual(result["runtime_loader_unattributed"], 0)
        self.assertEqual(row["loader_ms"], 0.5)
        self.assertEqual(row["loader_to_enum_ms"], 26)
        self.assertEqual(row["invalid"], [])

    def test_process_local_runtime_ordinal_can_repeat_after_pid_reuse(self):
        result = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356),
            assignment(356, 12, 350_000), terminal(356, 12, 400_000),
            birth(356, 13, 500_000), *runtime_load(356, start=520_000, name="second.dll"),
            assignment(356, 13, 750_000, client_file=3), terminal(356, 13, 800_000),
        ])
        self.assertEqual([(row["generation"], [(load["ordinal"], load["name"])
                                               for load in row["runtime_loads"]])
                          for row in result["rows"]],
                         [(12, [(1, "newdev.dll")]), (13, [(1, "second.dll")])])
        self.assertEqual(result["runtime_loader_unattributed"], 0)

    def test_nested_runtime_loads_remain_separate_transactions(self):
        outer = runtime_load(356)
        inner = [
            runtime_begin(356, 2, 270_000, "nested.dll"),
            runtime_phase(356, 2, 280_000, "book", 0),
            runtime_phase(356, 2, 290_000, "attach", 0),
            runtime_end(356, 2, 300_000, ("-", "-", 0, 0, 2)),
        ]
        row, = parse_installer_phases([
            birth(356, 12, 100_000), *outer[:4], *inner, *outer[4:],
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
        ])["rows"]
        loads = sorted(row["runtime_loads"], key=lambda load: load["ordinal"])
        self.assertEqual([(load["ordinal"], load["elapsed_ms"]) for load in loads],
                         [(1, 21), (2, 2)])
        self.assertIsNone(loads[1]["map_ms"])
        self.assertIsNone(loads[1]["snap_ms"])
        self.assertEqual(row["runtime_loader_invalid"], [])

    def test_completed_failed_runtime_load_retains_known_measured_phase(self):
        row, = parse_installer_phases([
            birth(356, 12, 100_000), runtime_begin(356, 1, 120_000),
            runtime_phase(356, 1, 150_000, "map", 2),
            runtime_end(356, 1, 160_000, (2, "-", "-", "-", 3), 0xc0000135),
            assignment(356, 12, 170_000), terminal(356, 12, 500_000),
        ])["rows"]
        load, = row["runtime_loads"]
        self.assertEqual(load["status"], 0xc0000135)
        self.assertEqual(load["map_ms"], 2)
        self.assertIsNone(load["snap_ms"])
        self.assertIsNone(load["attach_ms"])

    def test_ambiguous_or_unborn_runtime_load_cannot_be_attributed(self):
        cases = (
            [birth(356, 12, 100_000), birth(356, 13, 110_000),
             *runtime_load(356), terminal(356, 12, 400_000), terminal(356, 13, 500_000)],
            [birth(356, 12, 100_000), *runtime_load(356)],
            [birth(356, 12, 100_000), *runtime_load(999), terminal(356, 12, 500_000)],
        )
        for lines in cases:
            with self.subTest(lines=lines):
                result = parse_installer_phases(lines)
                self.assertTrue(all(not row["runtime_loads"] for row in result["rows"]))
                self.assertEqual(result["runtime_loader_unattributed"], 1)

    def test_runtime_load_crossing_terminal_is_not_assigned_to_next_generation(self):
        result = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356), terminal(356, 12, 260_000),
            birth(356, 13, 270_000), terminal(356, 13, 500_000),
        ])
        self.assertTrue(all(not row["runtime_loads"] for row in result["rows"]))

    def test_invalid_runtime_transactions_leave_startup_loader_duration_intact(self):
        load = runtime_load(356)
        cases = (
            (load[:-1], "incomplete"),
            ([load[0], *load], "duplicate-begin"),
            ([*load[:2], load[1], *load[2:]], "duplicate-phase"),
            ([*load, load[-1]], "duplicate-end"),
            ([*load[:2], runtime_phase(356, 1, 140_000, "snap", 7), *load[3:]],
             "nonmonotonic"),
            ([*load[:-1], runtime_end(356, 1, 340_000, (2, 8, 2, 5, 21))],
             "phase-end-mismatch"),
            ([load[0], *load[2:]], "phase-end-mismatch"),
            ([*load[:-1], runtime_end(356, 1, 0)], "unknown-time"),
            ([*load[:-1], runtime_end(356, 1, 340_000, (2, 7, 2, 5, "-"))],
             "unknown-time"),
            ([*load[:-1], load[-1].replace(" qpc=0x0000000000053020", "")], "incomplete"),
        )
        for receipts, reason in cases:
            with self.subTest(reason=reason, receipts=receipts):
                row, = parse_installer_phases([
                    birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
                    *receipts, assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])["rows"]
                self.assertEqual(row["runtime_loads"], [])
                self.assertIn({"ordinal": 1, "reason": reason}, row["runtime_loader_invalid"])
                self.assertEqual(row["loader_ms"], 0.5)
                self.assertEqual(row["invalid"], [])

    def test_runtime_overflow_cannot_invalidate_or_reuse_startup_ledger(self):
        lines = [birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000)]
        for ordinal in range(1, 129):
            lines.extend(runtime_load(356, ordinal, 120_000 + ordinal * 250_000))
        lines.extend([assignment(356, 12, 40_000_000), terminal(356, 12, 41_000_000)])
        result = parse_installer_phases(lines, max_rows=1)
        row, = result["rows"]
        self.assertGreater(result["runtime_loader_overflow"], 0)
        self.assertEqual(row["runtime_loads"], [])
        self.assertEqual(result["overflow"], 0)
        self.assertEqual(row["loader_ms"], 0.5)
        self.assertEqual(row["invalid"], [])

    def test_legacy_lifetime_overflow_suppresses_runtime_attribution(self):
        result = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356),
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
            birth(356, 13, 200_000), terminal(356, 13, 600_000),
        ], max_rows=1)
        row, = result["rows"]
        self.assertGreater(result["overflow"], 0)
        self.assertEqual(row["runtime_loads"], [])

    def test_runtime_load_requires_valid_installer_assignment(self):
        row, = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356),
            assignment(356, 12, 350_000), assignment(356, 12, 360_000),
            terminal(356, 12, 500_000),
        ])["rows"]
        self.assertIn("duplicate-assignment", row["invalid"])
        self.assertEqual(row["runtime_loads"], [])

    def test_unknown_duplicate_poisons_only_matching_runtime_ordinal(self):
        row, = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356), runtime_end(356, 1, 0),
            *runtime_load(356, 2, 400_000),
            assignment(356, 12, 650_000), terminal(356, 12, 800_000),
        ])["rows"]
        self.assertEqual([load["ordinal"] for load in row["runtime_loads"]], [2])
        self.assertIn({"ordinal": 1, "reason": "unknown-time"}, row["runtime_loader_invalid"])

    def test_equal_qpc_ticks_and_zero_duration_are_valid(self):
        row, = parse_installer_phases([
            birth(356, 12, 100_000), runtime_begin(356, 1, 120_000),
            runtime_phase(356, 1, 120_000, "map", 0),
            runtime_end(356, 1, 120_000, (0, "-", "-", "-", 0)),
            assignment(356, 12, 150_000), terminal(356, 12, 200_000),
        ])["rows"]
        load, = row["runtime_loads"]
        self.assertEqual((load["map_ms"], load["elapsed_ms"]), (0, 0))
        self.assertEqual(row["runtime_loader_invalid"], [])

    def test_reported_duration_cannot_exceed_its_enclosing_qpc_interval(self):
        for phase_ms, elapsed_ms in ((30, 21), (2, 50)):
            with self.subTest(phase_ms=phase_ms, elapsed_ms=elapsed_ms):
                row, = parse_installer_phases([
                    birth(356, 12, 100_000), runtime_begin(356, 1, 120_000),
                    runtime_phase(356, 1, 150_000, "map", phase_ms),
                    runtime_end(356, 1, 340_000, (phase_ms, "-", "-", "-", elapsed_ms)),
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])["rows"]
                self.assertEqual(row["runtime_loads"], [])
                self.assertIn({"ordinal": 1, "reason": "clock-duration-mismatch"},
                              row["runtime_loader_invalid"])

    def test_missing_installer_owner_does_not_authorize_runtime_group(self):
        row, = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356),
            assignment(356, 12, 350_000).replace(" owner-pid/gen=248/9", ""),
            terminal(356, 12, 500_000),
        ])["rows"]
        self.assertEqual(row["runtime_loads"], [])
        self.assertIn({"ordinal": 1, "reason": "invalid-installer-identity"},
                      row["runtime_loader_invalid"])

    def test_untimed_lifetime_marker_disqualifies_only_matching_pid(self):
        result = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356),
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
            birth(356, 13, 510_000).split(" at_100ns=")[0],
            birth(400, 14, 600_000), *runtime_load(400, start=620_000),
            assignment(400, 14, 850_000, client_file=3), terminal(400, 14, 950_000),
        ])
        first, second = result["rows"]
        self.assertEqual(first["runtime_loads"], [])
        self.assertIn({"ordinal": 1, "reason": "uncertain-lifetime"},
                      first["runtime_loader_invalid"])
        self.assertEqual(len(second["runtime_loads"]), 1)

    def test_untimed_installer_identity_receipt_cannot_be_ignored(self):
        for marker in (assignment(356, 12, 360_000), attach(356, 12, 360_000)):
            with self.subTest(marker=marker):
                row, = parse_installer_phases([
                    birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
                    *runtime_load(356), assignment(356, 12, 350_000),
                    marker.split(" at_100ns=")[0], terminal(356, 12, 500_000),
                ])["rows"]
                self.assertEqual(row["runtime_loads"], [])
                self.assertIn({"ordinal": 1, "reason": "uncertain-installer-identity"},
                              row["runtime_loader_invalid"])
                self.assertEqual(row["loader_ms"], 0.5)
                self.assertEqual(row["invalid"], [])

    def test_duplicate_birth_after_terminal_cannot_hide_a_competing_lifetime(self):
        result = parse_installer_phases([
            birth(356, 12, 100_000), terminal(356, 12, 400_000),
            birth(356, 13, 500_000), birth(356, 12, 510_000),
            *runtime_load(356, start=520_000), assignment(356, 13, 750_000),
            terminal(356, 13, 800_000),
        ])
        self.assertTrue(all(not row["runtime_loads"] for row in result["rows"]))

    def test_runtime_receipt_requires_positive_process_generation(self):
        row, = parse_installer_phases([
            birth(356, 0, 100_000), *runtime_load(356),
            assignment(356, 0, 350_000), terminal(356, 0, 500_000),
        ])["rows"]
        self.assertEqual(row["runtime_loads"], [])

    def test_reported_phase_cannot_exceed_reported_whole_load(self):
        row, = parse_installer_phases([
            birth(356, 12, 100_000), runtime_begin(356, 1, 120_000),
            runtime_phase(356, 1, 150_000, "map", 2),
            runtime_end(356, 1, 340_000, (2, "-", "-", "-", 1)),
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
        ])["rows"]
        self.assertEqual(row["runtime_loads"], [])
        self.assertIn({"ordinal": 1, "reason": "clock-duration-mismatch"},
                      row["runtime_loader_invalid"])

    def test_sampled_sc_interval_contained_by_exact_loader_phase(self):
        result = parse_installer_phases([
            birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
            *runtime_load(356), sc_interval(356, 12, 160_000, 161_000, 210_000, 211_000),
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
        ])
        row, = result["rows"]
        self.assertEqual(row["runtime_sc_intervals"], [{
            "prev_start_100ns": 160_000, "prev_end_100ns": 161_000,
            "start_100ns": 210_000, "end_100ns": 211_000,
            "signature": 123456, "threads": 2, "bound_us": 1200, "donated_us": 200,
            "phase_matches": [{"ordinal": 1, "stage": "snap",
                               "relation": "sampled-sc-contained"}],
        }])
        self.assertEqual(row["runtime_sc_invalid"], [])
        self.assertEqual(result["runtime_sc_overflow"], 0)
        self.assertEqual(result["runtime_sc_unattributed"], 0)
        self.assertEqual(row["loader_ms"], 0.5)
        self.assertEqual(row["runtime_loads"][0]["snap_ms"], 7)

    def test_sc_bracket_requires_both_scan_windows_outside_phase(self):
        cases = (
            ((140_000, 145_000, 235_000, 240_000),
             [{"ordinal": 1, "stage": "snap", "relation": "sampled-sc-bracket"}]),
            # Outer envelope encloses snap, but both observation windows intersect it.
            ((140_000, 155_000, 225_000, 240_000), []),
            # Only part of the phase may contribute to the observed delta.
            ((140_000, 145_000, 180_000, 185_000), []),
        )
        for windows, matches in cases:
            with self.subTest(windows=windows):
                row, = parse_installer_phases([
                    birth(356, 12, 100_000), *runtime_load(356),
                    sc_interval(356, 12, *windows),
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])["rows"]
                interval, = row["runtime_sc_intervals"]
                self.assertEqual(interval["phase_matches"], matches)
                self.assertEqual((interval["bound_us"], interval["donated_us"]), (1200, 200))
                self.assertEqual(row["runtime_sc_invalid"], [])

    def test_nested_loader_phase_matches_reference_one_sc_interval(self):
        outer = runtime_load(356)
        inner = [
            runtime_begin(356, 2, 270_000, "nested.dll"),
            runtime_phase(356, 2, 280_000, "book", 0),
            runtime_phase(356, 2, 290_000, "attach", 0),
            runtime_end(356, 2, 300_000, ("-", "-", 0, 0, 2)),
        ]
        row, = parse_installer_phases([
            birth(356, 12, 100_000), *outer[:4], *inner, *outer[4:],
            sc_interval(356, 12, 281_000, 282_000, 287_000, 288_000,
                        bound_us=250, donated_us=20),
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
        ])["rows"]
        interval, = row["runtime_sc_intervals"]
        self.assertEqual((interval["bound_us"], interval["donated_us"]), (250, 20))
        self.assertCountEqual(interval["phase_matches"], [
            {"ordinal": 1, "stage": "attach", "relation": "sampled-sc-contained"},
            {"ordinal": 2, "stage": "attach", "relation": "sampled-sc-contained"},
        ])
        self.assertEqual(row["runtime_sc_invalid"], [])

    def test_sc_interval_pid_reuse_retains_exact_generation(self):
        result = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356),
            sc_interval(356, 12, 160_000, 161_000, 210_000, 211_000),
            assignment(356, 12, 350_000), terminal(356, 12, 400_000),
            birth(356, 13, 500_000), *runtime_load(356, start=520_000),
            sc_interval(356, 13, 560_000, 561_000, 610_000, 611_000,
                        signature=654321, bound_us=1300),
            assignment(356, 13, 750_000, client_file=3), terminal(356, 13, 800_000),
        ])
        first, second = result["rows"]
        self.assertEqual((first["generation"], second["generation"]), (12, 13))
        first_interval, = first["runtime_sc_intervals"]
        second_interval, = second["runtime_sc_intervals"]
        self.assertEqual((first_interval["signature"], second_interval["signature"]),
                         (123456, 654321))
        self.assertEqual((first_interval["bound_us"], second_interval["bound_us"]), (1200, 1300))
        self.assertEqual(result["runtime_sc_unattributed"], 0)

    def test_sc_intervals_require_exact_pi_pid_generation_and_lifetime(self):
        cases = (
            sc_interval(356, 12, 160_000, 161_000, 210_000, 211_000, pi=18),
            sc_interval(356, 13, 160_000, 161_000, 210_000, 211_000),
            sc_interval(999, 12, 160_000, 161_000, 210_000, 211_000),
            sc_interval(356, 12, 95_000, 101_000, 210_000, 211_000),
            sc_interval(356, 12, 160_000, 161_000, 499_000, 501_000),
        )
        for receipt in cases:
            with self.subTest(receipt=receipt):
                result = parse_installer_phases([
                    birth(356, 12, 100_000), *runtime_load(356), receipt,
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])
                row, = result["rows"]
                self.assertEqual(row["runtime_sc_intervals"], [])
                self.assertTrue(row["runtime_sc_invalid"] or result["runtime_sc_unattributed"])
                self.assertEqual(len(row["runtime_loads"]), 1)

    def test_sc_consecutive_intervals_share_one_endpoint_scan(self):
        row, = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356),
            sc_interval(356, 12, 160_000, 161_000, 190_000, 191_000),
            sc_interval(356, 12, 190_000, 191_000, 210_000, 211_000, bound_us=700),
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
        ])["rows"]
        first, second = row["runtime_sc_intervals"]
        self.assertEqual((first["start_100ns"], first["end_100ns"]),
                         (second["prev_start_100ns"], second["prev_end_100ns"]))
        self.assertEqual((first["bound_us"], second["bound_us"]), (1200, 700))
        self.assertEqual(row["runtime_sc_invalid"], [])

    def test_sc_duplicate_overlapping_or_conflicting_shared_scan_is_refused(self):
        first = sc_interval(356, 12, 160_000, 161_000, 190_000, 191_000)
        cases = (
            first,
            sc_interval(356, 12, 170_000, 171_000, 210_000, 211_000),
            sc_interval(356, 12, 190_000, 191_000, 210_000, 211_000, signature=654321),
            sc_interval(356, 12, 190_000, 191_000, 210_000, 211_000, threads=3),
        )
        for conflicting in cases:
            with self.subTest(conflicting=conflicting):
                row, = parse_installer_phases([
                    birth(356, 12, 100_000), *runtime_load(356), first, conflicting,
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])["rows"]
                self.assertEqual(row["runtime_sc_intervals"], [])
                self.assertTrue(row["runtime_sc_invalid"])
                self.assertEqual(len(row["runtime_loads"]), 1)

    def test_sc_malformed_or_nonmonotonic_receipt_preserves_loader_fields(self):
        cases = (
            sc_interval(356, 12, 161_000, 160_000, 210_000, 211_000),
            sc_interval(356, 12, 160_000, 211_000, 210_000, 212_000),
            sc_interval(356, 12, 160_000, 161_000, 211_000, 210_000),
            sc_interval(356, 12, 160_000, 161_000, 210_000, 211_000, threads=0),
            sc_interval(356, 12, 160_000, 161_000, 210_000, 211_000, bound_us=-1),
            sc_interval(356, 12, 160_000, 161_000, 210_000, 211_000, donated_us=1 << 64),
            sc_interval(356, 12, 160_000, 161_000, 210_000, 211_000).rsplit("/", 1)[0],
        )
        for receipt in cases:
            with self.subTest(receipt=receipt):
                result = parse_installer_phases([
                    birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
                    *runtime_load(356), receipt,
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])
                row, = result["rows"]
                self.assertEqual(row["runtime_sc_intervals"], [])
                self.assertTrue(row["runtime_sc_invalid"] or result["runtime_sc_unattributed"])
                self.assertEqual(row["loader_ms"], 0.5)
                self.assertEqual(len(row["runtime_loads"]), 1)

    def test_sc_overflow_is_bounded_and_keeps_runtime_and_startup_ledgers(self):
        lines = [birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
                 *runtime_load(356)]
        for i in range(128):
            prev = 360_000 + i * 20_000
            current = prev + 20_000
            lines.append(sc_interval(356, 12, prev, prev + 1000, current, current + 1000,
                                     bound_us=400, donated_us=0))
        lines.extend([assignment(356, 12, 350_000), terminal(356, 12, 4_000_000)])
        result = parse_installer_phases(lines, max_rows=1)
        row, = result["rows"]
        self.assertGreater(result["runtime_sc_overflow"], 0)
        self.assertEqual(row["runtime_sc_intervals"], [])
        self.assertEqual(result["runtime_loader_overflow"], 0)
        self.assertEqual(len(row["runtime_loads"]), 1)
        self.assertEqual(result["overflow"], 0)
        self.assertEqual(row["loader_ms"], 0.5)

    def test_sc_phase_reference_budget_keeps_complete_matches_or_none(self):
        lines = [birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
                 *runtime_load(356), *runtime_load(356, ordinal=2)]
        for i in range(9):
            prev = 160_000 + i * 6000
            current = prev + 6000
            lines.append(sc_interval(356, 12, prev, prev + 100, current, current + 100,
                                     bound_us=100, donated_us=10))
        lines.extend([assignment(356, 12, 350_000), terminal(356, 12, 500_000)])
        result = parse_installer_phases(lines, max_rows=1)
        row, = result["rows"]
        self.assertEqual(result["runtime_sc_overflow"], 0)
        self.assertEqual(result["runtime_loader_overflow"], 0)
        self.assertEqual(len(row["runtime_loads"]), 2)
        self.assertEqual(len(row["runtime_sc_intervals"]), 9)
        self.assertEqual([len(interval["phase_matches"]) for interval in row["runtime_sc_intervals"]],
                         [2] * 8 + [0])
        self.assertIn("phase-match-overflow", [error["reason"] for error in row["runtime_sc_invalid"]])
        self.assertEqual(row["loader_ms"], 0.5)

    def test_snap_timing_joins_verified_runtime_envelope_without_changing_older_fields(self):
        base = [birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
                *runtime_load(356), sc_interval(356, 12, 160_000, 161_000, 210_000, 211_000),
                assignment(356, 12, 350_000), terminal(356, 12, 500_000)]
        # The producer may emit the detail separately from its phase marker.
        original, = parse_installer_phases(base)["rows"]
        result = parse_installer_phases([*base, snap_timing(356)])
        row, = result["rows"]
        self.assertEqual(row["runtime_snap_timings"], [{
            "ordinal": 1, "start_100ns": 151_000, "end_100ns": 230_000, "status": 0,
            "dependency_calls": 1, "descriptor_calls": 2, "forwarder_calls": 2,
            "dependency_ticks": 30_000, "descriptor_ticks": 25_000, "other_ticks": 24_000,
        }])
        self.assertEqual(row["runtime_snap_invalid"], [])
        self.assertEqual(result["runtime_snap_overflow"], 0)
        self.assertEqual(result["runtime_snap_unattributed"], 0)
        for field in ("runtime_loads", "runtime_loader_invalid", "runtime_sc_intervals",
                      "runtime_sc_invalid", "loader_ms", "invalid"):
            self.assertEqual(row[field], original[field])

    def test_snap_timing_allows_forwarder_only_dependency_work_and_no_timed_calls(self):
        cases = (
            ((0, 1, 2), (30_000, 25_000, 24_000)),
            ((0, 0, 0), (0, 0, 79_000)),
            ((125, 1, 2), (30_000, 25_000, 24_000)),
        )
        for calls, ticks in cases:
            with self.subTest(calls=calls, ticks=ticks):
                row, = parse_installer_phases([
                    birth(356, 12, 100_000), *runtime_load(356),
                    snap_timing(356, calls=calls, ticks=ticks),
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])["rows"]
                timing, = row["runtime_snap_timings"]
                self.assertEqual((timing["dependency_calls"], timing["descriptor_calls"],
                                  timing["forwarder_calls"]), calls)
                self.assertEqual((timing["dependency_ticks"], timing["descriptor_ticks"],
                                  timing["other_ticks"]), ticks)
                self.assertEqual(row["runtime_snap_invalid"], [])

    def test_snap_timing_failed_snap_agrees_with_final_status(self):
        failed = 0xc0000135
        row, = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356)[:3],
            snap_timing(356, status=failed),
            runtime_end(356, 1, 240_000, (2, 7, "-", "-", 11), status=failed),
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
        ])["rows"]
        timing, = row["runtime_snap_timings"]
        self.assertEqual(timing["status"], failed)
        self.assertEqual(row["runtime_loads"][0]["status"], failed)
        self.assertEqual(row["runtime_snap_invalid"], [])

        # A successful snap can precede a failure in a later loader phase.
        row, = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356)[:-1], snap_timing(356),
            runtime_end(356, 1, 340_000, status=failed),
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
        ])["rows"]
        self.assertEqual(row["runtime_snap_timings"][0]["status"], 0)
        self.assertEqual(row["runtime_loads"][0]["status"], failed)

    def test_snap_timing_pid_and_ordinal_reuse_keeps_exact_child_generation(self):
        result = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356), snap_timing(356),
            assignment(356, 12, 350_000), terminal(356, 12, 400_000),
            birth(356, 13, 500_000), *runtime_load(356, start=520_000),
            snap_timing(356, start=551_000, end=630_000, ticks=(20_000, 30_000, 29_000)),
            assignment(356, 13, 750_000, client_file=3), terminal(356, 13, 800_000),
        ])
        first, second = result["rows"]
        first_timing, = first["runtime_snap_timings"]
        second_timing, = second["runtime_snap_timings"]
        self.assertEqual((first["generation"], second["generation"]), (12, 13))
        self.assertEqual((first_timing["ordinal"], second_timing["ordinal"]), (1, 1))
        self.assertEqual((first_timing["start_100ns"], second_timing["start_100ns"]),
                         (151_000, 551_000))
        self.assertEqual((first_timing["dependency_ticks"], second_timing["dependency_ticks"]),
                         (30_000, 20_000))
        self.assertEqual(result["runtime_snap_unattributed"], 0)

    def test_snap_timing_refuses_duplicate_or_malformed_duplicate_receipts(self):
        valid = snap_timing(356)
        for conflicting in (valid, snap_timing(356, result="clock"),
                            valid.rsplit("/", 1)[0],
                            snap_timing(356, start=0, end=0, result="clock"),
                            "[ldr-snap-timing] n=1 pid=0x164 incomplete"):
            with self.subTest(conflicting=conflicting):
                result = parse_installer_phases([
                    birth(356, 12, 100_000), *runtime_load(356), valid, conflicting,
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])
                row, = result["rows"]
                self.assertEqual(row["runtime_snap_timings"], [])
                self.assertTrue(row["runtime_snap_invalid"])
                self.assertEqual(len(row["runtime_loads"]), 1)

    def test_snap_timing_requires_exact_legacy_snap_envelope(self):
        cases = (
            snap_timing(999),
            snap_timing(356, ordinal=2),
            snap_timing(356, start=149_999, ticks=(30_000, 25_000, 25_001)),
            snap_timing(356, end=229_999, ticks=(30_000, 25_000, 23_999)),
            snap_timing(356, end=230_001, ticks=(30_000, 25_000, 24_001)),
            snap_timing(356, start=230_001, end=230_000, ticks=(0, 0, 0)),
            snap_timing(356, start=0, ticks=(30_000, 25_000, 175_000)),
            snap_timing(356, status=0xc0000135),
        )
        for receipt in cases:
            with self.subTest(receipt=receipt):
                result = parse_installer_phases([
                    birth(356, 12, 100_000), *runtime_load(356), receipt,
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])
                row, = result["rows"]
                self.assertEqual(row["runtime_snap_timings"], [])
                self.assertTrue(row["runtime_snap_invalid"] or result["runtime_snap_unattributed"])
                self.assertEqual(len(row["runtime_loads"]), 1)

    def test_snap_timing_without_valid_legacy_snap_is_never_attributed(self):
        cases = (
            [],
            [runtime_begin(356, 1, 120_000),
             runtime_phase(356, 1, 150_000, "map", 2),
             runtime_end(356, 1, 160_000, (2, "-", "-", "-", 3), status=0xc0000135)],
            runtime_load(356)[:-1],
        )
        for receipts in cases:
            with self.subTest(receipts=receipts):
                result = parse_installer_phases([
                    birth(356, 12, 100_000), *receipts, snap_timing(356),
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])
                row, = result["rows"]
                self.assertEqual(row["runtime_snap_timings"], [])
                self.assertTrue(row["runtime_snap_invalid"] or result["runtime_snap_unattributed"])

    def test_snap_timing_rejects_inconsistent_partitions_counts_and_bounds(self):
        cases = (
            snap_timing(356, ticks=(30_000, 25_000, 23_999)),
            snap_timing(356, ticks=(30_000, 25_000, 24_001)),
            snap_timing(356, calls=(126, 1, 2)),
            snap_timing(356, calls=(1, 0, 2), ticks=(30_000, 0, 49_000)),
            snap_timing(356, calls=(0, 2, 0)),
            snap_timing(356, calls=(1, 0, 0)),
            snap_timing(356, calls=(-1, 2, 2)),
            snap_timing(356, ticks=(1 << 64, 25_000, 24_000)),
            snap_timing(356, status=1 << 32),
            snap_timing(356) + "/0x1",
        )
        for receipt in cases:
            with self.subTest(receipt=receipt):
                result = parse_installer_phases([
                    birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
                    *runtime_load(356), receipt,
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])
                row, = result["rows"]
                self.assertEqual(row["runtime_snap_timings"], [])
                self.assertTrue(row["runtime_snap_invalid"] or result["runtime_snap_unattributed"])
                self.assertEqual(row["loader_ms"], 0.5)
                self.assertEqual(len(row["runtime_loads"]), 1)

    def test_snap_timing_native_errors_are_unclassified_without_partial_buckets(self):
        for reason in ("clock", "order", "budget", "envelope"):
            with self.subTest(reason=reason):
                row, = parse_installer_phases([
                    birth(356, 12, 100_000), *runtime_load(356),
                    snap_timing(356, start=0, result=reason),
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])["rows"]
                self.assertEqual(row["runtime_snap_timings"], [])
                self.assertIn({"ordinal": 1, "reason": "result-" + reason},
                              row["runtime_snap_invalid"])
                self.assertEqual(len(row["runtime_loads"]), 1)

    def test_snap_timing_ambiguous_lifetime_never_joins_pid_only_detail(self):
        result = parse_installer_phases([
            birth(356, 12, 100_000), birth(356, 13, 110_000),
            *runtime_load(356), snap_timing(356),
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
            assignment(356, 13, 360_000, client_file=3), terminal(356, 13, 550_000),
        ])
        self.assertTrue(all(not row["runtime_snap_timings"] for row in result["rows"]))
        self.assertGreater(result["runtime_snap_unattributed"], 0)

    def test_snap_timing_overflow_remains_separate_from_older_ledgers(self):
        lines = [birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
                 *runtime_load(356), sc_interval(356, 12, 160_000, 161_000, 210_000, 211_000)]
        lines.extend(snap_timing(356, ordinal=ordinal) for ordinal in range(1, 257))
        lines.extend([assignment(356, 12, 350_000), terminal(356, 12, 500_000)])
        result = parse_installer_phases(lines, max_rows=1)
        row, = result["rows"]
        self.assertGreater(result["runtime_snap_overflow"], 0)
        self.assertEqual(row["runtime_snap_timings"], [])
        self.assertEqual(result["runtime_loader_overflow"], 0)
        self.assertEqual(result["runtime_sc_overflow"], 0)
        self.assertEqual(len(row["runtime_loads"]), 1)
        self.assertEqual(len(row["runtime_sc_intervals"]), 1)
        self.assertEqual(result["overflow"], 0)
        self.assertEqual(row["loader_ms"], 0.5)

    def test_dependency_timing_partitions_verified_snap_without_changing_parent(self):
        base = [birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
                *runtime_load(356), sc_interval(356, 12, 160_000, 161_000, 210_000, 211_000),
                assignment(356, 12, 350_000), terminal(356, 12, 500_000)]
        parent = snap_timing(356)
        original, = parse_installer_phases([*base, parent])["rows"]
        result = parse_installer_phases([dependency_timing(), *base, parent])
        row, = result["rows"]
        self.assertEqual(original["runtime_dependency_timings"], [])
        self.assertEqual(original["runtime_dependency_invalid"], [])
        self.assertEqual(row["runtime_dependency_timings"], [{
            "ordinal": 1, "start_100ns": 151_000, "end_100ns": 230_000, "status": 0,
            "map_calls": 1, "prepare_calls": 2, "map_ticks": 10_000,
            "prepare_ticks": 15_000, "other_ticks": 5_000,
        }])
        self.assertEqual(row["runtime_dependency_invalid"], [])
        self.assertEqual(result["runtime_dependency_overflow"], 0)
        self.assertEqual(result["runtime_dependency_unattributed"], 0)
        for field in ("runtime_snap_timings", "runtime_snap_invalid", "runtime_loads",
                      "runtime_sc_intervals", "loader_ms", "invalid"):
            self.assertEqual(row[field], original[field])

        status = 0xc0000135
        failed, = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356)[:3],
            snap_timing(356, status=status), dependency_timing(),
            runtime_end(356, 1, 240_000, (2, 7, "-", "-", 11), status=status),
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
        ])["rows"]
        timing, = failed["runtime_dependency_timings"]
        self.assertEqual(timing["status"], status)

    def test_dependency_timing_allows_zero_duration_forwarders_and_unmeasured_work(self):
        cases = (
            ((0, 2, 2), (30_000, 25_000, 24_000), (0, 128), (0, 0, 30_000)),
            ((1, 2, 2), (30_000, 25_000, 24_000), (0, 0), (0, 0, 30_000)),
            ((0, 2, 0), (0, 25_000, 54_000), (0, 0), (0, 0, 0)),
        )
        for parent_calls, parent_ticks, calls, ticks in cases:
            with self.subTest(calls=calls, ticks=ticks):
                parent = snap_timing(356, calls=parent_calls, ticks=parent_ticks)
                row, = parse_installer_phases([
                    birth(356, 12, 100_000), *runtime_load(356),
                    parent, dependency_timing(calls=calls, ticks=ticks),
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])["rows"]
                timing, = row["runtime_dependency_timings"]
                self.assertEqual((timing["map_calls"], timing["prepare_calls"]), calls)
                self.assertEqual((timing["map_ticks"], timing["prepare_ticks"],
                                  timing["other_ticks"]), ticks)
                self.assertEqual(row["runtime_dependency_invalid"], [])

    def test_dependency_timing_pid_and_ordinal_reuse_keeps_parent_generation(self):
        result = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356), snap_timing(356),
            assignment(356, 12, 350_000), terminal(356, 12, 400_000),
            birth(356, 13, 500_000), *runtime_load(356, start=520_000),
            dependency_timing(),
            dependency_timing(end=630_000, calls=(2, 1), ticks=(12_000, 6_000, 2_000)),
            snap_timing(356, start=551_000, end=630_000, ticks=(20_000, 30_000, 29_000)),
            assignment(356, 13, 750_000, client_file=3), terminal(356, 13, 800_000),
        ])
        first, second = result["rows"]
        first_timing, = first["runtime_dependency_timings"]
        second_timing, = second["runtime_dependency_timings"]
        self.assertEqual((first["generation"], second["generation"]), (12, 13))
        self.assertEqual((first_timing["ordinal"], second_timing["ordinal"]), (1, 1))
        self.assertEqual((first_timing["start_100ns"], second_timing["start_100ns"]),
                         (151_000, 551_000))
        self.assertEqual((first_timing["map_ticks"], second_timing["map_ticks"]), (10_000, 12_000))

    def test_dependency_timing_invalid_detail_preserves_valid_parent(self):
        cases = (
            dependency_timing().rsplit("/", 1)[0],
            dependency_timing(ticks=(10_000, 15_000, 4_999)),
            dependency_timing(ticks=(10_000, 15_000, 5_001)),
            dependency_timing(calls=(127, 2)),
            dependency_timing(calls=(0, 2)),
            dependency_timing(calls=(1, 0)),
            dependency_timing(calls=(-1, 2)),
            dependency_timing(ticks=(1 << 64, 15_000, 5_000)),
            dependency_timing(result="clock") + " calls=1/2 ticks=0x1/0x2/0x3",
        )
        base = [birth(356, 12, 100_000), *runtime_load(356),
                assignment(356, 12, 350_000), terminal(356, 12, 500_000)]
        parent = snap_timing(356)
        original, = parse_installer_phases([*base, parent])["rows"]
        for detail in cases:
            with self.subTest(detail=detail):
                row, = parse_installer_phases([*base, parent, detail])["rows"]
                self.assertEqual(row["runtime_dependency_timings"], [])
                self.assertTrue(any(issue["ordinal"] == 1 and issue["reason"]
                                    for issue in row["runtime_dependency_invalid"]))
                self.assertEqual(row["runtime_snap_timings"], original["runtime_snap_timings"])
                self.assertEqual(row["runtime_snap_invalid"], [])

    def test_dependency_timing_calls_require_parent_dependency_or_forwarder(self):
        parent = snap_timing(356, calls=(0, 2, 0), ticks=(0, 25_000, 54_000))
        row, = parse_installer_phases([
            birth(356, 12, 100_000), *runtime_load(356),
            parent, dependency_timing(calls=(1, 1), ticks=(0, 0, 0)),
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
        ])["rows"]
        self.assertEqual(row["runtime_dependency_timings"], [])
        self.assertTrue(row["runtime_dependency_invalid"])
        self.assertEqual(len(row["runtime_snap_timings"]), 1)

    def test_dependency_timing_native_error_preserves_parent_and_has_no_buckets(self):
        for reason in ("clock", "order", "budget", "envelope"):
            with self.subTest(reason=reason):
                row, = parse_installer_phases([
                    birth(356, 12, 100_000), *runtime_load(356),
                    snap_timing(356), dependency_timing(result=reason),
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])["rows"]
                self.assertEqual(row["runtime_dependency_timings"], [])
                self.assertEqual(row["runtime_dependency_invalid"],
                                 [{"ordinal": 1, "reason": "result-" + reason}])
                self.assertEqual(len(row["runtime_snap_timings"]), 1)
                self.assertEqual(row["runtime_snap_invalid"], [])

    def test_dependency_timing_requires_unique_verified_parent_snap(self):
        parent = snap_timing(356)
        detail = dependency_timing()
        cases = (
            [*runtime_load(356), detail],
            [*runtime_load(356)[:-1], detail],
            [*runtime_load(356), snap_timing(356, end=230_001, ticks=(30_000, 25_000, 24_001)), detail],
            [*runtime_load(356), parent, detail, parent],
        )
        for receipts in cases:
            with self.subTest(receipts=receipts):
                row, = parse_installer_phases([
                    birth(356, 12, 100_000), *receipts,
                    assignment(356, 12, 350_000), terminal(356, 12, 500_000),
                ])["rows"]
                self.assertEqual(row["runtime_snap_timings"], [])
                self.assertEqual(row["runtime_dependency_timings"], [])

        result = parse_installer_phases([
            birth(356, 12, 100_000), birth(356, 13, 110_000), *runtime_load(356), parent, detail,
            assignment(356, 12, 350_000), terminal(356, 12, 500_000),
            assignment(356, 13, 360_000, client_file=3), terminal(356, 13, 550_000),
        ])
        self.assertTrue(all(not row["runtime_dependency_timings"] for row in result["rows"]))
        self.assertGreater(result["runtime_dependency_unattributed"], 0)

    def test_dependency_timing_requires_matching_pid_ordinal_and_snap_end(self):
        base = [birth(356, 12, 100_000), *runtime_load(356), snap_timing(356),
                assignment(356, 12, 350_000), terminal(356, 12, 500_000)]
        for detail in (dependency_timing(999), dependency_timing(ordinal=2),
                       dependency_timing(end=229_999), dependency_timing(end=230_001)):
            with self.subTest(detail=detail):
                result = parse_installer_phases([*base, detail])
                row, = result["rows"]
                self.assertEqual(row["runtime_dependency_timings"], [])
                self.assertTrue(row["runtime_dependency_invalid"]
                                or result["runtime_dependency_unattributed"])
                self.assertEqual(len(row["runtime_snap_timings"]), 1)

    def test_dependency_timing_refuses_duplicate_or_malformed_duplicate(self):
        base = [birth(356, 12, 100_000), *runtime_load(356), snap_timing(356),
                assignment(356, 12, 350_000), terminal(356, 12, 500_000)]
        detail = dependency_timing()
        for duplicate in (detail, detail.rsplit("/", 1)[0], dependency_timing(result="clock"),
                          detail.split(" end=", 1)[0]):
            with self.subTest(duplicate=duplicate):
                row, = parse_installer_phases([*base, detail, duplicate])["rows"]
                self.assertEqual(row["runtime_dependency_timings"], [])
                self.assertTrue(row["runtime_dependency_invalid"])
                self.assertEqual(len(row["runtime_snap_timings"]), 1)
                self.assertEqual(row["runtime_snap_invalid"], [])

    def test_dependency_timing_overflow_does_not_discard_the_parent_or_older_ledgers(self):
        lines = [birth(356, 12, 100_000), loader_pair(356, 105_000, 110_000),
                 *runtime_load(356), snap_timing(356),
                 sc_interval(356, 12, 160_000, 161_000, 210_000, 211_000),
                 assignment(356, 12, 350_000), terminal(356, 12, 500_000)]
        lines.extend(dependency_timing(ordinal=ordinal) for ordinal in range(1, 257))
        result = parse_installer_phases(lines, max_rows=1)
        row, = result["rows"]
        self.assertGreater(result["runtime_dependency_overflow"], 0)
        self.assertEqual(row["runtime_dependency_timings"], [])
        for key in ("overflow", "runtime_loader_overflow", "runtime_snap_overflow", "runtime_sc_overflow"):
            self.assertEqual(result[key], 0)
        for key in ("runtime_loads", "runtime_snap_timings", "runtime_sc_intervals"):
            self.assertEqual(len(row[key]), 1)
        self.assertEqual(row["loader_ms"], 0.5)


if __name__ == "__main__":
    unittest.main()
