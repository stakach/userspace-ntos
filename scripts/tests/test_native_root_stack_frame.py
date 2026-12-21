"""Parser checks for the native root-stack frame gate."""

import contextlib
import io
import unittest
from unittest import mock

from scripts.check_native_root_stack_frame import (
    MAX_IMAGE_FRAME_BYTES,
    SERVICE_LOOP_FUNCTIONS,
    TOP_FRAMES_SUM_BYTES,
    STATIC_DEPTH_TARGET,
    deepest_resolved_path,
    report_static_depth,
    resolved_calls,
    static_call_targets,
    check_image_budget,
    check_named_budget,
    frame_bytes_from_disassembly,
    image_frames,
    measure_image,
)


class NativeRootStackFrameTests(unittest.TestCase):
    def test_sums_page_probes_and_final_reservation(self):
        asm = """
 10000cb3cd1: 55                    push   %rbp
 10000cb3cde: 48 81 ec 00 10 00 00  sub    $0x1000,%rsp
 10000cb3ce5: 48 c7 04 24 00 00 00  movq   $0x0,(%rsp)
 10000cb3ced: 48 81 ec 00 10 00 00  sub    $0x1000,%rsp
 10000cb3cf4: 48 c7 04 24 00 00 00  movq   $0x0,(%rsp)
 10000cb3cfc: 48 81 ec 00 10 00 00  sub    $0x1000,%rsp
 10000cb3d03: 48 c7 04 24 00 00 00  movq   $0x0,(%rsp)
 10000cb3d0b: 48 81 ec c8 09 00 00  sub    $0x9c8,%rsp
 10000cb3d12: 49 89 d6              mov    %rdx,%r14
"""
        self.assertEqual(frame_bytes_from_disassembly(asm), 0x39C8)

    def test_rejects_an_unknown_prologue(self):
        with self.assertRaisesRegex(RuntimeError, "no recognized stack reservation"):
            frame_bytes_from_disassembly("1000: 55 push %rbp")

    def test_counts_looped_stack_probes_before_the_body(self):
        # Exact KVM 46935023881 faulted at the repeated store in this prologue.
        asm = """
 1000086acac: 49 89 e3              mov    %rsp,%r11
 1000086acaf: 49 81 eb 00 b0 00 00  sub    $0xb000,%r11
 1000086acb6: 48 81 ec 00 10 00 00  sub    $0x1000,%rsp
 1000086acbd: 48 c7 04 24 00 00 00  movq   $0x0,(%rsp)
 1000086acc5: 4c 39 dc              cmp    %r11,%rsp
 1000086acc8: 75 ec                 jne    1000086acb6
 1000086acca: 48 81 ec 58 02 00 00  sub    $0x258,%rsp
 1000086acd1: 48 b8 b0 00 89 01 00  movabs $0x100018900b0,%rax
"""
        self.assertEqual(frame_bytes_from_disassembly(asm), 0xB258)


# Two functions as GNU objdump lists them: a looped-probe frame and a small leaf frame.
IMAGE_LISTING = """
000001000085d238 <ntos_executive::win32k_glue::win32k_dispatch_wide_observed_inner>:
 1000085d238:	55                   	push   %rbp
 1000085d239:	48 89 e5             	mov    %rsp,%rbp
 1000085d245:	49 89 e3             	mov    %rsp,%r11
 1000085d248:	49 81 eb 00 00 01 00 	sub    $0x10000,%r11
 1000085d24f:	48 81 ec 00 10 00 00 	sub    $0x1000,%rsp
 1000085d256:	48 c7 04 24 00 00 00 	movq   $0x0,(%rsp)
 1000085d25e:	4c 39 dc             	cmp    %r11,%rsp
 1000085d261:	75 ec                	jne    1000085d24f <ntos_executive::win32k_glue::win32k_dispatch_wide_observed_inner+0x17>
 1000085d263:	48 81 ec 68 05 00 00 	sub    $0x568,%rsp
 1000085d26a:	48 89 cb             	mov    %rcx,%rbx

000001000085d300 <core::fmt::write>:
 1000085d300:	55                   	push   %rbp
 1000085d301:	48 81 ec 88 00 00 00 	sub    $0x88,%rsp
 1000085d308:	48 89 cb             	mov    %rcx,%rbx

000001000085d400 <leaf>:
 1000085d400:	c3                   	ret
"""


class NativeImageFrameBudgetTests(unittest.TestCase):
    def test_every_function_in_a_listing_is_measured_by_name(self):
        frames = image_frames(IMAGE_LISTING.splitlines(True))
        self.assertEqual(frames, {
            "ntos_executive::win32k_glue::win32k_dispatch_wide_observed_inner": 0x10568,
            "core::fmt::write": 0x88,
            "leaf": 0,
        })

    def test_frames_within_the_budget_pass(self):
        frames = image_frames(IMAGE_LISTING.splitlines(True))
        self.assertEqual(check_image_budget(frames, top=2, max_frame=0x10568,
                                            top_sum=0x10568 + 0x88), [])

    def test_a_lowered_budget_fails_on_the_largest_frame_and_the_top_sum(self):
        # RED: the KVM 47996601776 faulting frame against a budget lowered below it.
        frames = image_frames(IMAGE_LISTING.splitlines(True))
        failures = check_image_budget(frames, top=2, max_frame=0x10000, top_sum=0x10000)
        self.assertEqual(len(failures), 2)
        self.assertIn("win32k_dispatch_wide_observed_inner", failures[0])
        self.assertIn("top-2 frames total 67056 bytes exceeds 65536", failures[1])

    def test_the_step1_image_fails_the_ratcheted_budget(self):
        # RED: the #703 step 1 image, largest 343,608 and top 16 together 3,279,488 bytes.
        frames = {"run_root_maintenance": 343_608, "rest_of_top_16": 3_279_488 - 343_608}
        failures = check_image_budget(frames)
        self.assertEqual(len(failures), 2)
        self.assertGreater(343_608, MAX_IMAGE_FRAME_BYTES)
        self.assertGreater(3_279_488, TOP_FRAMES_SUM_BYTES)

    def test_the_step2_image_fails_the_ratcheted_budget(self):
        # RED: the #703 step 2 image, largest 233,544 and top 16 together 2,603,072 bytes.
        frames = {"run_ordinary_gui_copyout": 233_544, "rest_of_top_16": 2_603_072 - 233_544}
        self.assertEqual(len(check_image_budget(frames)), 2)

    def test_the_step3_image_fails_both_ratcheted_budgets(self):
        # RED: the #703 step 3 image kept its largest frame but summed 1,304,800 bytes.
        rest = [80_428] * 14 + [1_304_800 - 98_376 - 14 * 80_428]
        frames = {"nt_privilege_check": 98_376} | {f"top_{i}": size for i, size in enumerate(rest)}
        failures = check_image_budget(frames)
        self.assertEqual(len(failures), 2)
        self.assertGreater(98_376, MAX_IMAGE_FRAME_BYTES)
        self.assertGreater(1_304_800, TOP_FRAMES_SUM_BYTES)

    def test_a_new_large_frame_entering_the_top_fails_the_sum(self):
        frames = image_frames(IMAGE_LISTING.splitlines(True))
        frames["new::scratch_buffer_on_stack"] = 0x8000
        self.assertEqual(check_image_budget(frames, top=2, max_frame=0x10568,
                                            top_sum=0x10568 + 0x88),
                         [f"top-2 frames total {0x10568 + 0x8000} bytes exceeds {0x10568 + 0x88}"])


class StaticRootDepthTests(unittest.TestCase):
    def test_direct_and_absolute_register_calls_with_clobber_controls(self):
        asm = """
 1000: e8 00 00 00 00 call 2000 <direct>
 1005: 48 b8 00 30 00 00 00 00 00 00 movabs $0x3000,%rax
 100f: 48 89 df mov %rbx,%rdi
 1012: ff d0 call *%rax
 1014: ff d0 call *%rax
 1016: 48 b8 00 30 00 00 00 00 00 00 movabs $0x3000,%rax
 1020: b0 01 mov $0x1,%al
 1022: ff d0 call *%rax
 1024: 49 ba 00 40 00 00 00 00 00 00 movabs $0x4000,%r10
 102e: 45 89 c2 mov %r8d,%r10d
 1031: 41 ff d2 call *%r10
 1034: 48 b8 00 50 00 00 00 00 00 00 movabs $0x5000,%rax
 103e: 48 f7 e3 mul %rbx
 1041: ff d0 call *%rax
 1043: ff 50 08 call *0x8(%rax)
 1046: 48 b8 00 60 00 00 00 00 00 00 movabs $0x6000,%rax
 1050: 48 0f b1 d3 cmpxchg %rdx,%rbx
 1054: ff d0 call *%rax
"""
        self.assertEqual(static_call_targets(asm.splitlines()),
                         [0x2000, 0x3000, None, None, None, None, None, None])

    def test_prefixed_calls_count_as_unknown_and_prefixed_jumps_invalidate(self):
        asm = """
 1000: 48 b8 00 20 00 00 00 00 00 00 movabs $0x2000,%rax
 100a: 3e ff d0 notrack call *%rax
 100d: f2 e8 00 00 00 00 bnd call 2000 <direct>
 1013: 48 ff d0 rex.W call *%rax
 1016: f2 eb 0a bnd jmp 1023 <example+0x23>
 1019: 48 b8 00 20 00 00 00 00 00 00 movabs $0x2000,%rax
 1023: ff d0 call *%rax
 1025: e8 00 00 00 00 call 2000 <direct>
"""
        self.assertEqual(static_call_targets(asm.splitlines()), [None, None, None, None, 0x2000])

    def test_branch_targets_invalidate_a_linear_constant(self):
        asm = """
 1000: 75 0a jne 100c <example+0xc>
 1002: 48 b8 00 20 00 00 00 00 00 00 movabs $0x2000,%rax
 100c: ff d0 call *%rax
 100e: 48 b8 00 30 00 00 00 00 00 00 movabs $0x3000,%rax
 1018: eb 02 jmp 101c <example+0x1c>
 101a: 90 nop
 101c: ff d0 call *%rax
"""
        self.assertEqual(static_call_targets(asm.splitlines()), [None, None])

    def test_exact_symbol_entry_calls_and_frames_from_same_listing(self):
        listing = IMAGE_LISTING
        listing += """
000001000085d500 <_start>:
 1000085d500: 48 81 ec 00 01 00 00  sub $0x100,%rsp
 1000085d507: 48 b8 38 d2 85 00 01  movabs $0x1000085d238,%rax
 1000085d50e: 00 00 00
 1000085d511: ff d0 call *%rax
 1000085d513: e8 00 00 00 00 call 1000085d301 <core::fmt::write+1>
 1000085d518: ff d0 call *%rax
"""
        entries, sites = {}, {}
        frames = image_frames(listing.splitlines(True), sites, entries)
        self.assertEqual(frames["_start"], 0x100)
        self.assertEqual(frames[STATIC_DEPTH_TARGET], 0x10568)
        edges, total, unresolved = resolved_calls(entries, sites)
        self.assertEqual(edges[0x1000085d500], {0x1000085d238})
        self.assertEqual((total, unresolved), (3, 2))
        path, _, _ = deepest_resolved_path(entries, edges, 0x1000085d500, 0x1000085d238)
        self.assertEqual(path, [0x1000085d500, 0x1000085d238])

    def test_deeper_static_path_avoids_reentry_and_unreachable_branch(self):
        entries = {1: ("_start", 10), 2: ("short", 20), 3: ("deep", 50),
                   4: ("nested", 40), 5: (STATIC_DEPTH_TARGET, 30), 6: ("dead", 10000)}
        edges = {1: {2, 3, 6}, 2: {5}, 3: {4}, 4: {1, 3, 5}, 6: {6}}
        path, examined, truncated = deepest_resolved_path(entries, edges, 1, 5)
        self.assertEqual(path, [1, 3, 4, 5])
        self.assertGreater(examined, 0)
        self.assertFalse(truncated)

    def test_weighted_seed_finds_a_deep_path_despite_a_reentrant_dfs_trap(self):
        entries = {1: ("_start", 10), 2: ("trap", 1000), 3: ("trap_inner", 900),
                   4: ("short", 5), 5: ("deep", 30), 6: ("deeper", 40),
                   7: ("deepest", 50), 8: (STATIC_DEPTH_TARGET, 20)}
        # The trap has reverse reachability through _start, but combining its
        # prefix/suffix would re-enter _start. The longer disjoint path must win
        # even before bounded DFS can escape that high-weight branch.
        edges = {1: {2, 4, 5}, 2: {3, 1}, 3: {2}, 4: {8}, 5: {6}, 6: {7}, 7: {8}}
        path, examined, truncated = deepest_resolved_path(entries, edges, 1, 8, budget=0)
        self.assertEqual(path, [1, 5, 6, 7, 8])
        self.assertEqual(examined, 0)
        self.assertTrue(truncated)
        self.assertEqual(len(path), len(set(path)))
        self.assertTrue(all(child in edges[parent] for parent, child in zip(path, path[1:])))

    def test_weighted_seed_prefers_heavier_equal_distance_prefixes_and_suffixes(self):
        entries = {1: ("_start", 10), 2: ("small_prefix", 1), 3: ("large_prefix", 20),
                   4: ("pivot", 10), 5: (STATIC_DEPTH_TARGET, 10),
                   6: ("small_suffix", 1), 7: ("large_suffix", 30)}
        edges = {1: {2, 3}, 2: {4}, 3: {4}, 4: {6, 7}, 6: {5}, 7: {5}}
        path, examined, truncated = deepest_resolved_path(entries, edges, 1, 5, budget=0)
        self.assertEqual(path, [1, 3, 4, 7, 5])
        self.assertEqual(examined, 0)
        self.assertTrue(truncated)

    def test_exhausted_budget_still_reports_a_concrete_resolved_path(self):
        entries = {1: ("_start", 10), 2: ("middle", 20), 3: (STATIC_DEPTH_TARGET, 30)}
        path, examined, truncated = deepest_resolved_path(entries, {1: {2}, 2: {3}}, 1, 3, budget=0)
        self.assertEqual(path, [1, 2, 3])
        self.assertEqual(examined, 0)
        self.assertTrue(truncated)
        self.assertEqual(deepest_resolved_path(entries, {1: {2}}, 1, 3), (None, 0, False))

    def test_warning_reports_measured_uncertainty_and_headroom_without_gate_failure(self):
        entries = {1: ("_start", 100), 2: (STATIC_DEPTH_TARGET, 200), 3: ("other", 10)}
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            report_static_depth(entries, {1: [2, None, 7]}, budget=0)
        text = output.getvalue()
        self.assertIn("2/3 parsed call sites unresolved (66.7%)", text)
        self.assertIn("300 bytes of prologue reservations", text)
        self.assertIn("1048276 bytes estimated headroom", text)
        self.assertIn("search budget reached", text)
        self.assertIn("may combine infeasible branches", text)
        self.assertIn("_start (100) -> " + STATIC_DEPTH_TARGET + " (200)", text)
        for incomplete, sites in [({1: entries[1]}, {}), (entries, {1: [3]})]:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                report_static_depth(incomplete, sites)
            self.assertIn("depth unavailable", output.getvalue())

    def test_no_parsed_calls_reports_unavailable(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            report_static_depth({1: ("_start", 100), 2: (STATIC_DEPTH_TARGET, 200)}, {})
        self.assertIn("no parsed call sites", output.getvalue())
        self.assertNotIn("0.0%", output.getvalue())

    def test_optional_parser_or_report_failure_does_not_fail_frame_measurement(self):
        expected = image_frames(IMAGE_LISTING.splitlines(True))
        for failing_function in ("static_call_targets", "report_static_depth"):
            with self.subTest(failing_function=failing_function):
                process = mock.MagicMock()
                process.__enter__.return_value.stdout = IMAGE_LISTING.splitlines(True)
                process.__enter__.return_value.returncode = 0
                output = io.StringIO()
                with mock.patch("scripts.check_native_root_stack_frame.subprocess.Popen",
                                return_value=process), mock.patch(
                    "scripts.check_native_root_stack_frame." + failing_function,
                    side_effect=ValueError("optional analysis failed"),
                ), contextlib.redirect_stdout(output):
                    self.assertEqual(measure_image("image", "objdump"), expected)
                self.assertIn("depth unavailable", output.getvalue())


class ServiceLoopFrameBudgetTests(unittest.TestCase):
    # Historical measurements use exact symbols: adding a newly gated function must not
    # silently reassign the old measurements to different functions.
    # #703 step 1 measured these frames on the CI-identical build of the faulting image.
    STEP1_FRAMES = {
        "ntos_executive::service_sec_image::component_resume::maintenance::run_root_maintenance": 343_608,
        "ntos_executive::service_sec_image::component_terminal::drain_for": 337_416,
        "ntos_executive::service_sec_image::component_resume::execute::run_receive": 297_448,
        "ntos_executive::service_sec_image::component_resume::execute::finish_hosted_resume": 249_384,
    }
    # #703 step 2 left these in-loop frames over the budget; the rest were within.
    STEP2_FRAMES = dict.fromkeys(SERVICE_LOOP_FUNCTIONS, 0x1000) | {
        "ntos_executive::service_sec_image::component_resume::maintenance::run_root_maintenance": 51_880,
        "ntos_executive::service_sec_image::component_terminal::drain_for": 1_320,
        "ntos_executive::service_sec_image::component_resume::execute::run_receive": 44_088,
        "ntos_executive::service_sec_image::component_resume::execute::finish_hosted_resume": 17_336,
        "ntos_executive::service_sec_image::run_ordinary_gui_copyout": 233_544,
        "ntos_executive::service_sec_image::component_terminal::retain_callback_transfer": 174_584,
        "ntos_executive::service_sec_image::component_resume::maintenance::transfer_callback_terminal": 176_008,
        "ntos_executive::service_sec_image::component_terminal::retire_acknowledged": 136_744,
        "ntos_executive::service_sec_image::component_terminal::deliver_output_stage": 122_936,
        "ntos_executive::service_sec_image::component_resume::execute::rearm_reparked": 86_296,
        "ntos_executive::service_sec_image::component_resume::execute::run_hosted": 146_744,
        "ntos_executive::service_sec_image::component_resume::execute::resume_gui_copyout": 119_880,
        "ntos_executive::service_sec_image::nested_restore_owner::run_one": 103_704,
        "ntos_executive::service_sec_image::nested_restore_owner::retain": 219_064,
        "ntos_executive::service_sec_image::nested_restore_owner::transfer_nested_repark": 232_072,
    }
    # #703 step 3 left these loop-reachable frames over the budget. The completion
    # initializer did not exist yet; its work was inlined into deliver.
    STEP3_FRAMES = dict.fromkeys(SERVICE_LOOP_FUNCTIONS, 0x1000) | {
        "<ntos_executive::service_sec_image::kernel_provider_activation::CompletionDeliveryPass>::deliver": 86_120,
        "ntos_executive::service_sec_image::kernel_provider_activation::initialize_accepted_completion": 4_096,
        "ntos_executive::service_sec_image::spawn_requested_tp_worker": 76_808,
        "ntos_executive::spawn_hosted_thread": 75_640,
        "ntos_executive::spawn_hosted_thread_mechanism": 69_496,
        "ntos_executive::win32k_glue::win32k_dispatch_wide_observed_inner": 66_920,
        "ntos_executive::service_sec_image::kernel_provider_activation::redrive_ready_completions_inner"
        "::<ntos_executive::service_sec_image::kernel_provider_activation::redrive_ready_completions::{closure#0}>": 66_296,
    }

    def test_the_step1_service_loop_frames_fail_the_budget(self):
        # RED: every frame of the KVM 47996601776 chain is over the per-function budget.
        frames = dict.fromkeys(SERVICE_LOOP_FUNCTIONS, 0x1000) | self.STEP1_FRAMES
        failures = check_named_budget(frames)
        self.assertEqual(len(failures), 4)
        self.assertIn("run_root_maintenance frame 343608 bytes exceeds 65536", failures[0])

    def test_the_step2_service_loop_frames_fail_the_budget(self):
        # RED: the eleven step 2 frames over 64 KiB, and none of the four it fixed.
        failures = check_named_budget(self.STEP2_FRAMES)
        self.assertEqual(len(failures), 11)
        self.assertIn("run_ordinary_gui_copyout frame 233544 bytes exceeds 65536", failures[0])

    def test_the_step3_service_loop_frames_fail_the_budget(self):
        # RED: the six loop-reachable step 3 frames over 64 KiB.
        failures = check_named_budget(self.STEP3_FRAMES)
        self.assertEqual(len(failures), 6)
        self.assertIn("CompletionDeliveryPass>::deliver frame 86120 bytes exceeds 65536",
                      failures[0])

    def test_frames_within_the_budget_pass(self):
        frames = dict.fromkeys(SERVICE_LOOP_FUNCTIONS, 64 * 1024)
        frames["unrelated::large"] = 0x40000
        self.assertEqual(check_named_budget(frames), [])

    def test_a_renamed_or_inlined_function_fails_rather_than_passing_unmeasured(self):
        frames = dict.fromkeys(SERVICE_LOOP_FUNCTIONS[1:], 0x1000)
        failures = check_named_budget(frames)
        self.assertEqual(len(failures), 1)
        self.assertIn("run_root_maintenance is not in the image", failures[0])


if __name__ == "__main__":
    unittest.main()
