"""Parser checks for the native root-stack frame gate."""

import unittest

from scripts.check_native_root_stack_frame import (
    MAX_IMAGE_FRAME_BYTES,
    SERVICE_LOOP_FUNCTIONS,
    TOP_FRAMES_SUM_BYTES,
    check_image_budget,
    check_named_budget,
    frame_bytes_from_disassembly,
    image_frames,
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


class ServiceLoopFrameBudgetTests(unittest.TestCase):
    # #703 step 1 measured these frames on the CI-identical build of the faulting image.
    STEP1_FRAMES = dict(zip(SERVICE_LOOP_FUNCTIONS, (343_608, 337_416, 297_448, 249_384)))
    # #703 step 2 left these in-loop frames over the budget; the rest of the list was within.
    STEP2_FRAMES = dict.fromkeys(SERVICE_LOOP_FUNCTIONS, 0x1000) | dict(zip(SERVICE_LOOP_FUNCTIONS, (
        51_880, 1_320, 44_088, 17_336, 233_544, 174_584, 176_008, 136_744, 122_936, 86_296,
        146_744, 119_880, 103_704, 219_064, 232_072,
    )))
    # #703 step 3 left these loop-reachable frames over the budget (initialize_accepted_completion
    # did not exist yet; its work was inlined into deliver).
    STEP3_FRAMES = dict.fromkeys(SERVICE_LOOP_FUNCTIONS, 0x1000) | dict(zip(
        SERVICE_LOOP_FUNCTIONS[15:],
        (86_120, 0x1000, 76_808, 75_640, 69_496, 66_920, 66_296),
    ))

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
