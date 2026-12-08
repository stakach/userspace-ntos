"""Parser checks for the native root-stack frame gate."""

import unittest

from scripts.check_native_root_stack_frame import (
    check_image_budget,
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

    def test_a_new_large_frame_entering_the_top_fails_the_sum(self):
        frames = image_frames(IMAGE_LISTING.splitlines(True))
        frames["new::scratch_buffer_on_stack"] = 0x8000
        self.assertEqual(check_image_budget(frames, top=2, max_frame=0x10568,
                                            top_sum=0x10568 + 0x88),
                         [f"top-2 frames total {0x10568 + 0x8000} bytes exceeds {0x10568 + 0x88}"])


if __name__ == "__main__":
    unittest.main()
