"""Parser checks for the native root-stack frame gate."""

import unittest

from scripts.check_native_root_stack_frame import frame_bytes_from_disassembly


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


if __name__ == "__main__":
    unittest.main()
