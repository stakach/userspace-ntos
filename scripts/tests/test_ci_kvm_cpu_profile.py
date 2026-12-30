"""The KVM CPU profile records exact registers and names the code they point into."""

import io
import json
import unittest

from scripts.ci_kvm_cpu_profile import (
    Guest, Symbols, call_chain, parse_registers, read_calls, report, sample_boot)
from scripts.ci_kvm_smoke import profile_socket_arguments

REGISTERS = ("RAX=0000000000000001 RBX=0000000000000002\r\n"
             "RBP=0000000000000000 RSP=0000010006ffe000\r\n"
             "RIP=00000100005bf100 RFL=00000202 [-------] CPL=3 II=0 A20=1 SMM=0 HLT=0\r\n"
             "CR0=80050033 CR2=00007ff000000000 CR3=000000007db73000 CR4=000006f8\r\n")


EXECUTIVE = Symbols("100005b1000 T _start\n100005b2000 T middle\n100005bf000 T leaf\n")
CALLS = {0x100005b2005: (0x100005bf000,), 0x100005b1016: (0x100005b2000,)}


class FakeQemu:
    """Answers `samples` register queries, with an event between them, then closes.
    """

    def __init__(self, samples):
        self.answers = [b'{"QMP": {}}\n', b'{"return": {}}\n']
        for _ in range(samples):
            self.answers += [b'{"event": "RTC_CHANGE"}\n',
                             json.dumps({"return": REGISTERS}).encode() + b"\n"]
        self.commands = []

    def write(self, line):
        self.commands.append(json.loads(line)["execute"])

    def flush(self):
        pass

    def readline(self):
        return self.answers.pop(0) if self.answers else b""


class FakeGuest:
    """Stacks by address space."""

    def __init__(self, stacks):
        self.stacks = stacks

    def stack(self, space, _pointer):
        return self.stacks.get(space, [])


def functions(calls):
    """`calls` as `read_calls` gives it, from one function for each call, a tuple, or 0."""
    return {at: to if isinstance(to, tuple) else (to,) if to else () for at, to in calls.items()}


def chain(stack, calls):
    """The names on a call chain. `stack` lies at 0x1000; `calls` maps return addresses."""
    symbols = Symbols("1000 T _start\n2000 T maintain\n3000 T copy\n4000 T serve\n5000 T scan\n")
    return [symbols.name(at) for at in call_chain(0x1000, stack, functions(calls), symbols.name)]


class CpuProfileTests(unittest.TestCase):
    def test_registers_are_read_from_the_monitors_text(self):
        self.assertEqual(parse_registers(REGISTERS), (0x100005bf100, 0x10006ffe000, 0x7db73000, False))
        self.assertTrue(parse_registers(REGISTERS.replace("HLT=0", "HLT=1"))[3])
        self.assertIsNone(parse_registers("no CPU"))

    def test_only_a_profiled_boot_opens_the_second_control_socket(self):
        self.assertEqual(profile_socket_arguments({}), [])
        self.assertEqual(profile_socket_arguments({"CPU_PROFILE_SOCKET": ""}), [])
        self.assertEqual(profile_socket_arguments({"CPU_PROFILE_SOCKET": "/no/such/p.sock"}),
                         ["-qmp", "unix:/no/such/p.sock,server=on,wait=off"])

    def test_a_boot_is_sampled_until_qemu_ends(self):
        output, qemu = io.StringIO(), FakeQemu(2)
        with self.assertRaises(EOFError):
            sample_boot(qemu, output, 50, FakeGuest({}), CALLS, EXECUTIVE.name, clock=lambda: 7.0, sleep=lambda _: None)
        self.assertEqual(output.getvalue(),
                         "# boot\n" + "0.000 100005bf100 7db73000 0\n" * 2)
        self.assertEqual(qemu.commands, ["qmp_capabilities"] + ["human-monitor-command"] * 3)

    def test_the_calls_of_a_program_are_read_from_its_disassembly(self):
        listing = """
0000000000001000 <loop>:
    1000:\tmovabs rax,0x2000
    100a:\tlea    rdi,[rbp-0x40]
    100e:\tcall   rax
    1010:\tcall   0x3000 <copy>
    1015:\tcall   rax
    1017:\tmovabs rbx,0x4000
    1021:\tcall   rbx
    1023:\ttest   rbx,rbx
    1026:\tcall   rbx
    1028:\tmov    ebx,DWORD PTR [rdi]
    102a:\tcall   rbx
    102c:\tcall   QWORD PTR [rax+0x18]
    102f:\tmovabs r11,0x5000

0000000000002000 <maintain>:
    2000:\tcall   r11
    2003:\tje     2000 <maintain>
    2005:\tmovabs rax,0x3000
    200f:\tpop    rbp
    2010:\tjmp    rax

0000000000003000 <copy>:
    3000:\tjmp    3004 <copy+0x4>
    3002:\tjmp    4000 <serve>
    3004:\tret

0000000000004000 <serve>:
    4000:\tjmp    3000 <copy>
"""
        # `maintain` ends in a jump to `copy`, and that in one to `serve`.
        self.assertEqual(read_calls(listing.splitlines()), {
            0x1010: (0x2000, 0x3000, 0x4000), 0x1015: (0x3000, 0x4000), 0x1017: (),
            0x1023: (0x4000, 0x3000), 0x1028: (0x4000, 0x3000), 0x102c: (), 0x102f: (), 0x2003: ()})

    def test_a_call_shared_by_two_branches_can_enter_either_function(self):
        listing = """
0000000000001000 <loop>:
    1000:\tje     1020 <loop+0x20>
    1002:\tmovabs rax,0x2000
    100c:\tjmp    1030 <loop+0x30>
    1020:\tmovabs rax,0x3000
    102a:\tjmp    1030 <loop+0x30>
    102c:\tmovabs rax,0x4000
    1036:\tret
    1030:\tcall   rax
    1032:\tret

0000000000002000 <maintain>:
    2000:\tret

0000000000003000 <copy>:
    3000:\tret
"""
        # The third load is on no way to the call, although it stands right before it.
        self.assertEqual(read_calls(listing.splitlines()), {0x1032: (0, 0x2000, 0x3000)})
        # Which one it was shows when that function makes a call.
        stack = [7, 8, 0x1028, 0x2005, 9, 0x1040, 0x1016, 7, 0, 14]
        calls = {0x1016: (0, 0x3000, 0x2000), 0x2005: 0x3000}
        self.assertEqual(chain(stack, calls), ["copy", "maintain", "_start"])
        self.assertEqual(chain([1, 2, 3, 4] + stack[4:], calls), ["_start"])

    def test_a_call_chain_follows_the_frame_pointers_from_the_outermost_frame(self):
        # Two locals, the inner frame (caller's frame, return address), one local, the outer
        # frame, one local, and the frame of `_start`, that nothing called.
        stack = [7, 8, 0x1028, 0x2005, 9, 0x1040, 0x1016, 7, 0, 14]
        self.assertEqual(chain(stack, {0x1016: 0x2000, 0x2005: 0x3000}), ["copy", "maintain", "_start"])
        # What is below a call that does not say what it enters can be left over.
        self.assertEqual(chain(stack, {0x1016: 0, 0x2005: 0x3000}), ["_start"])
        self.assertEqual(chain([5, 6, 7, 8], {}), [])

    def test_frames_of_functions_that_returned_are_not_followed(self):
        # `_start` called `maintain`, which called `copy`; both returned. Then it called `serve`,
        # which called `scan`. Their frames lie above the old ones and lead to the same place.
        calls = {0x1016: 0x4000, 0x4010: 0x5000, 0x2005: 0x3000, 0x3007: 0x5000}
        old = [0x1010, 0x3007, 0x1040, 0x2005]
        live = [0x1040, 0x4010, 1, 2, 0x1050, 0x1016, 0, 14]
        self.assertEqual(chain(old + live, calls), ["scan", "serve", "_start"])
        # `serve` has not made a call yet: only the old frames are below it.
        self.assertEqual(chain(old + [3, 4] + live[2:], calls), ["serve", "_start"])

    def test_a_function_that_jumped_to_another_has_left_it_its_frame(self):
        # `_start` called `serve`, which ended in a jump to `maintain`; that called `copy`.
        stack = [7, 8, 0x1028, 0x2005, 9, 0x1040, 0x1016, 7, 0, 14]
        calls = {0x1016: (0x4000, 0x2000), 0x2005: 0x3000}
        self.assertEqual(chain(stack, calls), ["copy", "maintain", "_start"])

    def test_an_argument_on_the_stack_does_not_make_an_older_call_the_outermost(self):
        # `_start` called `copy`, whose return address stayed. Below it went an argument, the
        # address of a local variable, and then the call of `maintain`.
        stack = [0x1040, 0x1016, 0x1030, 0x1020, 8, 9, 0, 7, 0, 14]
        calls = {0x1016: (0x2000,), 0x1020: (0x3000,)}
        self.assertEqual(chain(stack, calls), ["maintain", "_start"])

    def test_the_stack_of_another_thread_has_no_chain(self):
        # A component's stack does not begin in `_start`, and its driver keeps no frame pointers.
        stack = [0x1010, 0x3007, 0, 0x2005]
        self.assertEqual(chain(stack, {0x3007: 0x5000, 0x2005: 0x3000}), [])

    def test_a_leftover_frame_that_ends_in_a_zero_is_not_the_outermost_one(self):
        stack = [0, 0x2005, 0x1028, 0x2005, 9, 0, 0x1016]
        self.assertEqual(chain(stack, {0x1016: 0x2000, 0x2005: 0x3000}), ["copy", "maintain", "_start"])

    def test_a_stack_is_copied_once(self):
        class Memory:
            reads = []

            def read(self, *asked):
                self.reads.append(asked)
                return bytes([1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3])

        guest = Guest(None)
        guest.memory = Memory()
        self.assertEqual(list(guest.stack(0x7000, 0x1000)), [1, 2])
        self.assertEqual(guest.memory.reads, [(0x7000, 0x1000, 1 << 20)])

    def test_the_calls_are_sampled_and_counted_with_their_callers(self):
        # The stack is read in the address space of the sample, whatever runs by then.
        stacks = {0x7db73000: [0x10006ffe010, 0x100005b2005, 0, 0x100005b1016]}
        output, qemu = io.StringIO(), FakeQemu(1)
        with self.assertRaises(EOFError):
            sample_boot(qemu, output, 50, FakeGuest(stacks), CALLS, EXECUTIVE.name,
                        clock=lambda: 7.0, sleep=lambda _: None)
        self.assertEqual(output.getvalue(),
                         "# boot\n0.000 100005bf100 7db73000 0 100005bf000,100005b2004,100005b1015\n")
        text = "\n".join(report(output.getvalue().splitlines(), Symbols(""), EXECUTIVE))
        called = text.split("with everything they called:")[1]
        for name in ("_start", "middle", "leaf"):
            self.assertIn(f"100.0%  {name}", called)

    def test_samples_are_counted_by_function_for_each_boot(self):
        kernel = Symbols("ffffffff80001000 T dispatch\nffffffff80002000 t log\n"
                         "ffffffff80003000 D data\n")
        executive = Symbols("0000010000001000 T <a::B>::serve\n0000010000002000 T copy\n")
        lines = ["# boot\n",
                 "0.1 10000001010 aa 0\n", "0.2 10000001020 aa 0\n", "0.3 10000002010 aa 0\n",
                 "0.4 ffffffff80002010 aa 0\n",
                 "0.5 10000001010 bb 0\n",  # another program at the same address
                 "0.6 0 aa 1\n",
                 "# boot\n", "0.1 ffffffff80001010 aa 0\n"]
        text = "\n".join(report(lines, kernel, executive))
        first, second = text.split("boot 2: ")
        self.assertIn("boot 1: 6 samples", first)
        self.assertIn("33.3%  executive  <a::B>::serve", first)
        self.assertIn("16.7%  kernel     log", first)
        self.assertIn("16.7%  address space 0xbb", first)
        self.assertIn("16.7%  idle", first)
        self.assertIn("100.0%  kernel     dispatch", second)

    def test_a_report_can_cover_part_of_a_boot(self):
        symbols = Symbols("0000010000001000 T serve\n")
        lines = ["# boot\n"] + [f"{second} 10000001010 aa 0\n" for second in range(10)]
        self.assertIn("boot 1: 3 samples", "\n".join(report(lines, symbols, symbols, 2, 5)))


if __name__ == "__main__":
    unittest.main()
