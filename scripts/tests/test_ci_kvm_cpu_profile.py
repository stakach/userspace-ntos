"""The KVM CPU profile records exact registers and names the code they point into."""

import io
import json
import unittest

from scripts.ci_kvm_cpu_profile import (
    Guest, Symbols, call_chain, called_address, parse_registers, report, sample_boot)
from scripts.ci_kvm_smoke import profile_socket_arguments

REGISTERS = ("RAX=0000000000000001 RBX=0000000000000002\r\n"
             "RBP=0000000000000000 RSP=0000010006ffe000\r\n"
             "RIP=00000100005bf100 RFL=00000202 [-------] CPL=3 II=0 A20=1 SMM=0 HLT=0\r\n"
             "CR0=80050033 CR2=00007ff000000000 CR3=000000007db73000 CR4=000006f8\r\n")


EXECUTIVE = Symbols("100005b1000 T outer\n100005b2000 T middle\n100005bf000 T leaf\n")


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
    """Stacks by address space, and what the calls in front of two return addresses enter."""

    CALLS = {0x100005b2005: 0x100005bf000, 0x100005b1016: 0}

    def __init__(self, stacks):
        self.stacks = stacks

    def stack(self, space, _pointer):
        return self.stacks.get(space, [])

    def called(self, space, address):
        return self.CALLS.get(address) if space == 0x7db73000 else None


def chain(stack, calls):
    """The names on a call chain. `stack` lies at 0x1000; `calls` maps return addresses."""
    symbols = Symbols("1000 T loop\n2000 T maintain\n3000 T copy\n4000 T serve\n5000 T scan\n")
    return [symbols.name(at) for at in call_chain(0x1000, stack, calls.get, symbols.name)]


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
            sample_boot(qemu, output, 50, FakeGuest({}), EXECUTIVE.name, clock=lambda: 7.0, sleep=lambda _: None)
        self.assertEqual(output.getvalue(),
                         "# boot\n" + "0.000 100005bf100 7db73000 0\n" * 2)
        self.assertEqual(qemu.commands, ["qmp_capabilities"] + ["human-monitor-command"] * 3)

    def test_a_return_address_follows_a_call(self):
        def called(code):
            return called_address((b"\x90" * 7 + code)[-7:], 0x5000, {0x5010: 0x1234, 0x50e8: 0x5678}.get)

        # Relative to the return address, or read from the table the instruction names.
        self.assertEqual(called(b"\xe8\x10\0\0\0"), 0x5010)
        self.assertEqual(called(b"\xe8\xf0\xff\xff\xff"), 0x4ff0)
        self.assertEqual(called(b"\xff\x15\x10\0\0\0"), 0x1234)
        self.assertEqual(called(b"\xff\x15\xe8\0\0\0"), 0x5678)  # no relative call at the 0xe8
        self.assertEqual(called(b"\xff\x15\x20\0\0\0"), 0)  # not readable
        # Where a register points is not known any more.
        calls = (b"\xff\xd0", b"\x41\xff\xd3", b"\xff\x50\x08", b"\xff\x54\x24\x60",
                 b"\xff\x94\x24\x01\x02\x03\x04")
        for call in calls:
            self.assertEqual(called(call), 0, call.hex())
        for other in (b"\x90" * 7, b"\x90" * 5 + b"\xff\xe0", b"\0" * 7, b"", b"\xd0"):
            self.assertIsNone(called_address(other, 0x5000, {}.get), other.hex())

    def test_a_call_chain_follows_the_frame_pointers_from_the_outermost_frame(self):
        # Two locals, the inner frame (caller's frame, return address), one local, the outer
        # frame, one local, and the frame of the function that nothing called.
        stack = [7, 8, 0x1028, 0x2005, 9, 0x1040, 0x1016, 7, 0, 14]
        self.assertEqual(chain(stack, {0x1016: 0x2000, 0x2005: 0x3000}), ["copy", "maintain", "loop"])
        # A call through a register does not say what it enters.
        self.assertEqual(chain(stack, {0x1016: 0, 0x2005: 0}), ["maintain", "loop"])
        self.assertEqual(chain([5, 6, 7, 8], {}), [])

    def test_frames_of_functions_that_returned_are_not_followed(self):
        # The loop called `maintain`, which called `copy`; both returned. Then it called `serve`,
        # which called `scan`. Their frames lie above the old ones and lead to the same place.
        calls = {0x1016: 0x4000, 0x4010: 0x5000, 0x2005: 0x3000, 0x3007: 0x5000}
        old = [0x1010, 0x3007, 0x1040, 0x2005]
        live = [0x1040, 0x4010, 1, 2, 0x1050, 0x1016, 0, 14]
        self.assertEqual(chain(old + live, calls), ["scan", "serve", "loop"])
        # `serve` has not made a call yet: only the old frames are below it.
        self.assertEqual(chain(old + [3, 4] + live[2:], calls), ["serve", "loop"])

    def test_a_leftover_frame_that_ends_in_a_zero_is_not_the_outermost_one(self):
        stack = [0, 0x2005, 0x1028, 0x2005, 9, 0, 0x1016]
        self.assertEqual(chain(stack, {0x1016: 0x2000, 0x2005: 0x3000}), ["copy", "maintain", "loop"])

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
            sample_boot(qemu, output, 50, FakeGuest(stacks), EXECUTIVE.name,
                        clock=lambda: 7.0, sleep=lambda _: None)
        self.assertEqual(output.getvalue(),
                         "# boot\n0.000 100005bf100 7db73000 0 100005bf000,100005b2004,100005b1015\n")
        text = "\n".join(report(output.getvalue().splitlines(), Symbols(""), EXECUTIVE))
        called = text.split("with everything they called:")[1]
        for name in ("outer", "middle", "leaf"):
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
