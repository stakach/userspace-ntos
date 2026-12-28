"""The KVM CPU profile records exact registers and names the code they point into."""

import io
import json
import unittest

from scripts.ci_kvm_cpu_profile import (
    Guest, Symbols, call_chain, follows_call, parse_registers, report, sample_boot)
from scripts.ci_kvm_smoke import profile_socket_arguments

REGISTERS = ("RAX=0000000000000001 RBX=0000000000000002\r\n"
             "RBP=0000000000000000 RSP=0000010006ffe000\r\n"
             "RIP=00000100005bf100 RFL=00000202 [-------] CPL=3 II=0 A20=1 SMM=0 HLT=0\r\n"
             "CR0=80050033 CR2=00007ff000000000 CR3=000000007db73000 CR4=000006f8\r\n")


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


def words(start, stack):
    """A reader of the words of `stack`, whose first is at `start`."""
    return {start + 8 * index: word for index, word in enumerate(stack)}.get


class FakeGuest:
    """Word readers by address space. The return addresses in them are real."""

    def __init__(self, stacks):
        self.stacks = stacks

    def stack(self, space):
        return self.stacks.get(space, words(0, []))

    def is_return(self, space, address):
        return space == 0x7db73000 and address in (0x100005b2005, 0x100005b1016)


class CpuProfileTests(unittest.TestCase):
    def test_registers_are_read_from_the_monitors_text(self):
        self.assertEqual(parse_registers(REGISTERS), (0x100005bf100, 0x10006ffe000, 0, 0x7db73000, False))
        self.assertTrue(parse_registers(REGISTERS.replace("HLT=0", "HLT=1"))[4])
        self.assertIsNone(parse_registers("no CPU"))

    def test_only_a_profiled_boot_opens_the_second_control_socket(self):
        self.assertEqual(profile_socket_arguments({}), [])
        self.assertEqual(profile_socket_arguments({"CPU_PROFILE_SOCKET": ""}), [])
        self.assertEqual(profile_socket_arguments({"CPU_PROFILE_SOCKET": "/no/such/p.sock"}),
                         ["-qmp", "unix:/no/such/p.sock,server=on,wait=off"])

    def test_a_boot_is_sampled_until_qemu_ends(self):
        output, qemu = io.StringIO(), FakeQemu(2)
        with self.assertRaises(EOFError):
            sample_boot(qemu, output, 50, FakeGuest({}), clock=lambda: 7.0, sleep=lambda _: None)
        self.assertEqual(output.getvalue(),
                         "# boot\n" + "0.000 100005bf100 7db73000 0\n" * 2)
        self.assertEqual(qemu.commands, ["qmp_capabilities"] + ["human-monitor-command"] * 3)

    def test_a_return_address_follows_a_call(self):
        calls = (b"\xe8\x01\x02\x03\x04", b"\xff\xd0", b"\x41\xff\xd3", b"\xff\x50\x08", b"\xff\x54\x24\x60",
                 b"\xff\x15\x01\x02\x03\x04", b"\xff\x94\x24\x01\x02\x03\x04")
        for call in calls:
            self.assertTrue(follows_call((b"\x90" * 7 + call)[-7:]), call.hex())
        for other in (b"\x90" * 7, b"\x90" * 5 + b"\xff\xe0", b"\0" * 7, b"", b"\xd0"):
            self.assertFalse(follows_call(other), other.hex())

    def test_a_call_chain_follows_the_frame_pointers_up_the_stack(self):
        # Two locals, the inner frame (caller's frame, return address), one local, the outer frame.
        stack = [7, 8, 0x1028, 0x2005, 9, 0, 0x1016]
        returns = {0x2005, 0x1016}.__contains__
        self.assertEqual(call_chain(0x1000, 0x1010, words(0x1000, stack), returns), [0x2005, 0x1016])
        self.assertEqual(call_chain(0x1000, 0, words(0x1000, stack[:2]), returns), [])  # no frame
        self.assertEqual(call_chain(0x1000, 0x1010, words(0x1000, [7, 8, 0x1010, 0x2005]), returns),
                         [0x2005])  # a loop
        # The entry point was not called, so what is behind its frame is no return address.
        self.assertEqual(call_chain(0x1000, 0x1010, words(0x1000, stack[:6] + [14]), returns),
                         [0x2005])

    def test_a_sample_reads_only_the_pages_of_its_frames(self):
        class Memory:
            reads = []

            def read(self, _space, address, count):
                self.reads.append((address, count))
                return bytes([address >> 12 & 0xff]) * count

        guest = Guest(None)
        guest.memory = Memory()
        word = guest.stack(0x7000)
        self.assertEqual([word(at) & 0xff for at in (0x1008, 0x1ff8, 0x5000)], [1, 1, 5])
        self.assertEqual(guest.memory.reads, [(0x1000, 4096), (0x5000, 4096)])
        guest.memory.read = lambda *_: b""
        self.assertIsNone(word(0x9000))

    def test_a_stale_frame_pointer_does_not_lose_the_outer_calls(self):
        # The guest runs on between the registers and the stack. The innermost function has
        # returned by then, and its frame holds other data. The outer frames are still there.
        # A zero in front of a pointer to data is not a last frame.
        stack = [0, 0x3000, 0x7777, 9, 0x1040, 0x2020, 3, 4, 0x1060, 0x2010, 1, 2, 0, 0x2005]
        chain = [0x2020, 0x2010, 0x2005]
        returns, word = set(chain).__contains__, words(0x1000, stack)
        for frame in (0x1000, 0x1010, 0x9000, 0x1003, 0):
            self.assertEqual(call_chain(0x1000, frame, word, returns), chain, hex(frame))
        self.assertEqual(call_chain(0x1000, 0x1040, word, returns), chain[1:])
        self.assertEqual(call_chain(0x1000, 0, words(0x1000, [5, 6, 7, 8]), returns), [])

    def test_the_calls_are_sampled_and_counted_with_their_callers(self):
        # The stack is read in the address space of the sample, whatever runs by then.
        stacks = {0x7db73000: words(0x10006ffe000, [0x10006ffe010, 0x100005b2005, 0, 0x100005b1016])}
        output, qemu = io.StringIO(), FakeQemu(1)
        qemu.answers = [answer.replace(b"RBP=0000000000000000", b"RBP=0000010006ffe000")
                        for answer in qemu.answers]
        with self.assertRaises(EOFError):
            sample_boot(qemu, output, 50, FakeGuest(stacks),
                        clock=lambda: 7.0, sleep=lambda _: None)
        self.assertEqual(output.getvalue(), "# boot\n0.000 100005bf100 7db73000 0 100005b2005,100005b1016\n")
        executive = Symbols("100005b1000 T outer\n100005b2000 T middle\n100005bf000 T leaf\n")
        text = "\n".join(report(output.getvalue().splitlines(), Symbols(""), executive))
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
