"""The KVM CPU profile records exact registers and names the code they point into."""

from array import array
import io
import json
from pathlib import Path
import unittest

from scripts.ci_kvm_cpu_profile import Symbols, call_chain, parse_registers, report, sample_boot
from scripts.ci_kvm_smoke import profile_socket_arguments

REGISTERS = ("RAX=0000000000000001 RBX=0000000000000002\r\n"
             "RBP=0000000000000000 RSP=0000010006ffe000\r\n"
             "RIP=00000100005bf100 RFL=00000202 [-------] CPL=3 II=0 A20=1 SMM=0 HLT=0\r\n"
             "CR0=80050033 CR2=00007ff000000000 CR3=000000007db73000 CR4=000006f8\r\n")


class FakeQemu:
    """Answers `samples` register queries, with an event between them, then closes.

    Each query is followed by one that saves the words of `stack` to the given file.
    """

    def __init__(self, samples, stack=()):
        self.stack = stack
        self.answers = [b'{"QMP": {}}\n', b'{"return": {}}\n']
        for _ in range(samples):
            self.answers += [b'{"event": "RTC_CHANGE"}\n',
                             json.dumps({"return": REGISTERS}).encode() + b"\n"]
            self.answers.append(b'{"error": {"desc": "Invalid addr"}}\n')
        self.commands = []

    def write(self, line):
        request = json.loads(line)
        self.commands.append(request["execute"])
        if request["execute"] == "memsave":
            Path(request["arguments"]["filename"]).write_bytes(array("Q", self.stack).tobytes())

    def flush(self):
        pass

    def readline(self):
        return self.answers.pop(0) if self.answers else b""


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
            sample_boot(qemu, output, 50, clock=lambda: 7.0, sleep=lambda _: None)
        self.assertEqual(output.getvalue(),
                         "# boot\n" + "0.000 100005bf100 7db73000 0\n" * 2)
        self.assertEqual(qemu.commands, ["qmp_capabilities"] + ["human-monitor-command", "memsave"] * 2
                         + ["human-monitor-command"])

    def test_a_call_chain_follows_the_frame_pointers_up_the_stack(self):
        # Two locals, the inner frame (caller's frame, return address), one local, the outer frame.
        stack = [7, 8, 0x1028, 0x2005, 9, 0, 0x1016]
        self.assertEqual(call_chain(0x1000, 0x1010, stack, 0x2000), [0x2005, 0x1016])
        self.assertEqual(call_chain(0x1000, 0, stack[:2], 0x2000), [])  # no frame
        self.assertEqual(call_chain(0x1000, 0x1010, [1 << 40, 1 << 40, 0x1010, 0x2005], 0x2000),
                         [])  # a loop

    def test_a_stale_frame_pointer_does_not_lose_the_outer_calls(self):
        # The guest runs on between the registers and the stack. The innermost function has
        # returned by then, and its frame holds other data. The outer frames are still there.
        code = 0x10000400000
        stack = [5, 0xbad, 0x7777, 9, 0x1040, code + 0x20, 3, 4, 0x1060, code + 0x10,
                 1, 2, 0, code + 0x5]
        chain = [code + 0x20, code + 0x10, code + 0x5]
        for frame in (0x1000, 0x1010, 0x9000, 0x1003):
            self.assertEqual(call_chain(0x1000, frame, stack, code + 0x99), chain, hex(frame))
        self.assertEqual(call_chain(0x1000, 0x1040, stack, code + 0x99), chain[1:])
        self.assertEqual(call_chain(0x1000, 0, [5, 6, 7, 8], code + 0x99), [])

    def test_the_calls_are_sampled_and_counted_with_their_callers(self):
        output, qemu = io.StringIO(), FakeQemu(1, stack=[0x10006ffe010, 0x100005b2005, 0, 0x100005b1016])
        qemu.answers = [answer.replace(b"RBP=0000000000000000", b"RBP=0000010006ffe000")
                        for answer in qemu.answers]
        with self.assertRaises(EOFError):
            sample_boot(qemu, output, 50, clock=lambda: 7.0, sleep=lambda _: None)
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
