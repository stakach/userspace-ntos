"""The KVM CPU profile records exact registers and names the code they point into."""

from array import array
import io
import json
from pathlib import Path
import unittest

from scripts.ci_kvm_cpu_profile import Calls, Symbols, parse_registers, report, sample_boot
from scripts.ci_kvm_smoke import profile_socket_arguments

REGISTERS = ("RAX=0000000000000001 RBX=0000000000000002\r\n"
             "RBP=0000000000000000 RSP=0000010006ffe000\r\n"
             "RIP=00000100005bf100 RFL=00000202 [-------] CPL=3 II=0 A20=1 SMM=0 HLT=0\r\n"
             "CR0=80050033 CR2=00007ff000000000 CR3=000000007db73000 CR4=000006f8\r\n")


# `objdump -d --no-show-raw-insn` of four functions.
LISTING = """
0000000000001000 <outer>:
    1000:\tpush   %rbx
    1001:\tmovabs $0x2000,%rax
    100b:\tmovabs $0x3000,%rbx
    1014:\tcall   *%rax
    1016:\tret

0000000000002000 <middle>:
    2000:\tcall   4000 <leaf>
    2005:\tret

0000000000003000 <entry>:
    3000:\tcall   *0x10(%rax)
    3006:\tret

0000000000004000 <leaf>:
    4000:\tnop
    4001:\tret
"""


class FakeQemu:
    """Answers `samples` register queries, with an event between them, then closes.

    With `stack`, each query is followed by one that saves those words to the given file.
    """

    def __init__(self, samples, stack=None):
        self.stack = stack
        self.answers = [b'{"QMP": {}}\n', b'{"return": {}}\n']
        for _ in range(samples):
            self.answers += [b'{"event": "RTC_CHANGE"}\n',
                             json.dumps({"return": REGISTERS}).encode() + b"\n"]
            if stack:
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
            sample_boot(qemu, output, 50, clock=lambda: 7.0, sleep=lambda _: None)
        self.assertEqual(output.getvalue(),
                         "# boot\n" + "0.000 100005bf100 7db73000 0\n" * 2)
        self.assertEqual(qemu.commands, ["qmp_capabilities"] + ["human-monitor-command"] * 3)

    def test_a_call_chain_follows_the_calls_that_target_each_function(self):
        calls = Calls(LISTING.splitlines())
        # A leftover word of an earlier call comes first; its call does not target `leaf`.
        stack = [7, 0x1016, 0x2005, 0x1016, 0x3006]
        self.assertEqual(calls.chain(0x4001, stack), [0x2005, 0x1016, 0x3006])
        self.assertEqual(calls.chain(0x4001, [1, 2]), [])
        # Nothing calls `entry` directly, so the nearest call stands in.
        self.assertEqual(calls.chain(0x3001, [0x2005]), [0x2005])

    def test_the_calls_are_sampled_and_counted_with_their_callers(self):
        output, qemu = io.StringIO(), FakeQemu(1, stack=[0x2005, 0x1016])
        registers = REGISTERS.replace("00000100005bf100", "0000000000004001")
        qemu.answers = [answer.replace(json.dumps(REGISTERS).encode(),
                                       json.dumps(registers).encode()) for answer in qemu.answers]
        with self.assertRaises(EOFError):
            sample_boot(qemu, output, 50, clock=lambda: 7.0, sleep=lambda _: None,
                        calls=Calls(LISTING.splitlines()))
        self.assertEqual(output.getvalue(), "# boot\n0.000 4001 7db73000 0 2005,1016\n")
        executive = Symbols("1000 T outer\n2000 T middle\n3000 T entry\n4000 T leaf\n")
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
