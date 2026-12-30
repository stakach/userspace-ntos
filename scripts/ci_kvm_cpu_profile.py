"""Sample where processor 0 runs during KVM boots, and report the samples by function.

`sample` connects to each QEMU that opens the profile socket and records its instruction pointer
until that QEMU ends, and outside the kernel also the calls that led there. `report` counts the
samples per function of the kernel and the executive, and per executive function including
everything it called. Everything else (drivers, processes) is counted by address space, since
neither file names it.
"""

import argparse
from array import array
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import re
import socket
import sys
import time

try:
    from .ci_kvm_guest_memory import GUEST_MEMORY, GuestMemory
except ImportError:
    from ci_kvm_guest_memory import GUEST_MEMORY, GuestMemory

BOOT = "# boot"
REGISTERS = {name: re.compile(rf"\b{name}\s*=([0-9a-f]+)")
             for name in ("RIP", "RSP", "CR3", "HLT")}
KERNEL_START = 1 << 63
# No stack holds more than this many bytes.
STACK_BYTES = 1 << 20
INSTRUCTION = re.compile(r"\s*([0-9a-f]+):\s+(\S+)\s*(.*)")
DIRECT = re.compile(r"(?:0x)?([0-9a-f]+)(?:\s+<.*)?$")
KEPT_REGISTERS = ("rbx", "rbp", "r12", "r13", "r14", "r15")
# The names of a register and of its lower parts.
REGISTER_PARTS = {f"r{name}": {f"r{name}", f"e{name}", name, f"{name[0]}l", f"{name}l"}
                  for name in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp")}
REGISTER_PARTS |= {f"r{number}": {f"r{number}{part}" for part in ("", "d", "w", "b")}
                   for number in range(8, 16)}


def parse_registers(text):
    """The (rip, rsp, address space, halted) of an `info registers` answer, or None."""
    found = {name: pattern.search(text) for name, pattern in REGISTERS.items()}
    if not all(found.values()):
        return None
    return (*(int(found[name][1], 16) for name in ("RIP", "RSP", "CR3")), found["HLT"][1] == "1")


def read_calls(disassembly):
    """What every call of a program can enter, by return address, from `objdump -d -M intel`.

    That is the function called, 0 if it can be one of several, then the others: those and the
    ones they end in a jump to, which take over their frame. It is empty for a call whose target
    is not in the code.
    """
    calls, jumps, function = {}, {}, None
    for line in disassembly:
        found = INSTRUCTION.match(line)
        if found:
            function.append((int(found[1], 16), found[2], found[3].strip()))
        elif line.rstrip().endswith(">:"):
            if function:
                read_function(function, calls, jumps)
            function = []
    if function:
        read_function(function, calls, jumps)
    entered = {(): ()}
    for called in set(calls.values()) - {()}:
        found = list(called)
        for at in found:  # it grows
            found += [to for to in jumps.get(at, ()) if to not in found]
        entered[called] = tuple(found if len(called) == 1 else [0, *found])
    return {address: entered[called] for address, called in calls.items()}


def read_function(instructions, calls, jumps):
    """Add the calls of one function, and the functions it ends in a jump to.

    The executive (code model `large`) loads the address of a function into a register before
    it calls it, often well before and on several ways that lead to the same call.
    """
    start, end = instructions[0][0], instructions[-1][0]
    arriving, left = {}, set()
    for _ in range(2):  # the second time with what the jumps backwards bring
        loaded = {}  # by register, the addresses it can hold
        for index, (address, operation, operands) in enumerate(instructions):
            for register, addresses in arriving.get(address, {}).items():
                loaded[register] = loaded.get(register, frozenset()) | addresses
            first, _, second = operands.partition(",")
            if operation[0] == "j" or operation == "call":
                direct = DIRECT.match(operands)
                targets = {int(direct[1], 16)} if direct else loaded.get(operands, ())
                if operation == "call":
                    if index + 1 < len(instructions):
                        calls[instructions[index + 1][0]] = tuple(sorted(targets))
                    # The function that is called keeps only these.
                    loaded = {name: at for name, at in loaded.items() if name in KEPT_REGISTERS}
                    continue
                for target in targets:
                    if not start <= target <= end:
                        left.add(target)
                        continue
                    there = arriving.setdefault(target, {})
                    for register, addresses in loaded.items():
                        there[register] = there.get(register, frozenset()) | addresses
                if operation == "jmp":
                    loaded = {}
            elif operation in ("ret", "ud2"):
                loaded = {}
            elif operation == "movabs" and second.startswith("0x"):
                loaded[first] = frozenset([int(second, 16)])
            elif operation not in ("cmp", "test", "push"):
                for register in [name for name in loaded if first in REGISTER_PARTS[name]]:
                    del loaded[register]
    jumps[start] = sorted(left)


def call_chain(pointer, stack, calls, name):
    """An address in each function that is running, innermost first.

    `stack` is a copy of the words from `pointer` up, `calls` tells for each return address what
    its call enters, see `read_calls`, and `name` names the function an address is in. The
    executive keeps frame pointers: each frame holds the address of the caller's,
    then the return address.

    The guest runs on between the reading of its registers and of its stack, so frames of
    functions that have returned lie below the live ones and lead to them as well. Each return
    address was written by the latest call of its function, though. So the chain is followed
    from the outermost frame inwards, each time to the frame of the function that was called.
    It ends where that one has none yet, or where it is not known which one it was.

    Only the stack of the executive itself has a chain. A driver's code keeps no frame
    pointers, so the frames in a component's stack do not lead to where its thread began.
    """
    end = pointer + 8 * len(stack)
    inner, first = {}, []
    for at in range(len(stack) - 1):
        outer = stack[at]
        if outer % 8 or not (outer == 0 or pointer + 8 * at + 16 <= outer < end):
            continue
        if stack[at + 1] not in calls:
            continue
        if name(stack[at + 1] - 1) == "_start":
            first.append((outer or end, at))
        inner.setdefault(outer, []).append(at)
    # An argument that points to a local variable can pass for a saved frame. The frame of
    # `_start` itself lies above its variables.
    chain, at = [], max(first)[1] if first else None
    while at is not None:
        chain.append(stack[at + 1] - 1)  # it can be the first address after its function
        entered = calls[stack[at + 1]]
        callees = [callee for callee in inner.get(pointer + 8 * at, ())
                   if name(stack[callee + 1] - 1) in map(name, entered)]
        at = max(callees, default=None)
    if chain and entered and entered[0]:
        chain.append(entered[0])
    return chain[::-1]


class Guest:
    """What a sample needs of the memory of the QEMU that is running."""

    def __init__(self, path):
        self.path, self.memory = path, None

    def stack(self, space, pointer):
        """The words from `pointer` up, as they are now."""
        data = self.read(space, pointer, STACK_BYTES)
        return array("Q", data[:len(data) & ~7])

    def read(self, space, address, count):
        if self.memory is None:
            try:
                self.memory = GuestMemory.open(self.path)
            except (OSError, ValueError):  # not there yet
                return b""
        return self.memory.read(space, address, count)


def sample_boot(stream, output, hz, guest, calls, name, clock=time.monotonic, sleep=time.sleep):
    """Record samples until QEMU closes the stream.

    `guest` reads memory in the address space of the sample, because another program can be
    running by then. Only code that `name` knows has its calls followed.
    """
    def command(name, **arguments):
        stream.write(json.dumps({"execute": name, "arguments": arguments}).encode() + b"\n")
        stream.flush()
        while line := stream.readline():
            reply = json.loads(line)
            if "return" in reply or "error" in reply:
                return reply
        raise EOFError
    stream.readline()  # the greeting
    command("qmp_capabilities")
    started = clock()
    print(BOOT, file=output)
    while True:
        due = clock() + 1 / hz
        text = command("human-monitor-command", **{"command-line": "info registers"})
        if registers := parse_registers(str(text.get("return", ""))):
            rip, pointer, space, halted = registers
            line = f"{clock() - started:.3f} {rip:x} {space:x} {int(halted)}"
            if not halted and rip < KERNEL_START and name(rip):
                chain = call_chain(pointer, guest.stack(space, pointer), calls, name)
                line += " " + ",".join(f"{at:x}" for at in chain)
            print(line.rstrip(), file=output, flush=True)
        sleep(max(0.0, due - clock()))


def sample(path, output, hz, calls, name):
    """Profile every boot that opens `path`, until this process is stopped."""
    with output.open("w") as lines:
        while True:
            try:
                with socket.socket(socket.AF_UNIX) as connection:
                    connection.connect(str(path))
                    with connection.makefile("rwb") as stream:
                        sample_boot(stream, lines, hz, Guest(GUEST_MEMORY), calls, name)
            except (OSError, EOFError, ValueError):
                time.sleep(0.5)


class Symbols:
    """Functions of one program, from `nm -n --demangle`.

    The listing is kept with the samples, because another build of the same source places its
    functions elsewhere.
    """

    def __init__(self, listing):
        rows = [line.split(" ", 2) for line in listing.splitlines()]
        rows = [(int(row[0], 16), row[2]) for row in rows if len(row) == 3 and row[1] in "tTwW"]
        self.starts = [address for address, _ in rows]
        self.names = [name for _, name in rows]

    def name(self, address):
        index = bisect_right(self.starts, address) - 1
        # Code after the last function is not in this program, up to a page of tail.
        if index < 0 or (index + 1 == len(self.starts) and address > self.starts[index] + 0x1000):
            return None
        return self.names[index]


def report(lines, kernel, executive, start=0.0, end=float("inf"), top=60):
    """Lines of text for each boot: where the samples fell, most frequent first."""
    boots = []
    for line in lines:
        if line.startswith(BOOT):
            boots.append([])
            continue
        fields = line.split()
        if boots and len(fields) in (4, 5) and start <= float(fields[0]) < end:
            chain = [int(at, 16) for at in fields[4].split(",")] if len(fields) == 5 else []
            boots[-1].append((int(fields[1], 16), int(fields[2], 16), fields[3] == "1", chain))
    for number, samples in enumerate(boots, 1):
        yield f"boot {number}: {len(samples)} samples"
        # The executive's address space is the one most of its functions run in.
        spaces = Counter(space for rip, space, halted, _ in samples
                         if not halted and rip < KERNEL_START and executive.name(rip))
        root = spaces.most_common(1)[0][0] if spaces else None
        places, functions, callers = Counter(), Counter(), Counter()
        for rip, space, halted, chain in samples:
            if halted:
                places["idle"] += 1
            elif rip >= KERNEL_START:
                places["kernel"] += 1
                functions[f"kernel     {kernel.name(rip) or hex(rip)}"] += 1
            elif space == root and (name := executive.name(rip)):
                places["executive"] += 1
                functions[f"executive  {name}"] += 1
                callers.update({executive.name(at) for at in chain} - {None})
            else:
                places[f"address space {space:#x}"] += 1
        for counter, limit in ((places, 12), (functions, top)):
            for name, count in counter.most_common(limit):
                yield f"  {100 * count / len(samples):5.1f}%  {name}"
            yield ""
        if callers:
            yield "  with everything they called:"
            for name, count in callers.most_common(3 * top):
                yield f"  {100 * count / len(samples):5.1f}%  {name}"
            yield ""


def main(arguments):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    sampling = commands.add_parser("sample")
    sampling.add_argument("socket", type=Path)
    sampling.add_argument("output", type=Path)
    sampling.add_argument("executive", type=Path, help="the executive's `nm -n --demangle` listing")
    sampling.add_argument("disassembly", type=Path, help="its `objdump -d --no-show-raw-insn -M intel`")
    sampling.add_argument("--hz", type=float, default=50)
    reporting = commands.add_parser("report")
    reporting.add_argument("samples", type=Path)
    reporting.add_argument("kernel", type=Path, help="the kernel's `nm -n --demangle` listing")
    reporting.add_argument("executive", type=Path, help="the executive's listing")
    reporting.add_argument("--start", type=float, default=0, help="seconds after the boot began")
    reporting.add_argument("--end", type=float, default=float("inf"))
    options = parser.parse_args(arguments)
    if options.command == "sample":
        with options.disassembly.open(errors="replace") as lines:
            calls = read_calls(lines)
        sample(options.socket, options.output, options.hz, calls,
               Symbols(options.executive.read_text()).name)
        return
    with options.samples.open() as lines:
        for line in report(lines, Symbols(options.kernel.read_text()),
                           Symbols(options.executive.read_text()),
                           options.start, options.end):
            print(line)


if __name__ == "__main__":
    main(sys.argv[1:])
