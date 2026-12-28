"""Sample where processor 0 runs during KVM boots, and report the samples by function.

`sample` connects to each QEMU that opens the profile socket and records its instruction pointer
until that QEMU ends, and outside the kernel also the calls that led there. `report` counts the
samples per function of the kernel and the executive, and per executive function including
everything it called. Everything else (drivers, processes) is counted by address space, since
neither file names it.
"""

import argparse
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
             for name in ("RIP", "RSP", "RBP", "CR3", "HLT")}
KERNEL_START = 1 << 63
# No stack holds more than this many bytes.
STACK_BYTES = 1 << 20
# A return address lies this close to the sampled instruction, in the same program.
PROGRAM_BYTES = 1 << 25


def parse_registers(text):
    """The (rip, rsp, rbp, address space, halted) of an `info registers` answer, or None."""
    found = {name: pattern.search(text) for name, pattern in REGISTERS.items()}
    if not all(found.values()):
        return None
    return (*(int(found[name][1], 16) for name in ("RIP", "RSP", "RBP", "CR3")), found["HLT"][1] == "1")


def innermost_frame(pointer, frame, stack, code):
    """The first intact frame, from `frame` up, or from `pointer` up if `frame` holds none.

    The guest runs on between the registers and the stack, so the innermost functions can have
    returned. The frames further out are still there. A frame is intact when it holds a return
    address into the program and leads to another such frame, or is the last one.
    """
    def intact(index):
        return (0 <= index and index + 1 < len(stack)
                and abs(stack[index + 1] - code) < PROGRAM_BYTES)

    def linked(index):
        if not intact(index):
            return False
        outer = stack[index]
        return outer == 0 or (outer % 8 == 0 and outer >= pointer + 8 * index + 16
                              and intact((outer - pointer) // 8))

    if frame % 8 == 0 and linked((frame - pointer) // 8):
        return frame
    return next((pointer + 8 * index for index in range(len(stack)) if linked(index)), 0)


def call_chain(pointer, frame, stack, code):
    """The return addresses outwards from `frame`, given the words from `pointer` up.

    The executive and its drivers keep frame pointers: each frame holds the caller's, then the
    return address. `code` is the sampled instruction.
    """
    chain, floor = [], pointer
    frame = innermost_frame(pointer, frame, stack, code)
    while frame >= floor and frame % 8 == 0 and (index := (frame - pointer) // 8) + 1 < len(stack):
        chain.append(stack[index + 1])
        floor, frame = frame + 16, stack[index]
    return chain


class Stacks:
    """Reads the stack of a sample from the memory file of the QEMU that is running."""

    def __init__(self, path):
        self.path, self.memory = path, None

    def __call__(self, space, pointer):
        if self.memory is None:
            try:
                self.memory = GuestMemory.open(self.path)
            except (OSError, ValueError):  # not there yet
                return []
        return self.memory.words(space, pointer, STACK_BYTES)


def sample_boot(stream, output, hz, stack, clock=time.monotonic, sleep=time.sleep):
    """Record samples until QEMU closes the stream.

    `stack` gives the words from a stack pointer up. It takes the address space from the sample,
    because another program can be running by then.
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
            rip, pointer, frame, space, halted = registers
            line = f"{clock() - started:.3f} {rip:x} {space:x} {int(halted)}"
            if not halted and rip < KERNEL_START:
                chain = call_chain(pointer, frame, stack(space, pointer), rip)
                line += " " + ",".join(f"{at:x}" for at in chain)
            print(line.rstrip(), file=output, flush=True)
        sleep(max(0.0, due - clock()))


def sample(path, output, hz):
    """Profile every boot that opens `path`, until this process is stopped."""
    with output.open("w") as lines:
        while True:
            try:
                with socket.socket(socket.AF_UNIX) as connection:
                    connection.connect(str(path))
                    with connection.makefile("rwb") as stream:
                        sample_boot(stream, lines, hz, Stacks(GUEST_MEMORY))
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
                if chain:
                    # A return address can be the first one after its function.
                    callers.update(({name} | {executive.name(at - 1) for at in chain}) - {None})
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
    sampling.add_argument("--hz", type=float, default=50)
    reporting = commands.add_parser("report")
    reporting.add_argument("samples", type=Path)
    reporting.add_argument("kernel", type=Path, help="the kernel's `nm -n --demangle` listing")
    reporting.add_argument("executive", type=Path, help="the executive's listing")
    reporting.add_argument("--start", type=float, default=0, help="seconds after the boot began")
    reporting.add_argument("--end", type=float, default=float("inf"))
    options = parser.parse_args(arguments)
    if options.command == "sample":
        sample(options.socket, options.output, options.hz)
        return
    with options.samples.open() as lines:
        for line in report(lines, Symbols(options.kernel.read_text()),
                           Symbols(options.executive.read_text()),
                           options.start, options.end):
            print(line)


if __name__ == "__main__":
    main(sys.argv[1:])
