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
             for name in ("RIP", "RSP", "RBP", "CR3", "HLT")}
KERNEL_START = 1 << 63
# No stack holds more than this many bytes.
STACK_BYTES = 1 << 20


def parse_registers(text):
    """The (rip, rsp, rbp, address space, halted) of an `info registers` answer, or None."""
    found = {name: pattern.search(text) for name, pattern in REGISTERS.items()}
    if not all(found.values()):
        return None
    return (*(int(found[name][1], 16) for name in ("RIP", "RSP", "RBP", "CR3")), found["HLT"][1] == "1")


def follows_call(code):
    """Whether the bytes in front of an address, at least seven, end in a call instruction."""
    if len(code) < 7:
        return False
    # FF /2: the operand is a register, or memory at a register with or without displacement.
    def indirect(length):
        modrm = code[1 - length]
        plain = {0xc0: 2, 0x00: 2, 0x40: 3, 0x80: 6}[modrm & 0xc0]
        if modrm & 0xc7 == 5:  # relative to the next instruction
            plain = 6
        elif modrm & 0xc0 != 0xc0 and modrm & 7 == 4:  # with an index byte
            plain += 1
        return code[-length] == 0xff and modrm & 0x38 == 0x10 and plain == length
    return code[-5] == 0xe8 or any(indirect(length) for length in (2, 3, 4, 6, 7))


def call_chain(pointer, frame, stack, is_return):
    """The return addresses outwards from the frame at `frame`.

    `stack` is a copy of the words from `pointer` up. The executive and its drivers keep frame
    pointers: each frame holds the caller's, then the return address. The guest runs on between
    the reading of its registers and of its stack, so the innermost functions can have returned.
    The stack then holds older frames too, and some of those end in a zero like the outermost
    one. The outermost frame lies above all others: the chain is the longest of those that lead
    to the highest end.
    """
    def walk(at, known=()):
        """The frames up from the word `at`, and whether they reach an end not in `known`."""
        frames = []
        while 0 <= at < len(stack) - 1 and at not in known:
            outer = stack[at]
            if not is_return(stack[at + 1]):
                # Nothing called the outermost function.
                return frames, bool(frames) and outer == 0
            frames.append(at)
            if outer == 0:
                return frames, True
            if outer % 8 or outer < pointer + 8 * at + 16:
                break
            at = (outer - pointer) // 8
        return frames, False

    known, longest, end = set(), [], pointer + 8 * len(stack)
    for at, outer in enumerate(stack):
        if (outer == 0 or pointer + 8 * at < outer < end) and at not in known:
            frames, complete = walk(at, known)
            known.update(frames)
            if complete and (not longest or frames[-1] > longest[-1]):
                longest = frames
    frames, complete = walk((frame - pointer) // 8) if frame % 8 == 0 else ([], False)
    if longest and not (complete and frames[-1] == longest[-1]):
        frames = longest
    return [stack[at + 1] for at in frames]


class Guest:
    """What a sample needs of the memory of the QEMU that is running."""

    def __init__(self, path):
        self.path, self.memory, self.returns = path, None, {}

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

    def is_return(self, space, address):
        """Whether the instruction in front of `address` is a call."""
        key = space, address
        if key not in self.returns:
            self.returns[key] = follows_call(self.read(space, address - 7, 7))
        return self.returns[key]


def sample_boot(stream, output, hz, guest, clock=time.monotonic, sleep=time.sleep):
    """Record samples until QEMU closes the stream.

    `guest` reads memory in the address space of the sample, because another program can be
    running by then.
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
                chain = call_chain(pointer, frame, guest.stack(space, pointer),
                                   lambda address: guest.is_return(space, address))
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
                        sample_boot(stream, lines, hz, Guest(GUEST_MEMORY))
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
