"""Sample where processor 0 runs during KVM boots, and report the samples by function.

`sample` connects to each QEMU that opens the profile socket and records its instruction pointer
until that QEMU ends, and for the executive also the calls that led there. `report` counts the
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
import subprocess
import sys
import tempfile
import time

BOOT = "# boot"
REGISTERS = {name: re.compile(rf"\b{name}\s*=([0-9a-f]+)") for name in ("RIP", "RSP", "CR3", "HLT")}
KERNEL_START = 1 << 63
# The executive's frames are large, and its stack ends well below this many bytes.
STACK_BYTES = 1 << 20
INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(\S*)")
FUNCTION = re.compile(r"^([0-9a-f]+) <.*>:$")


def parse_registers(text):
    """The (rip, stack pointer, address space, halted) of an `info registers` answer, or None."""
    found = {name: pattern.search(text) for name, pattern in REGISTERS.items()}
    if not all(found.values()):
        return None
    return (*(int(found[name][1], 16) for name in ("RIP", "RSP", "CR3")), found["HLT"][1] == "1")


class Calls:
    """The call instructions of one program, from `objdump -d --no-show-raw-insn`.

    The executive has no unwind tables. A stack word is taken as the return address of a function
    only if the call before it targets that function, which also skips most leftovers of earlier
    calls in frames that were never filled. Where none matches (the function was entered by a jump),
    a call through a pointer or else the nearest call stands in.
    """

    def __init__(self, listing):
        self.starts = []
        self.targets = {}  # return address -> called function, or 0 if the code does not name it
        self.last = 0
        target, loaded = None, {}
        for line in listing:
            if found := FUNCTION.match(line):
                self.starts.append(int(found[1], 16))
                target, loaded = None, {}
            elif found := INSTRUCTION.match(line):
                self.last = address = int(found[1], 16)
                if target is not None:
                    self.targets[address] = target
                target = None
                if found[2] == "movabs":
                    # The executive is built for any address, so it loads a function's address
                    # into a register and calls through that.
                    value, _, register = found[3].partition(",")
                    loaded["*" + register] = int(value.lstrip("$"), 16)
                elif found[2] == "call":
                    callee = found[3]
                    target = loaded.get(callee, 0) if "*" in callee else int(callee, 16)

    @classmethod
    def read(cls, program):
        with subprocess.Popen(["objdump", "-d", "--no-show-raw-insn", str(program)], text=True,
                              stdout=subprocess.PIPE) as listing:
            calls = cls(listing.stdout)
        if listing.returncode:
            raise RuntimeError(f"objdump failed for {program}")
        return calls

    def function(self, address):
        """The start of the function that holds `address`, or None."""
        index = bisect_right(self.starts, address) - 1
        return self.starts[index] if index >= 0 else None

    def chain(self, rip, stack):
        """The return addresses from the function at `rip` outwards."""
        returns = [word for word in stack if word in self.targets]
        chain, position, function = [], 0, self.function(rip)
        while position < len(returns):
            targets = [self.targets[at] for at in returns[position:]]
            index = position + next(
                (targets.index(wanted) for wanted in (function, 0) if wanted in targets), 0)
            chain.append(returns[index])
            function = self.function(returns[index])
            position = index + 1
        return chain


def sample_boot(stream, output, hz, clock=time.monotonic, sleep=time.sleep, calls=None):
    """Record samples until QEMU closes the stream."""
    saved = Path(tempfile.mkdtemp()) / "stack"
    def command(name, **arguments):
        stream.write(json.dumps({"execute": name, "arguments": arguments}).encode() + b"\n")
        stream.flush()
        while line := stream.readline():
            reply = json.loads(line)
            if "return" in reply or "error" in reply:
                return reply
        raise EOFError
    def stack(pointer):
        # QEMU writes what is mapped, and reports an error where the stack ends.
        saved.unlink(missing_ok=True)
        command("memsave", **{"val": pointer, "size": STACK_BYTES, "filename": str(saved)})
        data = saved.read_bytes() if saved.exists() else b""
        return array("Q", data[:len(data) & ~7])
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
            if calls and not halted and calls.starts[0] <= rip <= calls.last:
                line += " " + ",".join(f"{at:x}" for at in calls.chain(rip, stack(pointer)))
            print(line.rstrip(), file=output, flush=True)
        sleep(max(0.0, due - clock()))


def sample(path, output, hz, calls):
    """Profile every boot that opens `path`, until this process is stopped."""
    with output.open("w") as lines:
        while True:
            try:
                with socket.socket(socket.AF_UNIX) as connection:
                    connection.connect(str(path))
                    with connection.makefile("rwb") as stream:
                        sample_boot(stream, lines, hz, calls=calls)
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
                    callers.update({name} | {executive.name(at - 1) for at in chain})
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
    sampling.add_argument("--executive", type=Path, help="also record the calls inside this program")
    reporting = commands.add_parser("report")
    reporting.add_argument("samples", type=Path)
    reporting.add_argument("kernel", type=Path, help="the kernel's `nm -n --demangle` listing")
    reporting.add_argument("executive", type=Path, help="the executive's listing")
    reporting.add_argument("--start", type=float, default=0, help="seconds after the boot began")
    reporting.add_argument("--end", type=float, default=float("inf"))
    options = parser.parse_args(arguments)
    if options.command == "sample":
        calls = Calls.read(options.executive) if options.executive else None
        sample(options.socket, options.output, options.hz, calls)
        return
    with options.samples.open() as lines:
        for line in report(lines, Symbols(options.kernel.read_text()),
                           Symbols(options.executive.read_text()),
                           options.start, options.end):
            print(line)


if __name__ == "__main__":
    main(sys.argv[1:])
