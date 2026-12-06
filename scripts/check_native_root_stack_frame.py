#!/usr/bin/env python3
"""Gate native root pump frames against measured nested root-stack headroom.

The accepted two-boot KVM run 46828952695 entered park_current_attempt with only
11,480 mapped stack bytes left. Its 14,792-byte frame probed the lower guard and
suspended root TCB 1. Keep a 3 KiB margin for the call chain and compiler changes.
KVM 46935023881 hit the same guard in pump_io_manager's 45,656-byte frame.
Count the sequential retained-completion paths after that pump as call chains;
placing a large frame in a callee instead of the pump does not restore headroom.
This checks the *built ELF*, rather than a source spelling of the implementation.
"""

import argparse
import re
import shutil
import subprocess
from pathlib import Path


MAX_FRAME_BYTES = 8192
OWNER = "<ntos_executive::driver_launch::hosted_irq_broker::forwarded_irps::ForwardedIrpOwners>::"
FUNCTIONS = {
    "park": "ntos_executive::spawn_hosts::shared_ingress::owner::runtime::nested::park_current_attempt",
    # The clean #622 head measures 8088 bytes here. The nested restore path runs on
    # the constrained root stack, so even small diagnostic values need an ELF gate.
    "child_resume": "ntos_executive::driver_launch::component_scheduler::resume_child_work",
    "pump": "ntos_executive::driver_launch::pump_io_manager",
    "prepare": OWNER + "prepare_pending_terminal",
    "settle": OWNER + "settle_pending_source_terminal",
    "select": OWNER + "advance_pending_phase",
    "retry_copy": OWNER + "retry_pending_copy",
    "collect_copy": OWNER + "collect_pending_copy",
    "retry_ack": OWNER + "retry_pending_ack",
    "collect_ack": OWNER + "collect_pending_ack",
    "prepared": OWNER + "settle_prepared_completion",
    "start_copy": OWNER + "start_prepared_copy",
    "start_ack": OWNER + "start_prepared_ack",
    "finish_ack": OWNER + "finish_pending_acknowledgement",
    "source_completion": OWNER + "drive_pending_source_completion",
}
PUMP_CHAINS = {
    "terminal": ("pump", "prepare"),
    "retry-copy": ("pump", "settle", "select", "retry_copy"),
    "collect-copy": ("pump", "settle", "select", "collect_copy"),
    "retry-ack": ("pump", "settle", "select", "retry_ack", "finish_ack"),
    "collect-ack": ("pump", "settle", "select", "collect_ack", "finish_ack"),
    "prepared-copy": ("pump", "settle", "prepared", "start_copy"),
    "prepared-ack": ("pump", "settle", "prepared", "start_ack", "finish_ack"),
    "source-completion": ("pump", "source_completion"),
}


def tool(*candidates):
    for candidate in candidates:
        found = shutil.which(candidate)
        if found:
            return found
    raise RuntimeError(f"required ELF tool absent: {', '.join(candidates)}")


def output(*command):
    return subprocess.check_output(command, text=True)


def function_address(elf, nm, function):
    symbols = output(nm, "-n", "-C", str(elf))
    matches = []
    for line in symbols.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[2] == function:
            matches.append(int(parts[0], 16))
    if len(matches) != 1:
        raise RuntimeError(f"expected one native {function} symbol; found {len(matches)}")
    return matches[0]


def frame_bytes_from_disassembly(asm):
    # The prologue's stack probes subtract one page at a time, touching each new
    # page. Sum only the contiguous prologue up to its first non-stack operation.
    instructions = []
    for line in asm.splitlines():
        match = re.search(r"\b([0-9a-f]+):\s+(?:[0-9a-f]{2}\s+)+\s+(.+)$", line)
        if match:
            instructions.append((int(match.group(1), 16), " ".join(match.group(2).split())))
    # LLVM emits a loop for larger frames: r11 holds rsp minus the page-sized
    # reservation, and the single textual `sub rsp,0x1000` executes once per
    # page. Counting that instruction once missed the faulting 0xb000-byte frame.
    for index in range(len(instructions) - 6):
        address, instruction = instructions[index]
        if instruction != "mov %rsp,%r11":
            continue
        sequence = instructions[index + 1:index + 7]
        pages = re.fullmatch(r"sub \$(0x[0-9a-f]+|[0-9]+),%r11", sequence[0][1])
        tail = re.fullmatch(r"sub \$(0x[0-9a-f]+|[0-9]+),%rsp", sequence[5][1])
        jump = re.match(r"jne ([0-9a-f]+)(?:\s|$)", sequence[4][1])
        if (pages and tail and sequence[1][1] == "sub $0x1000,%rsp"
                and sequence[2][1] == "movq $0x0,(%rsp)"
                and sequence[3][1] == "cmp %r11,%rsp"
                and jump and int(jump.group(1), 16) == sequence[1][0]):
            page_bytes = int(pages.group(1), 0)
            if page_bytes >= 0x1000 and page_bytes % 0x1000 == 0:
                return page_bytes + int(tail.group(1), 0)
    frame = 0
    saw_subtract = False
    for _, instruction in instructions:
        subtract = re.fullmatch(r"sub\s+\$(0x[0-9a-f]+|[0-9]+),%rsp", instruction)
        if subtract:
            frame += int(subtract.group(1), 0)
            saw_subtract = True
        elif saw_subtract and not re.fullmatch(r"movq\s+\$0x0,\(%rsp\)", instruction):
            break
    if not saw_subtract:
        raise RuntimeError("native prologue has no recognized stack reservation")
    return frame


def frame_bytes(elf, objdump, address):
    asm = output(objdump, "-d", f"--start-address={address}",
                 f"--stop-address={address + 128}", str(elf))
    return frame_bytes_from_disassembly(asm)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=Path("rust-micro/.tmp/rootserver.elf"))
    args = parser.parse_args()
    nm = tool("x86_64-elf-nm", "llvm-nm", "nm")
    objdump = tool("x86_64-elf-objdump", "llvm-objdump", "objdump")
    frames = {}
    for short_name, function in FUNCTIONS.items():
        frames[short_name] = frame_bytes(
            args.elf, objdump, function_address(args.elf, nm, function))
        print(f"native {short_name} frame={frames[short_name]} bytes")
    failed = frames["park"] > MAX_FRAME_BYTES or frames["child_resume"] > MAX_FRAME_BYTES
    for name, chain in PUMP_CHAINS.items():
        total = sum(frames[function] for function in chain)
        print(f"native {name} chain={total} bytes; budget={MAX_FRAME_BYTES} bytes")
        failed |= total > MAX_FRAME_BYTES
    if failed:
        raise SystemExit("native root pump frame exceeds measured stack budget")


if __name__ == "__main__":
    main()
