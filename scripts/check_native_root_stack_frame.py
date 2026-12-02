#!/usr/bin/env python3
"""Gate the native nested-parent park frame against measured root-stack headroom.

The accepted two-boot KVM run 46828952695 entered park_current_attempt with only
11,480 mapped stack bytes left. Its 14,792-byte frame probed the lower guard and
suspended root TCB 1. Keep a 3 KiB margin for the call chain and compiler changes.
This checks the *built ELF*, rather than a source spelling of the implementation.
"""

import argparse
import re
import shutil
import subprocess
from pathlib import Path


FUNCTION = "ntos_executive::spawn_hosts::shared_ingress::owner::runtime::nested::park_current_attempt"
MAX_FRAME_BYTES = 8192


def tool(*candidates):
    for candidate in candidates:
        found = shutil.which(candidate)
        if found:
            return found
    raise RuntimeError(f"required ELF tool absent: {', '.join(candidates)}")


def output(*command):
    return subprocess.check_output(command, text=True)


def function_address(elf, nm):
    symbols = output(nm, "-n", "-C", str(elf))
    matches = []
    for line in symbols.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[2] == FUNCTION:
            matches.append(int(parts[0], 16))
    if len(matches) != 1:
        raise RuntimeError(f"expected one native {FUNCTION} symbol; found {len(matches)}")
    return matches[0]


def frame_bytes_from_disassembly(asm):
    # The prologue's stack probes subtract one page at a time, touching each new
    # page. Sum only the contiguous prologue up to its first non-stack operation.
    frame = 0
    saw_subtract = False
    for line in asm.splitlines():
        match = re.search(r"\b([0-9a-f]+):\s+(?:[0-9a-f]{2}\s+)+\s+(.+)$", line)
        if not match:
            continue
        instruction = match.group(2).strip()
        subtract = re.fullmatch(r"sub\s+\$(0x[0-9a-f]+|[0-9]+),%rsp", instruction)
        if subtract:
            frame += int(subtract.group(1), 0)
            saw_subtract = True
        elif saw_subtract and not re.fullmatch(r"movq\s+\$0x0,\(%rsp\)", instruction):
            break
    if not saw_subtract:
        raise RuntimeError("native park prologue has no recognized stack reservation")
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
    frame = frame_bytes(args.elf, objdump, function_address(args.elf, nm))
    print(f"native park_current_attempt frame={frame} bytes; budget={MAX_FRAME_BYTES} bytes")
    if frame > MAX_FRAME_BYTES:
        raise SystemExit("root nested-parent park exceeds measured stack budget")


if __name__ == "__main__":
    main()
