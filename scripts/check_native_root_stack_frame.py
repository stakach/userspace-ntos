#!/usr/bin/env python3
"""Gate native root pump frames against measured nested root-stack headroom.

The accepted two-boot KVM run 46828952695 entered park_current_attempt with only
11,480 mapped stack bytes left. Its 14,792-byte frame probed the lower guard and
suspended root TCB 1. Keep a 3 KiB margin for the call chain and compiler changes.
KVM 46935023881 hit the same guard in pump_io_manager's 45,656-byte frame.
Count the sequential retained-completion paths after that pump as call chains;
placing a large frame in a callee instead of the pump does not restore headroom.
This checks the *built ELF*, rather than a source spelling of the implementation.

The whole image is gated too (#703). KVM 47996601776 exhausted the 1 MiB root stack
through frames of up to 343 KiB that no chain above names. The largest frames in the
image may not grow past a measured budget: the single largest, and the sum of the
TOP_FRAMES largest. A frame that grows or a new large frame then fails the build
instead of a later boot.
"""

import argparse
import re
import shutil
import subprocess
from pathlib import Path


MAX_FRAME_BYTES = 8192
# Whole-image budget (#703), measured on the CI-identical build (nightly 0d885462f). Step 1
# measured largest 343,608 bytes (run_root_maintenance) and top 16 together 3,279,488 bytes.
# Step 2 moved the service-loop arm payloads into callee frames: largest 233,544 bytes
# (run_ordinary_gui_copyout), top 16 together 2,603,072 bytes. Step 3 moved the terminal's
# cold quarantine evidence into its own reserved heap owner and split the remaining in-loop
# frames: largest 98,376 bytes (nt_privilege_check), top 16 together 1,304,800 bytes. Step 4
# moved a prepared thread spawn's committed-range table to the heap and stopped moving the
# acknowledged kernel job recipient through its readiness result: top 16 together 1,209,408.
# Step 5 replaced privilege-check capture scratch with fallible count-sized allocations:
# nt_privilege_check is 120 bytes, largest 87,368 bytes (pending_start_driver_load_redrive_all),
# and top 16 together 1,094,048 bytes.
#
# The ratchet is "measured + margin": each budget is the last measured value plus a fixed
# margin for compiler drift across the nightly toolchains we track, not for new stack
# scratch. The margin is 8 KiB on the largest frame and 4 pages on the top-16 sum. When a
# step moves large frames off the stack, update the measured values; keep the margins.
TOP_FRAMES = 16
MEASURED_LARGEST_FRAME_BYTES = 87_368
MEASURED_TOP_FRAMES_SUM_BYTES = 1_094_048
LARGEST_FRAME_MARGIN_BYTES = 8 * 1024
TOP_FRAMES_SUM_MARGIN_BYTES = 4 * 4096
MAX_IMAGE_FRAME_BYTES = MEASURED_LARGEST_FRAME_BYTES + LARGEST_FRAME_MARGIN_BYTES
TOP_FRAMES_SUM_BYTES = MEASURED_TOP_FRAMES_SUM_BYTES + TOP_FRAMES_SUM_MARGIN_BYTES
# The service-loop frames that held 1.1 MiB of the KVM 47996601776 chain (#703). Step 2
# measured run_root_maintenance 51,880, drain_for 1,320, run_receive 44,088 and
# finish_hosted_resume 17,336 bytes, down from 343,608, 337,416, 297,448 and 249,384.
# Step 3 measured run_ordinary_gui_copyout 48,184 (was 233,544), retain_callback_transfer
# 9,240 (174,584), maintenance transfer_callback_terminal 10,664 (176,008),
# retire_acknowledged 54,072 (136,744), deliver_output_stage 38,648 (122,936),
# rearm_reparked 51,976 (86,296), run_hosted 38,984 (146,744), resume_gui_copyout 38,408
# (119,880), nested restore run_one 39,928 (103,704), retain 440 (219,064) and
# transfer_nested_repark 13,608 (232,072) bytes. Step 4 measured CompletionDeliveryPass::deliver
# 24 (86,120), initialize_accepted_completion 43,144 (new), spawn_requested_tp_worker 3,096
# (76,808), spawn_hosted_thread 3,672 (75,640), spawn_hosted_thread_mechanism 44,936 (69,496),
# win32k_dispatch_wide_observed_inner 54,552 (66,920) and redrive_ready_completions_inner
# 2,376 (66,296) bytes.
SERVICE_LOOP_FRAME_BYTES = 64 * 1024
SERVICE_LOOP_FUNCTIONS = (
    "ntos_executive::service_sec_image::component_resume::maintenance::run_root_maintenance",
    "ntos_executive::service_sec_image::component_terminal::drain_for",
    "ntos_executive::service_sec_image::component_resume::execute::run_receive",
    "ntos_executive::service_sec_image::component_resume::execute::finish_hosted_resume",
    "ntos_executive::service_sec_image::run_ordinary_gui_copyout",
    "ntos_executive::service_sec_image::component_terminal::retain_callback_transfer",
    "ntos_executive::service_sec_image::component_resume::maintenance::transfer_callback_terminal",
    "ntos_executive::service_sec_image::component_terminal::retire_acknowledged",
    "ntos_executive::service_sec_image::component_terminal::deliver_output_stage",
    "ntos_executive::service_sec_image::component_resume::execute::rearm_reparked",
    "ntos_executive::service_sec_image::component_resume::execute::run_hosted",
    "ntos_executive::service_sec_image::component_resume::execute::resume_gui_copyout",
    "ntos_executive::service_sec_image::nested_restore_owner::run_one",
    "ntos_executive::service_sec_image::nested_restore_owner::retain",
    "ntos_executive::service_sec_image::nested_restore_owner::transfer_nested_repark",
    "<ntos_executive::service_sec_image::kernel_provider_activation::CompletionDeliveryPass>::deliver",
    "ntos_executive::service_sec_image::kernel_provider_activation::initialize_accepted_completion",
    "ntos_executive::service_sec_image::spawn_requested_tp_worker",
    "ntos_executive::spawn_hosted_thread",
    "ntos_executive::spawn_hosted_thread_mechanism",
    "ntos_executive::win32k_glue::win32k_dispatch_wide_observed_inner",
    "ntos_executive::service_sec_image::kernel_provider_activation::redrive_ready_completions_inner"
    "::<ntos_executive::service_sec_image::kernel_provider_activation::redrive_ready_completions"
    "::{closure#0}>",
    "<ntos_executive::ExecNtHandler>::nt_privilege_check",
)
# A prologue is the first instructions of a function; later stack adjustments are not frames.
PROLOGUE_LINES = 40
OWNER = "<ntos_executive::driver_launch::hosted_irq_broker::forwarded_irps::ForwardedIrpOwners>::"
FUNCTIONS = {
    "park": "ntos_executive::spawn_hosts::shared_ingress::owner::runtime::nested::park_current_attempt",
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


SYMBOL = re.compile(r"^[0-9a-f]+ <(.+)>:$")


def image_frames(lines):
    """Frame bytes of every function in a full `objdump -d` listing, by symbol name."""
    frames = {}
    name, prologue = None, []

    def close():
        if name is None:
            return
        try:
            frames[name] = max(frames.get(name, 0), frame_bytes_from_disassembly("\n".join(prologue)))
        except RuntimeError:
            frames.setdefault(name, 0)

    for line in lines:
        symbol = SYMBOL.match(line.rstrip("\n"))
        if symbol:
            close()
            name, prologue = symbol.group(1), []
        elif name is not None and len(prologue) < PROLOGUE_LINES:
            prologue.append(line.rstrip("\n"))
    close()
    return frames


def check_image_budget(frames, top=TOP_FRAMES, max_frame=MAX_IMAGE_FRAME_BYTES,
                       top_sum=TOP_FRAMES_SUM_BYTES):
    """Report the `top` largest frames; return the budget failures, empty when within it."""
    largest = sorted(frames.items(), key=lambda item: (-item[1], item[0]))[:top]
    for rank, (function, size) in enumerate(largest, 1):
        print(f"native image frame #{rank}: {size} bytes {function}")
    failures = []
    if largest and largest[0][1] > max_frame:
        failures.append(f"largest frame {largest[0][1]} bytes exceeds {max_frame}: {largest[0][0]}")
    total = sum(size for _, size in largest)
    print(f"native image top-{top} frames={total} bytes; budget={top_sum} bytes; "
          f"largest budget={max_frame} bytes")
    if total > top_sum:
        failures.append(f"top-{top} frames total {total} bytes exceeds {top_sum}")
    return failures


def check_named_budget(frames, functions=SERVICE_LOOP_FUNCTIONS,
                       budget=SERVICE_LOOP_FRAME_BYTES):
    """Return the failures of named functions over `budget`, or absent from the image."""
    failures = []
    for function in functions:
        size = frames.get(function)
        if size is None:
            failures.append(f"{function} is not in the image; update the gate with its new name")
            continue
        print(f"native service-loop frame: {size} bytes {function}; budget={budget} bytes")
        if size > budget:
            failures.append(f"{function} frame {size} bytes exceeds {budget}")
    return failures


def measure_image(elf, objdump):
    with subprocess.Popen([objdump, "-d", "-C", str(elf)], stdout=subprocess.PIPE,
                          text=True) as listing:
        frames = image_frames(listing.stdout)
    if listing.returncode != 0:
        raise RuntimeError(f"objdump exited {listing.returncode}")
    return frames


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=Path("rust-micro/.tmp/rootserver.elf"))
    parser.add_argument("--max-image-frame", type=int, default=MAX_IMAGE_FRAME_BYTES)
    parser.add_argument("--top-frames-sum", type=int, default=TOP_FRAMES_SUM_BYTES)
    args = parser.parse_args()
    nm = tool("x86_64-elf-nm", "llvm-nm", "nm")
    objdump = tool("x86_64-elf-objdump", "llvm-objdump", "objdump")
    frames = {}
    for short_name, function in FUNCTIONS.items():
        frames[short_name] = frame_bytes(
            args.elf, objdump, function_address(args.elf, nm, function))
        print(f"native {short_name} frame={frames[short_name]} bytes")
    failed = frames["park"] > MAX_FRAME_BYTES
    for name, chain in PUMP_CHAINS.items():
        total = sum(frames[function] for function in chain)
        print(f"native {name} chain={total} bytes; budget={MAX_FRAME_BYTES} bytes")
        failed |= total > MAX_FRAME_BYTES
    image = measure_image(args.elf, objdump)
    image_failures = check_image_budget(
        image, max_frame=args.max_image_frame, top_sum=args.top_frames_sum)
    image_failures += check_named_budget(image)
    for failure in image_failures:
        print(f"native image frame budget: {failure}")
    if failed:
        raise SystemExit("native root pump frame exceeds measured stack budget")
    if image_failures:
        raise SystemExit("native image frames exceed the measured stack budget")


if __name__ == "__main__":
    main()
