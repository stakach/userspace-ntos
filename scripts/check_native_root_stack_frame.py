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
from collections import defaultdict, deque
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
# and top 16 together 1,094,048 bytes. Step 6 keeps unchanged START load owners in place:
# redrive_all 40 bytes, transfer 28,904, consuming 58,200; largest 78,264 bytes
# (admit_pending_win32k_dispatch), top 16 together 1,065,984 bytes. Step 7 reserves
# START-transfer scratch once per loop (syscall 0, inner 45,016, allocation helper 24)
# and shares upper-filter pump progress (drive 27,112, begin 8,152, resume 13,112,
# store 13,104). Five previously oversized functions are already under budget.
# Largest remains 78,264 bytes; top 16 together 1,036,544 bytes. Step 8 splits the GUI
# admission, capture/Reply and Receive stages: admission 39,000 (maintenance 23,624,
# commit 31,224), capture 41,624, Reply 59,096 (shared finish 46,344), Receive 12,840
# (classifier 58,264). Largest is 64,760 bytes (provider wait), top 16 together 967,472.
#
# The ratchet is "measured + margin": each budget is the last measured value plus a fixed
# margin for compiler drift across the nightly toolchains we track, not for new stack
# scratch. The margin is 8 KiB on the largest frame and 4 pages on the top-16 sum. When a
# step moves large frames off the stack, update the measured values; keep the margins.
TOP_FRAMES = 16
MEASURED_LARGEST_FRAME_BYTES = 64_760
MEASURED_TOP_FRAMES_SUM_BYTES = 967_472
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
    "ntos_executive::service_sec_image::component_resume::maintenance::resume_gui_capture",
    "ntos_executive::service_sec_image::component_resume::maintenance::resume_gui_reply",
    "ntos_executive::service_sec_image::component_resume::maintenance::finish_gui_pump",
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
    "ntos_executive::win32k_glue::receive::resume_suspended_receive_component",
    "ntos_executive::win32k_glue::receive::classify_resumed_receive",
    "ntos_executive::service_sec_image::kernel_provider_activation::redrive_ready_completions_inner"
    "::<ntos_executive::service_sec_image::kernel_provider_activation::redrive_ready_completions"
    "::{closure#0}>",
    "<ntos_executive::driver_launch::hosted_upper_filter_add_device::UpperFilterAttachContinuation>::drive",
    "<ntos_executive::driver_launch::hosted_upper_filter_add_device::UpperFilterAttachContinuation>::begin_next",
    "<ntos_executive::driver_launch::hosted_upper_filter_add_device::UpperFilterAttachContinuation>::resume_pump_phase",
    "<ntos_executive::driver_launch::hosted_upper_filter_add_device::UpperFilterAttachContinuation>::store_pump_progress",
    "ntos_executive::service_sec_image::pump_hosted_io_and_redrive_driver_starts",
    "<ntos_executive::hosted_pnp_start::OwnedHostedPnpStartBatch>::drive_inner",
    "ntos_executive::driver_launch::hosted_file_owners::resume_generic_file_pump",
    "ntos_executive::win32k_glue::resume_suspended_provider_wait_component",
    "ntos_executive::service_sec_image::drain_deferred_user_callback_returns",
    "<ntos_executive::ExecNtHandler>::nt_privilege_check",
    "ntos_executive::service_sec_image::loop_syscall::syscall",
    "ntos_executive::service_sec_image::loop_syscall::syscall_with_start_driver_transfer",
    "ntos_executive::service_sec_image::loop_syscall::reserve_start_driver_transfer_scratch",
    "ntos_executive::service_sec_image::pending_start_driver_load_redrive_all",
    "ntos_executive::service_sec_image::redrive_start_load_transfer",
    "ntos_executive::service_sec_image::redrive_start_load_consuming",
    "ntos_executive::service_sec_image::admit_pending_win32k_dispatch",
    "ntos_executive::service_sec_image::admit_pending_root_maintenance_dispatch",
    "ntos_executive::service_sec_image::finish_root_maintenance_admission",
    "ntos_executive::driver_launch::component_scheduler::service_continuation::settle_for_retained_file_owner",
    "ntos_executive::driver_launch::component_scheduler::service_continuation::retained_root_restore_exact",
    "ntos_executive::driver_launch::hosted_file_owners::plain_restore_ready_identity",
    "<ntos_executive::driver_launch::component_scheduler::HostedPumpRestore>::ready_scheduler_restore",
    "ntos_executive::service_sec_image::start_menu_latency_trace::finish_call_timing",
    "ntos_executive::service_sec_image::start_menu_latency_trace::print_confirmed_call_summary",
    "ntos_executive::service_sec_image::start_menu_latency_trace::print_root_serial_window",
    "ntos_executive::win32k_glue::trace_source_ioctl_handoff",
    "ntos_executive::driver_launch::hosted_kernel_win32k_source_ioctl::trace_direct_terminal_done",
    "ntos_executive::service_sec_image::start_menu_latency_trace::register_file_park",
    "ntos_executive::service_sec_image::start_menu_latency_trace::print_published_file_parks",
    "<ntos_executive::driver_launch::component_scheduler::HostedPumpRestore>::ready_nested_acknowledged_wait",
    "ntos_executive::driver_launch::hosted_backend_pumps::ordinary_start_fences",
    "ntos_executive::service_sec_image::loop_receive::parked_receive_blocks",
    "ntos_executive::hosted_pnp_start::try_publish_hosted_video_route",
    "ntos_executive::object_waiter_oldest_event_consumer_sequence",
    "ntos_executive::object_waiter_ready_selection",
    "ntos_executive::driver_launch::service_hosted_driver_ps_create_system_thread",
    "ntos_executive::driver_launch::service_hosted_driver_ps_publish_system_thread_handle",
    "ntos_executive::driver_launch::capture_system_thread_publication_call",
    "ntos_executive::driver_launch::hosted_thread_resources::publish_object",
    "nt_user_host::ps_object_security::prepare_thread_creation_handle_grant",
    "ntos_executive::driver_launch::call_on6_raw",
    "ntos_executive::driver_launch::call_on5_raw",
    "ntos_executive::spawn_hosts::service_parked_background_holder",
    "ntos_executive::driver_launch::mounted_native_background_holder_ready",
    "ntos_executive::spawn_hosts::nested_root_progress::nested_background_holder_pass",
    "ntos_executive::driver_launch::mounted_native_block::service_background_holder",
    "ntos_executive::driver_launch::mounted_native_block::trace_holder_parked_retry_parent",
    "<nt_provider_wait::arbiter::ProviderDispatcherWaitArbiter<nt_user_host::provider_dispatcher_backend::ProviderDispatcherLease>>::oldest_event_consumer::<ntos_executive::ExecNtHandler>",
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


SYMBOL = re.compile(r"^([0-9a-f]+) <(.+)>:$")
INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2}\s+)+\s*([\w.]+)\s*(.*)$")
ROOT_STACK_BYTES = 1024 * 1024
STATIC_DEPTH_TARGET = "ntos_executive::win32k_glue::win32k_dispatch_wide_observed_inner"
STATIC_PATH_EDGE_BUDGET = 250_000
STATIC_SEED_CANDIDATES = 256
INSTRUCTION_PREFIXES = {"notrack", "bnd", "rep", "repz", "repe", "repnz", "repne",
                        "lock", "data16", "addr16", "addr32", "rex", "rex64",
                        "cs", "ds", "es", "fs", "gs", "ss"}

# The production image normally calls absolute addresses loaded into registers.
# Infer only simple constants within straight-line instruction sequences. Invalidate
# a whole register family on a partial write; unknown instructions forget all facts.
REGISTER_FAMILIES = {}
for family in ("rax eax ax al ah", "rbx ebx bx bl bh", "rcx ecx cx cl ch",
               "rdx edx dx dl dh", "rsi esi si sil", "rdi edi di dil", "rbp ebp bp bpl"):
    names = family.split()
    REGISTER_FAMILIES.update((name, names[0]) for name in names)
for index in range(8, 16):
    name = f"r{index}"
    REGISTER_FAMILIES.update((name + suffix, name) for suffix in ("", "d", "w", "b"))


def direct_address(operand):
    match = re.match(r"^(?:0x)?([0-9a-f]+)(?:\s|$)", operand)
    return int(match.group(1), 16) if match else None


def branch(opcode):
    return opcode.startswith(("j", "loop", "ret", "iret"))


def static_call_targets(lines):
    """One target per textual call; None means this syntactic inference did not resolve it."""
    instructions = []
    for line in lines:
        # GNU objdump wraps long encodings onto byte-only continuation rows.
        # They are not new instructions and cannot clobber a tracked constant.
        if re.fullmatch(r"\s*[0-9a-f]+:\s*(?:[0-9a-f]{2}\s*)+", line):
            continue
        if match := INSTRUCTION.match(line):
            address, opcode, operands = match.groups()
            operands = operands.split("#", 1)[0].strip()
            prefixed = False
            while operands and (opcode in INSTRUCTION_PREFIXES or opcode.startswith("rex.")):
                parts = operands.split(None, 1)
                opcode, operands = parts[0], parts[1] if len(parts) > 1 else ""
                prefixed = True
            instructions.append((int(address, 16), opcode, operands, prefixed))
    branch_targets = {direct_address(operands) for _, opcode, operands, _ in instructions
                      if branch(opcode)}
    registers = {}
    targets = []
    for address, opcode, operands, prefixed in instructions:
        if address in branch_targets:
            registers.clear()
        if prefixed or opcode.startswith("lcall"):
            # Count even calls whose prefixes or far-call encoding we do not infer.
            if opcode.startswith(("call", "lcall")):
                targets.append(None)
            registers.clear()
        elif opcode.startswith("call"):
            target = direct_address(operands)
            if match := re.fullmatch(r"\*%([a-z0-9]+)", operands):
                target = registers.get(match.group(1))
            targets.append(target)
            registers.clear()
        elif branch(opcode):
            registers.clear()
        elif opcode in ("mov", "movabs", "movq", "movl", "movw", "movb", "lea", "leaq", "leal"):
            destination = operands.rsplit(",", 1)[-1].strip().removeprefix("%")
            family = REGISTER_FAMILIES.get(destination)
            if family is not None:
                registers.pop(family, None)
                immediate = re.fullmatch(r"\$0x([0-9a-f]+),\s*%[a-z0-9]+", operands)
                if destination == family and immediate and opcode in ("mov", "movabs", "movq"):
                    registers[family] = int(immediate.group(1), 16)
        elif opcode not in ("cmp", "cmpq", "cmpl", "cmpw", "cmpb", "test", "testq",
                             "testl", "testw", "testb", "nop", "nopl", "nopw", "push", "pushq",
                             "pushf", "pushfq"):
            registers.clear()
    return targets


def image_frames(lines, call_sites=None, entries=None, static_errors=None):
    """Measure the existing frame gate and optionally collect call sites in the same listing."""
    frames = {}
    address, name, body = None, None, []
    collect_static = call_sites is not None and entries is not None

    def close():
        nonlocal collect_static
        if name is None:
            return
        try:
            size = frame_bytes_from_disassembly("\n".join(body[:PROLOGUE_LINES]))
        except RuntimeError:
            size = 0
        frames[name] = max(frames.get(name, 0), size)
        if collect_static:
            try:
                entries[address] = (name, size)
                call_sites[address] = static_call_targets(body)
            except Exception as error:
                # Static depth is optional. Keep computing the original hard frame gate.
                collect_static = False
                entries.clear()
                call_sites.clear()
                if static_errors is not None:
                    static_errors.append(type(error).__name__)

    for line in lines:
        symbol = SYMBOL.match(line.rstrip("\n"))
        if symbol:
            close()
            address, name, body = int(symbol.group(1), 16), symbol.group(2), []
        elif name is not None and (collect_static or len(body) < PROLOGUE_LINES):
            body.append(line.rstrip("\n"))
    close()
    return frames


def resolved_calls(entries, call_sites):
    """Resolve only exact function entry addresses, retaining uncertainty counts per call site."""
    edges = defaultdict(set)
    total = unresolved = 0
    for caller, targets in call_sites.items():
        for target in targets:
            total += 1
            if target in entries:
                edges[caller].add(target)
            else:
                unresolved += 1
    return edges, total, unresolved


def weighted_shortest_links(entries, edges, origin):
    """Shortest-distance paths, choosing the heaviest frame sum at each equal distance."""
    distance = {origin: 0}
    weight = {origin: entries[origin][1]}
    link = {}
    queue = deque([origin])
    while queue:
        node = queue.popleft()
        for neighbor in sorted(edges.get(node, ())):
            candidate_distance = distance[node] + 1
            candidate_weight = weight[node] + entries[neighbor][1]
            if neighbor not in distance:
                distance[neighbor] = candidate_distance
                weight[neighbor] = candidate_weight
                link[neighbor] = node
                queue.append(neighbor)
            elif distance[neighbor] == candidate_distance and (
                candidate_weight > weight[neighbor]
                or (candidate_weight == weight[neighbor] and node < link[neighbor])
            ):
                # All previous-distance nodes are processed before this neighbor.
                weight[neighbor] = candidate_weight
                link[neighbor] = node
    return distance, weight, link


def deepest_resolved_path(entries, edges, start, target, budget=STATIC_PATH_EDGE_BUDGET):
    """Bounded search of simple call-graph paths. No repeated function/re-entry is counted."""
    # Restrict exploration to nodes with a resolved path to the target. Reverse BFS also
    # supplies a concrete initial path, independent of the bounded DFS.
    predecessors = defaultdict(list)
    for caller, callees in edges.items():
        for callee in callees:
            predecessors[callee].append(caller)
    distance, suffix_bytes, next_hop = weighted_shortest_links(entries, predecessors, target)
    if start not in distance:
        return None, 0, False
    best = [start]
    while best[-1] != target:
        best.append(next_hop[best[-1]])
    best_bytes = suffix_bytes[start]
    if start == target:
        return best, 0, False
    # Enter the most promising weighted suffix first, while retaining deterministic ties.
    successors = {
        node: sorted((child for child in edges.get(node, ()) if child in distance),
                     key=lambda child: (-suffix_bytes[child], distance[child], child))
        for node in distance
    }
    # A high-frame branch can have reverse reachability entirely through an ancestor.
    # Such a branch may consume the DFS budget before another valid deep path is visited.
    # Seed from weighted shortest prefixes and suffixes through reachable pivots. Both
    # chains individually follow exact resolved edges; their combination is used only
    # when disjoint except at the pivot. Bound the candidate reconstruction work.
    _, prefix_bytes, previous = weighted_shortest_links(entries, successors, start)
    candidates = sorted(
        ((size + suffix_bytes[node] - entries[node][1], node)
         for node, size in prefix_bytes.items()),
        key=lambda candidate: (-candidate[0], candidate[1]),
    )
    for size, pivot in candidates[:STATIC_SEED_CANDIDATES]:
        if size <= best_bytes:
            break
        prefix = [pivot]
        while prefix[-1] != start:
            prefix.append(previous[prefix[-1]])
        prefix.reverse()
        suffix = []
        node = pivot
        while node != target:
            node = next_hop[node]
            suffix.append(node)
        if set(prefix).isdisjoint(suffix):
            best, best_bytes = prefix + suffix, size
            break

    path = [start]
    visited = {start}
    path_bytes = entries[start][1]
    stack = [iter(successors[start])]
    examined = 0
    while stack and examined < budget:
        child = next(stack[-1], None)
        if child is None:
            stack.pop()
            leaving = path.pop()
            visited.remove(leaving)
            path_bytes -= entries[leaving][1]
            continue
        examined += 1
        if child in visited:
            continue
        total = path_bytes + entries[child][1]
        if child == target:
            if total > best_bytes:
                best, best_bytes = path + [child], total
            continue
        visited.add(child)
        path.append(child)
        path_bytes = total
        stack.append(iter(successors[child]))
    return best, examined, bool(stack)


def report_static_depth(entries, call_sites, budget=STATIC_PATH_EDGE_BUDGET):
    """Warning only: a statically resolved path estimate is neither a bound nor a boot proof."""
    edges, total, unresolved = resolved_calls(entries, call_sites)
    if total == 0:
        print("warning: native static root depth unavailable (no parsed call sites)")
        return
    fraction = 100 * unresolved / total
    print(f"warning: native static root depth: {unresolved}/{total} parsed call sites unresolved "
          f"({fraction:.1f}%); indirect calls, tail jumps and re-entry can hide deeper paths")
    roots = [address for address, (name, _) in entries.items() if name == "_start"]
    targets = [address for address, (name, _) in entries.items() if name == STATIC_DEPTH_TARGET]
    if len(roots) != 1 or len(targets) != 1:
        print("warning: native static root depth unavailable (missing or ambiguous entry/probe)")
        return
    path, examined, truncated = deepest_resolved_path(entries, edges, roots[0], targets[0], budget)
    if path is None:
        print("warning: native static root depth unavailable (no resolved entry-to-probe path)")
        return
    measured = sum(entries[node][1] for node in path)
    print(f"warning: native static root depth: {measured} bytes of prologue reservations; "
          f"{ROOT_STACK_BYTES - measured} bytes estimated headroom below {ROOT_STACK_BYTES} "
          f"(examined {examined} edges, {'search budget reached' if truncated else 'resolved search complete'})")
    print("warning: static path is syntactic (may combine infeasible branches); "
          "pushes, call return addresses and other unmeasured stack use are excluded; "
          "estimated headroom is reservation-only arithmetic")
    names = [f"{entries[node][0]} ({entries[node][1]})" for node in path]
    if len(names) > 64:
        names = names[:32] + [f"... {len(names) - 64} functions omitted ..."] + names[-32:]
    print("native static root path: " + " -> ".join(names))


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
    entries, call_sites, static_errors = {}, {}, []
    with subprocess.Popen([objdump, "-d", "-C", str(elf)], stdout=subprocess.PIPE,
                          text=True) as listing:
        frames = image_frames(listing.stdout, call_sites, entries, static_errors)
    if listing.returncode != 0:
        raise RuntimeError(f"objdump exited {listing.returncode}")
    if static_errors:
        print(f"warning: native static root depth unavailable (call parser: {static_errors[0]})")
    else:
        try:
            report_static_depth(entries, call_sites)
        except Exception as error:
            print(f"warning: native static root depth unavailable (path report: {type(error).__name__})")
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
