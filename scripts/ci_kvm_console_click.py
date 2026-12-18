"""Fail-closed serial proof for a result click delivered to startup conhost.

The visual result and pointer proof alone cannot identify the target HWND. This
observer reads only a bounded serial interval and accepts the unique button pair
whose complete USER MSG copyouts belong to a conhost created before the click.
It is intentionally an ownership gate, not a launch or foreground assertion.
"""

import os
from pathlib import Path
import re


MAX_BEFORE_BYTES = 2 * 1024 * 1024
MAX_AFTER_BYTES = 2 * 1024 * 1024

_PROCESS = re.compile(
    r"^\[pm-dynamic\] allocated hosted process pi=(\d+) pid=(\d+) "
    r"parent=(\d+) image=(\S+) .*\bpgen=(\d+)\b")
_THREAD = re.compile(
    r"^\[initial-thread-created\] pid=(\d+) tid=(\d+) "
    r"thread-generation=(\d+)\b")
_TERMINAL = re.compile(
    r"^\[process-terminal-committed\] pi=(\d+) pid=(\d+) "
    r"generation=(\d+)\b")
_CLASS = re.compile(
    r"^\[mouse-class-record\] sequence=(\d+) buttons=(0x[0-9a-fA-F]+) "
    r"last-x=(0x[0-9a-fA-F]+) last-y=(0x[0-9a-fA-F]+) "
    r"index=(\d+) batch=(\d+) consumed=(\d+)$")
_READ = re.compile(
    r"^\[win32k-mouse-read\] sequence=(\d+) token=(\d+) "
    r"file=(\d+) device=(\d+) index=(\d+) count=(\d+) "
    r"flags=(0x[0-9a-fA-F]+) buttons=(0x[0-9a-fA-F]+)$")
_MESSAGE = re.compile(
    r"^\[gui-left-button-message\] sequence=(\d+) "
    r"pi/tid/badge/dispatch/ssn/hwnd/message/wparam/lparam/time/pt="
    r"(\d+)/(\d+)/(0x[0-9a-fA-F]+)/(\d+)/(0x[0-9a-fA-F]+)/"
    r"(0x[0-9a-fA-F]+)/(0x[0-9a-fA-F]+)/(0x[0-9a-fA-F]+)/"
    r"(0x[0-9a-fA-F]+)/(\d+)/(0x[0-9a-fA-F]+)/(0x[0-9a-fA-F]+) "
    r"stage=(retained|direct)$")


def _image_name(path):
    return path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()


def _snapshot_lines(log_path, first, through):
    """Return complete (byte-offset, text) lines from one bounded snapshot."""
    try:
        with Path(log_path).open("rb") as stream:
            if os.fstat(stream.fileno()).st_size < through:
                return None
            stream.seek(first)
            raw = stream.read(through - first)
            if len(raw) != through - first:
                return None
            if first:
                stream.seek(first - 1)
                if stream.read(1) != b"\n":
                    cut = raw.find(b"\n")
                    if cut < 0:
                        return None
                    first += cut + 1
                    raw = raw[cut + 1:]
    except (OSError, ValueError, TypeError):
        return None
    last = raw.rfind(b"\n")
    if last < 0:
        return []
    raw = raw[:last + 1]
    lines = []
    offset = first
    for line in raw.splitlines(keepends=True):
        lines.append((offset, line.decode("utf-8", errors="replace").rstrip("\r\n")))
        offset += len(line)
    return lines


def _button_events(lines, click_start):
    classes, reads, messages = [], [], []
    for offset, line in lines:
        if offset < click_start:
            continue
        if line.startswith("[mouse-class-record]"):
            match = _CLASS.fullmatch(line)
            if match is None:
                return None
            seq, buttons, x, y, index, batch, consumed = match.groups()
            if int(buttons, 16):
                classes.append((offset, int(seq), int(buttons, 16), int(x, 16),
                                int(y, 16), int(index), int(batch), int(consumed)))
        elif line.startswith("[win32k-mouse-read] sequence="):
            match = _READ.fullmatch(line)
            if match is None:
                return None
            seq, token, file_id, device, index, count, flags, buttons = match.groups()
            if int(buttons, 16):
                reads.append((offset, int(seq), int(token), int(file_id), int(device),
                              int(index), int(count), int(flags, 16), int(buttons, 16)))
        elif line.startswith("[gui-left-button-message]"):
            match = _MESSAGE.fullmatch(line)
            if match is None:
                return None
            fields = match.groups()
            messages.append({
                "offset": offset, "sequence": int(fields[0]), "pi": int(fields[1]),
                "tid": int(fields[2]), "badge": int(fields[3], 16),
                "dispatch": int(fields[4]), "ssn": int(fields[5], 16),
                "hwnd": int(fields[6], 16), "message": int(fields[7], 16),
                "wparam": int(fields[8], 16), "lparam": int(fields[9], 16),
                "time": int(fields[10]), "x": int(fields[11], 16),
                "y": int(fields[12], 16), "stage": fields[13],
            })
    return classes, reads, messages


def prove_preexisting_console_click(log_path, click_start, click_end,
                                    observed_through, position):
    """Return JSON-safe exact receipt identities, or ``None`` on any ambiguity.

    ``click_start`` is the serial byte offset immediately before QMP button
    input; ``click_end`` is the offset after the physical press/release. The
    observer never reads beyond ``observed_through`` and never sends input.
    """
    offsets = (click_start, click_end, observed_through)
    if (any(isinstance(value, bool) or not isinstance(value, int) for value in offsets)
            or not 0 <= click_start < click_end <= observed_through
            or observed_through - click_start > MAX_AFTER_BYTES
            or not isinstance(position, (tuple, list)) or len(position) != 2
            or any(isinstance(axis, bool) or not isinstance(axis, int) or axis < 0
                   for axis in position)):
        return None
    lines = _snapshot_lines(log_path, max(0, click_start - MAX_BEFORE_BYTES),
                            observed_through)
    if lines is None:
        return None
    events = _button_events(lines, click_start)
    if events is None:
        return None
    classes, reads, messages = events
    if len(classes) != 2 or len(reads) != 2 or len(messages) != 2:
        return None
    down_class, up_class = classes
    down_read, up_read = reads
    down, up = messages
    if not (click_start <= down_class[0] < up_class[0] < click_end
            and down_class[0] < down_read[0] < down["offset"]
            and up_class[0] < up_read[0] < up["offset"] < observed_through
            and down_read[0] < up_read[0]
            and down["offset"] < up["offset"]
            and (down_class[2], up_class[2], down_read[8], up_read[8]) == (1, 2, 1, 2)
            and up_class[1] == down_class[1] + 1
            and up_read[1] == down_read[1] + 1
            and down_read[2] > 0 and up_read[2] > 0
            and down_read[2] != up_read[2]
            and down_read[3:5] == up_read[3:5]
            and down_class[3:] == (0, 0, 0, 1, 1)
            and up_class[3:] == (0, 0, 0, 1, 1)
            and down_read[5:8] == (0, 1, 0)
            and up_read[5:8] == (0, 1, 0)):
        return None
    if not (down["message"] == 0x201 and up["message"] == 0x202
            and (down["wparam"], up["wparam"]) == (1, 0)
            and up["sequence"] == down["sequence"] + 1
            and down["dispatch"] < up["dispatch"]
            and down["time"] < up["time"]
            and (down["x"], down["y"]) == tuple(position)
            and (up["x"], up["y"]) == tuple(position)
            and all(down[key] == up[key] for key in
                    ("pi", "tid", "badge", "ssn", "hwnd", "lparam"))
            and down["pi"] > 0 and down["tid"] > 0 and down["hwnd"] > 0):
        return None

    processes, threads, terminals = [], [], []
    for offset, line in lines:
        if (match := _PROCESS.match(line)) is not None:
            pi, pid, parent, image, generation = match.groups()
            processes.append((offset, int(pi), int(pid), int(parent),
                              _image_name(image), int(generation)))
        elif (match := _THREAD.match(line)) is not None:
            pid, tid, generation = map(int, match.groups())
            threads.append((offset, pid, tid, generation))
        elif (match := _TERMINAL.match(line)) is not None:
            terminals.append((offset, *map(int, match.groups())))
    conhosts = [entry for entry in processes
                if entry[0] < click_start and entry[1] == down["pi"]
                and entry[4] == "conhost.exe"]
    if len(conhosts) != 1:
        return None
    conhost = conhosts[0]
    cmd = [entry for entry in processes
           if entry[0] < conhost[0] and entry[2] == conhost[3]
           and entry[4] == "cmd.exe"]
    owner_thread = [entry for entry in threads
                    if conhost[0] < entry[0] < click_start
                    and entry[1] == conhost[2] and entry[2] == down["tid"]]
    if (len(cmd) != 1 or len(owner_thread) != 1
            or conhost[5] <= 0 or cmd[0][5] <= 0 or owner_thread[0][3] <= 0
            or any(entry[0] >= click_start and entry[4] == "cmd.exe"
                   for entry in processes)
            or any(entry != conhost and entry[1] == conhost[1]
                   for entry in processes)
            or any(entry != conhost and entry[2] == conhost[2]
                   for entry in processes)
            or any(entry != cmd[0] and entry[2] == cmd[0][2]
                   for entry in processes)
            or any(entry != owner_thread[0] and entry[2] == owner_thread[0][2]
                   for entry in threads)
            or any(offset < up["offset"] and (pi, pid, generation)
                   == (conhost[1], conhost[2], conhost[5])
                   for offset, pi, pid, generation in terminals)):
        return None
    return {
        "click_start": click_start, "click_end": click_end,
        "class_down_sequence": down_class[1], "class_up_sequence": up_class[1],
        "win32k_down_sequence": down_read[1], "win32k_up_sequence": up_read[1],
        "win32k_down_token": down_read[2], "win32k_up_token": up_read[2],
        "win32k_file": down_read[3], "win32k_device": down_read[4],
        "cmd_pi": cmd[0][1], "cmd_pid": cmd[0][2],
        "cmd_generation": cmd[0][5],
        "conhost_pi": conhost[1], "conhost_pid": conhost[2],
        "conhost_generation": conhost[5],
        "conhost_tid": owner_thread[0][2],
        "conhost_thread_generation": owner_thread[0][3],
        "hwnd": down["hwnd"], "down_message_sequence": down["sequence"],
        "up_message_sequence": up["sequence"],
        "down_dispatch": down["dispatch"], "up_dispatch": up["dispatch"],
        "down_offset": down["offset"], "up_offset": up["offset"],
        "down_stage": down["stage"], "up_stage": up["stage"],
    }
