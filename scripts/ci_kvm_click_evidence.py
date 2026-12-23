"""Bounded physical mouse and copied USER message evidence for one verified click."""

import os
from pathlib import Path
import re


MAX_BEFORE_BYTES = 2 * 1024 * 1024
MAX_AFTER_BYTES = 2 * 1024 * 1024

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


def click_snapshot(log_path, click_start, click_end, observed_through, position):
    """Require one consumed physical press/release and their ordered Win32k reads."""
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
    try:
        events = _button_events(lines, click_start)
    except ValueError:
        return None
    if events is None:
        return None
    classes, reads, messages = events
    if len(classes) != 2 or len(reads) != 2:
        return None
    down_class, up_class = classes
    down_read, up_read = reads
    if not (click_start <= down_class[0] < up_class[0] < click_end
            and down_class[0] < down_read[0]
            and up_class[0] < up_read[0] < observed_through
            and down_read[0] < up_read[0]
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
    return lines, classes, reads, messages
