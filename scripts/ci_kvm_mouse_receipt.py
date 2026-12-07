"""Bounded guest confirmation for QMP PS/2 motion and left-button transitions.

QMP acknowledges injection only. The hosted class callback prints the exact
mouse input record and the number mouclass consumed. One relative QMP packet
must reach that boundary before the next packet or a button is injected.
An uncertain timeout never permits replay.
"""

from pathlib import Path
import re
import time


# ReactOS ntddmou.h MOUSE_INPUT_DATA.ButtonFlags.
LEFT_DOWN = 0x0001
LEFT_UP = 0x0002
CLASS_RECORD = re.compile(
    rb"\[mouse-class-record\] sequence=(\d+) buttons=0x([0-9a-fA-F]+) "
    rb"last-x=0x([0-9a-fA-F]+) last-y=0x([0-9a-fA-F]+) "
    rb"index=(\d+) batch=(\d+) consumed=(\d+)"
)


def signed_32(raw):
    value = int(raw, 16)
    if value > 0xffffffff:
        raise RuntimeError("mouse class motion exceeds signed 32-bit record")
    return value if value < 0x80000000 else value - 0x100000000


class MouseClassReceipt:
    """Read new consumed mouse records from the serial tail of one input action."""

    def __init__(self, path, clock=time.monotonic, sleep=time.sleep):
        self.path = Path(path)
        self.offset = self.path.stat().st_size
        self.clock = clock
        self.sleep = sleep
        self.partial = b""
        self.last_sequence = None

    @staticmethod
    def expected(event):
        data = event["data"]
        if event["type"] != "btn" or data["button"] != "left":
            raise RuntimeError("only QMP left-button events have mouse class receipts")
        down = data["down"]
        if not isinstance(down, bool):
            raise RuntimeError("QMP left-button state must be boolean")
        return (LEFT_DOWN, "left down") if down else (LEFT_UP, "left up")

    @staticmethod
    def expected_motion(events):
        """One QMP command may contain its two relative axes, but no button."""
        motion = {}
        for event in events:
            if event["type"] != "rel":
                raise RuntimeError("relative QMP command cannot mix motion and buttons")
            data = event["data"]
            axis, value = data["axis"], data["value"]
            if (axis not in ("x", "y") or axis in motion
                    or isinstance(value, bool) or not isinstance(value, int)
                    or value == 0 or not -0x80000000 <= value <= 0x7fffffff):
                raise RuntimeError("invalid QMP relative mouse event")
            motion[axis] = value
        if not motion:
            raise RuntimeError("relative QMP command has no motion")
        return motion.get("x", 0), motion.get("y", 0)

    def _next_record(self, deadline, label, timeout):
        while True:
            with self.path.open("rb") as serial:
                serial.seek(self.offset)
                chunk = serial.read(65536)
            self.offset += len(chunk)
            self.partial += chunk
            while b"\n" in self.partial:
                line, self.partial = self.partial.split(b"\n", 1)
                match = CLASS_RECORD.search(line)
                if match is None:
                    continue
                sequence, buttons, last_x, last_y, index, batch, consumed = (
                    int(match.group(1)), int(match.group(2), 16),
                    signed_32(match.group(3)), signed_32(match.group(4)),
                    int(match.group(5)), int(match.group(6)), int(match.group(7)))
                if (self.last_sequence is not None and sequence <= self.last_sequence) or (
                        index >= batch or index >= consumed or consumed > batch):
                    raise RuntimeError(
                        f"mouse class receipt invalid: sequence={sequence} "
                        f"index={index} batch={batch} consumed={consumed}")
                self.last_sequence = sequence
                return sequence, buttons, last_x, last_y
            if self.clock() >= deadline:
                raise RuntimeError(
                    f"mouse {label} missing class receipt within "
                    f"{timeout:g}s "
                    f"after sequence={self.last_sequence}")
            self.sleep(max(0, min(0.02, deadline - self.clock())))

    def wait_for(self, event, timeout):
        expected_buttons, label = self.expected(event)
        sequence, buttons, last_x, last_y = self._next_record(
            self.clock() + timeout, label, timeout)
        if buttons != expected_buttons or last_x != 0 or last_y != 0:
            raise RuntimeError(
                f"mouse {label} class receipt mismatch: sequence={sequence} "
                f"buttons=0x{buttons:04x} last-x={last_x} last-y={last_y}")
        return sequence

    def wait_for_motion(self, dx, dy, timeout):
        if dx == 0 and dy == 0:
            raise ValueError("mouse motion receipt requires a nonzero packet")
        deadline = self.clock() + timeout
        observed_x = observed_y = 0
        while True:
            sequence, buttons, last_x, last_y = self._next_record(
                deadline, "motion", timeout)
            observed_x += last_x
            observed_y += last_y
            if (buttons != 0 or any(
                    expected == 0 and observed != 0 or
                    expected > 0 and not 0 <= observed <= expected or
                    expected < 0 and not expected <= observed <= 0
                    for expected, observed in ((dx, observed_x), (dy, observed_y)))):
                raise RuntimeError(
                    f"mouse motion class receipt mismatch: sequence={sequence} "
                    f"expected=({dx},{dy}) observed=({observed_x},{observed_y}) "
                    f"buttons=0x{buttons:04x}")
            if (observed_x, observed_y) == (dx, dy):
                return sequence
