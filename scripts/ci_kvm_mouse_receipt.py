"""Bounded guest confirmation for QMP PS/2 left-button transitions.

QMP acknowledges injection only. The hosted class callback prints the exact
mouse input record and the number mouclass consumed; an unconsumed press must
not be followed by a release or replayed after an uncertain timeout.
"""

from pathlib import Path
import re
import time


# ReactOS ntddmou.h MOUSE_INPUT_DATA.ButtonFlags.
LEFT_DOWN = 0x0001
LEFT_UP = 0x0002
CLASS_RECORD = re.compile(
    rb"\[mouse-class-record\] sequence=(\d+) buttons=0x([0-9a-fA-F]+) "
    rb"index=(\d+) batch=(\d+) consumed=(\d+)"
)


class MouseClassReceipt:
    """Read new button records from the serial tail of one input action."""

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

    def wait_for(self, event, timeout):
        expected_buttons, label = self.expected(event)
        deadline = self.clock() + timeout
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
                sequence, buttons, index, batch, consumed = (
                    int(match.group(1)), int(match.group(2), 16),
                    int(match.group(3)), int(match.group(4)), int(match.group(5)))
                if (self.last_sequence is not None and sequence <= self.last_sequence) or (
                        index >= batch or index >= consumed or consumed > batch):
                    raise RuntimeError(
                        f"mouse class receipt invalid: sequence={sequence} "
                        f"index={index} batch={batch} consumed={consumed}")
                self.last_sequence = sequence
                if buttons != expected_buttons:
                    raise RuntimeError(
                        f"mouse {label} class receipt mismatch: sequence={sequence} "
                        f"buttons=0x{buttons:04x}")
                return sequence
            if self.clock() >= deadline:
                raise RuntimeError(
                    f"mouse {label} missing class receipt within {timeout:g}s "
                    f"after sequence={self.last_sequence}")
            self.sleep(max(0, min(0.02, deadline - self.clock())))
