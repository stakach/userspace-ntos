"""A QMP ACK must not let Start capture a frame ahead of guest mouse-class input."""

from collections import deque
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts.ci_kvm_cursor import CursorProof, cursor_is_at_target
from scripts.ci_kvm_interaction import (InteractionRunner, neutral_cursor_point,
                                        parse_script)
from scripts.ci_kvm_mouse_receipt import MouseClassReceipt
from scripts.ci_kvm_smoke import send_input_batches


class QueuedMouseGuest:
    def __init__(self, serial):
        self.serial = serial
        self.now = 0.0
        self.fraction = 0.0
        self.pointer = [925, 100]  # preceding desktop-pointer checkpoint
        self.pending = deque()
        self.sequence = 0
        self.buttons = []

    def advance(self, seconds):
        self.now += seconds
        if not self.pending:
            self.fraction = 0.0
            return
        self.fraction += seconds * 5  # class consumes slower than QMP injects
        while self.pending and self.fraction >= 1:
            dx, dy, buttons = self.pending.popleft()
            self.pointer[0] = min(1023, max(0, self.pointer[0] + dx))
            self.pointer[1] = min(767, max(0, self.pointer[1] + dy))
            self.sequence += 1
            with self.serial.open("ab") as output:
                output.write((f"[mouse-class-record] sequence={self.sequence} "
                              f"buttons=0x{buttons:x} last-x=0x{dx & 0xffffffff:08x} "
                              f"last-y=0x{dy & 0xffffffff:08x} "
                              f"index=0 batch=1 consumed=1\n").encode())
            self.fraction -= 1
        if not self.pending:
            self.fraction = 0.0

    def qmp_input(self, events):
        dx = dy = buttons = 0
        for event in events:
            if event["type"] == "rel":
                if event["data"]["axis"] == "x":
                    dx += event["data"]["value"]
                else:
                    dy += event["data"]["value"]
            elif event["type"] == "btn":
                buttons = 1 if event["data"]["down"] else 2
                self.buttons.append((buttons, tuple(self.pointer), len(self.pending)))
        if dx or dy or buttons:
            self.pending.append((dx, dy, buttons))


class QueueingQmpStream:
    def __init__(self, guest):
        self.guest = guest
        self.pending = [b'{"QMP":{}}\n']

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def write(self, data):
        command = json.loads(data)
        if command["execute"] == "input-send-event":
            self.guest.qmp_input(command["arguments"]["events"])
        self.pending.append((json.dumps({"id": command["id"], "return": {}})
                             + "\n").encode())

    def readline(self):
        return self.pending.pop(0)


class QueueingQmpSocket:
    def __init__(self, stream):
        self.stream = stream

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def settimeout(self, _seconds):
        pass

    def connect(self, _path):
        pass

    def makefile(self, _mode, buffering=0):
        self.stream.pending = [b'{"QMP":{}}\n']
        return self.stream


class QueuedNeutralMotionTests(unittest.TestCase):
    def test_runner_waits_for_consumed_neutral_motion_before_start_aim(self):
        target = (28, 743)
        script = parse_script({
            "screen": [1024, 768], "settle_seconds": 0,
            "steps": [{"name": "start-menu", "actions": [
                {"verified_click": list(target)}], "wait_seconds": 60}],
        })
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            serial = root / "serial.log"
            serial.write_bytes(b"")
            guest = QueuedMouseGuest(serial)
            stream = QueueingQmpStream(guest)
            captures = {}

            def capture(name):
                guest.advance(0.05)
                frame = f"pointer={guest.pointer} time={guest.now:.3f}\n".encode()
                (root / name).write_bytes(frame)
                captures[name] = (tuple(guest.pointer), len(guest.pending))

            def probe(_before, after, _target):
                position, _pending = captures[after]
                digest = hashlib.sha256((root / after).read_bytes()).hexdigest()
                return CursorProof(position, after, digest, (11, 21), 110)

            runner = InteractionRunner(script, send_input_batches, capture,
                                       root / "interaction.jsonl", clock=lambda: guest.now,
                                       cursor_probe=probe)
            runner.last_capture = "prior.ppm"
            with (mock.patch("scripts.ci_kvm_smoke.LOG", serial),
                  mock.patch("scripts.ci_kvm_smoke.QMP_SOCKET", root / "qmp"),
                  mock.patch("scripts.ci_kvm_smoke.socket.socket",
                             return_value=QueueingQmpSocket(stream)),
                  mock.patch("scripts.ci_kvm_smoke.time.monotonic",
                             side_effect=lambda: guest.now),
                  mock.patch("scripts.ci_kvm_smoke.time.sleep",
                             side_effect=guest.advance),
                  mock.patch("scripts.ci_kvm_smoke.MouseClassReceipt",
                             side_effect=lambda path: MouseClassReceipt(
                                 path, clock=lambda: guest.now, sleep=guest.advance))):
                try:
                    clicked = runner._verified_click(script.steps[0], target)
                    failure = None
                except RuntimeError as error:
                    clicked = False
                    failure = str(error)

            neutral = captures["native-kvm-interact-01-start-menu-neutral.ppm"]
            self.assertEqual(neutral[1], 0,
                             "neutral frame cannot precede class consumption")
            self.assertTrue(cursor_is_at_target(
                neutral[0], neutral_cursor_point(target, script.screen)))
            self.assertTrue(clicked, failure)
            self.assertEqual([button for button, _at, _pending in guest.buttons], [1, 2])
            self.assertTrue(all(pending == 0 and cursor_is_at_target(at, target)
                                for _button, at, pending in guest.buttons))


if __name__ == "__main__":
    unittest.main()
