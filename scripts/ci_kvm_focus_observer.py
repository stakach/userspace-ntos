"""Parse bounded focus/text receipts from the isolated guest observer.

The observer reports identities and an exact-query boolean, never the guest text.
Serial byte offsets let the interaction JSONL place each sample before or after input.
"""

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys


MARKER = b"[focus-observer] "
READY = re.compile(rb"READY pid=([1-9][0-9]*)$")
DECIMAL = re.compile(rb"[0-9]+$")
HEX = re.compile(rb"0x[0-9a-fA-F]+$")
SAMPLE_FIELDS = frozenset(("seq", "active", "focus", "capture", "caret", "target",
                           "text_hwnd", "tid", "pid", "text", "len", "exact", "gui",
                           "focus_tid", "focus_pid", "shell", "shell_pid", "auth"))
LEGACY_SAMPLE_FIELDS = SAMPLE_FIELDS - {"shell", "shell_pid", "auth"}
MAX_SAMPLES = 8192


@dataclass(frozen=True)
class FocusSample:
    seq: int
    active: int
    focus: int
    capture: int
    caret: int
    target: int
    text_hwnd: int
    tid: int
    pid: int
    text: str
    length: int
    exact: bool
    gui: str
    focus_tid: int
    focus_pid: int
    shell: int
    shell_pid: int
    auth: str
    serial_end: int


def _number(value: bytes, pattern: re.Pattern[bytes], field: str) -> int:
    if not pattern.fullmatch(value):
        raise ValueError(f"malformed focus observer {field}")
    return int(value, 16 if pattern is HEX else 10)


def _sample(body: bytes, serial_end: int) -> FocusSample:
    parts = body.split()
    if not parts or parts[0] != b"SAMPLE":
        raise ValueError("malformed focus observer sample")
    fields: dict[str, bytes] = {}
    for token in parts[1:]:
        if b"=" not in token:
            raise ValueError("malformed focus observer field")
        key, value = token.split(b"=", 1)
        name = key.decode("ascii", errors="strict")
        if name not in SAMPLE_FIELDS or name in fields:
            raise ValueError(f"unexpected focus observer field {name}")
        fields[name] = value
    legacy = set(fields) == LEGACY_SAMPLE_FIELDS
    if legacy:
        fields.update(shell=b"0x0", shell_pid=b"0", auth=b"legacy")
    if set(fields) != SAMPLE_FIELDS:
        raise ValueError("incomplete focus observer sample")
    text = fields["text"].decode("ascii", errors="strict")
    gui = fields["gui"].decode("ascii", errors="strict")
    auth = fields["auth"].decode("ascii", errors="strict")
    if text not in ("ok", "timeout", "error", "skipped") or gui not in ("ok", "error"):
        raise ValueError("invalid focus observer API status")
    if auth not in ("none", "invalid", "changed", "stable", "legacy") or (auth == "legacy") != legacy:
        raise ValueError("invalid focus observer authentication")
    exact = _number(fields["exact"], DECIMAL, "exact")
    if exact not in (0, 1):
        raise ValueError("invalid focus observer exact-query flag")
    length = _number(fields["len"], DECIMAL, "length")
    if (length > 4096 or (exact and (text != "ok" or length != 7))
            or (text == "skipped" and length != 0)):
        raise ValueError("invalid focus observer text witness")
    focus = _number(fields["focus"], HEX, "focus HWND")
    target = _number(fields["target"], HEX, "target HWND")
    text_hwnd = _number(fields["text_hwnd"], HEX, "text HWND")
    target_tid = _number(fields["tid"], DECIMAL, "target TID")
    target_pid = _number(fields["pid"], DECIMAL, "target PID")
    focus_tid = _number(fields["focus_tid"], DECIMAL, "focus TID")
    focus_pid = _number(fields["focus_pid"], DECIMAL, "focus PID")
    shell = _number(fields["shell"], HEX, "shell HWND")
    shell_pid = _number(fields["shell_pid"], DECIMAL, "shell PID")
    if auth == "stable" and not (shell and shell_pid and target and target == focus == text_hwnd
                                 and target_tid and target_tid == focus_tid
                                 and target_pid == focus_pid == shell_pid):
        raise ValueError("invalid focus observer ownership witness")
    if ((exact and auth not in ("stable", "legacy")) or
            (auth in ("none", "invalid") and text != "skipped") or
            (auth == "changed" and text != "error")):
        raise ValueError("invalid focus observer authenticated text witness")
    return FocusSample(
        seq=_number(fields["seq"], DECIMAL, "sequence"),
        active=_number(fields["active"], HEX, "active HWND"),
        focus=focus,
        capture=_number(fields["capture"], HEX, "capture HWND"),
        caret=_number(fields["caret"], HEX, "caret HWND"),
        target=target, text_hwnd=text_hwnd,
        tid=target_tid, pid=target_pid,
        text=text, length=length, exact=bool(exact), gui=gui,
        focus_tid=focus_tid, focus_pid=focus_pid,
        shell=shell, shell_pid=shell_pid, auth=auth,
        serial_end=serial_end,
    )


class FocusObserverTracker:
    """Consume each serial byte once; a partial line never authorizes guest input."""

    def __init__(self):
        self.ready_pid: int | None = None
        self.ready_serial_end: int | None = None
        self.samples: list[FocusSample] = []
        self.ended = False
        self._pending = b""
        self._line_end = 0
        self._read_offset = 0

    def feed(self, data: bytes) -> None:
        chunk = self._pending + data
        start = 0
        while (end := chunk.find(b"\n", start)) >= 0:
            line = chunk[start:end]
            self._line_end += end - start + 1
            start = end + 1
            marker = line.find(MARKER)
            if marker < 0:
                continue
            body = line[marker + len(MARKER):].rstrip(b"\r")
            ready = READY.fullmatch(body)
            if ready is not None:
                if self.ready_pid is not None:
                    raise ValueError("duplicate focus observer READY")
                self.ready_pid = int(ready[1])
                self.ready_serial_end = self._line_end
                continue
            if not body.startswith(b"SAMPLE "):
                if body == b"END SAMPLE-LIMIT" and self.ready_pid is not None and not self.ended:
                    self.ended = True
                    continue
                raise ValueError("malformed focus observer receipt")
            if self.ended:
                raise ValueError("focus observer SAMPLE after terminal limit")
            if self.ready_pid is None:
                raise ValueError("focus observer SAMPLE before READY")
            sample = _sample(body, self._line_end)
            if (len(self.samples) >= MAX_SAMPLES or
                    (self.samples and sample.seq <= self.samples[-1].seq)):
                raise ValueError("focus observer sample sequence or count invalid")
            self.samples.append(sample)
        self._pending = chunk[start:]

    def poll(self, path: Path) -> int | None:
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            return self.ready_pid
        if size < self._read_offset:
            raise ValueError("focus observer serial log truncated")
        with path.open("rb") as serial:
            serial.seek(self._read_offset)
            chunk = serial.read()
        self._read_offset += len(chunk)
        self.feed(chunk)
        return self.ready_pid

    def summary(self) -> dict:
        if self.ready_pid is None:
            raise ValueError("focus observer READY absent")
        if not self.samples:
            raise ValueError("focus observer SAMPLE absent")
        return {
            "ready_pid": self.ready_pid,
            "ready_serial_end": self.ready_serial_end,
            "sample_count": len(self.samples),
            "sample_limit_reached": self.ended,
            "samples": [asdict(sample) for sample in self.samples],
        }


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: ci_kvm_focus_observer.py <serial.log>", file=sys.stderr)
        return 2
    tracker = FocusObserverTracker()
    try:
        tracker.poll(Path(sys.argv[1]))
        print(json.dumps(tracker.summary(), indent=2, sort_keys=True))
    except (OSError, ValueError, UnicodeError) as error:
        print(f"focus observer receipt refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
