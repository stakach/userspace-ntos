"""Verify one physical provider-backed class-name output and caller copyback."""

import argparse
from pathlib import Path
import re
import sys


GUEST = b"[class-output-probe] "
NATIVE = b"[win32k-class-output] "
DISPLAY_PREFIX = b"[smss] "
STAGES = (b"park", b"handler-return", b"capture", b"copyback", b"reply")
IDENTITY = (b"dispatch", b"ssn", b"pi", b"pid", b"pgen", b"tid", b"lane")
PROCESS = (b"pi", b"pid", b"pgen", b"tid")
HASH = re.compile(rb"0x[0-9a-fA-F]{16}\Z")


def _fields(line: bytes, prefix: bytes):
    """Parse a receipt without silently accepting repeated or malformed fields."""
    if not line.startswith(prefix):
        return None
    fields = {}
    for token in line[len(prefix):].split():
        key, separator, value = token.partition(b"=")
        if not separator or not key or not value or key in fields:
            return None
        fields[key] = value
    return fields


def _number(fields, key):
    value = fields.get(key, b"")
    return int(value) if value.isdigit() else None


def verify_class_output_receipts(log: bytes) -> list[str]:
    """Return failures unless a parked dispatch reaches observed guest bytes, and every one does.

    The guest repeats one call and requires one answer throughout, so each park must settle to
    the bytes it reports. All native receipts for a selected dispatch are considered, including ones
    after guest PASS. A late failure or second terminal cannot be hidden by a
    previously completed subsequence.
    """
    lines = [line.strip() for line in log.splitlines()]
    # The guest emits through NtDisplayString, which the executive prefixes
    # before writing the text to the same serial stream as native receipts.
    lines = [line.removeprefix(DISPLAY_PREFIX)
             if line.startswith(DISPLAY_PREFIX + GUEST) else line
             for line in lines]
    guest = [(index, line) for index, line in enumerate(lines)
             if line.startswith(GUEST)]
    native = [(index, line, _fields(line, NATIVE)) for index, line in enumerate(lines)
              if line.startswith(NATIVE)]
    if any(line.startswith(GUEST + b"FAIL") for _, line in guest):
        return ["guest reported class-output failure"]

    # Guest stage names are bare tokens, unlike the native stage=... receipts.
    def guest_receipt(name):
        prefix = GUEST + name + b" "
        found = [(index, _fields(line, prefix)) for index, line in guest
                 if line.startswith(prefix)]
        return found[0] if len(found) == 1 and found[0][1] is not None else None

    begin = guest_receipt(b"BEGIN")
    call = guest_receipt(b"CALL")
    after = guest_receipt(b"AFTER-CALL")
    passed = guest_receipt(b"PASS")
    if any(receipt is None for receipt in (begin, call, after, passed)):
        return ["missing, duplicate, or malformed guest class-output receipt"]
    begin_at, begin_fields = begin
    call_at, call_fields = call
    after_at, after_fields = after
    pass_at, pass_fields = passed
    pid = begin_fields.get(b"pid")
    if (not pid or not pid.isdigit() or pid == b"0"
            or not begin_at < call_at < after_at < pass_at
            or call_fields.get(b"pid") != pid
            or after_fields.get(b"pid") != pid
            or pass_fields.get(b"pid") != pid
            or call_fields.get(b"ssn") != b"0x107c"
            or call_fields.get(b"sentinel") != b"0x5a"):
        return ["guest class-output call identity or order differs"]

    parks = [(index, fields) for index, _, fields in native
             if fields is not None and fields.get(b"stage") == b"park"
             and fields.get(b"pid") == pid and fields.get(b"ssn") == b"0x107c"
             and call_at < index < after_at]
    if not parks:
        return ["no provider-backed native park for the guest calls"]
    if len({fields.get(b"dispatch") for _, fields in parks}) != len(parks):
        return ["one dispatch parked twice"]
    if any(fields.get(key) != parks[0][1].get(key)
           for _, fields in parks for key in PROCESS):
        return ["parks of one process name different clients"]
    if after_fields.get(b"changed") != b"1":
        return ["guest did not observe the settled class-name bytes"]
    for park_at, park in parks:
        errors = _verify_parked_call(native, park_at, park, after_at, after_fields)
        if errors:
            return errors
    return []


def _verify_parked_call(native, park_at, park, after_at, after_fields):
    """Follow one parked dispatch to its Reply and the bytes every guest call observed."""
    dispatch = park.get(b"dispatch")
    if (not dispatch or not dispatch.isdigit() or dispatch == b"0"
            or park.get(b"kind") != b"class-name"
            or park.get(b"wait") != b"provider"):
        return ["native park lacks exact dispatch and provider ownership"]

    # Do not accept an exact subsequence if this dispatch later fails, repeats a
    # terminal/Reply, or takes a direct/session path. Every receipt must match.
    selected = [(index, fields) for index, line, fields in native
                if (fields is not None and fields.get(b"dispatch") == dispatch)
                or (fields is None and b"dispatch=" + dispatch in line.split())]
    if (len(selected) != len(STAGES)
            or any(fields is None for _, fields in selected)
            or tuple(fields.get(b"stage") for _, fields in selected) != STAGES
            or park_at != selected[0][0]
            or not selected[-1][0] < after_at):
        return ["native dispatch has missing, reordered, duplicate, or contradictory receipts"]
    if any(any(fields.get(key) != park.get(key) for key in IDENTITY)
           for _, fields in selected):
        return ["native dispatch/client generation or lane changed across receipts"]
    if any(not park.get(key) for key in IDENTITY):
        return ["native park lacks physical client identity"]

    terminal = selected[1][1]
    capture = selected[2][1]
    copyback = selected[3][1]
    reply = selected[4][1]
    result = _number(terminal, b"result")
    size = _number(capture, b"bytes")
    digest = capture.get(b"hash", b"")
    if (result is None or result <= 0
            or terminal.get(b"returned") != b"HandlerReturned(" + str(result).encode() + b")"
            or size is None or size <= 0 or size != result * 2 + 2
            or not HASH.fullmatch(digest) or int(digest, 16) == 0
            or capture.get(b"outcome") != b"accepted"):
        return ["provider return or captured output is not authenticated"]
    if (copyback.get(b"effect") != b"Settled"
            or _number(copyback, b"result") != result
            or _number(copyback, b"bytes") != size
            or copyback.get(b"hash") != digest):
        return ["captured output was not settled into the caller"]
    if _number(reply, b"result") != result or reply.get(b"outcome") != b"ack":
        return ["final Reply is not acknowledged for the settled result"]
    if (_number(after_fields, b"chars") != result
            or _number(after_fields, b"length") != result * 2
            or after_fields.get(b"hash") != digest):
        return ["guest did not observe the settled class-name bytes"]
    return []


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", nargs="?", type=Path,
                        help="serial log (stdin when omitted)")
    args = parser.parse_args(argv)
    try:
        log = args.log.read_bytes() if args.log else sys.stdin.buffer.read()
    except OSError as error:
        parser.error(str(error))
    errors = verify_class_output_receipts(log)
    for error in errors:
        print(f"class output proof: {error}", file=sys.stderr)
    return bool(errors)


if __name__ == "__main__":
    raise SystemExit(main())
