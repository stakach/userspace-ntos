"""Correlate exact mounted FileBasic ownership with one visible target path."""

from dataclasses import dataclass
import re


OWNER = re.compile(
    rb"\[file-set-owner\] stage=(?P<stage>basic-terminal|reply|file-released|retired) "
    rb"table=(?P<table>\d+) slot=(?P<slot>\d+) generation=(?P<generation>\d+) "
    rb"irp=(?P<irp>\d+) pi=(?P<pi>\d+) tid=(?P<tid>\d+) "
    rb"status=(?P<status>\d+) file=(?P<file>\d+)"
    rb"(?: stable=(?P<stable>\d+) attrs=(?P<attrs>\d+))?"
)
MOUNTED = re.compile(
    rb"\[mounted-basic-owner\] stage=(?P<stage>terminal|ack) "
    rb"irp=(?P<irp>\d+) file=(?P<file>\d+) context=(?P<context>\d+) "
    rb"mount=(?P<mount>\d+) overlay_mount=(?P<overlay_mount>\d+) "
    rb"overlay_file=(?P<overlay_file>\d+) status=(?P<status>\d+) "
    rb"stable=(?P<stable>\d+) attrs=(?P<attrs>\d+)"
)
TARGET = re.compile(
    rb"\[mounted-basic-target\] stage=park irp=(?P<irp>\d+) file=(?P<file>\d+) "
    rb"context=(?P<context>\d+) mount=(?P<mount>\d+) "
    rb"overlay_mount=(?P<overlay_mount>\d+) overlay_file=(?P<overlay_file>\d+) "
    rb'exact=(?P<exact>[01]) path="(?P<path>[^"\r\n]*)"'
)


@dataclass(frozen=True)
class FileBasicProof:
    passed: bool
    error: str = ""


def _volume_relative(path: str) -> str | None:
    """Accept a complete, unambiguous mounted-open name, not a basename match."""
    if not path or path.startswith("\\\\") or "\x00" in path or ":" in path:
        return None
    # CREATE retains the caller's device-relative spelling, with zero or one
    # leading separator. Neither spelling changes the selected volume path.
    parts = path.removeprefix("\\").split("\\")
    if any(not part or part in (".", "..") for part in parts):
        return None
    return "\\".join(parts).casefold()


def prove_filebasic_receipts(serial: bytes, *, expected_path: str) -> FileBasicProof:
    """Require clear then set on the exact mounted open and stable filesystem File.

    A path receipt precedes each provider terminal. Terminal, owner Reply, provider
    ACK, and owner retirement must settle in order with identical owner identities.
    Two opens may use different Files, but must name the expected path and retain
    the same mount, overlay namespace, and stable filesystem File ID.
    """
    wanted = _volume_relative(expected_path)
    if wanted is None:
        return FileBasicProof(False, "invalid FileBasic target path")

    targets = {}
    target_seen = set()
    terminal_seen = set()
    invalid = set()
    active = {}
    complete = []
    for line in serial.splitlines():
        line = line.strip()
        match = TARGET.fullmatch(line)
        if match is not None:
            fields = match.groupdict()
            key = (int(fields["irp"]), int(fields["file"]))
            if key in target_seen or key in terminal_seen:
                invalid.add(key)
                targets.pop(key, None)
                active.pop(key, None)
                continue
            target_seen.add(key)
            try:
                path = fields["path"].decode("ascii")
            except UnicodeDecodeError:
                continue
            if fields["exact"] != b"1" or _volume_relative(path) != wanted:
                continue
            identity = tuple(int(fields[name]) for name in
                             ("context", "mount", "overlay_mount", "overlay_file"))
            targets[key] = identity
            continue

        match = MOUNTED.fullmatch(line)
        if match is not None:
            fields = match.groupdict()
            key = (int(fields["irp"]), int(fields["file"]))
            identity = tuple(int(fields[name]) for name in
                             ("context", "mount", "overlay_mount", "overlay_file"))
            stable, attrs = int(fields["stable"]), int(fields["attrs"])
            status = int(fields["status"])
            if fields["stage"] == b"terminal":
                if key in terminal_seen:
                    invalid.add(key)
                    active.pop(key, None)
                    continue
                terminal_seen.add(key)
                if (key not in invalid and targets.pop(key, None) == identity and status == 0
                        and stable != 0):
                    active[key] = (1, identity, stable, attrs, None)
            else:
                state = active.get(key)
                if (state is not None and state[0] == 2 and status == 0
                        and state[1:4] == (identity, stable, attrs)):
                    active[key] = (3, identity, stable, attrs, state[4])
                else:
                    active.pop(key, None)
            continue

        match = OWNER.fullmatch(line)
        if match is None:
            continue
        fields = match.groupdict()
        key = (int(fields["irp"]), int(fields["file"]))
        state = active.get(key)
        if state is None:
            continue
        owner = tuple(int(fields[name]) for name in
                      ("table", "slot", "generation", "irp", "pi", "tid", "file"))
        stage, identity, stable, attrs, reply_owner = state
        if (fields["stage"] == b"reply" and stage == 1
                and int(fields["status"]) == 0):
            active[key] = (2, identity, stable, attrs, owner)
        elif (fields["stage"] == b"retired" and stage == 3
              and int(fields["status"]) == 0 and owner == reply_owner):
            complete.append((key, identity[1], identity[2], stable, attrs))
            active.pop(key)
        else:
            active.pop(key)

    cleared = set()
    for key, mount, overlay_mount, stable, attrs in complete:
        if key in invalid:
            continue
        file = (mount, overlay_mount, stable)
        if attrs != 0 and not attrs & 1:
            cleared.add(file)
        elif attrs & 1 and file in cleared:
            return FileBasicProof(True)
    return FileBasicProof(False, "no mounted FileBasic clear/set terminal and ACK pair on the visible target")
