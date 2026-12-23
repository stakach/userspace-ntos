#!/usr/bin/env python3
"""Verify delivered pending failure and File reference semantics, not native allocation retirement."""

import argparse
import re
from pathlib import Path


PROVIDER = "mup-terminal-failure-"
SOURCE = "terminal-failure-"
SPECS = {
    PROVIDER + "identity": ("provider", {"status": 0, "info": 8}),
    SOURCE + "identity": ("source", {"call": 0, "wait": 0, "iosb": 0, "info": 8}),
    PROVIDER + "pending": ("provider", {"operation": None, "status": 0x103}),
    SOURCE + "retained": ("source", {"operation": None, "event": 0x102, "iosb-and-output-unchanged": 1}),
    PROVIDER + "release": ("provider", {"operation": None}),
    PROVIDER + "terminal-intent": ("provider", {"operation": None, "status": 0xC0000185, "info": 0, "ownership-unchanged": 1}),
    SOURCE + "result": ("source", {"operation": None, "call": 0x103, "release": 0, "wait": 0, "iosb": 0xC0000185, "info": 0, "output-unchanged": 1}),
    SOURCE + "verified": ("source", {"operation": None}),
    SOURCE + "handle-close-begin": ("source", {}),
    SOURCE + "handle-close-return": ("source", {"status": 0}),
    SOURCE + "pointer-release-begin": ("source", {}),
    SOURCE + "pointer-release-return": ("source", {}),
    PROVIDER + "cleanup": ("provider", {"count": 1}),
    PROVIDER + "close": ("provider", {"count": 1}),
}
STATUS_FIELDS = {"status", "call", "release", "wait", "iosb", "event"}


def verify_inline_mpr(text):
    expected = (
        "[inline-mpr-begin]",
        "[inline-mpr-held] count=1",
        "[inline-mpr-dispatch-return] call=0x00000000 event=0x00000102 iosb-and-output-unchanged=1 count=1",
        "[inline-mpr-resume] count=1",
        "[inline-mpr-terminal] wait=0x00000000 iosb=0x00000000 info=10 bytes-match=1 count=1",
    )
    records = [(position, line) for position, line in enumerate(text.splitlines())
               if "[inline-mpr-" in line]
    if tuple(line for _, line in records) != expected:
        raise ValueError("missing, duplicate, malformed or misordered inline MPR receipt")
    return records[-1][0]


def verify_primary_execution(text):
    identity = verify(text)
    mpr_terminal = verify_inline_mpr(text)
    lines = text.splitlines()
    expected = (
        "[source-primary-probe] entered",
        "[source-primary-probe] terminal-intent status=0x00000000",
        "[source-primary-probe] delivered call=0x00000000 iosb=0x00000000 info=0 output-unchanged=1",
    )
    markers = [(position, line) for position, line in enumerate(lines)
               if "[source-primary-probe]" in line]
    if tuple(line for _, line in markers) != expected:
        raise ValueError("missing, duplicate, malformed or misordered primary execution receipt")
    entered, terminal, _ = (position for position, _ in markers)
    if mpr_terminal >= entered:
        raise ValueError("inline MPR completion did not precede the primary pending probe")
    # Provider CLEANUP/CLOSE can be asynchronous; source execution must stay inside its handler.
    source_positions = [position for position, line in enumerate(lines)
                        if line.startswith("[terminal-failure-")]
    if not all(entered < position < terminal for position in source_positions):
        raise ValueError("failure operations were not executed by the waiting primary handler")
    return identity


def verify(text):
    records = {}
    for position, line in enumerate(text.splitlines()):
        if "[read-forward-fail]" in line or "[provider-bugcheck] terminal" in line:
            raise ValueError("native fixture or provider failed")
        if "[mup-terminal-failure-" not in line and "[terminal-failure-" not in line:
            continue
        match = re.fullmatch(r"\[([a-z-]+)\] (.+)", line)
        if match is None or match[1] not in SPECS:
            raise ValueError(f"malformed failure receipt: {line}")
        tag = match[1]
        role, expected = SPECS[tag]
        fields = {}
        for item in match[2].split(" "):
            pair = item.split("=")
            if len(pair) != 2 or pair[0] in fields:
                raise ValueError("malformed or duplicate receipt field")
            field, value = pair
            pattern = (r"0x[0-9a-f]{16}" if field in {"file", "generation"}
                       else r"0x[0-9a-f]{8}" if field in STATUS_FIELDS else r"0|[1-9][0-9]*")
            if re.fullmatch(pattern, value) is None:
                raise ValueError(f"malformed scalar {field}")
            fields[field] = int(value, 16 if value.startswith("0x") else 10)
        if set(fields) != {"file", "generation"} | set(expected):
            raise ValueError(f"wrong receipt fields: {tag}")
        if fields["file"] == 0 or fields["generation"] == 0:
            raise ValueError("missing File identity")
        for field, value in expected.items():
            if value is not None and fields[field] != value:
                raise ValueError(f"incorrect native result: {tag}/{field}")
        operation = fields.get("operation")
        if operation is not None and operation not in range(3):
            raise ValueError("unknown operation")
        key = (tag, operation)
        if key in records:
            raise ValueError(f"duplicate receipt: {key}")
        records[key] = (position, role, fields)

    def receipt(tag, operation=None):
        try:
            return records[(tag, operation)]
        except KeyError as error:
            raise ValueError(f"missing receipt: {tag}/{operation}") from error

    source = receipt(SOURCE + "identity")[2]
    provider = receipt(PROVIDER + "identity")[2]
    if source["generation"] != provider["generation"]:
        raise ValueError("FileInternalInformation generation mismatch")
    for _, role, fields in records.values():
        identity = source if role == "source" else provider
        if (fields["file"], fields["generation"]) != (identity["file"], identity["generation"]):
            raise ValueError("stale or foreign File receipt")

    def ordered(*positions):
        if any(left >= right for left, right in zip(positions, positions[1:])):
            raise ValueError("receipt causal order violated")

    prior = receipt(SOURCE + "identity")[0]
    ordered(receipt(PROVIDER + "identity")[0], prior)
    for operation in range(3):
        stages = [receipt(tag, operation)[0] for tag in (
            PROVIDER + "pending", SOURCE + "retained", PROVIDER + "release",
            PROVIDER + "terminal-intent", SOURCE + "result", SOURCE + "verified")]
        ordered(prior, *stages)
        prior = stages[-1]
    close_begin = receipt(SOURCE + "handle-close-begin")[0]
    close_return = receipt(SOURCE + "handle-close-return")[0]
    release_begin = receipt(SOURCE + "pointer-release-begin")[0]
    release_return = receipt(SOURCE + "pointer-release-return")[0]
    cleanup = receipt(PROVIDER + "cleanup")[0]
    close = receipt(PROVIDER + "close")[0]
    ordered(prior, close_begin, close_return, release_begin, release_return)
    # CLEANUP/CLOSE may be deferred beyond the initiating call's return. Intent bounds remain
    # exact: no cleanup before handle close, no final close while the source pointer is retained.
    ordered(close_begin, cleanup, close)
    ordered(release_begin, close)
    return source["file"], provider["file"], source["generation"]



def is_kernel_handle(value):
    tag = 0xffffffff80000000
    return value & tag == tag and value != tag and value & 3 == 0


def verify_system_thread_target(lines, thread, lifetime, wait_position):
    """The explicit Process slot is closed independently before waiting on the child."""
    created = []
    closed = []
    removals = []
    for at, line in enumerate(lines):
        if "[thread-target-" in line:
            match = re.fullmatch(
                r"\[thread-target-created\] process=(0x[0-9a-f]{16}) "
                r"thread=(0x[0-9a-f]{16}) status=0x00000000 "
                r"pid=(0x[0-9a-f]{16}) tid=(0x[0-9a-f]{16})", line)
            if match:
                created.append((at, *(int(value, 16) for value in match.groups())))
                continue
            match = re.fullmatch(
                r"\[thread-target-closed\] process=(0x[0-9a-f]{16}) close=0x00000000", line)
            if match is None:
                raise ValueError("invalid explicit System Thread target receipt")
            closed.append((at, int(match[1], 16)))
        if "[native-process-close]" in line:
            match = re.fullmatch(
                r"\[native-process-close\] handle=(0x[0-9a-f]{16}) "
                r"table=([1-9][0-9]*) target-pid=([1-9][0-9]*) removed=([01])", line)
            if match is None:
                raise ValueError("invalid native Process close receipt")
            removals.append((at, int(match[1], 16), match.group(2, 3, 4)))
    if len(created) != 1 or len(closed) != 1:
        raise ValueError("missing or duplicate explicit System Thread target receipt")
    begin, process, child, pid, tid = created[0]
    table, _, caller_tid, _, target_pid, target_tid, _ = lifetime
    # The wait pins the exact canonical thread. Both driver outputs must be
    # zero-extended allocated PM IDs and identify that child, never its waiter.
    if (any(value == 0 or value > 0xffffffff or value & 3 for value in (pid, tid))
            or pid == tid or tid == int(caller_tid)
            or (pid, tid) != (int(target_pid), int(target_tid))):
        raise ValueError("invalid or foreign CLIENT_ID for explicit System Thread")
    if table != target_pid:
        raise ValueError("tagged Thread wait table differs from System worker process")
    end, returned = closed[0]
    if not is_kernel_handle(process) or process == thread or child != thread or returned != process:
        raise ValueError("wrong Process or Thread handle in explicit target proof")
    exact = [(at, fields) for at, value, fields in removals if value == process]
    if (len(exact) != 1 or exact[0][1] != (table, target_pid, "1")
            or not begin < exact[0][0] < end < wait_position):
        raise ValueError("missing or incorrect canonical System Process close")


def verify_thread_entry(lines, handle, lifetime, child_position):
    """The child snapshots the CREATE outputs before its first wait. It can
    be scheduled on either side of the creator's return or the finite park."""
    entries = [(at, line) for at, line in enumerate(lines) if "[thread-entry]" in line]
    _, _, _, _, pid, tid, _ = lifetime
    expected = (f"[thread-entry] handle=0x{handle:016x} pid=0x{int(pid):016x} tid=0x{int(tid):016x} "
                "reference=0x00000000 grant=0x00100000 attributes=0x00000002 self=1")
    if len(entries) != 1 or entries[0][0] >= child_position or entries[0][1] != expected:
        raise ValueError("missing, late or invalid typed Thread reference at child entry")


def verify_system_thread_wait(text, *, focused=False):
    """Require the exact same handle across the source-built wait/close proof."""
    lines = text.splitlines()
    records = [(position, line) for position, line in enumerate(lines)
               if "[thread-wait-" in line]
    expected = (
        ("probe", "poll=0x00000102 timeout=0x00000102"),
        ("child", "event=0x00000000"),
        ("joined", "wait=0x00000000 poll=0x00000000"),
        ("closed", "close=0x00000000"),
    )
    if len(records) != len(expected):
        raise ValueError("missing or duplicate system thread wait receipt")
    handle = None
    for (_, line), (stage, result) in zip(records, expected):
        match = re.fullmatch(rf"\[thread-wait-{stage}\] handle=(0x[0-9a-f]{{16}}) {result}", line)
        if match is None:
            raise ValueError(f"malformed or misordered system thread wait receipt: {line}")
        current = int(match[1], 16)
        if not is_kernel_handle(current) or handle is not None and current != handle:
            raise ValueError("invalid, untagged or foreign system thread wait handle")
        handle = current
    # The worker must finish this probe before beginning its existing File work.
    first_primary = next((position for position, line in enumerate(lines)
                          if line == "[inline-mpr-begin]"), None)
    if (first_primary is None and not focused
            or first_primary is not None and records[-1][0] >= first_primary):
        raise ValueError("system thread wait proof did not precede the existing Mup probe")
    # A source timeout alone cannot prove that the actual retained wait
    # entered. Require the authenticated native park and its later exact ACK.
    parks = []
    join_parks = []
    acks = []
    closes = []
    lifetime_fields = (
        r"table=([1-9][0-9]*) caller-pid=([1-9][0-9]*) caller-tid=([1-9][0-9]*) "
        r"caller-gen=([1-9][0-9]*) target-pid=([1-9][0-9]*) target-tid=([1-9][0-9]*) "
        r"target-gen=([1-9][0-9]*)"
    )
    for position, line in enumerate(lines):
        if "[native-thread-wait-park]" in line:
            match = re.fullmatch(
                r"\[native-thread-wait-park\] handle=(0x[0-9a-f]{16}) "
                r"token=([1-9][0-9]*) route=([1-9][0-9]*) epoch=([1-9][0-9]*) "
                r"reply=([1-9][0-9]*) timeout=(-?[0-9]+) " + lifetime_fields, line)
            if match is None:
                raise ValueError("malformed native Thread wait park")
            if int(match[1], 16) == handle:
                receipt = (position, match.group(2, 3, 4, 5), match.groups()[6:])
                if int(match[6]) == -1000000:
                    parks.append(receipt)
                elif int(match[6]) == -100000000:
                    join_parks.append(receipt)
        if "[native-thread-close]" in line:
            match = re.fullmatch(
                r"\[native-thread-close\] handle=(0x[0-9a-f]{16}) " +
                lifetime_fields + r" removed=([01])", line)
            if match is None:
                raise ValueError("malformed native Thread close receipt")
            if int(match[1], 16) == handle:
                closes.append((position, match.groups()[1:-1], int(match[9])))
        if "[native-thread-wait-ack]" in line:
            match = re.fullmatch(
                r"\[native-thread-wait-ack\] token=([1-9][0-9]*) "
                r"route=([1-9][0-9]*) epoch=([1-9][0-9]*) reply=([1-9][0-9]*) "
                r"status=(0x[0-9a-f]{8})", line)
            if match is None:
                raise ValueError("malformed native Thread wait ACK")
            acks.append((position, match.group(1, 2, 3, 4), int(match[5], 16)))
    if len(parks) != 1 or parks[0][0] >= records[0][0]:
        raise ValueError("missing or duplicate exact finite Thread wait park")
    position, identity, lifetime = parks[0]
    verify_system_thread_target(lines, handle, lifetime, position)
    verify_thread_entry(lines, handle, lifetime, records[1][0])
    matched = [(at, status) for at, key, status in acks if key == identity]
    if len(matched) != 1 or matched[0][0] <= position or matched[0][1] != 0x102:
        raise ValueError("missing or incorrect exact finite Thread wait ACK")
    if focused:
        # The event-release join may be immediate. If it really parked, require
        # the same exact target and a successful retained ACK. A second ACK
        # belonging to this source route without its park is incomplete proof.
        same_source_acks = [(at, key, status) for at, key, status in acks
                            if key[1] == identity[1] and key != identity]
        if join_parks:
            if len(join_parks) != 1:
                raise ValueError("duplicate native Thread join park")
            join_at, join_identity, join_lifetime = join_parks[0]
            if (join_lifetime != lifetime or join_identity[1] != identity[1]
                    or not records[0][0] < join_at < records[2][0]
                    or len(same_source_acks) != 1):
                raise ValueError("missing exact retained Thread join")
            ack_at, ack_identity, status = same_source_acks[0]
            if ack_identity != join_identity or ack_at <= join_at or status != 0:
                raise ValueError("missing successful Thread join ACK")
        elif same_source_acks:
            raise ValueError("Thread join ACK without its exact park")
    retired = [(at, removed) for at, owner, removed in closes if owner == lifetime]
    if (len(retired) != 1 or retired[0][1] != 1
            or not records[2][0] < retired[0][0] < records[3][0]):
        raise ValueError("missing or incorrect exact canonical Thread close")
    return handle


def verify_thread_registration(text):
    """Focused kernel-only proof, before the separate full native File/IRP gate."""
    failures = ("[read-forward-fail]", "[provider-bugcheck] terminal",
                "[mup-provider-gate] terminal service-loop failure",
                "[mup-provider-stage] registration-failed", "[win32k-import] reject image",
                "!@src/component_scheduler.rs:")
    if any(marker in text for marker in failures):
        raise ValueError("native fixture or provider failed")
    # Serial delivery can end with a partial line. No incomplete receipt can
    # authorize the ready marker, even if all its fields have arrived.
    complete, separator, trailing = text.rpartition("\n")
    if not separator:
        raise ValueError("no complete native receipts")
    if any(marker in trailing for marker in ("[thread-wait-", "[native-thread-",
            "[thread-entry]", "[thread-target-", "[native-process-close]",
            "[native-mup-registration-", "[mup-registration-proof]", "[mup-provider-register]")):
        raise ValueError("incomplete focused receipt")
    text = complete + "\n"
    lines = text.splitlines()
    gate = "[mup-provider-gate] kernel-only native service loop; win32k admission deferred"
    if [line for line in lines if "[mup-provider-gate] kernel-only" in line] != [gate]:
        raise ValueError("missing or malformed kernel-only service receipt")
    handle = verify_system_thread_wait(text, focused=True)

    def unique(marker, pattern):
        selected = [(at, line) for at, line in enumerate(lines) if marker in line]
        if len(selected) != 1:
            raise ValueError(f"missing or duplicate {marker}")
        at, line = selected[0]
        match = re.fullmatch(pattern, line)
        if match is None:
            raise ValueError(f"malformed or failed {marker}")
        return at, match

    count_at, _ = unique("[mup-provider-register]",
        r"\[mup-provider-register\] status=0x00000000 device=1 open=1 sent=1")
    source_at, source = unique("[mup-registration-proof]",
        r"\[mup-registration-proof\] handle=(0x[0-9a-f]{16}) status=0x00000000 iosb=0x00000000")
    registration_handle = int(source[1], 16)
    if not registration_handle:
        raise ValueError("missing registration handle")
    fields = (r"handle=(0x[0-9a-f]{16}) code=0x00100004 file=([1-9][0-9]*) "
              r"token=([1-9][0-9]*) route=([1-9][0-9]*) epoch=([1-9][0-9]*) reply=([1-9][0-9]*)")
    park_at, park = unique("[native-mup-registration-park]",
        r"\[native-mup-registration-park\] " + fields)
    ack_at, ack = unique("[native-mup-registration-ack]",
        r"\[native-mup-registration-ack\] " + fields + r" status=0x00000000 info=[0-9]+")
    if (int(park[1], 16) != registration_handle or park.groups() != ack.groups()
            or not park_at < count_at < source_at or ack_at <= park_at):
        raise ValueError("missing exact successful Mup registration ACK")
    return handle, registration_handle


def await_thread_registration(log, ready):
    """Publish completion only after the actual strict focused verifier accepts."""
    import time
    previous_size = None
    while True:
        try:
            size = log.stat().st_size
            if size != previous_size:
                text = log.read_text()
                previous_size = size
                if "[native-mup-registration-ack]" in text and "[thread-wait-closed]" in text:
                    verify_thread_registration(text)
                    ready.write_text("thread-registration-ready\n")
                    return
        except (ValueError, OSError):
            # A running native log is normally incomplete until both owners
            # finish. The bounded runner independently handles fatal markers.
            pass
        time.sleep(0.1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-log", required=True, type=Path)
    parser.add_argument("--thread-registration", action="store_true")
    parser.add_argument("--await-ready-file", type=Path)
    args = parser.parse_args()
    if args.await_ready_file:
        if not args.thread_registration:
            parser.error("--await-ready-file requires --thread-registration")
        await_thread_registration(args.verify_log, args.await_ready_file)
        return
    try:
        text = args.verify_log.read_text()
        if args.thread_registration:
            thread, registration = verify_thread_registration(text)
            print("Thread wait/close and Mup registration proof: "
                  f"thread=0x{thread:016x} registration=0x{registration:016x}")
            return
        source, provider, generation = verify_primary_execution(text)
        handle = verify_system_thread_wait(text)
    except (ValueError, OSError) as error:
        parser.exit(1, f"Mup pending failure proof rejected: {error}\n")
    print(f"System thread wait/close proof: handle=0x{handle:016x}")
    print(f"Mup pending failure delivery/File reference proof: source=0x{source:016x} "
          f"provider=0x{provider:016x} generation=0x{generation:016x}")


if __name__ == "__main__":
    main()
