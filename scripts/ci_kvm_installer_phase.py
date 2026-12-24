#!/usr/bin/env python3
"""Correlate exact installer child lifetimes with same-clock loader receipts."""

import argparse
import json
from pathlib import Path
import re


_BIRTH = re.compile(r"\[pm-dynamic\] allocated hosted process .*?\bpid=(\d+)\b.*?\bpgen=(\d+)\b")
_BIRTH_PID = re.compile(r"\[pm-dynamic\] allocated hosted process .*?\bpid=(\d+)\b")
_BIRTH_PI = re.compile(r"\[pm-dynamic\] allocated hosted process pi=([0-9]{1,20})\b")
_ASSIGN_PREFIX_TEXT = r"\[pnp-install-batch\] child-pid/gen/file/ordinal/total=(\d+)/(\d+)/"
_ASSIGN_PREFIX = re.compile(_ASSIGN_PREFIX_TEXT)
_ASSIGN = re.compile(_ASSIGN_PREFIX_TEXT + r"(0[xX][0-9a-fA-F]+|\d+)/(\d+)/(\d+)\b")
_ATTACH_PREFIX_TEXT = r"\[pnp-install-child\] child-pid/gen/owner-pid/gen/client-file/server-file=(\d+)/(\d+)/"
_ATTACH_PREFIX = re.compile(_ATTACH_PREFIX_TEXT)
_ATTACH = re.compile(_ATTACH_PREFIX_TEXT + r"(\d+)/(\d+)/")
_ENUM = re.compile(r"\[pnp-install-enum-open\] child-pid/gen/server-file/ordinal/status=(\d+)/(\d+)/[^/]+/(\d+)/(\S+)")
_TERMINAL = re.compile(r"\[pnp-install-batch\] child-terminal pid/gen/server-file/client-file/status=(\d+)/(\d+)/")
_TERMINAL_PID = re.compile(r"\[pnp-install-batch\] child-terminal pid/gen/server-file/client-file/status=(\d+)/")
_TICK = re.compile(r"\bat_100ns=(\d+)\b")
_LOADER_PAIR = re.compile(r"nt-ntdll: snap resolved=.*?\bpid=0x([0-9a-fA-F]+)\b.*?\bqpc-start=0x([0-9a-fA-F]+)\b.*?\bqpc-end=0x([0-9a-fA-F]+)\b")
_OWNER = re.compile(r"\bowner-pid/gen=(\d+)/(\d+)\b")
_MAX_BATCH_DEVICES = 512
_RUNTIME_HEADER = re.compile(r"\[ldr-runtime\] (begin|phase|end) n=(\d{1,10}) pid=0x([0-9a-fA-F]{1,16})(?:\s|$)")
_RUNTIME_QPC = re.compile(r"qpc=0x([0-9a-fA-F]{1,16})\s+(.*)")
_RUNTIME_BEGIN = re.compile(r'name="([^"\r\n]{1,96})"')
_RUNTIME_PHASE = re.compile(r"stage=(map|snap|book|attach) phase-ms=(-|\d{1,10})")
_RUNTIME_END = re.compile(r"status=0x([0-9a-fA-F]{1,16}) map/snap/book/attach/elapsed-ms="
                          r"(-|\d{1,10})/(-|\d{1,10})/(-|\d{1,10})/(-|\d{1,10})/(-|\d{1,10})")
_RUNTIME_STAGES = ("map", "snap", "book", "attach")
_RUNTIME_RECORDS_PER_ROW = 16
_SC_MARKER = "[native-process-time-interval]"
_SC_PREFIX = (_SC_MARKER + " pi/pid/gen/prev-start-100ns/prev-end-100ns/"
              "start-100ns/end-100ns/signature/threads/bound-us/donated-us=")
_SC_IDENTITY = re.compile(r"([0-9]{1,20})/([0-9]{1,10})/([0-9]{1,20})(?:/|$)")
_SC_FIELDS = re.compile(r"([0-9]{1,20})" + r"/([0-9]{1,20})" * 10)
_SC_INTERVAL_FIELDS = ("prev_start_100ns", "prev_end_100ns", "start_100ns", "end_100ns",
                       "signature", "threads", "bound_us", "donated_us")
_SC_RECORDS_PER_ROW = 16
_SNAP_MARKER = "[ldr-snap-timing]"
_SNAP_HEADER = re.compile(r"\[ldr-snap-timing\] n=([0-9]{1,10}) pid=0x([0-9a-fA-F]{1,16})(?:\s|$)")
_TIMING_ENDPOINT = re.compile(r"(?:^|\s)(start|end)=0x([0-9a-fA-F]{1,16})(?=\s|$)")
_SNAP_BODY = re.compile(r"start=0x([0-9a-fA-F]{1,16}) end=0x([0-9a-fA-F]{1,16}) "
                        r"status=0x([0-9a-fA-F]{1,16}) result=(ok|clock|order|budget|envelope)"
                        r"(?: calls=([0-9]{1,10})/([0-9]{1,10})/([0-9]{1,10})"
                        r" ticks=0x([0-9a-fA-F]{1,16})/0x([0-9a-fA-F]{1,16})/0x([0-9a-fA-F]{1,16}))?")
_SNAP_RECORDS_PER_ROW = 16
_SNAP_CALL_BUDGET = 128
_DEPENDENCY_MARKER = "[ldr-dependency-timing]"
_DEPENDENCY_HEADER = re.compile(
    r"\[ldr-dependency-timing\] n=([0-9]{1,10}) pid=0x([0-9a-fA-F]{1,16})(?:\s|$)")
_DEPENDENCY_BODY = re.compile(r"end=0x[0-9a-fA-F]{1,16} result=(ok|clock|order|budget|envelope)"
                              r"(?: calls=([0-9]{1,10})/([0-9]{1,10})"
                              r" ticks=0x([0-9a-fA-F]{1,16})/0x([0-9a-fA-F]{1,16})"
                              r"/0x([0-9a-fA-F]{1,16}))?")
_DEPENDENCY_RECORDS_PER_ROW = 16
_DEPENDENCY_CALL_BUDGET = 128
_TICKS_PER_MS = 10_000
_MAX_U32 = (1 << 32) - 1
_MAX_U64 = (1 << 64) - 1
_INVALID_LIFETIME = ("duplicate-birth", "duplicate-terminal", "nonmonotonic-terminal")


def _mark_invalid(row, reason):
    if reason not in row["invalid"]:
        row["invalid"].append(reason)


def _duration_ms(first, last):
    if first is None or last is None or last < first:
        return None
    return (last - first) / _TICKS_PER_MS


def _runtime_receipt(line):
    """Keep the PID/ordinal of an incomplete record so it cannot hide a duplicate."""
    header = _RUNTIME_HEADER.match(line, line.index("[ldr-runtime]"))
    if header is None:
        return None
    kind, ordinal_text, pid_text = header.groups()
    ordinal, pid = int(ordinal_text), int(pid_text, 16)
    if not 0 < ordinal <= _MAX_U32 or pid == 0:
        return None
    receipt = {"kind": kind, "ordinal": ordinal, "pid": pid, "tick": None,
               "payload": None, "error": "incomplete"}
    timed = _RUNTIME_QPC.fullmatch(line[header.end():].strip())
    if timed is None:
        return receipt
    tick = int(timed.group(1), 16)
    if tick == 0:
        receipt["error"] = "unknown-time"
        return receipt
    receipt["tick"] = tick
    body = timed.group(2)
    receipt["error"] = "malformed-record"
    if kind == "begin":
        match = _RUNTIME_BEGIN.fullmatch(body)
        if match is None:
            return receipt
        payload = match.group(1)
    elif kind == "phase":
        match = _RUNTIME_PHASE.fullmatch(body)
        if match is None:
            return receipt
        stage, duration = match.groups()
        measured = None if duration == "-" else int(duration)
        if measured is not None and measured > _MAX_U32:
            return receipt
        payload = (stage, measured)
    else:
        match = _RUNTIME_END.fullmatch(body)
        if match is None:
            return receipt
        status = int(match.group(1), 16)
        durations = tuple(None if field == "-" else int(field) for field in match.groups()[1:])
        if status > _MAX_U32 or any(value is not None and value > _MAX_U32 for value in durations):
            return receipt
        payload = (status, durations)
    receipt["payload"] = payload
    receipt["error"] = None
    return receipt


def _valid_lifetime(row):
    return (row["pid"] > 0 and row["generation"] > 0 and row["birth_100ns"] > 0
            and row["terminal_100ns"] is not None
            and not any(reason in row["invalid"] for reason in _INVALID_LIFETIME))


def _could_own_runtime_tick(row, tick):
    # An uncertain lifetime is a potential competing owner, not evidence in favor
    # of the only complete row. A duplicate birth makes both bounds uncertain.
    if "duplicate-birth" in row["invalid"]:
        return True
    if tick < row["birth_100ns"]:
        return False
    return (row["terminal_100ns"] is None or "duplicate-terminal" in row["invalid"]
            or tick <= row["terminal_100ns"])


def _valid_installer_assignment(row, batch):
    return (row["assignment_100ns"] is not None and batch.get("runtime_owner_valid", False)
            and not any("assignment" in reason or reason in
                        ("owner-conflict", "duplicate-attach", "outside-lifetime-attach")
                        for reason in row["invalid"]))


def _complete_runtime_load(records, errors, ordinal):
    """Return a transaction only from one chronological begin/phase/end sequence."""
    errors = set(errors)
    errors.update(record["error"] for record in records if record["error"] is not None)
    begins = [record for record in records if record["kind"] == "begin"]
    ends = [record for record in records if record["kind"] == "end"]
    if len(begins) > 1:
        errors.add("duplicate-begin")
    if len(ends) > 1:
        errors.add("duplicate-end")
    if not begins or not ends:
        errors.add("incomplete")
    ticks = [record["tick"] for record in records]
    if any(right < left for left, right in zip(ticks, ticks[1:])):
        errors.add("nonmonotonic")
    stages = [record["payload"] for record in records
              if record["kind"] == "phase" and record["error"] is None]
    phase_names = [stage for stage, _ in stages]
    if len(set(phase_names)) != len(phase_names):
        errors.add("duplicate-phase")
    if phase_names != sorted(phase_names, key=_RUNTIME_STAGES.index):
        errors.add("nonmonotonic")
    if not errors and (records[0]["kind"] != "begin" or records[-1]["kind"] != "end"):
        errors.add("nonmonotonic")
    if errors:
        return None, errors
    status, durations = ends[0]["payload"]
    phases = dict(stages)
    if any(phases.get(stage) != duration for stage, duration in zip(_RUNTIME_STAGES, durations)):
        errors.add("phase-end-mismatch")
    if durations[-1] is None:
        errors.add("unknown-time")
    if errors:
        return None, errors
    # The measured phases can exclude output time, so compare upper bounds
    # only. The raw QPC span may be larger than the reported duration.
    if durations[-1] > (ticks[-1] - ticks[0]) // _TICKS_PER_MS:
        errors.add("clock-duration-mismatch")
    for previous, receipt in zip(records, records[1:-1]):
        duration = receipt["payload"][1]
        raw_ms = (receipt["tick"] - previous["tick"]) // _TICKS_PER_MS
        if duration is not None and duration > min(durations[-1], raw_ms):
            errors.add("clock-duration-mismatch")
    if errors:
        return None, errors
    result = {"ordinal": ordinal, "name": begins[0]["payload"],
              "start_100ns": begins[0]["tick"], "end_100ns": ends[0]["tick"],
              "status": status, "elapsed_ms": durations[-1]}
    # Phase time excludes trace output. Nested transactions are inclusive and
    # separate; neither these durations nor raw QPC spans are additive here.
    result.update({stage + "_ms": duration for stage, duration in zip(_RUNTIME_STAGES, durations)})
    return result, errors


def _attribute_runtime_loads(records, unidentified, by_pid, rows, batches,
                             uncertain_lifetimes, uncertain_assignments, truncated,
                             phase_envelopes):
    groups = {}
    pending_unknown = {}
    ambiguous_ticks = {}
    unattributed = set()
    for record in records:
        pid, ordinal = record["pid"], record["ordinal"]
        if record["tick"] is None:
            unattributed.add((pid, ordinal))
            pending_unknown.setdefault((pid, ordinal), set()).add(record["error"])
            continue
        candidates = [row for row in by_pid.get(pid, ())
                      if _could_own_runtime_tick(row, record["tick"])]
        if len(candidates) != 1 or not _valid_lifetime(candidates[0]):
            unattributed.add((pid, ordinal))
            # Retain only one tick per unassignable record, not one row for
            # every competing lifetime. The diagnostic is bounded by the input cap.
            if len(candidates) > 1:
                ambiguous_ticks.setdefault((pid, ordinal), []).append(record["tick"])
            continue
        key = (pid, candidates[0]["generation"], ordinal)
        groups.setdefault(key, []).append(record)

    for (pid, generation, ordinal), receipts in sorted(groups.items()):
        row = rows[(pid, generation)]
        # An untimed record cannot be assigned to one generation, even when a
        # complete transaction with the same process-local ordinal is present.
        errors = set(pending_unknown.get((pid, ordinal), ()))
        if any(_could_own_runtime_tick(row, tick) for tick in ambiguous_ticks.get((pid, ordinal), ())):
            errors.add("ambiguous-lifetime")
        if pid in uncertain_lifetimes:
            unattributed.add((pid, ordinal))
            errors.add("uncertain-lifetime")
        if (pid, generation) in uncertain_assignments:
            errors.add("uncertain-installer-identity")
        if unidentified:
            errors.add("unidentified-record")
        if truncated:
            errors.add("truncated")
        if not _valid_installer_assignment(row, batches.get((pid, generation), {})):
            errors.add("invalid-installer-identity")
        load, errors = _complete_runtime_load(receipts, errors, ordinal)
        if load is not None:
            row["runtime_loads"].append(load)
            envelopes = phase_envelopes.setdefault((pid, generation), [])
            for previous, receipt in zip(receipts, receipts[1:-1]):
                stage, duration = receipt["payload"]
                if duration is not None:
                    envelopes.append((ordinal, stage, previous["tick"], receipt["tick"]))
        row["runtime_loader_invalid"].extend({"ordinal": ordinal, "reason": reason}
                                             for reason in sorted(errors))
    return len(unattributed) + unidentified


def _sc_receipt(line):
    """Keep a malformed receipt's exact identity when available."""
    body = line[line.index(_SC_MARKER):].strip()
    if not body.startswith(_SC_PREFIX):
        return None
    values = body[len(_SC_PREFIX):]
    identity_match = _SC_IDENTITY.match(values)
    if identity_match is None:
        return None
    pi, pid, generation = identity = tuple(map(int, identity_match.groups()))
    if pi > _MAX_U64 or not 0 < pid <= _MAX_U32 or not 0 < generation <= _MAX_U64:
        return None
    match = _SC_FIELDS.fullmatch(values)
    if match is None:
        return identity, None, "malformed-record"
    fields = tuple(map(int, match.groups()[3:]))
    if any(value > _MAX_U64 for value in fields):
        return identity, None, "malformed-record"
    interval = dict(zip(_SC_INTERVAL_FIELDS, fields))
    if interval["threads"] == 0:
        return identity, None, "empty-context-set"
    if not fields[0] <= fields[1] <= fields[2] <= fields[3]:
        return identity, None, "nonmonotonic-scan"
    return identity, interval, None


def _sc_conflicts(intervals):
    """Reject duplicate or overlapping deltas, allowing one exact shared scan."""
    errors = set()
    seen = set()
    for interval in intervals:
        identity = tuple(interval[field] for field in _SC_INTERVAL_FIELDS)
        if identity in seen:
            errors.add("duplicate-interval")
        seen.add(identity)
    for previous, current in zip(intervals, intervals[1:]):
        shared_scan = (previous["start_100ns"], previous["end_100ns"]) == (
            current["prev_start_100ns"], current["prev_end_100ns"])
        if shared_scan:
            if (previous["signature"], previous["threads"]) != (current["signature"], current["threads"]):
                errors.add("shared-scan-conflict")
        elif current["prev_start_100ns"] < previous["end_100ns"]:
            errors.add("overlapping-interval")
    return errors


def _sc_phase_matches(interval, envelopes, limit):
    """Reference qualifying raw phase envelopes without splitting or adding deltas."""
    matches = []
    for ordinal, stage, start, end in envelopes:
        # Each context was read somewhere in its observation window. The outer
        # span must fit inside a phase to prove containment; only the guaranteed
        # inner span can bound a whole phase from above.
        if start <= interval["prev_start_100ns"] and interval["end_100ns"] <= end:
            relation = "sampled-sc-contained"
        elif interval["prev_end_100ns"] < start and end < interval["start_100ns"]:
            relation = "sampled-sc-bracket"
        else:
            continue
        if len(matches) == limit:
            # Never present an incomplete set of overlapping phase references.
            return None
        matches.append({"ordinal": ordinal, "stage": stage, "relation": relation})
    return matches


def _attribute_sc_intervals(records, unidentified, rows, birth_pi, batches,
                             uncertain_lifetimes, uncertain_assignments, truncated,
                             phase_envelopes, remaining_matches):
    groups = {}
    unattributed = unidentified
    for identity, interval, error in records:
        pi, pid, generation = identity
        key = (pid, generation)
        if key not in rows or birth_pi.get(key) != pi:
            unattributed += 1
            continue
        groups.setdefault(key, []).append((interval, error))

    for key, receipts in sorted(groups.items()):
        row = rows[key]
        errors = {error for _, error in receipts if error is not None}
        intervals = [interval for interval, _ in receipts if interval is not None]
        if not _valid_lifetime(row) or row["pid"] in uncertain_lifetimes:
            errors.add("uncertain-lifetime")
        elif any(interval["prev_start_100ns"] < row["birth_100ns"]
                 or interval["end_100ns"] > row["terminal_100ns"] for interval in intervals):
            errors.add("outside-lifetime")
        if key in uncertain_assignments or not _valid_installer_assignment(row, batches.get(key, {})):
            errors.add("invalid-installer-identity")
        if unidentified:
            errors.add("unidentified-record")
        if truncated:
            errors.add("truncated")
        errors.update(_sc_conflicts(intervals))
        if errors:
            row["runtime_sc_invalid"].extend({"reason": reason} for reason in sorted(errors))
            continue
        for interval in intervals:
            matches = _sc_phase_matches(interval, phase_envelopes.get(key, ()), remaining_matches)
            if matches is None:
                row["runtime_sc_invalid"].append({"reason": "phase-match-overflow",
                    "prev_start_100ns": interval["prev_start_100ns"],
                    "end_100ns": interval["end_100ns"]})
                matches = []
            else:
                remaining_matches -= len(matches)
            interval["phase_matches"] = matches
            row["runtime_sc_intervals"].append(interval)
    return unattributed


def _snap_receipt(line):
    """Retain partial identity and clock evidence even for malformed detail."""
    header = _SNAP_HEADER.match(line, line.index(_SNAP_MARKER))
    if header is None:
        return None
    ordinal, pid = int(header.group(1)), int(header.group(2), 16)
    if not 0 < ordinal <= _MAX_U32 or pid == 0:
        return None
    receipt = {"pid": pid, "ordinal": ordinal, "start_100ns": None, "end_100ns": None,
               "timing": None, "error": "malformed-record"}
    body = line[header.end():].strip()
    endpoints = {}
    for endpoint in _TIMING_ENDPOINT.finditer(body):
        field, value = endpoint.groups()
        if field in endpoints:
            # Conflicting repeated clock fields cannot establish a lifetime.
            return receipt
        endpoints[field] = int(value, 16) or None
    receipt["start_100ns"] = endpoints.get("start")
    receipt["end_100ns"] = endpoints.get("end")
    match = _SNAP_BODY.fullmatch(body)
    if match is None:
        return receipt
    start, end, status = (int(value, 16) for value in match.groups()[:3])
    result = match.group(4)
    if status > _MAX_U32:
        return receipt
    if result != "ok":
        if match.group(5) is None:
            receipt["error"] = "result-" + result
        return receipt
    if match.group(5) is None:
        return receipt
    if not start or not end or end < start:
        receipt["error"] = "invalid-clock"
        return receipt
    dependency_calls, descriptor_calls, forwarder_calls = calls = tuple(map(int, match.groups()[4:7]))
    dependency_ticks, descriptor_ticks, other_ticks = ticks = tuple(
        int(value, 16) for value in match.groups()[7:])
    if (sum(calls) > _SNAP_CALL_BUDGET or (forwarder_calls and not descriptor_calls)
            or (dependency_ticks and not (dependency_calls or forwarder_calls))
            or (descriptor_ticks and not descriptor_calls)):
        receipt["error"] = "invalid-call-counts"
        return receipt
    if sum(ticks) != end - start:
        receipt["error"] = "partition-mismatch"
        return receipt
    receipt["timing"] = {"ordinal": ordinal, "start_100ns": start, "end_100ns": end,
                         "status": status, "dependency_calls": dependency_calls,
                         "descriptor_calls": descriptor_calls, "forwarder_calls": forwarder_calls,
                         "dependency_ticks": dependency_ticks, "descriptor_ticks": descriptor_ticks,
                         "other_ticks": other_ticks}
    receipt["error"] = None
    return receipt


def _dependency_receipt(line):
    header = _DEPENDENCY_HEADER.match(line, line.index(_DEPENDENCY_MARKER))
    if header is None:
        return None
    ordinal, pid = int(header.group(1)), int(header.group(2), 16)
    if not 0 < ordinal <= _MAX_U32 or pid == 0:
        return None
    receipt = {"pid": pid, "ordinal": ordinal, "start_100ns": None, "end_100ns": None,
               "timing": None, "error": "malformed-record"}
    body = line[header.end():].strip()
    end = None
    for endpoint in _TIMING_ENDPOINT.finditer(body):
        field, value = endpoint.groups()
        if field == "end":
            if end is not None:
                return receipt
            end = int(value, 16)
    receipt["end_100ns"] = end or None
    match = _DEPENDENCY_BODY.fullmatch(body)
    if match is None:
        return receipt
    result, map_count, prepare_count, *tick_fields = match.groups()
    if result != "ok":
        if map_count is None:
            receipt["error"] = "result-" + result
        return receipt
    if map_count is None:
        return receipt
    if not end:
        receipt["error"] = "invalid-clock"
        return receipt
    map_calls, prepare_calls = int(map_count), int(prepare_count)
    map_ticks, prepare_ticks, other_ticks = (int(value, 16) for value in tick_fields)
    if (map_calls + prepare_calls > _DEPENDENCY_CALL_BUDGET
            or (map_ticks and not map_calls) or (prepare_ticks and not prepare_calls)):
        receipt["error"] = "invalid-call-counts"
        return receipt
    receipt["timing"] = {"ordinal": ordinal, "end_100ns": end, "map_calls": map_calls,
                         "prepare_calls": prepare_calls, "map_ticks": map_ticks,
                         "prepare_ticks": prepare_ticks, "other_ticks": other_ticks}
    receipt["error"] = None
    return receipt


def _group_timing_receipts(records, unidentified, by_pid, rows, uncertain_lifetimes, truncated):
    """Retain ambiguity and duplicate evidence within each independent timing ledger."""
    groups = {}
    pending_unknown = {}
    ambiguous_ticks = {}
    unattributed = set()
    for receipt in records:
        pid, ordinal = receipt["pid"], receipt["ordinal"]
        key = (pid, ordinal)
        ticks = tuple(tick for tick in (receipt["start_100ns"], receipt["end_100ns"])
                      if tick is not None)
        if not ticks:
            unattributed.add(key)
            pending_unknown.setdefault(key, set()).add(receipt["error"] or "unknown-time")
            continue
        # Both clocks, when available, must independently identify the same
        # lifetime; malformed detail can still conflict with a known ordinal.
        candidates = [[row for row in by_pid.get(pid, ()) if _could_own_runtime_tick(row, tick)]
                      for tick in ticks]
        if (any(len(owners) != 1 for owners in candidates)
                or any(owners[0] is not candidates[0][0] for owners in candidates)
                or not _valid_lifetime(candidates[0][0])):
            unattributed.add(key)
            ambiguous_ticks.setdefault(key, []).extend(ticks)
            continue
        generation = candidates[0][0]["generation"]
        groups.setdefault((pid, generation, ordinal), []).append(receipt)

    attributed = []
    for (pid, generation, ordinal), receipts in sorted(groups.items()):
        row = rows[(pid, generation)]
        key = (pid, ordinal)
        errors = set(pending_unknown.get(key, ()))
        errors.update(receipt["error"] for receipt in receipts if receipt["error"] is not None)
        if any(_could_own_runtime_tick(row, tick) for tick in ambiguous_ticks.get(key, ())):
            errors.add("ambiguous-lifetime")
        if pid in uncertain_lifetimes:
            unattributed.add(key)
            errors.add("uncertain-lifetime")
        if len(receipts) != 1:
            errors.add("duplicate-timing")
        if unidentified:
            errors.add("unidentified-record")
        if truncated:
            errors.add("truncated")
        attributed.append((row, ordinal, receipts, errors))
    return attributed, len(unattributed) + unidentified


def _attribute_snap_timings(records, unidentified, by_pid, rows, uncertain_lifetimes,
                            truncated, phase_envelopes):
    groups, unattributed = _group_timing_receipts(records, unidentified, by_pid, rows,
                                                uncertain_lifetimes, truncated)
    snap_envelopes = {(pid, generation, ordinal): (start, end)
                      for (pid, generation), envelopes in phase_envelopes.items()
                      for ordinal, stage, start, end in envelopes if stage == "snap"}
    for row, ordinal, receipts, errors in groups:
        envelope = snap_envelopes.get((row["pid"], row["generation"], ordinal))
        load = next((load for load in row["runtime_loads"] if load["ordinal"] == ordinal), None)
        if envelope is None or load is None:
            errors.add("missing-snap-envelope")
        if not errors:
            timing = receipts[0]["timing"]
            raw_start, raw_end = envelope
            if not raw_start <= timing["start_100ns"] <= timing["end_100ns"] == raw_end:
                errors.add("snap-envelope-mismatch")
            if timing["status"] and timing["status"] != load["status"]:
                errors.add("snap-status-mismatch")
            if not errors:
                row["runtime_snap_timings"].append(timing)
        row["runtime_snap_invalid"].extend({"ordinal": ordinal, "reason": reason}
                                           for reason in sorted(errors))
    return unattributed


def _attribute_dependency_timings(records, unidentified, by_pid, rows, uncertain_lifetimes, truncated):
    groups, unattributed = _group_timing_receipts(records, unidentified, by_pid, rows,
                                                uncertain_lifetimes, truncated)
    for row, ordinal, receipts, errors in groups:
        parent = next((timing for timing in row["runtime_snap_timings"]
                       if timing["ordinal"] == ordinal), None)
        if parent is None:
            errors.add("missing-parent-snap")
        elif any(receipt["end_100ns"] != parent["end_100ns"] for receipt in receipts):
            errors.add("snap-end-mismatch")
        if not errors:
            timing = receipts[0]["timing"]
            if ((timing["map_calls"] or timing["prepare_calls"])
                    and not (parent["dependency_calls"] or parent["forwarder_calls"])):
                errors.add("invalid-call-counts")
            detail_ticks = timing["map_ticks"] + timing["prepare_ticks"] + timing["other_ticks"]
            if detail_ticks != parent["dependency_ticks"]:
                errors.add("partition-mismatch")
            if not errors:
                row["runtime_dependency_timings"].append({**timing,
                    "start_100ns": parent["start_100ns"], "status": parent["status"]})
        row["runtime_dependency_invalid"].extend({"ordinal": ordinal, "reason": reason}
                                                 for reason in sorted(errors))
    return unattributed


def parse_installer_phases(lines, max_rows=512):
    """Attribute bounded startup and runtime receipts to exact installer lifetimes.

    Runtime errors are separate from the startup ledger. Unattributed runtime
    counts include unresolved PID/ordinal groups and unidentifiable markers.
    """
    if max_rows < 1:
        raise ValueError("max_rows must be positive")
    rows = {}
    batches = {}
    client_file_owner = {}
    loader = []
    runtime_records = []
    runtime_overflow = 0
    runtime_unidentified = 0
    runtime_identity_overflow = False
    sc_records = []
    sc_overflow = 0
    sc_unidentified = 0
    snap_records = []
    snap_overflow = 0
    snap_unidentified = 0
    dependency_records = []
    dependency_overflow = 0
    dependency_unidentified = 0
    birth_pi = {}
    uncertain_lifetimes = set()
    uncertain_assignments = set()
    overflow = 0
    for line in lines:
        if "[ldr-runtime]" in line:
            if len(runtime_records) + runtime_unidentified >= max_rows * _RUNTIME_RECORDS_PER_ROW:
                runtime_overflow += 1
            else:
                runtime_record = _runtime_receipt(line)
                if runtime_record is None:
                    runtime_unidentified += 1
                else:
                    runtime_records.append(runtime_record)
        if _SC_MARKER in line:
            if len(sc_records) + sc_unidentified >= max_rows * _SC_RECORDS_PER_ROW:
                sc_overflow += 1
            else:
                sc_record = _sc_receipt(line)
                if sc_record is None:
                    sc_unidentified += 1
                else:
                    sc_records.append(sc_record)
        if _SNAP_MARKER in line:
            if len(snap_records) + snap_unidentified >= max_rows * _SNAP_RECORDS_PER_ROW:
                snap_overflow += 1
            else:
                snap_record = _snap_receipt(line)
                if snap_record is None:
                    snap_unidentified += 1
                else:
                    snap_records.append(snap_record)
        if _DEPENDENCY_MARKER in line:
            if len(dependency_records) + dependency_unidentified >= max_rows * _DEPENDENCY_RECORDS_PER_ROW:
                dependency_overflow += 1
            else:
                dependency_record = _dependency_receipt(line)
                if dependency_record is None:
                    dependency_unidentified += 1
                else:
                    dependency_records.append(dependency_record)
        tick_match = _TICK.search(line)
        tick = int(tick_match.group(1)) if tick_match else None
        birth = _BIRTH.search(line)
        # Legacy parsing ignores an untimed lifetime event. Keep that behavior,
        # but a runtime PID-only receipt cannot prove a unique lifetime for it.
        uncertain = False
        partial_lifetime = None
        if "[pm-dynamic] allocated hosted process" in line and (birth is None or not tick):
            uncertain = True
            partial_lifetime = _BIRTH_PID.search(line)
        elif "[pnp-install-batch] child-terminal " in line and (not tick or _TERMINAL.search(line) is None):
            uncertain = True
            partial_lifetime = _TERMINAL_PID.search(line)
        if uncertain:
            if partial_lifetime is None:
                runtime_identity_overflow = True
            else:
                unknown_pid = int(partial_lifetime.group(1))
                if len(uncertain_lifetimes) < max_rows or unknown_pid in uncertain_lifetimes:
                    uncertain_lifetimes.add(unknown_pid)
                else:
                    runtime_identity_overflow = True
        if birth and tick is not None:
            key = (int(birth.group(1)), int(birth.group(2)))
            if key not in rows:
                if len(rows) == max_rows:
                    overflow += 1
                    runtime_identity_overflow = True
                    continue
                rows[key] = {
                    "pid": key[0], "generation": key[1], "birth_100ns": tick,
                    "assignment_100ns": None, "attach_100ns": None,
                    "owner_pid": None, "owner_generation": None,
                    "installer_observed": False,
                    "loader_start_100ns": None, "loader_end_100ns": None,
                    "enum_open_100ns": None, "terminal_100ns": None,
                    "invalid": [],
                    "runtime_loads": [], "runtime_loader_invalid": [],
                    "runtime_sc_intervals": [], "runtime_sc_invalid": [],
                    "runtime_snap_timings": [], "runtime_snap_invalid": [],
                    "runtime_dependency_timings": [], "runtime_dependency_invalid": [],
                }
                pi_match = _BIRTH_PI.search(line)
                if pi_match is not None:
                    pi = int(pi_match.group(1))
                    if pi <= _MAX_U64:
                        birth_pi[key] = pi
            else:
                rows[key]["invalid"].append("duplicate-birth")
            continue
        assignment_prefix = _ASSIGN_PREFIX.search(line)
        attach_prefix = _ATTACH_PREFIX.search(line)
        # A malformed or untimed identity receipt can conflict with a later valid
        # assignment. Keep its exact child identity without changing the legacy ledger.
        for prefix, pattern in ((assignment_prefix, _ASSIGN), (attach_prefix, _ATTACH)):
            if prefix is not None and (not tick or pattern.search(line) is None):
                key = (int(prefix.group(1)), int(prefix.group(2)))
                if len(uncertain_assignments) < max_rows or key in uncertain_assignments:
                    uncertain_assignments.add(key)
                else:
                    runtime_identity_overflow = True
        if assignment_prefix is not None and _ASSIGN.search(line) is None:
            key = (int(assignment_prefix.group(1)), int(assignment_prefix.group(2)))
            row = rows.get(key)
            if row is not None:
                row["installer_observed"] = True
                _mark_invalid(row, "malformed-assignment")
            continue
        for pattern, field in ((_ASSIGN, "assignment_100ns"),
                               (_ATTACH, "attach_100ns"),
                               (_ENUM, "enum_open_100ns"),
                               (_TERMINAL, "terminal_100ns")):
            match = pattern.search(line)
            if match is None:
                continue
            if field == "enum_open_100ns" and (
                int(match.group(3)) != 1 or int(match.group(4).replace("0x", ""), 16) != 0
            ):
                break
            key = (int(match.group(1)), int(match.group(2)))
            row = rows.get(key)
            if row is not None:
                row["installer_observed"] = True
            if row is not None and tick is not None:
                owner_identity = None
                if field == "assignment_100ns":
                    owner = _OWNER.search(line)
                    if owner is not None:
                        owner_identity = (int(owner.group(1)), int(owner.group(2)))
                elif field == "attach_100ns":
                    owner_identity = (int(match.group(3)), int(match.group(4)))
                if owner_identity is not None and "owner-conflict" not in row["invalid"]:
                    previous_owner = (row["owner_pid"], row["owner_generation"])
                    if previous_owner[0] is not None and previous_owner != owner_identity:
                        row["owner_pid"] = None
                        row["owner_generation"] = None
                        row["invalid"].append("owner-conflict")
                    else:
                        row["owner_pid"], row["owner_generation"] = owner_identity
                if field == "assignment_100ns":
                    file_text = match.group(3)
                    client_file = int(file_text, 16 if file_text.lower().startswith("0x") else 10)
                    ordinal = int(match.group(4))
                    total = int(match.group(5))
                    batch = batches.get(key)
                    if batch is None:
                        previous = client_file_owner.setdefault(client_file, key)
                        if previous != key:
                            _mark_invalid(row, "assignment-file-conflict")
                            _mark_invalid(rows[previous], "assignment-file-conflict")
                        batch = {"file": client_file, "total": total,
                                 "last_tick": tick, "min_tick": tick, "max_tick": tick,
                                 "ordinals": set(),
                                 "runtime_owner_valid": bool(owner_identity and all(owner_identity))}
                        batches[key] = batch
                        row[field] = tick
                    else:
                        batch["runtime_owner_valid"] &= bool(owner_identity and all(owner_identity))
                        if client_file != batch["file"]:
                            _mark_invalid(row, "assignment-file-conflict")
                            other = client_file_owner.get(client_file)
                            if other is not None and other != key:
                                _mark_invalid(rows[other], "assignment-file-conflict")
                        if total != batch["total"]:
                            _mark_invalid(row, "assignment-total-conflict")
                        if tick < batch["last_tick"]:
                            _mark_invalid(row, "nonmonotonic-assignment")
                        batch["last_tick"] = tick
                        batch["min_tick"] = min(batch["min_tick"], tick)
                        batch["max_tick"] = max(batch["max_tick"], tick)
                    if not 1 <= total <= _MAX_BATCH_DEVICES:
                        _mark_invalid(row, "assignment-total-out-of-range")
                    elif not 1 <= ordinal <= total:
                        _mark_invalid(row, "assignment-ordinal-out-of-range")
                    elif ordinal in batch["ordinals"]:
                        _mark_invalid(row, "duplicate-assignment")
                    else:
                        batch["ordinals"].add(ordinal)
                    break
                prior = row[field]
                if prior is None:
                    row[field] = tick
                elif prior != tick:
                    row["invalid"].append("duplicate-" + field.removesuffix("_100ns"))
            break
        match = _LOADER_PAIR.search(line)
        if match is not None:
            if len(loader) < max_rows * 2:
                loader.append(tuple(int(value, 16) for value in match.groups()))
            else:
                overflow += 1

    by_pid = {}
    for row in rows.values():
        terminal = row["terminal_100ns"]
        if terminal is not None and terminal < row["birth_100ns"]:
            row["terminal_100ns"] = None
            row["invalid"].append("nonmonotonic-terminal")
        for field in ("attach_100ns", "assignment_100ns", "enum_open_100ns"):
            value = row[field]
            batch = (batches.get((row["pid"], row["generation"]))
                     if field == "assignment_100ns" else None)
            earliest = batch["min_tick"] if batch else value
            latest = batch["max_tick"] if batch else value
            if value is not None and (earliest < row["birth_100ns"] or
                                      (row["terminal_100ns"] is not None
                                       and latest > row["terminal_100ns"])):
                row[field] = None
                _mark_invalid(row, "outside-lifetime-" + field.removesuffix("_100ns"))
        by_pid.setdefault(row["pid"], []).append(row)
    for pid, start, end in loader:
        candidates = [row for row in by_pid.get(pid, ())
                      if not any(reason in row["invalid"] for reason in
                                 ("duplicate-birth", "duplicate-terminal",
                                  "nonmonotonic-terminal"))
                      and row["terminal_100ns"] is not None
                      and row["birth_100ns"] <= start
                      and start <= row["terminal_100ns"]]
        if len(candidates) != 1:
            continue
        row = candidates[0]
        if end < start or end > row["terminal_100ns"]:
            row["invalid"].append("nonmonotonic-loader" if end < start
                                  else "loader-outside-lifetime")
            continue
        if "duplicate-loader" in row["invalid"]:
            continue
        if row["loader_start_100ns"] is None and row["loader_end_100ns"] is None:
            row["loader_start_100ns"] = start
            row["loader_end_100ns"] = end
        else:
            row["loader_start_100ns"] = None
            row["loader_end_100ns"] = None
            row["invalid"].append("duplicate-loader")

    for row in rows.values():
        if overflow:
            # A dropped birth or loader pair may hide PID reuse or a duplicate marker.
            row["loader_start_100ns"] = None
            row["loader_end_100ns"] = None
            row["invalid"].append("truncated")
        ordered = ("birth_100ns", "loader_start_100ns", "loader_end_100ns",
                   "enum_open_100ns", "terminal_100ns")
        last = row["birth_100ns"]
        for field in ordered[1:]:
            value = row[field]
            if value is not None and value < last:
                row["invalid"].append("nonmonotonic-loader" if field.startswith("loader_")
                                      else "nonmonotonic-" + field.removesuffix("_100ns"))
                row[field] = None
            elif value is not None:
                last = value
        row["loader_ms"] = _duration_ms(row["loader_start_100ns"], row["loader_end_100ns"])
        row["birth_to_loader_ms"] = _duration_ms(row["birth_100ns"], row["loader_start_100ns"])
        row["loader_to_enum_ms"] = _duration_ms(row["loader_end_100ns"], row["enum_open_100ns"])
        row["enum_to_terminal_ms"] = _duration_ms(row["enum_open_100ns"], row["terminal_100ns"])
    phase_envelopes = {}
    runtime_unattributed = _attribute_runtime_loads(runtime_records, runtime_unidentified,
        by_pid, rows, batches, uncertain_lifetimes, uncertain_assignments,
        runtime_identity_overflow or runtime_overflow != 0, phase_envelopes)
    sc_unattributed = _attribute_sc_intervals(sc_records, sc_unidentified, rows, birth_pi,
        batches, uncertain_lifetimes, uncertain_assignments,
        runtime_identity_overflow or sc_overflow != 0, phase_envelopes,
        max_rows * _SC_RECORDS_PER_ROW)
    snap_unattributed = _attribute_snap_timings(snap_records, snap_unidentified, by_pid, rows,
        uncertain_lifetimes, runtime_identity_overflow or snap_overflow != 0, phase_envelopes)
    dependency_unattributed = _attribute_dependency_timings(dependency_records, dependency_unidentified,
        by_pid, rows, uncertain_lifetimes, runtime_identity_overflow or dependency_overflow != 0)
    return {"rows": sorted(rows.values(), key=lambda row: (row["birth_100ns"], row["pid"])),
            "overflow": overflow, "runtime_loader_overflow": runtime_overflow,
            "runtime_loader_unattributed": runtime_unattributed,
            "runtime_sc_overflow": sc_overflow, "runtime_sc_unattributed": sc_unattributed,
            "runtime_snap_overflow": snap_overflow, "runtime_snap_unattributed": snap_unattributed,
            "runtime_dependency_overflow": dependency_overflow,
            "runtime_dependency_unattributed": dependency_unattributed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial", type=Path)
    parser.add_argument("--max-rows", type=int, default=512)
    parser.add_argument("--installer-only", action="store_true")
    args = parser.parse_args()
    with args.serial.open(errors="replace") as serial:
        result = parse_installer_phases(serial, max_rows=args.max_rows)
    if args.installer_only:
        result["rows"] = [row for row in result["rows"]
                          if row["installer_observed"]]
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
