#!/usr/bin/env python3
"""Verify one native win32k probe fault, caught restore, and same-process return.

The receipt proves root issued a checked Restore command. The GUI fixture's
later post-call receipt proves that restore actually returned to user mode.
Explorer screenshots and same-disk reboot are separate acceptance gates.
"""

import argparse
from pathlib import Path
import re


TERMINAL = re.compile(
    r"\[process-terminal-committed\] pi=(?P<pi>\d+) pid=(?P<pid>[1-9]\d*) "
    r"generation=(?P<generation>[1-9]\d*) exit-status=0x(?P<status>[0-9a-f]{8}) "
    r"signaled=(?P<signaled>[01])"
)
DELETED = re.compile(
    r"\[process-delete\] object retired pi=(?P<pi>\d+) pid=(?P<pid>[1-9]\d*) "
    r"generation=(?P<generation>[1-9]\d*) threads=\d+"
)
RECEIPT = re.compile(
    r"\[win32k-seh-probe\] phase=(?P<phase>accepted-cpu-fault|handled-restore-intent) "
    r"token=(?P<token>[1-9]\d*) domain/gen=(?P<domain>[1-9]\d*)/"
    r"(?P<domain_gen>[1-9]\d*) lane/gen=(?P<lane>\d+)/(?P<lane_gen>[1-9]\d*) "
    r"dispatch=(?P<dispatch>[1-9]\d*) tcb=(?P<tcb>[1-9]\d*) "
    r"reply=(?P<reply>[1-9]\d*) badge=(?P<badge>[1-9]\d*) "
    r"rip=0x(?P<rip>[0-9a-f]{16}) address=0x(?P<address>[0-9a-f]{16}) "
    r"code=0x(?P<code>[0-9a-f]{8})(?: context=0x(?P<context>[0-9a-f]{16}))?"
)


def verify(text):
    """Return `(pid, generation, token, lane, lane_generation)` or refuse proof."""
    lines = [line.removeprefix("[smss] ") for line in text.splitlines()]
    if any("[provider-bugcheck] terminal" in line
           or "panicked at" in line
           or re.search(r"\[win32k-seh-(?:setup|probe)\] (?:FAIL|TERMINATE-RETURNED)", line)
           for line in lines):
        raise ValueError("native failure or root panic")

    def unique(pattern, description):
        compiled = re.compile(pattern)
        matches = [(index, match) for index, line in enumerate(lines)
                   if (match := compiled.fullmatch(line))]
        if len(matches) != 1:
            raise ValueError(f"missing or duplicate {description}")
        return matches[0]

    def exact_terminal(pid, after, description):
        terminals = [(index, match) for index, line in enumerate(lines)
                     if index > after and (match := TERMINAL.fullmatch(line))
                     and int(match["pid"]) == pid]
        if len(terminals) != 1:
            raise ValueError(f"missing or duplicate {description} terminal")
        terminal, match = terminals[0]
        if terminal <= after or match["status"] != "00000000" or match["signaled"] != "1":
            raise ValueError(f"unsuccessful {description} terminal")
        identity = (match["pi"], match["pid"], match["generation"])
        deletions = [index for index, line in enumerate(lines)
                     if (deleted := DELETED.fullmatch(line)) and
                     (deleted["pi"], deleted["pid"], deleted["generation"]) == identity]
        if len(deletions) != 1 or deletions[0] <= terminal:
            raise ValueError(f"missing exact {description} process deletion")
        return deletions[0], int(match["generation"])

    setup = r"\[win32k-seh-setup\] "
    setup_query, _ = unique(setup + r"PID-QUERY actual=0x00000000 expected=0x00000000",
                            "setup PID query")
    setup_begin, setup_pid = unique(setup + r"BEGIN pid=([1-9]\d*)", "setup begin")
    setup_stages = []
    for stage in ("CREATE-RUN", "SET-RUN", "READBACK-RUN", "CLOSE-RUN"):
        index, _ = unique(setup + stage +
                          r" actual=0x00000000 expected=0x00000000", stage)
        setup_stages.append(index)
    setup_pass, _ = unique(setup + r"PASS RUN-REGISTERED", "setup PASS")
    setup_exit, _ = unique(setup + r"EXIT-REQUEST status=0x00000000", "setup exit")
    order = [setup_query, setup_begin, *setup_stages, setup_pass, setup_exit]
    if any(left >= right for left, right in zip(order, order[1:])):
        raise ValueError("misordered setup execution")
    setup_deleted, _setup_generation = exact_terminal(int(setup_pid[1]), setup_exit, "setup")

    gui = r"\[win32k-seh-probe\] "
    gui_query, _ = unique(gui + r"PID-QUERY actual=0x00000000 expected=0x00000000",
                          "GUI PID query")
    gui_begin, gui_pid = unique(gui + r"BEGIN pid=([1-9]\d*)", "GUI begin")
    read_probe, _ = unique(gui + r"READ-PROBE valid=1 kernel-input=0 output=unchanged",
                           "ProbeForRead refusal")
    call, _ = unique(gui + r"CALL output=0x8", "invalid-output call")
    post_query, _ = unique(gui +
                           r"POST-CALL-PID-QUERY actual=0x00000000 expected=0x00000000",
                           "post-call PID query")
    after, after_pid = unique(gui + r"AFTER-CALL pid=([1-9]\d*) result=0",
                              "FALSE and same-process return")
    gui_pass, _ = unique(gui + r"PASS HANDLED-RETURN", "GUI PASS")
    gui_exit, _ = unique(gui + r"EXIT-REQUEST status=0x00000000", "GUI exit")
    pid = int(gui_pid[1])
    if pid == int(setup_pid[1]) or int(after_pid[1]) != pid:
        raise ValueError("post-call process identity changed")
    _gui_deleted, generation = exact_terminal(pid, gui_exit, "GUI")

    phase_lines = [(index, line) for index, line in enumerate(lines)
                   if line.startswith("[win32k-seh-probe] phase=")]
    receipts = []
    for index, line in phase_lines:
        match = RECEIPT.fullmatch(line)
        if match is None:
            raise ValueError("malformed native fault/restore receipt")
        receipts.append((index, match))
    # Other physical lanes may fault during boot. Select exactly one probe fault in the fixture's
    # call window, then match its globally unique retained SEH token and exact physical identity.
    candidates = [(index, match) for index, match in receipts
                  if match["phase"] == "accepted-cpu-fault" and call < index < after
                  and match["address"] == "0000000000000008"
                  and match["code"] == "c0000005"]
    if len(candidates) != 1:
        raise ValueError("missing or duplicate fixture native probe fault")
    fault, fault_match = candidates[0]
    same_token = [(index, match) for index, match in receipts
                  if match["token"] == fault_match["token"]]
    if len(same_token) != 2:
        raise ValueError("missing or duplicate retained SEH token receipt")
    identity_fields = ("token", "domain", "domain_gen", "lane", "lane_gen", "dispatch",
                       "tcb", "reply", "badge", "rip", "address", "code")
    restores = [(index, match) for index, match in same_token
                if match["phase"] == "handled-restore-intent" and fault < index < after]
    if len(restores) != 1:
        raise ValueError("missing or misordered handled restore")
    restore, restore_match = restores[0]
    if any(fault_match[field] != restore_match[field] for field in identity_fields):
        raise ValueError("fault/restore physical identity mismatch")
    if (fault_match["context"] is not None or restore_match["context"] is None
            or int(restore_match["context"], 16) == 0 or int(fault_match["rip"], 16) == 0):
        raise ValueError("invalid native fault or restore context")
    order = [setup_deleted, gui_query, gui_begin, read_probe, call, fault, restore,
             post_query,
             after, gui_pass, gui_exit]
    if any(left >= right for left, right in zip(order, order[1:])):
        raise ValueError("native fault, handler, or fixture return out of order")
    return (pid, generation, int(fault_match["token"]),
            int(fault_match["lane"]), int(fault_match["lane_gen"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    try:
        pid, generation, token, lane, lane_generation = verify(args.log.read_text())
    except (OSError, UnicodeError, ValueError) as error:
        parser.exit(1, f"FAIL native win32k SEH probe: {error}\n")
    print(f"PASS native win32k SEH probe: pid={pid} generation={generation} "
          f"token={token} lane={lane}/{lane_generation}; desktop and reboot not verified")


if __name__ == "__main__":
    main()
