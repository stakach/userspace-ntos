"""Fail-closed serial proof for a result click delivered to startup conhost.

The visual result and pointer proof alone cannot identify the target HWND. This
observer reads only a bounded serial interval and accepts the unique button pair
whose complete USER MSG copyouts belong to a conhost created before the click.
The menu under the pointer can close between the press and the release, when the
console becomes active. No window takes the press then, and the release alone
belongs to the console.
It is intentionally an ownership gate, not a launch or foreground assertion.
"""

import re

if __package__:
    from .ci_kvm_click_evidence import click_snapshot
else:
    from ci_kvm_click_evidence import click_snapshot

_PROCESS = re.compile(
    r"^\[pm-dynamic\] allocated hosted process pi=(\d+) pid=(\d+) "
    r"parent=(\d+) image=(\S+) .*\bpgen=(\d+)\b")
_THREAD = re.compile(
    r"^\[initial-thread-created\] pid=(\d+) tid=(\d+) "
    r"thread-generation=(\d+)\b")
_TERMINAL = re.compile(
    r"^\[process-terminal-committed\] pi=(\d+) pid=(\d+) "
    r"generation=(\d+)\b")
def _image_name(path):
    return path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()


def prove_preexisting_console_click(log_path, click_start, click_end,
                                    observed_through, position):
    """Return JSON-safe exact receipt identities, or ``None`` on any ambiguity.

    ``click_start`` is the serial byte offset immediately before QMP button
    input; ``click_end`` is the offset after the physical press/release. The
    observer never reads beyond ``observed_through`` and never sends input.
    """
    snapshot = click_snapshot(log_path, click_start, click_end, observed_through, position)
    if snapshot is None:
        return None
    lines, classes, reads, messages = snapshot
    if len(messages) not in (1, 2):
        return None
    down_class, up_class = classes
    down_read, up_read = reads
    down, up = messages if len(messages) == 2 else (None, messages[0])
    if not (up_read[0] < up["offset"] < observed_through
            and up["message"] == 0x202 and up["wparam"] == 0
            and (up["x"], up["y"]) == tuple(position)
            and up["pi"] > 0 and up["tid"] > 0 and up["hwnd"] > 0):
        return None
    if down is not None and not (
            down_read[0] < down["offset"] < up["offset"]
            and down["message"] == 0x201 and down["wparam"] == 1
            and up["sequence"] == down["sequence"] + 1
            and down["dispatch"] < up["dispatch"]
            and down["time"] < up["time"]
            and (down["x"], down["y"]) == tuple(position)
            and all(down[key] == up[key] for key in
                    ("pi", "tid", "badge", "ssn", "hwnd", "lparam"))):
        return None

    processes, threads, terminals = [], [], []
    for offset, line in lines:
        if (match := _PROCESS.match(line)) is not None:
            pi, pid, parent, image, generation = match.groups()
            processes.append((offset, int(pi), int(pid), int(parent),
                              _image_name(image), int(generation)))
        elif (match := _THREAD.match(line)) is not None:
            pid, tid, generation = map(int, match.groups())
            threads.append((offset, pid, tid, generation))
        elif (match := _TERMINAL.match(line)) is not None:
            terminals.append((offset, *map(int, match.groups())))
    conhosts = [entry for entry in processes
                if entry[0] < click_start and entry[1] == up["pi"]
                and entry[4] == "conhost.exe"]
    if len(conhosts) != 1:
        return None
    conhost = conhosts[0]
    cmd = [entry for entry in processes
           if entry[0] < conhost[0] and entry[2] == conhost[3]
           and entry[4] == "cmd.exe"]
    owner_thread = [entry for entry in threads
                    if conhost[0] < entry[0] < click_start
                    and entry[1] == conhost[2] and entry[2] == up["tid"]]
    if (len(cmd) != 1 or len(owner_thread) != 1
            or conhost[5] <= 0 or cmd[0][5] <= 0 or owner_thread[0][3] <= 0
            or any(entry[0] >= click_start and entry[4] == "cmd.exe"
                   for entry in processes)
            or any(entry != conhost and entry[1] == conhost[1]
                   for entry in processes)
            or any(entry != conhost and entry[2] == conhost[2]
                   for entry in processes)
            or any(entry != cmd[0] and entry[2] == cmd[0][2]
                   for entry in processes)
            or any(entry != owner_thread[0] and entry[2] == owner_thread[0][2]
                   for entry in threads)
            or any(offset < up["offset"] and (pi, pid, generation)
                   == (conhost[1], conhost[2], conhost[5])
                   for offset, pi, pid, generation in terminals)):
        return None
    press = down if down is not None else dict.fromkeys(
        ("sequence", "dispatch", "offset", "stage"))
    return {
        "click_start": click_start, "click_end": click_end,
        "class_down_sequence": down_class[1], "class_up_sequence": up_class[1],
        "win32k_down_sequence": down_read[1], "win32k_up_sequence": up_read[1],
        "win32k_down_token": down_read[2], "win32k_up_token": up_read[2],
        "win32k_file": down_read[3], "win32k_device": down_read[4],
        "cmd_pi": cmd[0][1], "cmd_pid": cmd[0][2],
        "cmd_generation": cmd[0][5],
        "conhost_pi": conhost[1], "conhost_pid": conhost[2],
        "conhost_generation": conhost[5],
        "conhost_tid": owner_thread[0][2],
        "conhost_thread_generation": owner_thread[0][3],
        "hwnd": up["hwnd"], "down_message_sequence": press["sequence"],
        "up_message_sequence": up["sequence"],
        "down_dispatch": press["dispatch"], "up_dispatch": up["dispatch"],
        "down_offset": press["offset"], "up_offset": up["offset"],
        "down_stage": press["stage"], "up_stage": up["stage"],
    }
