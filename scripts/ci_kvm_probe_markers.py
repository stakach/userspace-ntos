"""Check the exact native executor milestones requested for one stopped KVM boot."""

import argparse
from pathlib import Path
import re
import sys


PROBES = (
    ("passive worker", b"[executor-passive-worker-probe]"),
    ("fault supervisor", b"[executor-fault-supervisor-probe]"),
    ("production worker", b"[executor-production-worker]"),
)


def verify_probe_markers(log: bytes, *, require_passive=False, require_supervisor=False,
                         require_processor_route=False, require_timer_worker=False):
    """Return failures; a later PASS cannot erase a prior refusal in this boot."""
    required = PROBES if require_supervisor else PROBES[:1] if require_passive else ()
    if not required and not require_processor_route and not require_timer_worker:
        return []
    lines = [line.strip() for line in log.splitlines()]
    errors = []
    pass_positions = []
    for name, marker in required:
        if any(line.startswith(marker + b" FAIL") for line in lines):
            errors.append(f"{name} reported a native refusal")
        passes = [index for index, line in enumerate(lines) if line == marker + b" PASS"]
        if not passes:
            errors.append(f"{name} did not pass its native proof")
        else:
            pass_positions.append(passes[0])
    if len(pass_positions) == len(required) and pass_positions != sorted(set(pass_positions)):
        errors.append("native executor proofs appeared out of order")
    if require_timer_worker:
        timer_marker = b"[executor-timer-worker]"
        timer_pass = timer_marker + b" PASS slot=2 supervisor=2"
        timer_positions = [index for index, line in enumerate(lines) if line == timer_pass]
        if any(line.startswith(timer_marker + b" FAIL") for line in lines):
            errors.append("timer worker reported a native refusal")
        if any(line.startswith(timer_marker + b" PASS") and line != timer_pass
               for line in lines):
            errors.append("timer worker reported a nonexact admission")
        if len(timer_positions) != 1:
            errors.append("timer worker needs one exact slot-2 admission proof")
        elif require_processor_route:
            production = b"[executor-production-worker] PASS"
            production_positions = [index for index, line in enumerate(lines)
                                    if line == production]
            route_positions = [index for index, line in enumerate(lines)
                               if line.startswith(b"[executor-processor-route] pi=")]
            if (len(production_positions) != 1 or not route_positions
                    or not production_positions[0] < timer_positions[0] < route_positions[0]):
                errors.append("timer worker proof must precede the checked processor route")
        else:
            errors.append("timer worker proof requires a checked processor route")
    if require_processor_route:
        production = b"[executor-production-worker] PASS"
        if production not in lines:
            errors.append("production worker did not pass its native admission")
        if any(line.startswith(b"[executor-processor-route] FAIL") for line in lines):
            errors.append("processor route reported a retained failure")
        launch = re.compile(
            rb"\[pm-dynamic\] allocated hosted process pi=([0-9]+) pid=([0-9]+) "
            rb".* image=processor_probe\.exe .*"
        )
        receipt = re.compile(
            rb"\[executor-processor-route\] pi=([0-9]+) pid=([0-9]+) "
            rb"tid=[0-9]+ badge=[0-9]+ result=0x([0-9a-fA-F]{16})"
        )
        result = re.compile(rb"\[smss\] \[processor-probe\] result=0x([0-9a-fA-F]{8})")
        call_marker = b"[smss] [processor-probe] call"
        display_return = b"[smss] [processor-probe] display-return"
        verified = False
        for start, line in enumerate(lines):
            process = launch.fullmatch(line)
            if process is None or production not in lines[:start]:
                continue
            stage = 0
            checked_value = None
            for index in range(start + 1, len(lines)):
                current = lines[index]
                if stage == 0 and current == call_marker:
                    stage = 1
                elif stage == 1 and current == display_return:
                    stage = 2
                elif stage == 2 and (checked := receipt.fullmatch(current)):
                    if checked.group(1, 2) == process.group(1, 2):
                        checked_value = int(checked.group(3), 16)
                        stage = 3
                elif stage == 3 and (returned := result.fullmatch(current)):
                    if int(returned.group(1), 16) == checked_value:
                        verified = True
                        break
            if verified:
                break
        if not verified:
            errors.append("processor probe did not return from a checked production syscall")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--require-passive", action="store_true")
    parser.add_argument("--require-supervisor", action="store_true")
    parser.add_argument("--require-processor-route", action="store_true")
    parser.add_argument("--require-timer-worker", action="store_true")
    args = parser.parse_args(argv)
    try:
        log = args.log.read_bytes()
    except OSError as error:
        parser.error(str(error))
    errors = verify_probe_markers(
        log,
        require_passive=args.require_passive,
        require_supervisor=args.require_supervisor,
        require_processor_route=args.require_processor_route,
        require_timer_worker=args.require_timer_worker,
    )
    for error in errors:
        print(f"native executor proof: {error}", file=sys.stderr)
    return bool(errors)


if __name__ == "__main__":
    raise SystemExit(main())
