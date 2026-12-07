#!/usr/bin/env python3
"""Whether a two-boot KVM run reboots its disk after boot 1 (#653).

Boot 2 proves that the desktop and the writable filesystem persist. It runs after a boot 1
that passed, after one the runner marked as a disk worth continuing (idle after setup, or the
whole bound without a fault), and after one whose desktop gate passed even though a scripted
interaction step failed. A boot 1 that never sealed the desktop, or that faulted, ends the run.
Rebooting never changes the job's result: boot 1's failure still fails it.
"""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
VERDICT = "native-kvm-verdict.json"
CONTINUATION_MARKERS = ("native-kvm-post-setup-idle.txt", "native-kvm-bound-reached.txt")


def second_boot_runs(boot_status, root=ROOT):
    if boot_status == 0:
        return True
    if any((root / marker).is_file() and (root / marker).stat().st_size
           for marker in CONTINUATION_MARKERS):
        return True
    try:
        verdict = json.loads((root / VERDICT).read_text())
    except (OSError, ValueError):
        return False
    return isinstance(verdict, dict) and verdict.get("desktop_passed") is True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("boot_status", type=int, help="boot 1's exit status")
    args = parser.parse_args()
    runs = second_boot_runs(args.boot_status, Path.cwd())
    print("boot 2 " + ("runs" if runs else "skipped: boot 1 neither sealed a clean desktop "
                       "nor left a disk worth continuing"), file=sys.stderr)
    sys.exit(0 if runs else 1)


if __name__ == "__main__":
    main()
