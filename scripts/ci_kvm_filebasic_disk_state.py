#!/usr/bin/env python3
"""Derive the second FileBasic boot's directory state from recorded interaction proof."""

import argparse
import json
from pathlib import Path


def next_state(initial_state, interaction_log):
    if initial_state not in ("fresh", "persisted"):
        raise ValueError(f"unknown FileBasic disk state: {initial_state}")
    if initial_state == "persisted":
        return "persisted"

    try:
        lines = Path(interaction_log).read_text().splitlines()
    except OSError as error:
        raise ValueError(f"FileBasic interaction evidence unavailable: {error}") from error
    if not lines:
        raise ValueError("FileBasic interaction evidence is empty")

    created = False
    observed_interaction = False
    for number, line in enumerate(lines, 1):
        try:
            receipt = json.loads(line)
        except ValueError as error:
            raise ValueError(f"invalid FileBasic interaction receipt at line {number}") from error
        if not isinstance(receipt, dict):
            raise ValueError(f"invalid FileBasic interaction receipt at line {number}")
        if receipt.get("event") in ("armed", "checkpoint", "error"):
            observed_interaction = True
        if (receipt.get("event") == "checkpoint"
                and receipt.get("name") == "basicproof-create"
                and receipt.get("passed") is True):
            created = True
    if not observed_interaction:
        raise ValueError("FileBasic interaction evidence has no recognized event")
    return "persisted" if created else "fresh"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("initial_state", choices=("fresh", "persisted"))
    parser.add_argument("interaction_log", type=Path)
    args = parser.parse_args()
    try:
        print(next_state(args.initial_state, args.interaction_log))
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
