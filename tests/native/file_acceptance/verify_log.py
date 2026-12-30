#!/usr/bin/env python3
"""Verify fixture observations plus canonical exit/retirement, not desktop acceptance."""
import argparse
import re
from pathlib import Path

RECORD = re.compile(
    r"^(?:\[smss\] )?\[file-acceptance\] case=([A-Za-z0-9-]+) field=([A-Za-z0-9-]+) "
    r"actual=0x([0-9a-f]{16}) expected=0x([0-9a-f]{16})$"
)
RETIRED = re.compile(
    r"^\[process-delete\] object retired pi=(\d+) pid=(\d+) generation=(\d+) threads=(\d+)$"
)
TERMINAL = re.compile(
    r"^\[process-terminal-committed\] pi=(\d+) pid=(\d+) generation=(\d+) "
    r"exit-status=0x([0-9a-f]{8}) signaled=1$"
)
KEYED_NATIVE = re.compile(
    r"^\[keyed\] (NtWaitForKeyedEvent|NtReleaseKeyedEvent) key=0x([0-9a-f]+) "
    r"object=0x([0-9a-f]+) pid=(\d+) generation=(\d+) hosted=([01]) "
    r"-> (PARK caller|PARK releaser|WAKE one|WAKE releaser)$"
)
KEYED_FIXTURE_KEY = 0x78607860

# Each required check must originate from the executable, not be inferred from desktop paint.
REQUIRED = {
    ("BEGIN", "version"): 1,
    ("identity", "status"): 0,
    ("identity", "bytes"): 48,
    ("parent-open", "status"): 0,
    ("open-missing-child", "status"): 0xC0000034,
    ("open-missing-child", "handle-unchanged"): 0xABABABABABABABAB,
    ("open-missing-child", "iosb-status"): 0xABABABABABABABAB,
    ("open-missing-child", "iosb-information"): 0xABABABABABABABAB,
    ("relative-create", "status"): 0,
    ("relative-create", "information"): 2,
    ("direct-create-open", "status"): 0,
    ("create-options-before-handle", "status"): 0xC000000D,
    ("create-options-before-handle", "old-protection"): 0x104,
    ("create-options-before-handle", "handle-unchanged"): 0xABABABABABABABAB,
    ("create-options-before-handle", "protected-output-unchanged"): 0xABABABABABABABAB,
    ("create-allocation-before-attributes", "status"): 0x80000001,
    ("create-allocation-before-attributes", "old-protection"): 4,
    ("create-allocation-before-attributes", "handle-unchanged"): 0xABABABABABABABAB,
    ("create-allocation-before-attributes", "iosb-status"): 0xABABABABABABABAB,
    ("create-allocation-before-attributes", "iosb-information"): 0xABABABABABABABAB,
    ("create-allocation-before-attributes", "input-unchanged"): 0xABABABABABABABAB,
    ("create-ea-before-attributes", "status"): 0x80000001,
    ("create-ea-before-attributes", "old-protection"): 4,
    ("create-ea-before-attributes", "handle-unchanged"): 0xABABABABABABABAB,
    ("create-ea-before-attributes", "iosb-status"): 0xABABABABABABABAB,
    ("create-ea-before-attributes", "iosb-information"): 0xABABABABABABABAB,
    ("create-ea-before-attributes", "input-unchanged"): 0xABABABABABABABAB,
    ("direct-create-open", "handle-published"): 1,
    ("direct-create-open", "iosb-status"): 0,
    ("direct-create-open", "information"): 1,
    ("direct-create-open", "iosb-padding"): 0xABABABAB,
    ("direct-create-close", "status"): 0,
    ("direct-create-collision", "status"): 0xC0000035,
    ("direct-create-collision", "handle-unchanged"): 0xABABABABABABABAB,
    ("direct-create-collision", "iosb-status"): 0xABABABABABABABAB,
    ("direct-create-collision", "iosb-information"): 0xABABABABABABABAB,
    ("create-handle-before-iosb", "status"): 0x80000001,
    ("create-iosb-before-attributes", "status"): 0x80000001,
    ("create-handle-before-iosb", "old-protection"): 4,
    ("create-iosb-before-attributes", "old-protection"): 4,
    ("create-handle-before-iosb", "handle-unchanged"): 0xABABABABABABABAB,
    ("create-iosb-before-attributes", "handle-unchanged"): 0xABABABABABABABAB,
    ("create-handle-before-iosb", "protected-output-unchanged"): 0xABABABABABABABAB,
    ("create-iosb-before-attributes", "protected-output-unchanged"): 0xABABABABABABABAB,
    ("relative-reopen", "status"): 0,
    ("write", "status"): 0,
    ("write", "information"): 16,
    ("relative-read", "status"): 0,
    ("relative-read", "bytes"): 1,
    ("write-readonly-handle", "status"): 0xC0000022,
    ("permanent-event-privilege-disable", "status"): 0,
    ("permanent-event-denied", "status"): 0xC0000061,
    ("permanent-event-denied", "handle-unchanged"): 0xABABABABABABABAB,
    ("permanent-event-nonpermanent", "status"): 0,
    ("permanent-event-control-close", "status"): 0,
    ("permanent-event-privilege-restore", "status"): 0,
    ("permanent-event-privilege-restore", "prior-state"): 0,
    ("write-access-before-probe", "status"): 0xC0000022,
    ("nondirectory-root", "status"): 0xC0000103,
    ("file-all", "boundary-canaries"): 1,
    ("file-all", "status"): 0,
    ("file-all", "iosb-status"): 0,
    ("file-all", "iosb-padding"): 0xABABABAB,
    ("file-all", "eof"): 16,
    ("file-all", "position"): 16,
    ("file-all", "name-even"): 0,
    ("file-all", "name-suffix"): 1,
    ("file-all", "mode"): 0x1020,
    ("short-standard", "status"): 0xC0000004,
    ("short-standard", "iosb-status"): 0xABABABABABABABAB,
    ("query-class-before-probe", "status"): 0xC0000003,
    ("query-length-before-probe", "status"): 0xC0000004,
    ("query-probe-before-handle", "status"): 0xC0000005,
    ("read-handle-before-probe", "status"): 0xC0000008,
    ("write-handle-before-probe", "status"): 0xC0000008,
    ("open-handle-before-iosb", "status"): 0x80000001,
    ("open-iosb-before-attributes", "status"): 0x80000001,
    ("open-handle-before-iosb", "old-protection"): 4,
    ("open-iosb-before-attributes", "old-protection"): 4,
    ("open-handle-before-iosb", "handle-unchanged"): 0xABABABABABABABAB,
    ("open-iosb-before-attributes", "handle-unchanged"): 0xABABABABABABABAB,
    ("open-handle-before-iosb", "protected-output-unchanged"): 0xABABABABABABABAB,
    ("open-iosb-before-attributes", "protected-output-unchanged"): 0xABABABABABABABAB,
    ("open-attributes-after-outputs", "status"): 0xC0000005,
    ("open-attributes-after-outputs", "handle-unchanged"): 0xABABABABABABABAB,
    ("open-attributes-after-outputs", "iosb-status"): 0xABABABABABABABAB,
    ("open-attributes-after-outputs", "iosb-information"): 0xABABABABABABABAB,
    ("open-attributes-after-outputs", "old-protection"): 1,
    ("noaccess-query-output", "status"): 0xC0000005,
    ("guard-query-output", "status"): 0x80000001,
    ("noaccess-query-output", "old-protection"): 1,
    ("guard-query-output", "old-protection"): 4,
    ("noaccess-query-output", "output-unchanged"): 1,
    ("guard-query-output", "output-unchanged"): 1,
    ("read-output-crossing", "status"): 0xC0000005,
    ("read-output-fault-file-wait", "status"): 0,
    ("write-input-crossing", "status"): 0xC0000005,
    ("write-fault-event-create", "status"): 0,
    ("write-input-fault-file-wait", "status"): 0x102,
    ("write-fault-event-close", "status"): 0,
    ("read-iosb-crossing", "status"): 0xC0000005,
    ("content-after-faults", "unchanged"): 1,
    ("content-after-faults", "status"): 0,
    ("content-after-faults", "information"): 16,
    ("registry-worker-create", "status"): 0,
    ("registry-worker-open", "status"): 0,
    ("registry-worker-size", "status"): 0xC0000023,
    ("registry-worker-size", "required"): 72,
    ("registry-worker-name", "status"): 0,
    ("registry-worker-name", "required"): 72,
    ("registry-worker-name", "name-length"): 68,
    ("registry-worker-name", "name-and-canaries"): 1,
    ("registry-worker-wait", "status"): 0,
    ("registry-worker-wait", "completed"): 1,
    ("mode-duplicate", "status"): 0,
    ("mode-set", "status"): 0,
    ("mode-set", "information"): 0,
    ("mode-set", "padding"): 0xABABABAB,
    ("mode-query-duplicate", "status"): 0,
    ("mode-query-duplicate", "mode"): 0x1016,
    ("mode-all-duplicate", "status"): 0,
    ("mode-all-duplicate", "mode"): 0x1016,
    ("mode-all-duplicate", "position"): 16,
    ("mode-reject", "status"): 0xC000000D,
    ("mode-reject-query", "status"): 0,
    ("mode-reject-query", "mode"): 0x1016,
    ("mode-restore", "status"): 0,
    ("mode-restore-query", "status"): 0,
    ("mode-restore-query", "mode"): 0x1020,
    ("keyed-a-create", "status"): 0,
    ("keyed-b-create", "status"): 0,
    ("keyed-distinct-handles", "value"): 1,
    ("keyed-ready-create", "status"): 0,
    ("keyed-worker-create", "status"): 0,
    ("keyed-worker-ready", "status"): 0,
    ("keyed-ready-wait", "status"): 0,
    ("keyed-b-release", "status"): 0x102,
    ("keyed-worker-still-waiting", "status"): 0x102,
    ("keyed-a-release", "status"): 0,
    ("keyed-a-wait", "status"): 0,
    ("keyed-worker-join", "status"): 0,
    ("keyed-worker-joined", "completed"): 1,
    ("shim-open", "status"): 0,
    ("shim-no-data", "status"): 0xC000000D,
    ("shim-no-name", "status"): 0xC000000D,
    ("shim-bad-service", "status"): 0xC000000D,
    ("shim-flush", "status"): 0,
    ("shim-unknown", "status"): 0xC0000225,
    ("shim-add-name", "status"): 0,
    ("shim-find-name", "status"): 0,
    ("shim-other-file", "status"): 0xC0000225,
    ("shim-dropped", "status"): 0xC0000225,
    ("shim-add-file", "status"): 0,
    ("shim-find-file", "status"): 0,
    ("shim-write", "status"): 0,
    ("shim-flush-again", "status"): 0,
    ("shim-flushed", "status"): 0xC0000225,
    ("shim-read", "status"): 0,
    ("shim-read-back", "status"): 0,
    ("shim-dump", "status"): 0,
    ("shim-bad-file", "status"): 0xC0000225,
    ("shim-add-again", "status"): 0,
    ("shim-remove", "status"): 0,
    ("shim-removed", "status"): 0xC0000225,
    ("shim-write-empty", "status"): 0,
    ("shim-close", "status"): 0,
    ("child-create", "status"): 0,
    ("child-suspend", "status"): 0,
    ("child-suspend-again", "status"): 0,
    ("child-resume", "status"): 0,
    ("child-thread", "status"): 0,
    ("child-query-handle", "status"): 0,
    ("child-no-access", "status"): 0xC0000022,
    ("child-resume-no-access", "status"): 0xC0000022,
    ("child-no-handle", "status"): 0xC0000008,
    ("child-end", "status"): 0,
    ("child-wait", "status"): 0,
    ("child-ended", "status"): 0xC000010A,
    ("child-resume-ended", "status"): 0xC000010A,
    ("child-thread", "previous"): 2,
    ("name-long-attributes", "status"): 0xC000000D,
    ("name-unknown-attribute", "status"): 0xC000000D,
    ("name-root-open", "status"): 0,
    ("name-root-event", "status"): 0xC0000035,
    ("name-create", "status"): 0,
    ("name-taken", "status"): 0xC0000035,
    ("name-other-case", "status"): 0,
    ("name-without-case", "status"): 0x40000000,
    ("refused-control", "status"): 0xC0000008,
    ("refused-control", "iosb-unchanged"): 1,
    ("refused-fs-control", "status"): 0xC0000008,
    ("refused-fs-control", "iosb-unchanged"): 1,
    ("refused-flush", "status"): 0xC0000008,
    ("refused-flush", "iosb-unchanged"): 1,
    ("mapped-create", "status"): 0,
    ("mapped-size", "status"): 0,
    ("mapped-section", "status"): 0,
    ("mapped-view", "status"): 0,
    ("mapped-cut", "status"): 0xC0000243,
    ("mapped-grow", "status"): 0,
    ("mapped-keep", "status"): 0,
    ("mapped-overwrite", "status"): 0xC0000243,
    ("mapped-delete", "status"): 0xC0000121,
    ("mapped-write-open", "status"): 0,
    ("mapped-write-close", "status"): 0,
    ("mapped-unmap", "status"): 0,
    ("mapped-section-close", "status"): 0,
    ("mapped-cut-after", "status"): 0,
    ("mapped-overwrite-after", "status"): 0,
    ("mapped-overwrite-close", "status"): 0,
    ("mapped-remove", "status"): 0,
    ("mapped-close", "status"): 0,
    ("image-self-open", "status"): 0,
    ("image-self-read", "status"): 0,
    ("image-self-close", "status"): 0,
    ("image-self-write", "status"): 0xC0000043,
    ("image-create", "status"): 0,
    ("image-write", "status"): 0,
    ("image-close", "status"): 0,
    ("image-open", "status"): 0,
    ("image-section", "status"): 0,
    ("image-view", "status"): 0,
    ("image-write-open", "status"): 0xC0000043,
    ("image-delete", "status"): 0xC0000121,
    ("image-unmap", "status"): 0,
    ("image-section-close", "status"): 0,
    ("image-rewrite-open", "status"): 0,
    ("image-rewrite", "status"): 0,
    ("image-rewrite-close", "status"): 0,
    ("image-new-section", "status"): 0,
    ("image-new-close", "status"): 0,
    ("image-remove", "status"): 0,
    ("image-done", "status"): 0,
    ("driver-object", "listed"): 1,
    ("device-object", "listed"): 1,
    ("absent-driver", "listed"): 0,
    ("written-allocate", "status"): 0,
    ("written-file-open", "status"): 0,
    ("written-file-close", "status"): 0,
    ("written-reset-all", "status"): 0,
    ("written-plain", "status"): 0,
    ("written-plain-free", "status"): 0,
    ("written-half-free", "status"): 0,
    ("written-free", "status"): 0,
    ("written-file-read", "status"): 0,
    ("written-file-read", "bytes"): 0x5A4D,
    ("written-zero", "byte"): 0,
    ("written-kept", "bytes"): 0x401,
    ("written-new", "status"): 0,
    ("written-new", "pages"): 0,
    ("written-first", "status"): 0,
    ("written-first", "pages"): 0x2A,
    ("written-reset", "status"): 0,
    ("written-reset", "pages"): 0x2A,
    ("written-after-reset", "status"): 0,
    ("written-after-reset", "pages"): 0,
    ("written-again", "status"): 0,
    ("written-again", "pages"): 8,
    ("written-part", "status"): 0,
    ("written-part", "pages"): 8,
    ("written-other-part", "status"): 0,
    ("written-other-part", "pages"): 0,
    ("written-limited", "status"): 0,
    ("written-limited", "pages"): 1,
    ("written-rest", "status"): 0,
    ("written-rest", "pages"): 0xA,
    ("written-none", "status"): 0,
    ("written-none", "pages"): 0,
    ("written-protected", "status"): 0,
    ("written-protected", "pages"): 0,
    ("written-after-protect", "status"): 0,
    ("written-after-protect", "pages"): 0x40,
    ("written-half", "status"): 0,
    ("written-half", "pages"): 4,
    ("written-protect", "old"): 4,
    ("written-unprotect", "old"): 2,
    ("written-bad-flags", "status"): 0xC000000D,
    ("written-no-room", "status"): 0xC000000D,
    ("written-empty", "status"): 0xC000000D,
    ("written-past-end", "status"): 0xC000000D,
    ("written-unwatched", "status"): 0xC000000D,
    ("written-reset-unwatched", "status"): 0xC000000D,
    ("written-half-end", "status"): 0xC000000D,
    ("segments-memory", "status"): 0,
    ("segments-event", "status"): 0,
    ("segments-create", "status"): 0,
    ("segments-watch-reset", "status"): 0,
    ("segments-buffered-open", "status"): 0,
    ("segments-buffered-close", "status"): 0,
    ("segments-waiting-open", "status"): 0,
    ("segments-waiting-close", "status"): 0,
    ("segments-remove", "status"): 0,
    ("segments-close", "status"): 0,
    ("segments-event-close", "status"): 0,
    ("segments-free", "status"): 0,
    ("segments-gather", "status"): 0,
    ("segments-gather", "iosb"): 0,
    ("segments-gather", "bytes"): 0x2200,
    ("segments-flat", "status"): 0,
    ("segments-flat", "iosb"): 0,
    ("segments-flat", "bytes"): 0x2200,
    ("segments-scatter", "status"): 0,
    ("segments-scatter", "iosb"): 0,
    ("segments-scatter", "bytes"): 0x2200,
    ("segments-flat", "order"): 0x1212101011,
    ("segments-scatter", "order"): 0x1212101011,
    ("segments-scatter", "rest"): 0xEEEE,
    ("segments-written", "status"): 0,
    ("segments-written", "pages"): 0xB,
    ("segments-protect", "old"): 4,
    ("segments-bent", "status"): 0xC000000D,
    ("segments-buffered", "status"): 0xC000000D,
    ("segments-waiting", "status"): 0xC000000D,
    ("segments-readonly", "status"): 0xC0000005,
    ("segments-no-list", "status"): 0xC0000005,
    ("private-create", "status"): 0,
    ("private-parent", "status"): 0,
    ("private-token", "status"): 0,
    ("private-inherit", "status"): 0,
    ("private-instance", "status"): 0,
    ("private-instance-delete", "status"): 0,
    ("private-instance-same", "status"): 0,
    ("private-set", "status"): 0,
    ("private-set-own", "status"): 0,
    ("private-delete", "status"): 0,
    ("private-parent-delete", "status"): 0,
    ("private-change-delete", "status"): 0,
    ("private-token-close", "status"): 0,
    ("private-create", "control"): 0x8004,
    ("private-create", "owner"): 0x12,
    ("private-create", "aces"): 1,
    ("private-create", "ace"): 0x100000F000713,
    ("private-inherit", "control"): 0x8004,
    ("private-inherit", "owner"): 0x20,
    ("private-inherit", "aces"): 1,
    ("private-inherit", "ace"): 0x2000113,
    ("private-set", "control"): 0x8004,
    ("private-set", "owner"): 0x20,
    ("private-set", "aces"): 1,
    ("private-set", "ace"): 0x100000F000713,
    ("private-bad-flags", "status"): 0xC000000D,
    ("private-set-owner", "status"): 0xC000007C,
    ("private-instance", "made"): 1,
    ("private-instance-same", "made"): 0,
    ("library-math", "sin"): 0x3FC210386DB6D55B,
    ("library-math", "cos"): 0x3FEB981DBF665FDF,
    ("library-math", "floor"): 0x7E37E43C8800759C,
    ("library-math", "ceil"): 0x8000000000000000,
    ("library-math", "fabs"): 0,
    ("library-pipe-acl", "status"): 0,
    ("library-pipe-acl", "aces"): 5,
    ("library-pipe-acl", "creator"): 0x1000000020,
    ("library-token", "status"): 0,
    ("library-token-copy", "status"): 0,
    ("library-privilege-unknown", "status"): 0xC000000D,
    ("library-privileges", "status"): 0,
    ("library-privileges-left", "status"): 0,
    ("library-privileges-left", "count"): 1,
    ("library-privileges-left", "privilege"): 23,
    ("library-privilege-missing", "status"): 0x106,
    ("library-token-copy-close", "status"): 0,
    ("library-token-close", "status"): 0,
    ("context-child-create", "status"): 0,
    ("context-child-process", "status"): 0,
    ("context-child-thread", "status"): 0,
    ("context-child-teb", "status"): 0,
    ("context-child-get", "status"): 0,
    ("context-child-set", "status"): 0,
    ("context-child-again", "status"): 0,
    ("context-child-resume", "status"): 0,
    ("context-child-wait", "status"): 0,
    ("context-child-ended", "status"): 0,
    ("context-child", "rip"): 1,
    ("context-child", "entry"): 1,
    ("context-child", "peb"): 1,
    ("context-child", "stack"): 1,
    ("context-child-again", "rcx"): 0x123,
    ("context-child-ended", "exit"): 0x123,
    ("context-gate", "status"): 0,
    ("context-never", "status"): 0,
    ("context-worker", "status"): 0,
    ("context-wait-get", "status"): 0,
    ("context-wait-same", "status"): 0,
    ("context-wait-same-resume", "status"): 0,
    ("context-wait-same-gate", "status"): 0,
    ("context-wait-again", "status"): 0,
    ("context-wait-moved", "status"): 0,
    ("context-wait-moved-resume", "status"): 0,
    ("context-wait-moved-gate", "status"): 0,
    ("context-wait-left", "status"): 0,
    ("context-wait-ended", "status"): 0,
    ("context-wait-same", "waits"): 1,
    ("context-wait-goes-on", "status"): 0x102,
    ("context-wait-ended", "exit"): 0x77,
    ("context-wait-ended", "argument"): 0x5a,
    ("context-wait-ended", "waits"): 1,
    ("context-self", "passes"): 2,
    ("direct-pipes-open", "status"): 0,
    ("direct-pipes-device", "status"): 0,
    ("direct-pipes-device", "information"): 8,
    ("direct-pipes-device", "type"): 0x11,
    ("direct-pipes-device", "mounted"): 0,
    ("direct-pipes-device", "beyond"): 0xeeeeeeee,
    ("direct-pipes-name", "status"): 0xc0000010,
    ("direct-pipes-close", "status"): 0,
    ("pipes-root-open", "status"): 0,
    ("pipes-root-name", "status"): 0,
    ("pipes-root-name", "information"): 20,
    ("pipes-root-name", "name-bytes"): 8,
    ("pipes-root-close", "status"): 0,
    ("position-pipes-open", "status"): 0,
    ("position-first", "status"): 0,
    ("position-first", "offset"): 0,
    ("position-set", "status"): 0,
    ("position-set", "information"): 0,
    ("position-negative", "status"): 0xc000000d,
    ("position-negative", "iosb-unchanged"): 1,
    ("position-again", "status"): 0,
    ("position-again", "information"): 8,
    ("position-again", "offset"): 0x123,
    ("position-pipes-close", "status"): 0,
    ("direct-folder-open", "status"): 0,
    ("direct-folder-name", "status"): 0,
    ("direct-folder-device", "status"): 0,
    ("direct-folder-device", "type"): 7,
    ("direct-folder-device", "mounted"): 0x20,
    ("direct-folder-size", "status"): 0,
    ("direct-folder-close", "status"): 0,
    ("direct-volume-open", "status"): 0,
    ("direct-volume-device", "status"): 0,
    ("direct-volume-device", "type"): 7,
    ("direct-volume-device", "same-characteristics"): 1,
    ("direct-volume-size", "status"): 0xc0000010,
    ("direct-volume-size", "iosb-unchanged"): 1,
    ("direct-volume-close", "status"): 0,
    ("directory-ex-open", "status"): 0,
    ("directory-ex-apart", "status"): 0,
    ("directory-ex-apart-again", "status"): 0,
    ("directory-ex-apart", "same"): 1,
    ("directory-ex-first", "status"): 0,
    ("directory-ex-first", "same"): 1,
    ("directory-ex-next", "status"): 0,
    ("directory-ex-next", "same"): 0,
    ("directory-ex-restart", "status"): 0,
    ("directory-ex-restart", "same"): 1,
    ("directory-ex-position", "status"): 0xC000000D,
    ("directory-ex-notify-class", "status"): 0xC0000003,
    ("last-known-good-value", "status"): 0,
    ("last-known-good-service", "status"): 0,
    ("boot-accept-child", "status"): 0,
    ("boot-accept-child-get", "status"): 0,
    ("boot-accept-child-set", "status"): 0,
    ("boot-accept-child-start", "status"): 0,
    ("process-list-basic", "status"): 0,
    ("process-list-length", "status"): 0xC0000004,
    ("process-list-length", "sufficient"): 1,
    ("process-list", "status"): 0,
    ("process-list-idle", "first"): 1,
    ("process-list-system", "named"): 1,
    ("process-list-self", "named"): 1,
    ("process-list-self", "memory"): 1,
    ("process-list-self", "created"): 1,
    ("process-list-self", "threads"): 1,
    ("process-list-extended", "status"): 0,
    ("process-list-extended", "longer"): 1,
    ("process-id-name-length", "status"): 0xC0000004,
    ("process-id-name-length", "sufficient"): 1,
    ("process-id-name", "status"): 0,
    ("process-id-name", "same"): 1,
    ("process-id-unknown", "status"): 0xC000000B,
    ("processor-group", "status"): 0,
    ("processor-group", "some"): 1,
    ("processor-cores", "all"): 1,
    ("processor-packages", "all"): 1,
    ("processor-caches", "all"): 1,
    ("processor-no-relation", "status"): 0xC000000D,
    ("processor-length", "status"): 0xC0000004,
    ("processor-length", "needed"): 1,
    ("processor-old-length", "status"): 0xC0000004,
    ("processor-old", "status"): 0,
    ("processor-old", "length"): 1,
    ("processor-old", "cores"): 1,
    ("processor-node", "status"): 0,
    ("processor-node", "all"): 1,
    ("processor-sets", "status"): 0,
    ("processor-sets", "one-each"): 1,
    ("processor-sets-handle", "status"): 0xC0000008,
    ("processor-times-short", "status"): 0xC0000004,
    ("processor-times-one", "status"): 0,
    ("processor-times-one", "length"): 0x30,
    ("processor-times", "status"): 0,
    ("processor-times", "length"): 1,
    ("processor-times-later", "status"): 0,
    ("processor-times-later", "grown"): 1,
    ("processor-times-later", "ordered"): 1,
    ("processor-times-later", "some-idle"): 1,
    ("processor-cycles", "status"): 0,
    ("processor-cycles-short", "status"): 0xC0000023,
    ("handle-list-basic", "status"): 0,
    ("handle-list-event", "status"): 0,
    ("handle-list-type", "status"): 0,
    ("handle-list-types", "status"): 0,
    ("handle-list-types", "event"): 1,
    ("handle-list-length", "status"): 0xC0000004,
    ("handle-list", "status"): 0,
    ("handle-list", "length"): 1,
    ("handle-list", "event"): 1,
    ("handle-list-extended", "status"): 0,
    ("handle-list-extended", "length"): 1,
    ("handle-list-extended", "event"): 1,
    ("handle-list-closed", "status"): 0,
    ("handle-list-closed", "gone"): 0,
    ("machine-file-cache-short", "status"): 0xC0000004,
    ("machine-file-cache", "status"): 0,
    ("machine-file-cache", "length"): 0x40,
    ("machine-file-cache", "pages"): 1,
    ("machine-alignment", "status"): 0,
    ("machine-alignment", "bytes"): 64,
    ("machine-basic-older", "status"): 0,
    ("machine-basic-emulated", "status"): 0,
    ("machine-basic-native", "status"): 0,
    ("machine-basic", "same"): 0x40,
    ("machine-processor-older", "status"): 0,
    ("machine-processor-emulated", "status"): 0,
    ("machine-processor-emulated", "record"): 1,
    ("machine-features", "status"): 0,
    ("machine-features", "record"): 1,
    ("machine-brand-short", "status"): 0xC0000004,
    ("machine-brand-short", "length"): 49,
    ("machine-brand-unaligned", "status"): 0x80000002,
    ("machine-brand", "status"): 0,
    ("machine-brand", "text"): 1,
    ("machine-debugger", "status"): 0,
    ("machine-debugger", "flags"): 0,
    ("machine-integrity", "status"): 0,
    ("machine-integrity", "record"): 8,
    ("machine-zone-older", "status"): 0,
    ("machine-zone", "status"): 0,
    ("machine-zone", "record"): 1,
    ("machine-modules-older", "status"): 0,
    ("machine-modules", "status"): 0,
    ("machine-modules", "headers"): 1,
    ("PASS", "cases"): 49,
    ("EXIT-REQUEST", "status"): 0,
}
for case in ("noaccess-query-output", "guard-query-output", "read-output-crossing", "write-input-crossing"):
    for field in ("iosb-status", "iosb-information"):
        REQUIRED[(case, field)] = 0xABABABABABABABAB
for case, refusal, old_protection, prefix in (
    ("write-input-guard", 0x80000001, 4, "write-guard"),
    ("write-offset-noaccess", 0xC0000005, 1, "write-offset"),
    ("write-key-guard", 0x80000001, 4, "write-key"),
):
    REQUIRED[(case, "status")] = refusal
    REQUIRED[(case, "iosb-status")] = 0xABABABABABABABAB
    REQUIRED[(case, "iosb-information")] = 0xABABABABABABABAB
    REQUIRED[(case, "old-protection")] = old_protection
    REQUIRED[(case, "position")] = 16
    REQUIRED[(prefix + "-event-create", "status")] = 0
    REQUIRED[(prefix + "-event-close", "status")] = 0
    REQUIRED[((case if case == "write-input-guard" else prefix) + "-position", "status")] = 0
    REQUIRED[((case if case == "write-input-guard" else prefix) + "-file-wait", "status")] = (
        0x102 if case == "write-input-guard" else 0
    )
    REQUIRED[((case if case == "write-input-guard" else prefix) + "-event-wait", "status")] = (
        0x102 if case == "write-input-guard" else 0
    )
REQUIRED[("read-iosb-crossing", "status-word")] = 0xABABABABABABABAB
for case, refusal in (("mode-noaccess-span", 0xC0000005), ("mode-guard-span", 0x80000001)):
    REQUIRED[(case, "status")] = refusal
    REQUIRED[(case + "-query", "status")] = 0
    REQUIRED[(case, "iosb-status")] = 0xABABABABABABABAB
    REQUIRED[(case, "iosb-information")] = 0xABABABABABABABAB
    REQUIRED[(case, "input-scalar")] = 0x10
    REQUIRED[(case, "mode")] = 0x1020

# (type, maximum instances, bytes the first read returns after two 2-byte writes)
PIPES = {"byte": (0, 1, 4), "message": (1, 2, 2)}
for kind, (pipe_type, instances, first_read) in PIPES.items():
    REQUIRED.update({
        (f"pipe-{kind}-create", "information"): 2,
        (f"pipe-{kind}-local", "status"): 0,
        (f"pipe-{kind}-local", "type"): pipe_type,
        (f"pipe-{kind}-local", "maximum-instances"): instances,
        (f"pipe-{kind}-local", "current-instances"): 1,
        (f"pipe-{kind}-local", "inbound-quota"): 0x200,
        (f"pipe-{kind}-local", "outbound-quota"): 0x300,
        (f"pipe-{kind}-write", "first-bytes"): 2,
        (f"pipe-{kind}-write", "second-bytes"): 2,
        (f"pipe-{kind}-read", "status"): 0,
        (f"pipe-{kind}-read", "information"): first_read,
        (f"pipe-{kind}-read", "content"): 1,
    })
REQUIRED[("pipe-byte-limit", "status")] = 0xC00000AB
REQUIRED[("pipe-bad-read-mode", "status")] = 0xC000000D
REQUIRED[("pipe-bad-read-mode", "handle-unchanged")] = 0xABABABABABABABAB

REQUIRED.update({
    ("pipe-denied-client", "status"): 0xC0000022,
    ("pipe-denied-client", "handle-unchanged"): 0xABABABABABABABAB,
    ("pipe-denied-query", "status"): 0,
    ("pipe-denied-length", "status"): 0xC0000023,
    ("pipe-denied-length", "length"): 28,
    ("pipe-denied-length", "untouched"): 0xAB,
    ("pipe-denied-query", "content"): 1,
    ("pipe-denied-query", "tail-untouched"): 0xAB,
    ("pipe-denied-set", "status"): 0,
    ("pipe-reader-write", "status"): 0xC0000022,
    ("pipe-dynamic-early", "status"): 0xC000010D,
    ("pipe-dynamic-read", "status"): 0,
    ("pipe-dynamic-client", "user-rid"): 19,
    ("pipe-dynamic-client", "level"): 2,
    ("pipe-dynamic-reverted", "status"): 0xC000007C,
    ("pipe-identify-client", "user-rid"): 18,
    ("pipe-identify-client", "level"): 1,
    ("mailslot-early-open", "status"): 0xC0000034,
    ("mailslot-create", "status"): 0,
    ("mailslot-empty-read", "status"): 0xC00000B5,
    ("mailslot-query", "status"): 0,
    ("mailslot-query", "maximum-message-size"): 0x40,
    ("mailslot-client-open", "status"): 0,
    ("mailslot-first-write", "status"): 0,
    ("mailslot-second-write", "status"): 0,
    ("mailslot-first-read", "status"): 0,
    ("mailslot-first-read", "information"): 3,
    ("mailslot-first-read", "content"): 1,
    ("mailslot-second-read", "status"): 0,
    ("mailslot-second-read", "information"): 2,
    ("mailslot-second-read", "content"): 1,
    ("mailslot-client-close", "status"): 0,
    ("mailslot-server-close", "status"): 0,
    ("icmp-open", "status"): 0,
    ("icmp-echo", "status"): 0,
    ("icmp-echo", "replies"): 1,
    ("icmp-echo", "reply-status"): 0,
    ("icmp-echo", "data-size"): 16,
    ("icmp-echo", "data-in-caller-buffer"): 1,
    ("icmp-echo", "content"): 1,
    ("icmp-close", "status"): 0,
    ("priority-boost-off", "status"): 0,
    ("priority-boost-query", "status"): 0,
    ("priority-boost-query", "disabled"): 1,
    ("priority-ideal-ask", "status"): 0,
    ("priority-ideal-refuse", "status"): 0xC000000D,
    ("priority-normal", "status"): 0,
    ("priority-zero", "status"): 0,
    ("priority-raise", "status"): 0,
    ("priority-refuse", "status"): 0xC000000D,
    ("priority-critical", "status"): 0,
    ("priority-reset", "status"): 0,
    ("priority-high", "status"): 0,
    ("priority-back", "status"): 0,
    ("priority-start", "process-base"): 8,
    ("priority-start", "increment"): 0,
    ("priority-start", "priority"): 8,
    ("priority-raised", "process-base"): 8,
    ("priority-raised", "increment"): 2,
    ("priority-raised", "priority"): 10,
    ("priority-saturated", "process-base"): 8,
    ("priority-saturated", "increment"): 16,
    ("priority-saturated", "priority"): 15,
    ("priority-plain", "process-base"): 8,
    ("priority-plain", "increment"): 0,
    ("priority-plain", "priority"): 8,
    ("priority-high-class", "process-base"): 13,
    ("priority-high-class", "increment"): 0,
    ("priority-high-class", "priority"): 13,
    ("priority-end", "process-base"): 8,
    ("priority-end", "increment"): 0,
    ("priority-end", "priority"): 8,
    ("drive-letter-folder", "status"): 0,
    ("drive-letter-name", "status"): 0,
    ("drive-letter-name", "has-path-after-device"): 1,
    ("mount-manager-open", "status"): 0,
    ("drive-letter-query", "status"): 0,
    ("drive-letter-query", "list-bytes"): 8,
    ("drive-letter-query", "information"): 0xC,
    ("drive-letter-query", "letter"): 1,
    ("drive-letter-query", "colon"): 0x3A,
    ("mount-manager-close", "status"): 0,
    ("dos-devices-open", "status"): 0,
    ("dos-devices-end", "status"): 0x8000001A,
    ("volume-links", "listed"): 1,
    ("volume-links", "to-the-system-volume"): 1,
    ("dos-devices-close", "status"): 0,
    ("drive-letter-folder-close", "status"): 0,
    ("watch-activation-context", "status"): 0,
    ("watch-open", "status"): 0,
    ("watch-event", "status"): 0,
    ("watch-start", "status"): 0x103,
    ("watch-create", "status"): 0,
    ("watch-added", "status"): 0xC0,
    ("watch-added", "context"): 1,
    ("watch-added", "iosb-status"): 0,
    ("watch-added", "information"): 40,
    ("watch-added", "action"): 1,
    ("watch-added", "name"): 1,
    ("watch-again", "status"): 0x103,
    ("watch-removed", "status"): 0xC0,
    ("watch-removed", "context"): 1,
    ("watch-removed", "iosb-status"): 0,
    ("watch-removed", "information"): 40,
    ("watch-removed", "action"): 2,
    ("watch-removed", "name"): 1,
    ("watch-last", "status"): 0x103,
    ("watch-closed", "status"): 0xC0,
    ("watch-closed", "context"): 1,
    ("watch-closed", "iosb-status"): 0x10B,
    ("watch-closed", "information"): 0,
})

REPEATED = {
    # Each handle's open or create, then its close.
    ("pipe-byte-create", "status"): (2, 0),
    ("priority-start", "status"): (2, 0),
    ("priority-raised", "status"): (2, 0),
    ("priority-saturated", "status"): (2, 0),
    ("priority-plain", "status"): (2, 0),
    ("priority-high-class", "status"): (2, 0),
    ("priority-end", "status"): (2, 0),
    ("pipe-byte-client", "status"): (2, 0),
    ("pipe-byte-write", "status"): (2, 0),
    ("pipe-message-create", "status"): (2, 0),
    ("pipe-denied-create", "status"): (2, 0),
    ("pipe-denied-reopen", "status"): (2, 0),
    ("pipe-reader-create", "status"): (2, 0),
    ("pipe-reader-read", "status"): (2, 0),
    ("pipe-client-privilege", "status"): (2, 0),
    ("pipe-client-token", "status"): (2, 0),
    ("pipe-dynamic-create", "status"): (2, 0),
    ("pipe-dynamic-open", "status"): (2, 0),
    ("pipe-dynamic-write", "status"): (3, 0),
    ("pipe-identify-create", "status"): (2, 0),
    ("pipe-identify-open", "status"): (2, 0),
    # The impersonation, the open of its token, the revert, two queries and the close.
    ("pipe-dynamic-client", "status"): (6, 0),
    ("pipe-identify-client", "status"): (6, 0),
    ("pipe-message-second", "status"): (2, 0),
    ("pipe-message-client", "status"): (2, 0),
    ("pipe-message-write", "status"): (2, 0),
    ("event", "status"): (5, 0x102),
    ("position", "status"): (8, 0),
    ("position", "information"): (8, 8),
    ("position", "offset"): (8, 16),
    ("close", "status"): (14, 0),
}

TOKEN_REQUIRED = {
    ("token-create-privilege", "status"): 0,
    ("token-permanent-privilege", "status"): 0,
    ("token-temp-create", "status"): 0,
    ("token-temp-create", "handle-published"): 1,
    ("token-temp-query", "status"): 0,
    ("token-temp-query", "name-length"): len("\\NtosTokenAcceptanceTemp") * 2,
    ("token-temp-query", "name-equal"): 1,
    ("token-temp-query", "name-extent"): 1,
    ("token-temp-collision", "status"): 0xC0000035,
    ("token-temp-collision", "handle-unchanged"): 0xABABABABABABABAB,
    ("token-temp-openif", "status"): 0x40000000,
    ("token-temp-openif", "distinct-handle"): 1,
    ("token-temp-openif-query", "status"): 0,
    ("token-temp-openif-query", "name-length"): len("\\NtosTokenAcceptanceTemp") * 2,
    ("token-temp-openif-query", "name-equal"): 1,
    ("token-temp-openif-query", "name-extent"): 1,
    ("token-temp-first-close", "status"): 0,
    ("token-temp-still-named", "status"): 0xC0000035,
    ("token-temp-still-named", "handle-unchanged"): 0xABABABABABABABAB,
    ("token-temp-last-close", "status"): 0,
    ("token-temp-recreate", "status"): 0,
    ("token-temp-recreate", "handle-published"): 1,
    ("token-temp-recreated-query", "status"): 0,
    ("token-temp-recreated-query", "name-length"): len("\\NtosTokenAcceptanceTemp") * 2,
    ("token-temp-recreated-query", "name-equal"): 1,
    ("token-temp-recreated-query", "name-extent"): 1,
    ("token-temp-recreated-close", "status"): 0,
    ("token-permanent-create", "status"): 0,
    ("token-permanent-create", "handle-published"): 1,
    ("token-permanent-zero-close", "status"): 0,
    ("token-permanent-reopen", "status"): 0x40000000,
    ("token-permanent-reopen", "handle-published"): 1,
    ("token-permanent-query", "status"): 0,
    ("token-permanent-query", "name-length"): len("\\NtosTokenAcceptancePermanent") * 2,
    ("token-permanent-query", "name-equal"): 1,
    ("token-permanent-query", "name-extent"): 1,
    ("token-permanent-basic", "status"): 0,
    ("token-permanent-basic", "permanent"): 0x10,
    ("token-permanent-basic", "basic-size"): 56,
    ("token-make-temporary", "status"): 0,
    ("token-temporary-basic", "status"): 0,
    ("token-temporary-basic", "permanent"): 0,
    ("token-temporary-basic", "basic-size"): 56,
    ("token-temporary-last-close", "status"): 0,
    ("token-permanent-recreate", "status"): 0,
    ("token-permanent-recreate", "handle-published"): 1,
    ("token-make-permanent", "status"): 0,
    ("token-remade-basic", "status"): 0,
    ("token-remade-basic", "permanent"): 0x10,
    ("token-remade-basic", "basic-size"): 56,
    ("token-remade-close", "status"): 0,
    ("token-remade-reopen", "status"): 0x40000000,
    ("token-remade-reopen", "handle-published"): 1,
    ("token-remade-temporary", "status"): 0,
    ("token-remade-last-close", "status"): 0,
    ("token-remade-recreate", "status"): 0,
    ("token-remade-recreate", "handle-published"): 1,
    ("token-remade-recreated-close", "status"): 0,
    ("token-permanent-privilege-restore", "status"): 0,
    ("token-permanent-privilege-restore", "prior-state"): 1,
    ("token-create-privilege-restore", "status"): 0,
    ("token-create-privilege-restore", "prior-state"): 1,
}
REQUIRED.update(TOKEN_REQUIRED)
# From the child that accepts the boot, long after the fixture has ended.
AFTER_EXIT = {
    ("boot-accept-before", "status"): 0,
    ("boot-accept-current", "status"): 0,
    ("boot-accept", "status"): 0,
    ("boot-accept-again", "status"): 0xC0000022,
    ("boot-accept-saved", "status"): 0,
    ("boot-accept-saved", "is-new"): 1,
    ("boot-accept-service", "status"): 0,
    ("boot-accept-replaced", "gone"): 1,
}
TOKEN_SEQUENCE = tuple(key for key in TOKEN_REQUIRED if key[1] == "status")


def verify(text):
    observations = {}
    terminals, retirements = [], []
    keyed_native = []
    lines = text.splitlines()
    for number, line in enumerate(lines):
        if "[provider-bugcheck] terminal" in line or "[pump] WALL" in line:
            raise ValueError("terminal native failure")
        if "[file-acceptance]" in line:
            match = RECORD.fullmatch(line)
            if not match:
                raise ValueError(f"malformed fixture observation at line {number + 1}")
            case, field, actual, expected = match.groups()
            if case.startswith("token-") and (case, field) not in TOKEN_REQUIRED:
                raise ValueError(f"unexpected named Token receipt {case}/{field}")
            if case.startswith("FAIL") or int(actual, 16) != int(expected, 16):
                raise ValueError(f"failed fixture observation {case}/{field}")
            observations.setdefault((case, field), []).append((number, int(actual, 16)))
        if match := TERMINAL.fullmatch(line):
            pi, pid, generation, status = match.groups()
            terminals.append((number, int(pi), int(pid), int(generation), int(status, 16)))
        if match := RETIRED.fullmatch(line):
            pi, pid, generation, threads = map(int, match.groups())
            retirements.append((number, pi, pid, generation, threads))
        if match := KEYED_NATIVE.fullmatch(line):
            operation, key, object_id, pid, generation, hosted, action = match.groups()
            if int(key, 16) == KEYED_FIXTURE_KEY:
                keyed_native.append((number, operation, int(object_id, 16),
                                     int(pid), int(generation), int(hosted), action))
    for key, expected in (REQUIRED | AFTER_EXIT).items():
        values = observations.get(key, [])
        if len(values) != 1 or values[0][1] != expected:
            raise ValueError(f"missing, duplicate or incorrect observation {key}")
    for key, (count, expected) in REPEATED.items():
        values = observations.get(key, [])
        if len(values) != count or any(value != expected for _, value in values):
            raise ValueError(f"incomplete repeated native observations {key}")
    token_lines = [observations[key][0][0] for key in TOKEN_SEQUENCE]
    if token_lines != sorted(set(token_lines)):
        raise ValueError("named Token lifecycle receipts out of order")
    name_values = observations.get(("file-all", "name-bytes"), [])
    information_values = observations.get(("file-all", "information"), [])
    if len(name_values) != 1 or len(information_values) != 1:
        raise ValueError("missing or duplicate FileAll name extent")
    name_bytes = name_values[0][1]
    information = information_values[0][1]
    if name_bytes == 0 or name_bytes & 1 or information != 100 + name_bytes or information > 488:
        raise ValueError("invalid FileAll UTF-16 name extent")
    pids = observations.get(("identity", "pid"), [])
    if len(pids) != 1 or pids[0][1] == 0:
        raise ValueError("missing unique dynamic process identity")
    pid = pids[0][1]
    keyed_roles = {
        ("NtWaitForKeyedEvent", "PARK caller"): "a-park",
        ("NtReleaseKeyedEvent", "PARK releaser"): "b-park",
        ("NtReleaseKeyedEvent", "WAKE one"): "a-wake",
    }
    keyed_receipts = {}
    for row in keyed_native:
        number, operation, object_id, owner_pid, owner_generation, hosted, action = row
        role = keyed_roles.get((operation, action))
        if (role is None or role in keyed_receipts or object_id == 0 or
                owner_pid != pid or owner_generation == 0 or hosted != 1):
            raise ValueError("keyed native receipt provenance or cardinality invalid")
        keyed_receipts[role] = row
    if set(keyed_receipts) != set(keyed_roles.values()):
        raise ValueError("keyed native receipt missing")
    a_park, b_park, a_wake = (keyed_receipts[role] for role in ("a-park", "b-park", "a-wake"))
    b_timeout = observations[("keyed-b-release", "status")][0][0]
    a_release = observations[("keyed-a-release", "status")][0][0]
    a_wait = observations[("keyed-a-wait", "status")][0][0]
    if (a_park[2] != a_wake[2] or a_park[2] == b_park[2] or
            len({a_park[4], b_park[4], a_wake[4]}) != 1 or
            not (a_park[0] < b_timeout and b_park[0] < b_timeout < a_wake[0]
                 < a_release and b_timeout < a_wait)):
        raise ValueError("keyed native receipt object identity or lifecycle invalid")
    begin = observations[("BEGIN", "version")][0][0]
    passed = observations[("PASS", "cases")][0][0]
    exit_request = observations[("EXIT-REQUEST", "status")][0][0]
    if not begin < pids[0][0] < passed < exit_request:
        raise ValueError("fixture milestones out of order")
    if any(observations[key][0][0] < exit_request for key in AFTER_EXIT):
        raise ValueError("the boot was accepted before the fixture ended")
    for key in REQUIRED:
        if key not in {("BEGIN", "version"), ("EXIT-REQUEST", "status")}:
            if not begin < observations[key][0][0] <= passed:
                raise ValueError("acceptance observation outside actual fixture execution")
    for key in REPEATED:
        if any(not begin < line < passed for line, _ in observations[key]):
            raise ValueError("repeated acceptance observation outside fixture execution")
    if any(not begin < line < passed for line, _ in name_values + information_values):
        raise ValueError("FileAll extent outside actual fixture execution")
    exits = [row for row in terminals if row[2] == pid and row[0] > exit_request]
    if len(exits) != 1 or exits[0][3] == 0 or exits[0][4] != 0:
        raise ValueError("missing unique zero-status canonical process exit")
    terminal_line, pi, _, generation, _ = exits[0]
    if a_park[4] != generation:
        raise ValueError("keyed native receipt process generation differs from exit")
    retired = [row for row in retirements if row[1:4] == (pi, pid, generation)]
    if len(retired) != 1 or retired[0][0] <= terminal_line:
        raise ValueError("missing exact-generation process/thread resource retirement")
    return pid, generation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    try:
        pid, generation = verify(args.log.read_text())
    except (OSError, UnicodeError, ValueError) as error:
        parser.exit(1, f"FAIL native file acceptance: {error}\n")
    print(f"PASS native file acceptance: pid={pid} generation={generation}; desktop not verified by this parser")


if __name__ == "__main__":
    main()
