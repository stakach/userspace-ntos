"""The desktop gate one bounded KVM boot must pass (#31).

A boot passes exactly when:

* Explorer sealed the desktop's boot-progress epoch;
* the scripted interaction ran every step with no input or capture error and the
  final framebuffer visibly contains the typed command and its result;
* the serial log holds no executive panic, provider bugcheck, service-loop exit, kernel
  panic or kernel halt;
* every process that exited was released, unless the boot ended right after;
* the runner saw no other terminal stop (a guest reset, a refused hive durability verdict,
  a fatal guest gate, a missing startup marker or framebuffer).

The rule is pure so that it can be tested against recorded serial output.
"""

from dataclasses import asdict, dataclass, field
import re

try:
    from .ci_kvm_visual_proof import VisualProof, readonly_attribute_path
    from .ci_kvm_filebasic_receipts import FileBasicProof, prove_filebasic_receipts
except ImportError:
    from ci_kvm_visual_proof import VisualProof, readonly_attribute_path
    from ci_kvm_filebasic_receipts import FileBasicProof, prove_filebasic_receipts

# The runner's stop after a scripted interaction step failed: an interaction result, not a fault.
INTERACTION_CHECKPOINT_STOP = "interaction checkpoint failed"
DESKTOP_SEALED = re.compile(
    rb"\[quiesce\] Explorer runtime paint milestones complete; boot-progress epoch sealed"
)
EXECUTIVE_PANIC = re.compile(rb"!@(src/[A-Za-z0-9_./-]+\.rs:[1-9][0-9]*)\r?\n")
WIN32K_RETIRED_RECORD = (
    rb"\[w32disp\] win32k WALLED \(label=[0-9]+\) -> component RETIRED; "
    rb"terminal cancellation requested, transport owners retained"
)
# Each record names one way the guest failed, whatever the runner did afterwards.
FAULT_RECORDS = (
    ("executive panic", EXECUTIVE_PANIC),
    ("win32k retired", re.compile(rb"(?:^|[\r\n])" + WIN32K_RETIRED_RECORD + rb"\r?\n")),
    ("provider bugcheck", re.compile(rb"\[provider-bugcheck\] [^\r\n]*")),
    ("driver bugcheck", re.compile(rb"\[fsd-bugcheck\] [^\r\n]*")),
    ("driver callback lost", re.compile(rb"\[provider-callback-busy\] [^\r\n]*")),
    ("kernel job lost", re.compile(rb"\[kernel-job-stop\] [^\r\n]*")),
    ("component worker lost", re.compile(rb"\[component-terminal\] [^\r\n]*")),
    ("pool free refused", re.compile(rb"\[pool-free-refused\] [^\r\n]*")),
    ("kernel heap exhausted", re.compile(rb"\[alloc-oom\] [^\r\n]*")),
    ("unwind information missing", re.compile(rb"\[seh-unwind-gap\] [^\r\n]*")),
    ("main spawn quarantine", re.compile(rb"^\[sec-image-main\] fatal [^\r\n]*", re.M)),
    ("primary publication refusal", re.compile(rb"^\[sec-init\] primary publication refused stage=[^\r\n]*", re.M)),
    ("service-loop exit", re.compile(rb"\[service-loop-exit\] reason=[^\r\n]*")),
    ("paging file refused", re.compile(
        rb"NtCreatePagingFile\([^\r\n]*\) failed with [0-9A-F]+")),
    ("kernel panic", re.compile(rb"PANIC: [^\r\n]*\.rs:[0-9]+")),
    ("kernel halt", re.compile(rb"System halted due to unrecoverable error")),
)

PROCESS_LIFETIME = re.compile(
    rb"\[process-terminal-committed\] (?P<exited>pi=\d+ pid=\d+ generation=\d+)"
    rb"|\[process-execution-retired\] (?P<released>pi=\d+ pid=\d+ generation=\d+)"
    rb"|\[w32-clock\] [^\r\n]*?\bt_ms=(?P<clock>\d+)")
# Of 3189 releases in 278 recorded boots, the slowest took 6.4 seconds of guest time.
RELEASE_BOUND_MS = 10_000


@dataclass(frozen=True)
class InteractionOutcome:
    """Distinguish an omitted script, a script awaiting its trigger and an attempted script."""

    requested: bool
    armed: bool = False
    completed: int = 0
    total: int = 0
    errors: int = 0
    checkpoints: dict = field(default_factory=dict)
    required_checkpoints: tuple = ()
    cursor_receipts: list = field(default_factory=list)
    visual_proof: VisualProof | None = None

    def receipts_passed(self):
        return self.requested and self.armed and self.total > 0 \
            and self.completed == self.total and self.errors == 0 \
            and all(self.checkpoints.get(name) is not None
                    and self.checkpoints[name].passed for name in self.required_checkpoints)

    def passed(self):
        return self.receipts_passed() and self.visual_proof is not None \
            and self.visual_proof.passed

    def describe(self):
        if not self.requested:
            return "scripted interaction was not requested"
        if not self.armed:
            return "scripted interaction never armed"
        summary = (f"scripted interaction {self.completed}/{self.total} steps, "
                   f"{self.errors} input/capture/checkpoint errors")
        for name, proof in self.checkpoints.items():
            if not proof.passed:
                return f"{summary}; {name}: {proof.error}"
        for name in self.required_checkpoints:
            if name not in self.checkpoints:
                return f"{summary}; {name}: required visual checkpoint missing"
        return summary


@dataclass
class BootVerdict:
    passed: bool
    sealed: bool
    # Explorer sealed the desktop and the boot neither faulted nor stopped for anything but a
    # failed interaction step: the disk is a desktop worth rebooting for persistence evidence.
    desktop_passed: bool
    interaction: InteractionOutcome
    faults: list = field(default_factory=list)
    reasons: list = field(default_factory=list)
    filebasic_receipts: FileBasicProof | None = None

    def to_json(self):
        document = asdict(self)
        document["interaction"]["summary"] = self.interaction.describe()
        return document


def serial_faults(serial):
    """The fault kinds the serial log records, each with its first record."""
    faults = []
    for kind, pattern in FAULT_RECORDS:
        match = pattern.search(serial)
        if match:
            record = match.group(0).decode("utf-8", "replace").strip()
            faults.append(f"{kind}: {record}")
    return faults + unreleased_processes(serial)


def unreleased_processes(serial):
    """Exited processes that still held their address space, and any windows, long afterwards."""
    held, clock = {}, 0
    for event in PROCESS_LIFETIME.finditer(serial):
        if event["exited"]:
            held[event["exited"]] = None
        elif event["released"]:
            held.pop(event["released"], None)
        else:
            clock = int(event["clock"])
            # Timed from the first reading after the exit.
            held = {name: clock if since is None else since for name, since in held.items()}
    return [f"exited process never released: {name.decode()}" for name, since in held.items()
            if since is not None and clock - since >= RELEASE_BOUND_MS]


def boot_verdict(serial, interaction, runner_failures=()):
    """Decide one boot from its serial log, its interaction and the runner's own stops."""
    sealed = DESKTOP_SEALED.search(serial) is not None
    faults = serial_faults(serial)
    reasons = list(runner_failures) + faults
    desktop_passed = sealed and not faults and all(
        failure == f"guest terminal {INTERACTION_CHECKPOINT_STOP}" for failure in runner_failures)
    filebasic = None
    if interaction.required_checkpoints:
        baseline = interaction.checkpoints.get("basicproof-baseline-readback")
        final = interaction.checkpoints.get("basicproof-readback")
        paths = (
            readonly_attribute_path(baseline.ocr_text, "basicproof.txt", readonly=False)
            if baseline is not None and baseline.passed else None,
            readonly_attribute_path(final.ocr_text, "basicproof.txt", readonly=True)
            if final is not None and final.passed else None,
        )
        # The FileBasic profile operates on the pinned installed C: volume.
        if (paths[0] is None or paths[1] is None
                or paths[0].casefold() != paths[1].casefold()
                or not paths[0].casefold().startswith("c:\\")):
            filebasic = FileBasicProof(False, "exact visible FileBasic target path missing or inconsistent")
        else:
            filebasic = prove_filebasic_receipts(serial, expected_path=paths[0][2:])
    if filebasic is not None and not filebasic.passed:
        reasons.append(filebasic.error)
    if not sealed:
        reasons.append("Explorer desktop never sealed")
    if not interaction.receipts_passed():
        reasons.append(interaction.describe())
    elif interaction.visual_proof is None or not interaction.visual_proof.passed:
        reason = "visible command result missing"
        if interaction.visual_proof is not None and interaction.visual_proof.error:
            reason += f": {interaction.visual_proof.error}"
        reasons.append(reason)
    return BootVerdict(passed=not reasons, sealed=sealed, desktop_passed=desktop_passed,
                       interaction=interaction,
                       faults=faults, reasons=reasons, filebasic_receipts=filebasic)
