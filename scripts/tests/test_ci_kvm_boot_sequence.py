"""Boot 2 of a two-boot KVM run proves persistence on its own (#653).

A boot 1 that sealed the desktop with no fault reboots the same disk even when its scripted
interaction failed; boot 2 must earn its own seal, and the job still fails with boot 1.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest

from scripts.ci_kvm_verdict import (INTERACTION_CHECKPOINT_STOP, InteractionOutcome,
                                    boot_verdict)
from scripts.ci_kvm_filebasic_disk_state import next_state

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = REPO / ".github/workflows/native-kvm-smoke.yml"
SEALED = (b"[quiesce] Explorer runtime paint milestones complete; "
          b"boot-progress epoch sealed\r\n")
BOOT = b"boot: reading Simpleboot memory map\r\n"
FAILED_STEP = InteractionOutcome(requested=True, armed=True, completed=3, total=7, errors=1)
INTERACTION_STOP = f"guest terminal {INTERACTION_CHECKPOINT_STOP}"

# Stands in for scripts/ci_kvm_smoke.py: each boot writes the evidence its scenario names.
FAKE_RUNNER = r'''
import json, os, sys
from pathlib import Path
count = Path("boots")
boot = int(count.read_text()) + 1 if count.exists() else 1
count.write_text(str(boot))
scenario = json.loads(os.environ["SCENARIO"])[boot - 1]
Path("native-kvm-smoke.log").write_text(f"boot {boot}\n")
Path("native-kvm-interact.jsonl").write_text(
    json.dumps({"event": "checkpoint", "name": "basicproof-create", "passed": True}) + "\n"
    if scenario.get("created_basicproof") else
    json.dumps({"event": "checkpoint", "name": "start-menu", "passed": False}) + "\n"
    if os.environ.get("INTERACTION_PROFILE") == "filebasic" else f"interaction {boot}\n")
Path(f"native-kvm-boot-args-{boot}.json").write_text(json.dumps(sys.argv[1:]))
Path("native-kvm-verdict.json").write_text(json.dumps(
    {"boot": boot, "passed": scenario["status"] == 0,
     "desktop_passed": scenario["desktop"]}))
Path("native-kvm-qemu-stopped").write_text("stopped\n")
if scenario.get("bound_reached"):
    Path("native-kvm-bound-reached.txt").write_text("ran the whole bound\n")
sys.exit(scenario["status"])
'''


def boot_step_script():
    workflow = WORKFLOW.read_text()
    step = workflow.split("      - name: Run bounded KVM boots against the desktop gate\n", 1)[1]
    step = step.split("\n      - name:", 1)[0]
    script = textwrap.dedent(step.split("        run: |\n", 1)[1])
    return script.replace("${{ inputs.boot_runs || '1' }}", "2")


def disk_validation_script():
    workflow = WORKFLOW.read_text()
    step = workflow.split("      - name: Validate disk continuation mode\n", 1)[1]
    step = step.split("\n      - name:", 1)[0]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


# Stands in for the tool: boot 2 must get the torn disk, and a lost volume must fail the run.
FAKE_POWER_CUT = """#!/bin/sh
cat "$1" > native-kvm-power-cut.txt
[ -n "$POWER_CUT_UNTORN" ] || { echo torn > "$3"; rm "$1"; }
exit "${POWER_CUT_RESULT:-0}"
"""


def run_two_boots(*scenario, interaction_profile="desktop", filebasic_disk_state="fresh",
                  **power_cut):
    root = Path(tempfile.mkdtemp())
    try:
        (root / "scripts").mkdir()
        (root / "scripts/ci_kvm_smoke.py").write_text(FAKE_RUNNER)
        for helper in ("ci_kvm_boot_sequence.py", "ci_kvm_filebasic_disk_state.py"):
            if (REPO / "scripts" / helper).exists():
                shutil.copy(REPO / "scripts" / helper, root / "scripts" / helper)
        (root / "rust-micro/.tmp").mkdir(parents=True)
        (root / "rust-micro/.tmp/disk.img").write_bytes(b"disk")
        env = {**os.environ, "SCENARIO": json.dumps(list(scenario)), "BOOT_SECONDS": "60",
               "INTERACT": "1", "INTERACTION_PROFILE": interaction_profile,
               "FILEBASIC_DISK_STATE": filebasic_disk_state, **power_cut}
        if power_cut:
            helper = root / "scripts/ci_kvm_power_cut.sh"
            helper.write_text(FAKE_POWER_CUT)
            helper.chmod(0o755)
            # GNU cp's option; the test also runs where cp has none.
            (root / "bin").mkdir()
            (root / "bin/cp").write_text('#!/bin/sh\n[ "$1" = --sparse=always ] && shift\n'
                                         'exec /bin/cp "$@"\n')
            (root / "bin/cp").chmod(0o755)
            env["PATH"] = f"{root / 'bin'}:{env['PATH']}"
        for name in ("REQUIRE_PASSIVE_WORKER_PROBE", "REQUIRE_FAULT_SUPERVISOR_PROBE",
                     "REQUIRE_PROCESSOR_ROUTE", "REQUIRE_TIMER_WORKER", "REQUIRE_DELAY_ROUTE",
                     "REQUIRE_FOCUS_OBSERVER"):
            env[name] = ""
        result = subprocess.run(["bash", "-c", boot_step_script()], cwd=root, env=env,
                                text=True, capture_output=True, check=False)
        boots = int((root / "boots").read_text()) if (root / "boots").exists() else 0
        evidence = {path.relative_to(root).as_posix(): path.read_text()
                    for path in root.rglob("native-kvm-*") if path.is_file()}
        return result, boots, evidence
    finally:
        shutil.rmtree(root)


class DesktopGateTests(unittest.TestCase):
    def test_a_sealed_clean_boot_passes_the_desktop_gate_despite_its_interaction(self):
        verdict = boot_verdict(BOOT + SEALED, FAILED_STEP, [INTERACTION_STOP])
        self.assertFalse(verdict.passed)
        self.assertTrue(verdict.desktop_passed)
        self.assertTrue(verdict.to_json()["desktop_passed"])

    def test_no_seal_a_fault_or_another_runner_stop_fails_the_desktop_gate(self):
        for serial, failures in (
            (BOOT, [INTERACTION_STOP]),
            (BOOT + SEALED + b"[service-loop-exit] reason=fault\r\n", [INTERACTION_STOP]),
            (BOOT + SEALED + b"!@src/main.rs:12\n", []),
            (BOOT + SEALED, ["no QMP framebuffer captured"]),
            (BOOT + SEALED, ["guest terminal reset (triple fault or reset request)"]),
        ):
            with self.subTest(serial=serial, failures=failures):
                self.assertFalse(boot_verdict(serial, FAILED_STEP, failures).desktop_passed)


class PowerCutWorkflowTests(unittest.TestCase):
    PASSED = {"status": 0, "desktop": True}

    def test_boot_1_is_recorded_and_boot_2_starts_from_a_torn_disk(self):
        result, boots, evidence = run_two_boots(self.PASSED, self.PASSED, POWER_CUT="1")
        self.assertEqual((result.returncode, boots), (0, 2), result.stderr)
        self.assertEqual(evidence["native-kvm-power-cut.txt"], "disk", "the disk before boot 1")
        self.assertIn("--record-disk", evidence["native-kvm-boot-args-1.json"])
        self.assertNotIn("--record-disk", evidence["native-kvm-boot-args-2.json"])
        self.assertNotEqual(evidence["native-kvm-image-after-boot1.sha256"].split()[0],
                            evidence["native-kvm-image-after-boot2.sha256"].split()[0])

    def test_a_lost_volume_fails_the_run_after_boot_2(self):
        result, boots, _ = run_two_boots(self.PASSED, self.PASSED,
                                         POWER_CUT="1", POWER_CUT_RESULT="1")
        self.assertEqual((result.returncode, boots), (1, 2), result.stderr)

    def test_boot_2_never_runs_on_the_disk_that_was_not_cut(self):
        result, boots, _ = run_two_boots(self.PASSED, self.PASSED,
                                         POWER_CUT="1", POWER_CUT_UNTORN="1")
        self.assertEqual((result.returncode, boots), (1, 1), result.stderr)

    def test_an_ordinary_run_records_nothing(self):
        result, _, evidence = run_two_boots(self.PASSED, self.PASSED)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("--record-disk", evidence["native-kvm-boot-args-1.json"])


class TwoBootWorkflowTests(unittest.TestCase):
    def test_persisted_filebasic_state_requires_continuation(self):
        script = disk_validation_script()
        base = {**os.environ, "FILEBASIC_DISK_STATE": "persisted",
                "INTERACTION_PROFILE": "filebasic", "INTERACT": "1",
                "RESUME_RUN_ID": "", "RESUME_RUN_ATTEMPT": "",
                "MIGRATE_RUN_ID": "", "MIGRATE_RUN_ATTEMPT": ""}
        refused = subprocess.run(["bash", "-e", "-c", script], env=base,
                                 text=True, capture_output=True, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("requires FileBasic interaction and a continued disk", refused.stderr)
        allowed = subprocess.run(["bash", "-e", "-c", script],
                                 env={**base, "MIGRATE_RUN_ID": "123",
                                      "MIGRATE_RUN_ATTEMPT": "1"},
                                 text=True, capture_output=True, check=False)
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        for override in ({"INTERACTION_PROFILE": "desktop"}, {"INTERACT": ""}):
            with self.subTest(override=override):
                refused = subprocess.run(["bash", "-e", "-c", script],
                                         env={**base, "MIGRATE_RUN_ID": "123",
                                              "MIGRATE_RUN_ATTEMPT": "1", **override},
                                         text=True, capture_output=True, check=False)
                self.assertNotEqual(refused.returncode, 0)

    def test_migrated_filebasic_disk_stays_persisted_when_boot_1_fails_before_create(self):
        result, boots, evidence = run_two_boots(
            {"status": 1, "desktop": True}, {"status": 0, "desktop": True},
            interaction_profile="filebasic", filebasic_disk_state="persisted")
        self.assertEqual(boots, 2, result.stderr)
        for boot in (1, 2):
            self.assertIn("--expect-persisted-basicproof",
                          json.loads(evidence[f"native-kvm-boot-args-{boot}.json"]))

    def test_fresh_filebasic_disk_becomes_persisted_after_create_checkpoint(self):
        result, boots, evidence = run_two_boots(
            {"status": 1, "desktop": True, "created_basicproof": True},
            {"status": 0, "desktop": True}, interaction_profile="filebasic")
        self.assertEqual(boots, 2, result.stderr)
        self.assertNotIn("--expect-persisted-basicproof",
                         json.loads(evidence["native-kvm-boot-args-1.json"]))
        self.assertIn("--expect-persisted-basicproof",
                      json.loads(evidence["native-kvm-boot-args-2.json"]))

    def test_fresh_filebasic_disk_remains_fresh_when_boot_1_stops_before_create(self):
        result, boots, evidence = run_two_boots(
            {"status": 1, "desktop": True}, {"status": 0, "desktop": True},
            interaction_profile="filebasic")
        self.assertEqual(boots, 2, result.stderr)
        self.assertNotIn("--expect-persisted-basicproof",
                         json.loads(evidence["native-kvm-boot-args-2.json"]))

    def test_fresh_filebasic_state_requires_parseable_interaction_evidence(self):
        root = Path(tempfile.mkdtemp())
        try:
            log = root / "native-kvm-interact.jsonl"
            with self.assertRaisesRegex(ValueError, "unavailable"):
                next_state("fresh", log)
            log.write_text("not JSON\n")
            with self.assertRaisesRegex(ValueError, "invalid"):
                next_state("fresh", log)
            log.write_text("{}\n")
            with self.assertRaisesRegex(ValueError, "no recognized event"):
                next_state("fresh", log)
            log.write_text(json.dumps({"event": "checkpoint", "name": "basicproof-create",
                                       "passed": False}) + "\n")
            self.assertEqual(next_state("fresh", log), "fresh")
        finally:
            shutil.rmtree(root)

    def test_a_sealed_boot_with_a_failed_interaction_still_reboots_and_fails_the_job(self):
        result, boots, evidence = run_two_boots({"status": 1, "desktop": True},
                                                {"status": 0, "desktop": True})
        self.assertEqual(boots, 2, result.stderr)
        self.assertNotEqual(result.returncode, 0)
        # Each boot keeps its own verdict and interaction evidence.
        self.assertEqual(json.loads(evidence["native-kvm-verdict-boot1.json"])["boot"], 1)
        self.assertEqual(json.loads(evidence["native-kvm-verdict.json"])["boot"], 2)
        self.assertEqual(evidence["native-kvm-interact-boot1/native-kvm-interact.jsonl"],
                         "interaction 1\n")
        self.assertEqual(evidence["native-kvm-interact.jsonl"], "interaction 2\n")
        self.assertIn("native-kvm-image-after-boot2.sha256", evidence)

    def test_boot_2_must_earn_its_own_result(self):
        result, boots, _ = run_two_boots({"status": 0, "desktop": True},
                                         {"status": 1, "desktop": False})
        self.assertEqual(boots, 2)
        self.assertNotEqual(result.returncode, 0)

    def test_an_unsealed_or_faulted_boot_1_does_not_reboot(self):
        result, boots, evidence = run_two_boots({"status": 1, "desktop": False},
                                                {"status": 0, "desktop": True})
        self.assertEqual(boots, 1)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("native-kvm-image-after-boot2.sha256", evidence)

    def test_a_disk_worth_continuing_still_reboots_without_a_seal(self):
        result, boots, _ = run_two_boots({"status": 1, "desktop": False, "bound_reached": True},
                                         {"status": 0, "desktop": True})
        self.assertEqual(boots, 2, result.stderr)
        self.assertNotEqual(result.returncode, 0)

    def test_two_passing_boots_pass(self):
        result, boots, _ = run_two_boots({"status": 0, "desktop": True},
                                         {"status": 0, "desktop": True})
        self.assertEqual(boots, 2)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
