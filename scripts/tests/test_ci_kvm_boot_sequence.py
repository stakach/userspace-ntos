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
Path("native-kvm-interact.jsonl").write_text(f"interaction {boot}\n")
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


def run_two_boots(*scenario):
    root = Path(tempfile.mkdtemp())
    try:
        (root / "scripts").mkdir()
        (root / "scripts/ci_kvm_smoke.py").write_text(FAKE_RUNNER)
        for helper in ("ci_kvm_boot_sequence.py",):
            if (REPO / "scripts" / helper).exists():
                shutil.copy(REPO / "scripts" / helper, root / "scripts" / helper)
        (root / "rust-micro/.tmp").mkdir(parents=True)
        (root / "rust-micro/.tmp/disk.img").write_bytes(b"disk")
        env = {**os.environ, "SCENARIO": json.dumps(list(scenario)), "BOOT_SECONDS": "60",
               "INTERACT": "1", "INTERACTION_PROFILE": "desktop"}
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


class TwoBootWorkflowTests(unittest.TestCase):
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
