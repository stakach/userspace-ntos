"""The KVM workflow precheck must admit every authenticated migration profile."""

import os
from pathlib import Path
import subprocess
import textwrap
import unittest

from scripts import ci_kvm_disk_continuation as disk


WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/native-kvm-smoke.yml"


def continuation_precheck(profile: str, *, migrate_id: str = "101",
                          migrate_attempt: str = "2", resume_id: str = "",
                          resume_attempt: str = "") -> subprocess.CompletedProcess:
    workflow = WORKFLOW.read_text()
    step = workflow.split("      - name: Validate disk continuation mode\n", 1)[1]
    step = step.split("      - name:", 1)[0]
    script = textwrap.dedent(step.split("        run: |\n", 1)[1])
    env = {**os.environ, "IMAGE_PROFILE": profile,
           "RESUME_RUN_ID": resume_id, "RESUME_RUN_ATTEMPT": resume_attempt,
           "MIGRATE_RUN_ID": migrate_id, "MIGRATE_RUN_ATTEMPT": migrate_attempt}
    return subprocess.run(["bash", "-e", "-o", "pipefail", "-c", script],
                          env=env, text=True, capture_output=True, check=False)


class WorkflowMigrationTests(unittest.TestCase):
    def test_precheck_defers_profiles_to_authenticated_migration_contract(self):
        for source, target, contract in (("production", "production", "same-profile"),
                                         ("processor-probe", "processor-probe", "same-profile"),
                                         ("focus-observer", "focus-observer", "same-profile"),
                                         ("production", "class-output-probe", "class-output-copy")):
            with self.subTest(source=source, target=target):
                self.assertEqual(continuation_precheck(target).returncode, 0)
                self.assertEqual(disk.migration_profile_contract(source, target), contract)

        # The shell has no source manifest; Python rejects unsupported transitions
        # after checking the authenticated disk provenance.
        self.assertEqual(continuation_precheck("focus-observer").returncode, 0)
        with self.assertRaisesRegex(disk.ContinuationError, "image_profile"):
            disk.migration_profile_contract("production", "focus-observer")
        self.assertEqual(continuation_precheck("win32k-seh-probe").returncode, 0)
        with self.assertRaisesRegex(disk.ContinuationError, "no contract"):
            disk.migration_profile_contract("win32k-seh-probe", "win32k-seh-probe")

    def test_run_id_shape_and_exclusivity_remain_in_shell_precheck(self):
        for options, message in (({"resume_id": "99", "resume_attempt": "1"}, "exclusive"),
                                 ({"migrate_attempt": ""}, "together"),
                                 ({"migrate_id": ""}, "together")):
            with self.subTest(options=options):
                rejected = continuation_precheck("focus-observer", **options)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn(message, rejected.stderr)


if __name__ == "__main__":
    unittest.main()
