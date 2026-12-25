"""A failing command in front of `tee` must fail its KVM workflow step (KVM 51688599941)."""

from pathlib import Path
import re
import unittest

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/native-kvm-smoke.yml"


class PipelineStatusTests(unittest.TestCase):
    def test_every_step_that_pipes_into_tee_sets_pipefail(self):
        steps = re.split(r"(?m)^      - (?=name:|uses:)", WORKFLOW.read_text())
        piped = [step for step in steps if re.search(r"\|\s*tee\b", step)]
        self.assertGreaterEqual(len(piped), 3)
        for step in piped:
            with self.subTest(step=step.splitlines()[0]):
                before_tee = step[:re.search(r"\|\s*tee\b", step).start()]
                self.assertRegex(before_tee, r"set -\w*o pipefail")


if __name__ == "__main__":
    unittest.main()
