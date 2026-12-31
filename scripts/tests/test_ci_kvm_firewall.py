import json
import re
import unittest
from pathlib import Path

from scripts.ci_kvm_data_disk import FILTER_PROBE, FILTER_PROBE_TEXT
from scripts.ci_kvm_interaction import DEFAULT_SCRIPT, load_script
from scripts.ci_kvm_visual_proof import contains_program_text

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = DEFAULT_SCRIPT.with_name("kvm_firewall_interaction_steps.json")


class FirewallTests(unittest.TestCase):
    def test_the_probe_runs_from_the_disc_after_the_desktop_steps(self):
        steps = json.loads(SCRIPT.read_text())["steps"]
        desktop = json.loads(DEFAULT_SCRIPT.read_text())["steps"]
        self.assertEqual([step["name"] for step in steps[:-1]],
                         [step["name"] for step in desktop[:8]])
        self.assertEqual(steps[-1]["name"], "filter-probe")
        self.assertEqual(steps[-1]["actions"], [{"type": f"d:\\{FILTER_PROBE}\n"}])
        load_script(SCRIPT)

    def test_only_the_line_of_a_working_filter_passes(self):
        prompt = f"C:\\>d:\\{FILTER_PROBE}\n"
        self.assertTrue(contains_program_text(
            f"{prompt}{FILTER_PROBE_TEXT}\n\nC:\\>", FILTER_PROBE, FILTER_PROBE_TEXT))
        for output in ("udp: before yes, during yes, after yes, error 00000000",
                       "No filter engine, error 00000005", ""):
            self.assertFalse(contains_program_text(
                f"{FILTER_PROBE_TEXT}\n{prompt}{output}", FILTER_PROBE, FILTER_PROBE_TEXT))

    def test_the_probe_prints_that_line(self):
        source = (ROOT / "tests/native/filter_probe/filter_probe.c").read_text()
        self.assertEqual(re.findall(r'print\("([^"]*)\\r\\n"\);\n    ExitProcess\(!good\)', source),
                         [FILTER_PROBE_TEXT])

    def test_the_workflow_builds_the_probe_and_its_disc(self):
        workflow = (ROOT / ".github/workflows/native-kvm-smoke.yml").read_text()
        self.assertIn(f"firewall) interact_args=(--interact scripts/{SCRIPT.name})", workflow)
        self.assertIn("bash tests/native/filter_probe/build.sh", workflow)
        self.assertIn(f"filter-probe/{FILTER_PROBE}\" native-kvm-data-disk.iso", workflow)


if __name__ == "__main__":
    unittest.main()
