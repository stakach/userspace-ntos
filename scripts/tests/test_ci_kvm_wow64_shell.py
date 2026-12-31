import json
from pathlib import Path
import unittest

from scripts.ci_kvm_interaction import DEFAULT_SCRIPT, load_script
from scripts.ci_kvm_visual_proof import contains_wow64_shell

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = DEFAULT_SCRIPT.with_name("kvm_wow64_shell_interaction_steps.json")
START = "C:\\Users\\User>c:\\windows\\syswow64\\cmd.exe\n"
QUESTION = "C:\\Users\\User>echo %processor_architecture% program\n"


class Wow64ShellTests(unittest.TestCase):
    def test_the_shell_starts_after_the_desktop_steps(self):
        steps = json.loads(SCRIPT.read_text())["steps"]
        desktop = json.loads(DEFAULT_SCRIPT.read_text())["steps"]
        self.assertEqual([step["name"] for step in steps[:-1]],
                         [step["name"] for step in desktop[:8]])
        self.assertEqual(steps[-1]["name"], "wow64-shell")
        load_script(SCRIPT)

    def test_only_the_answer_of_a_32_bit_shell_passes(self):
        self.assertTrue(contains_wow64_shell(f"{START}LiberNT\n\n{QUESTION}x86 program\n"))
        for answer in ("AMD64 program\n", "%processor_architecture% program\n", ""):
            self.assertFalse(contains_wow64_shell(f"{START}{QUESTION}{answer}"))
        self.assertFalse(contains_wow64_shell(f"{QUESTION}x86 program\n"))

    def test_the_workflow_offers_the_profile(self):
        workflow = (ROOT / ".github/workflows/native-kvm-smoke.yml").read_text()
        self.assertIn(f"wow64-shell) interact_args=(--interact scripts/{SCRIPT.name})", workflow)
        self.assertIn("programs, wow64-shell, restart", workflow)
