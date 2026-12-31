import json
from pathlib import Path
import unittest

from scripts.ci_kvm_interaction import DEFAULT_SCRIPT, load_script
from scripts.ci_kvm_visual_proof import (contains_notepad_text, contains_wow64_registry,
                                          contains_wow64_shell)

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = DEFAULT_SCRIPT.with_name("kvm_wow64_shell_interaction_steps.json")
NOTEPAD_LINE = "thirty two bits of text"
START = "C:\\Users\\User>c:\\windows\\syswow64\\cmd.exe\n"
QUESTION = "C:\\Users\\User>echo %processor_architecture% program\n"


class Wow64ShellTests(unittest.TestCase):
    def test_the_shell_starts_after_the_desktop_steps(self):
        steps = json.loads(SCRIPT.read_text())["steps"]
        desktop = json.loads(DEFAULT_SCRIPT.read_text())["steps"]
        self.assertEqual([step["name"] for step in steps[:8]],
                         [step["name"] for step in desktop[:8]])
        self.assertEqual([step["name"] for step in steps[8:]],
                         ["wow64-shell", "wow64-registry", "wow64-window", "wow64-typing"])
        self.assertEqual(steps[-1]["actions"], [{"type": NOTEPAD_LINE}])
        load_script(SCRIPT)

    def test_only_the_answer_of_a_32_bit_shell_passes(self):
        self.assertTrue(contains_wow64_shell(f"{START}LiberNT\n\n{QUESTION}x86 program\n"))
        # A window over the desktop icons: their names are read as the start of a line.
        self.assertTrue(contains_wow64_shell(f"{START}{QUESTION}My x86 program\n"))
        self.assertFalse(contains_wow64_shell(f"{START}Version 0.4.17-x86-dev\n{QUESTION}"))
        for answer in ("AMD64 program\n", "%processor_architecture% program\n", ""):
            self.assertFalse(contains_wow64_shell(f"{START}{QUESTION}{answer}"))
        self.assertFalse(contains_wow64_shell(f"{QUESTION}x86 program\n"))

    def test_the_registry_query_needs_a_value(self):
        command = "C:\\Users\\User>c:\\windows\\syswow64\\reg.exe query hkcu\\environment\n"
        key = "HKEY_CURRENT_USER\\environment\n"
        for kind in ("REG_EXPAND_SZ", "REG_SZ", "REG EXPAND SZ", "\u2014_REG_EXPAND SZ"):
            self.assertTrue(contains_wow64_registry(f"{command}{key}    TEMP    {kind}    x\n"))
        self.assertFalse(contains_wow64_registry(f"{command}{key}"))
        self.assertFalse(contains_wow64_registry("    TEMP    REG_SZ    x\n"))

    def test_the_typed_line_is_in_the_window_and_not_at_the_prompt(self):
        title = "*Untitled - Notepad\nFile Edit Format View Help\n"
        self.assertTrue(contains_notepad_text(f"{title}{NOTEPAD_LINE}\n", NOTEPAD_LINE))
        self.assertTrue(contains_notepad_text(f"{title}| {NOTEPAD_LINE}|\n", NOTEPAD_LINE))
        self.assertFalse(contains_notepad_text(title, NOTEPAD_LINE))
        self.assertFalse(contains_notepad_text(f"{NOTEPAD_LINE}\n", NOTEPAD_LINE))
        self.assertFalse(contains_notepad_text(
            f"{title}C:\\Users\\User>{NOTEPAD_LINE}\n", NOTEPAD_LINE))

    def test_the_workflow_offers_the_profile(self):
        workflow = (ROOT / ".github/workflows/native-kvm-smoke.yml").read_text()
        self.assertIn(f"wow64-shell) interact_args=(--interact scripts/{SCRIPT.name})", workflow)
        self.assertIn("programs, wow64-shell, restart", workflow)
