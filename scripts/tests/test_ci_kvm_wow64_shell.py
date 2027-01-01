import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_interaction import DEFAULT_SCRIPT, load_script
from scripts.ci_kvm_visual_proof import (contains_notepad_text, contains_wow64_registry,
                                          contains_wow64_shell, prove_gears)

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
                         ["wow64-shell", "wow64-registry", "wow64-opengl", "wow64-opengl-closed",
                          "wow64-window", "wow64-typing"])
        self.assertEqual(steps[-1]["actions"], [{"type": NOTEPAD_LINE}])
        # The 32-bit shell finds no ping.exe or taskkill.exe: its System32 is SysWOW64.
        opengl = steps[10]["actions"]
        self.assertEqual(opengl[0], {"type": "exit\n"})
        self.assertIn("taskkill /im i386_glgears.exe", opengl[-1]["type"])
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

    def test_the_gears_need_all_three_colors(self):
        red, green, blue = (204, 26, 0), (0, 204, 51), (51, 51, 255)

        def proof(*areas):
            width, height = 200, 200
            pixels = bytearray(b"\0" * (width * height * 3))
            at = 0
            for color, count in areas:
                pixels[at:at + 3 * count] = bytes(color) * count
                at += 3 * count
            with tempfile.TemporaryDirectory() as directory:
                image = Path(directory) / "frame.ppm"
                image.write_bytes(f"P6\n{width} {height}\n255\n".encode() + pixels)
                return prove_gears(image)

        self.assertTrue(proof((red, 16100), (green, 3900), (blue, 3200)).passed)
        # A black window, as in KVM 53076786685, and one that lacks a gear.
        black = proof()
        self.assertFalse(black.passed or black.fatal)
        self.assertEqual(black.error, "gears not visible")
        self.assertFalse(proof((red, 16100), (green, 3900)).passed)
        self.assertFalse(proof((red, 200), (green, 200), (blue, 200)).passed)
        self.assertTrue(prove_gears(Path("missing.ppm")).fatal)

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
        self.assertIn("programs, wow64-shell, shell-windows", workflow)
