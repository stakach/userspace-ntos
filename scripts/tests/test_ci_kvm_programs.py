import gzip
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from scripts.ci_kvm_interaction import DEFAULT_SCRIPT, load_script
from scripts.ci_kvm_visual_proof import (PROGRAM_GROUPS, contains_closed_programs,
                                         contains_new_notepad, contains_process_list,
                                         contains_run_dialog, prove_closed_programs, prove_new_notepad,
                                         prove_process_list, VisualProof)

SCRIPT = DEFAULT_SCRIPT.with_name("kvm_programs_interaction_steps.json")


def closed(name, pid=1234):
    return f'Close message sent to top-level windows of process "{name}" with PID {pid}.\n'


class ProgramsTests(unittest.TestCase):
    def test_each_group_is_started_by_one_line_and_then_checked(self):
        steps = {step["name"]: step for step in json.loads(SCRIPT.read_text())["steps"]}
        for index, programs in enumerate(PROGRAM_GROUPS, 1):
            line = steps[f"programs-{index}"]["actions"][-1]["type"]
            self.assertIn(f"in ({' '.join(programs)}) do", line)
            self.assertIn("taskkill /im %i.exe", line)
            self.assertIn("readiness_poll_seconds", steps[f"programs-{index}-closed"])
        self.assertIn("readiness_poll_seconds", steps["process-list"])
        load_script(SCRIPT)

    def test_the_pointer_leaves_the_console_before_its_text_is_read(self):
        # The click that opened the console leaves the pointer in it, where it can cover a letter.
        steps = json.loads(SCRIPT.read_text())["steps"]
        first = next(step for step in steps if step["name"] == "tool-whoami")
        self.assertGreater(first["actions"][0].get("move", [0])[0], 700)  # the console ends at 668

    def test_a_program_without_a_window_is_missed(self):
        names = ["calc.exe", "sol.exe"]
        self.assertTrue(contains_closed_programs(closed("calc.exe") + closed("sol. exe"), names))
        self.assertFalse(contains_closed_programs(
            closed("calc.exe") + 'Error: Could not find process "sol.exe".\n', names))
        self.assertFalse(contains_closed_programs(closed("calc.exe"), names))

    def test_words_read_column_by_column_still_name_the_program(self):
        text = 'Close\n\nsent to\n\nof\n\nmessage\n\nprocess\n\n\u201cnotepad.exe" with PID 956.\n'
        self.assertTrue(contains_closed_programs(text, ["notepad.exe"]))

    def test_a_lost_last_letter_before_the_process_id_is_no_missing_program(self):
        # Run 52683804094.
        text = "of process\n\n'winver . ex\n\nwith PID 1128.\n\nClose"
        self.assertTrue(contains_closed_programs(text, ["winver.exe"]))
        self.assertFalse(contains_closed_programs("start winver . ex\n\nPID 1128.", ["winver.exe"]))
        self.assertFalse(contains_closed_programs(text, ["ver.exe"]))
        self.assertFalse(contains_closed_programs("taskkill /im notepad.exe\n", ["notepad.exe"]))

    def test_a_misread_name_before_the_process_id_is_no_missing_program(self):
        # Run 53046264784 read the same line in these ways.
        for read in ('devngmt.exe"', 'devmgmt exe"', "devngmt .exe'"):
            text = f"Close message sent to top-level windows of process \u201c{read} with PID 1252."
            self.assertTrue(contains_closed_programs(text, ["devmgmt.exe"]), read)
            self.assertFalse(contains_closed_programs(text, ["mgmt.exe"]), read)
            self.assertFalse(contains_closed_programs(text, ["devmgr.exe"]), read)

    def test_the_run_dialog_is_opened_by_its_hotkey_and_then_starts_a_program(self):
        steps = json.loads(SCRIPT.read_text())["steps"][-2:]
        self.assertEqual([step["name"] for step in steps], ["run-dialog", "run-dialog-program"])
        self.assertEqual(steps[0]["actions"], [{"key": ["meta_l", "r"]}])
        self.assertTrue(all("readiness_poll_seconds" in step for step in steps))

    def test_a_typed_command_is_neither_the_dialog_nor_the_program(self):
        self.assertTrue(contains_run_dialog("Run\n\nType the name of a program, folder"))
        self.assertFalse(contains_run_dialog("Run\n\nProgram Files"))
        self.assertTrue(contains_new_notepad("Untitled - Notepad"))
        # Readings of this title in runs 53053284502 and 53064149941.
        for reading in ("Intitled", "Untied"):
            self.assertTrue(contains_new_notepad(f"{reading} - Notepad"), reading)
        for name in ("title", "document", "untidy"):
            self.assertFalse(contains_new_notepad(f"{name} - Notepad"), name)
        self.assertFalse(contains_new_notepad("Open: notepad"))
        self.assertFalse(contains_new_notepad("Entitled notes - Notepad"))
        # KVM 53136199214 lost the title through glass in every reading, 53136573078 the menu too.
        for status in ("Line 1, column 1\n\nWindows (CR+LF) UTF-8\n",
                       "Line 1, column 1\n\nWindows (CR +LF) UTF-8\n"):
            self.assertTrue(contains_new_notepad(status), status)
        for part in ("File\n\nEdit Format View Help\n", "Line 1, column 1\n", "Windows (CR+LF) UTF-8\n"):
            self.assertFalse(contains_new_notepad(part), part)

    def test_the_caption_is_found_when_text_recognition_loses_half_of_it(self):
        # First boot of run 53254571842: the window was there and only "Notepad" was read.
        data = gzip.decompress((Path(__file__).parent / "fixtures" / "notepad_title_53254571842"
                                / "title.ppm.gz").read_bytes())
        row = 160 * 3
        half = bytearray(data)
        for line in range(28):
            start = len(data) - row * (28 - line)
            half[start:start + row // 2] = bytes(row // 2)
        reading = mock.Mock(returncode=0, stdout=b"Task Manager\n\nNotepad\n", stderr=b"")
        with tempfile.TemporaryDirectory() as directory, mock.patch(
                "scripts.ci_kvm_visual_proof.subprocess.run", return_value=reading):
            image = Path(directory) / "title.ppm"
            image.write_bytes(data)
            proof = prove_new_notepad(image)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.error, "")
            image.write_bytes(half)
            self.assertFalse(prove_new_notepad(image).passed)
            self.assertTrue(prove_new_notepad(Path(directory) / "missing.ppm").fatal)

    def test_a_process_has_an_id_and_memory(self):
        table = "Image Name    PID Session\nexplorer.exe   412 Console   0   9,120 K\n"
        self.assertTrue(contains_process_list(table, ["explorer.exe"]))
        self.assertFalse(contains_process_list(table, ["cmd.exe"]))
        self.assertFalse(contains_process_list("explorer.exe\n", ["explorer.exe"]))

    def test_a_table_read_cell_by_cell_with_the_pointer_on_a_name_still_lists_it(self):
        # Run 52690459267.
        text = "explorer.\n\n496\n\n18,420\n\nspoolsv.exe\n\n560\n\n6,244\n\ncmd.exe\n\n872\n\n"
        self.assertTrue(contains_process_list(text, ["explorer.exe", "spoolsv.exe"]))
        self.assertFalse(contains_process_list(text, ["cmd.exe"]))
        self.assertFalse(contains_process_list(text, ["sv.exe"]))

    def test_a_console_is_read_by_rows_when_scattered_text_loses_a_word(self):
        # First boot of run 52900991952: explorer.exe's id came before its name.
        scattered = "Command Prompt\n\n488\n\nexplorer.exe\n\n19,160\n"
        readings = []

        def recognise(command, **_):
            readings.append(command[-1])
            text = "explorer.exe 488 1 19,160 K\n" if command[-1] == "6" else scattered
            return SimpleNamespace(stdout=text.encode(), stderr=b"", returncode=0)

        module = "scripts.ci_kvm_visual_proof."
        with mock.patch(module + "_prove_image", return_value=VisualProof(False, scattered, "no")), \
                mock.patch(module + "_consoles_of", return_value=[(44, 42, 714, 482)]), \
                mock.patch(module + "crop_ppm", return_value=b""), \
                mock.patch(module + "subprocess.run", side_effect=recognise):
            self.assertTrue(prove_process_list("frame.ppm", ["explorer.exe"]).passed)
            self.assertEqual(readings, ["11", "11", "6"])
            self.assertFalse(prove_process_list("frame.ppm", ["cmd.exe"]).passed)

    def test_a_closed_program_is_found_when_its_row_was_scattered(self):
        # First boot of run 52907570114: a word of the row before stood between name and id.
        scattered = 'Command Prompt\n\n"winmine. exe\n\nsent to\n\nwith PID 1160,\n'
        self.assertFalse(contains_closed_programs(scattered, ["winmine.exe"]))
        row = 'Close message sent to top-level windows of process "winmine.exe" with PID 1160.\n'

        def recognise(command, **_):
            text = row if command[-1] == "6" else scattered
            return SimpleNamespace(stdout=text.encode(), stderr=b"", returncode=0)

        module = "scripts.ci_kvm_visual_proof."
        with mock.patch(module + "_prove_image", return_value=VisualProof(False, scattered, "no")), \
                mock.patch(module + "_consoles_of", return_value=[(44, 42, 714, 482)]), \
                mock.patch(module + "crop_ppm", return_value=b""), \
                mock.patch(module + "subprocess.run", side_effect=recognise):
            self.assertTrue(prove_closed_programs("frame.ppm", ["winmine.exe"]).passed)
            self.assertFalse(prove_closed_programs("frame.ppm", ["calc.exe"]).passed)


if __name__ == "__main__":
    unittest.main()
