import json
import unittest

from scripts.ci_kvm_interaction import DEFAULT_SCRIPT, load_script
from scripts.ci_kvm_visual_proof import (PROGRAM_GROUPS, contains_closed_programs,
                                         contains_process_list)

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


if __name__ == "__main__":
    unittest.main()
