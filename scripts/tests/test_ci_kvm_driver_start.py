import json
import re
import unittest
from pathlib import Path

from scripts.ci_kvm_interaction import DEFAULT_SCRIPT
from scripts.ci_kvm_visual_proof import DEMAND_DRIVER, contains_running_driver

SCRIPT = DEFAULT_SCRIPT.with_name("kvm_driver_start_interaction_steps.json")
OUTPUT = """C:\\Users\\User>net start kbdhid

C:\\Users\\User>sc query kbdhid
SERVICE_NAME: kbdhid
        TYPE               : 1  KERNEL_DRIVER
        STATE              : 4  RUNNING
                                (NOT_STOPPABLE,NOT_PAUSABLE,IGNORES_SHUTDOWN)
        WIN32_EXIT_CODE    : 0  (0x0)
"""


class DriverStartTests(unittest.TestCase):
    def test_a_running_driver_passes(self):
        self.assertTrue(contains_running_driver(OUTPUT, DEMAND_DRIVER))
        self.assertTrue(contains_running_driver(OUTPUT.replace("SERVICE_NAME:", "SERVICE NAME;"),
                                                DEMAND_DRIVER))

    def test_a_covered_label_and_a_lost_digit_pass(self):
        # Run 52453615589: the pointer covers the first label, and OCR drops the state's number.
        text = ("C:\\llsers\\User>sc query kbdhid\n\nFolder\n\nSER\\\n\n(CE_NAME: kbdhid\n\nTYPE\n\n"
                "KERNEL_DRIVER\n\nSTATE\n\nRUNNING\n\ni\n\n(STOPPABLE,NOT_PAUSABLE, IGNORES SHUTDOWN)\n")
        self.assertTrue(contains_running_driver(text, DEMAND_DRIVER))
        self.assertFalse(contains_running_driver(text.replace("RUNNING", "STOPPED"), DEMAND_DRIVER))

    def test_a_covered_state_label_passes(self):
        # Run 52457977256: the pointer covers "STATE", and OCR moves it below its value.
        text = ("C:\\Users\\User>sc query kbdhid\n\nSERVICE NAME: kbdhid\n\nTYPE\n\n1\n\nKERNEL_DRIVER\n\n"
                "4\n\nRUNNING\n\nSRATE\n\n(STOPPABLE,NOT PAUSABLE, IGNORES SHUTDOWN)\n")
        self.assertTrue(contains_running_driver(text, DEMAND_DRIVER))
        self.assertFalse(contains_running_driver(text.replace("RUNNING", "STOPPED"), DEMAND_DRIVER))

    def test_anything_else_fails(self):
        for text in (OUTPUT.replace("4  RUNNING", "1  STOPPED"),
                     OUTPUT.replace("SERVICE_NAME: kbdhid", "SERVICE_NAME: mouhid"),
                     OUTPUT.split("SERVICE_NAME")[0], ""):
            with self.subTest(text=text):
                self.assertFalse(contains_running_driver(text, DEMAND_DRIVER))

    def test_the_profile_starts_and_queries_the_driver_after_the_desktop_steps(self):
        desktop = json.loads(DEFAULT_SCRIPT.read_text())["steps"]
        steps = json.loads(SCRIPT.read_text())["steps"]
        self.assertEqual(steps[:len(desktop)], desktop)
        self.assertEqual([step["name"] for step in steps[len(desktop):]], ["driver-start"])
        self.assertEqual(steps[-1]["actions"], [
            {"type": f"net start {DEMAND_DRIVER}\n"}, {"type": f"sc query {DEMAND_DRIVER}\n"}])
        self.assertGreater(steps[-1]["wait_seconds"], steps[-1]["readiness_poll_seconds"])

    def test_the_workflow_offers_the_profile(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        options = re.search(r"options: \[(desktop,[^\]]*)\]", workflow)[1].split(", ")
        self.assertIn("driver-start", options)
        self.assertIn(f"scripts/{SCRIPT.name}", workflow)


if __name__ == "__main__":
    unittest.main()
