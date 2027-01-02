import gzip
import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_interaction import DEFAULT_SCRIPT, load_script
from scripts.ci_kvm_visual_proof import (KILLED_PROGRAMS, contains_control_panel,
                                          prove_network_connections)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures" / "network_connections_53219435524"
SCRIPT = DEFAULT_SCRIPT.with_name("kvm_shell_windows_interaction_steps.json")
# Read by tesseract 5.3.4 from KVM 53214136682.
PANEL = """Control Panel
Adjust your computer's settings
View by: Category
System and Security
User Accounts and Family Safety
Network and Internet
Appearance and Personali
Hardware and Sound
Clock, Language, and Region
Ease of Access
Programs
Uninstall a program
"""


class ShellWindowsTests(unittest.TestCase):
    def test_the_windows_open_after_the_desktop_steps(self):
        steps = json.loads(SCRIPT.read_text())["steps"]
        desktop = json.loads(DEFAULT_SCRIPT.read_text())["steps"]
        self.assertEqual([step["name"] for step in steps[:8]],
                         [step["name"] for step in desktop[:8]])
        self.assertEqual([step["name"] for step in steps[8:]],
                         ["control-panel", "control-panel-closed", "programs-killed",
                          "network-connections"])
        self.assertIn(f"({' '.join(KILLED_PROGRAMS)})", steps[10]["actions"][-1]["type"])
        load_script(SCRIPT)

    def test_the_control_panel_needs_its_categories(self):
        self.assertTrue(contains_control_panel(PANEL))
        # A window that has its frame and heading but lost its list, as before #1517.
        self.assertFalse(contains_control_panel("\n".join(PANEL.splitlines()[:4])))
        self.assertFalse(contains_control_panel("C:\\Users\\User>start control11\n"))

    def test_the_network_folder_needs_an_adapter(self):
        data = gzip.decompress((FIXTURES / "adapter.ppm.gz").read_bytes())
        # The same picture with the second half of the label wiped out.
        empty = bytearray(data)
        row = 160 * 3
        empty[-row * 30:-row * 12] = bytes(row * 18)
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "folder.ppm"
            image.write_bytes(data)
            self.assertTrue(prove_network_connections(image).passed)
            image.write_bytes(empty)
            proof = prove_network_connections(image)
            self.assertFalse(proof.passed or proof.fatal)
            self.assertTrue(prove_network_connections(Path(directory) / "missing.ppm").fatal)

    def test_the_workflow_offers_the_profile(self):
        workflow = (ROOT / ".github/workflows/native-kvm-smoke.yml").read_text()
        self.assertIn(f"shell-windows) interact_args=(--interact scripts/{SCRIPT.name})", workflow)
        self.assertIn("wow64-shell, shell-windows, restart", workflow)


if __name__ == "__main__":
    unittest.main()
