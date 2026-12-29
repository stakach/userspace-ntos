import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from scripts.ci_kvm_data_disk import SECOND_DISC_FILE, qemu_arguments
from scripts.ci_kvm_interaction import DEFAULT_SCRIPT, InteractionRunner, load_script, parse_script
from scripts.ci_kvm_qmp_control import DISC_DRIVE, change_disc

SCRIPT = DEFAULT_SCRIPT.with_name("kvm_disc_change_interaction_steps.json")
VOLUME_SCRIPT = DEFAULT_SCRIPT.with_name("kvm_ntfs_volume_interaction_steps.json")
SECOND_DISC = "native-kvm-second-disc.iso"


def one_step(action):
    return {"screen": [1024, 768], "settle_seconds": 0,
            "steps": [{"name": "swap", "actions": [action], "wait_seconds": 0}]}


class DiscChangeTests(unittest.TestCase):
    def test_the_first_disc_is_read_before_the_second_replaces_it(self):
        before = json.loads(VOLUME_SCRIPT.read_text())["steps"]
        steps = json.loads(SCRIPT.read_text())["steps"]
        self.assertEqual(steps[:len(before)], before)
        self.assertEqual([step["name"] for step in steps[len(before):]],
                         ["disc-change", "changed-directory", "changed-file"])
        self.assertEqual(steps[-3]["actions"], [{"disc": SECOND_DISC}])
        self.assertEqual(steps[-1]["actions"], [{"type": f"type d:\\{SECOND_DISC_FILE}\n"}])
        load_script(SCRIPT)

    def test_only_an_image_beside_the_scripts_files_is_accepted(self):
        for name in ("../other.iso", "/etc/passwd", "disk.img", "", None):
            with self.subTest(name=name), self.assertRaises(ValueError):
                parse_script(one_step({"disc": name}))

    def test_the_step_changes_the_disc_and_sends_no_input(self):
        changed, sent = [], []
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "log.jsonl"
            runner = InteractionRunner(parse_script(one_step({"disc": SECOND_DISC})), sent.append,
                                       lambda name: None, log, change_disc=changed.append)
            runner._act(runner.script.steps[0])
            self.assertIn('"kind": "disc"', log.read_text())
        self.assertEqual((changed, sent, runner.failures), ([SECOND_DISC], [], 0))

    def test_qemu_is_asked_to_change_the_drive_the_guest_has(self):
        self.assertIn(f",id={DISC_DRIVE}", qemu_arguments("x.iso")[3])
        self.assertIn("ide_atapi_cmd_error", qemu_arguments("x.iso"))
        self.assertNotIn("-trace", qemu_arguments("x.img"))
        requests = []
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            path = Path(directory) / "qmp"
            with socket.socket(socket.AF_UNIX) as server:
                server.bind(str(path))
                server.listen()

                def answer():
                    connection, _ = server.accept()
                    with connection, connection.makefile("rwb", buffering=0) as stream:
                        stream.write(b'{"QMP": {}}\n')
                        for _ in range(2):
                            requests.append(json.loads(stream.readline()))
                            stream.write(json.dumps(
                                {"return": {}, "id": requests[-1]["id"]}).encode() + b"\n")

                thread = threading.Thread(target=answer)
                thread.start()
                change_disc(path, "/disc/two.iso")
                thread.join()
        self.assertEqual(requests[1]["execute"], "blockdev-change-medium")
        self.assertEqual(requests[1]["arguments"], {
            "id": DISC_DRIVE, "filename": "/disc/two.iso", "format": "raw",
            "read-only-mode": "read-only"})

    def test_the_workflow_makes_both_discs(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        self.assertIn(f"disc-change) interact_args=(--interact scripts/{SCRIPT.name})", workflow)
        self.assertIn(f"--file-system second-disc {SECOND_DISC}", workflow)
        self.assertIn("disc-volume|disc-change)", workflow)


if __name__ == "__main__":
    unittest.main()
