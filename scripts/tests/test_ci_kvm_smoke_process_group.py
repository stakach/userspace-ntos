"""The bounded boot must not leave QEMU's child process holding the disk."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from scripts import ci_kvm_smoke
from scripts.ci_kvm_smoke import stop_process_group


def is_live(pid):
    result = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)],
                            capture_output=True, text=True, check=False)
    return result.returncode == 0 and not result.stdout.strip().startswith("Z")


class ProcessGroupStopTests(unittest.TestCase):
    def test_reaps_a_child_after_the_launcher_exits(self):
        with tempfile.TemporaryDirectory() as directory:
            child_pid_file = Path(directory) / "child.pid"
            launcher = subprocess.Popen(
                [sys.executable, "-c",
                 "import pathlib, subprocess, sys; "
                 "child = subprocess.Popen(['sleep', '30']); "
                 "pathlib.Path(sys.argv[1]).write_text(str(child.pid))",
                 str(child_pid_file)],
                start_new_session=True,
            )
            child_pid = None
            try:
                launcher.wait(timeout=5)
                child_pid = int(child_pid_file.read_text())
                self.assertTrue(is_live(child_pid))
                stop_process_group(launcher)
                self.assertFalse(is_live(child_pid))
            finally:
                if child_pid is None or is_live(child_pid):
                    try:
                        os.killpg(launcher.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                if launcher.poll() is None:
                    launcher.wait(timeout=5)


class GuestProcessLaunchTests(unittest.TestCase):
    def test_guest_serial_and_host_stderr_use_separate_uploaded_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            serial_path = root / "native-kvm-smoke.log"
            stderr_path = root / "native-kvm-qemu-stderr.log"

            def record_launch(command, **options):
                self.assertEqual(command, ["guest-launcher"])
                self.assertEqual(options["cwd"], root)
                self.assertTrue(options["start_new_session"])
                self.assertNotEqual(options["stdout"].fileno(), options["stderr"].fileno())
                options["stdout"].write(b"[focus-observer] READY pid=41\n")
                options["stderr"].write(b"error: QEMU exited\n")
                return object()

            with serial_path.open("wb") as serial, stderr_path.open("wb") as host_errors:
                with mock.patch.object(ci_kvm_smoke.subprocess, "Popen",
                                       side_effect=record_launch):
                    ci_kvm_smoke.launch_guest(["guest-launcher"], root,
                                              serial, host_errors)
            self.assertEqual(serial_path.read_bytes(), b"[focus-observer] READY pid=41\n")
            self.assertEqual(stderr_path.read_bytes(), b"error: QEMU exited\n")

    def test_host_stderr_is_preserved_for_both_boots(self):
        workflow = (Path(__file__).resolve().parents[2] / ".github" / "workflows" /
                    "native-kvm-smoke.yml").read_text()
        self.assertIn("for path in native-kvm-smoke.log native-kvm-qemu-stderr.log ",
                      workflow)
        self.assertIn("\n            native-kvm-qemu-stderr.log\n", workflow)
        self.assertIn("\n            native-kvm-qemu-stderr-boot1.log\n", workflow)


if __name__ == "__main__":
    unittest.main()
