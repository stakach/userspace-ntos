"""Recording the boot disk changes only how its drive is opened."""

from pathlib import Path
import tempfile
import unittest

from scripts import ci_kvm_smoke

ROOT = Path(__file__).resolve().parents[2]


class DiskRecordingTests(unittest.TestCase):
    def test_the_drive_that_run_specs_names_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "writes.log"
            arguments = ci_kvm_smoke.disk_recording_arguments(log)
            self.assertEqual(log.read_bytes(), b"", "QEMU opens an existing file")
        self.assertEqual(arguments[::2], ["-set"] * 3)
        self.assertEqual(arguments[1::2], ["drive.bootdisk.format=blklogwrites",
                                           "drive.bootdisk.log.driver=file",
                                           f"drive.bootdisk.log.filename={log}"])
        self.assertIn('file="$IMAGE",if=none,id=bootdisk',
                      (ROOT / "rust-micro/scripts/run_specs.sh").read_text())


if __name__ == "__main__":
    unittest.main()
