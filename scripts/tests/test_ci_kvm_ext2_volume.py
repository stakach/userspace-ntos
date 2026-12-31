import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci_kvm_data_disk import (COPIED_FILE, COPIED_PROGRAM_OUTPUT, LONG_FILE, LONG_TEXT,
                                      PARTITION_START, PROGRAM_OUTPUT, PROOF_FILE, PROOF_TEXT,
                                      SECTOR, WRITTEN_FILE, WRITTEN_TEXT, check_written, make_disk)
from scripts.ci_kvm_ext2 import Ext2Volume

START = PARTITION_START * SECTOR
HAVE_TOOLS = all(shutil.which(tool) for tool in ("mke2fs", "debugfs", "e2fsck"))


@unittest.skipUnless(HAVE_TOOLS, "needs e2fsprogs")
class Ext2DiskTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.disk = self.directory / "disk.img"
        make_disk(self.disk, "ext2")

    def debugfs(self, request):
        subprocess.run(["debugfs", "-w", "-R", request, f"{self.disk}?offset={START}"],
                       check=True, capture_output=True)

    def write_as_the_guest_would(self):
        source = self.directory / "source"
        for name, text in ((COPIED_FILE, LONG_TEXT), (WRITTEN_FILE, WRITTEN_TEXT),
                           (PROGRAM_OUTPUT, "NAME"), (COPIED_PROGRAM_OUTPUT, "NAME")):
            source.write_bytes(f"{text}\r\n".encode("ascii"))
            self.debugfs(f"write {source} {name}")

    def test_the_disk_holds_an_ext2_partition_with_the_proof(self):
        data = self.disk.read_bytes()
        self.assertEqual(data[0x1C2], 0x83)
        self.assertEqual(data[START + 1024 + 56:START + 1024 + 58], b"\x53\xEF")
        volume = Ext2Volume(self.disk, START)
        self.assertEqual(volume.read_file(PROOF_FILE), f"{PROOF_TEXT}\r\n".encode("ascii"))
        self.assertEqual(volume.read_file(LONG_FILE), f"{LONG_TEXT}\r\n".encode("ascii"))
        self.assertIsNone(volume.read_file("other.txt"))

    def test_a_disk_with_all_files_passes(self):
        self.write_as_the_guest_would()
        check_written(self.disk, "ext2")

    def test_a_missing_file_does_not_pass(self):
        with self.assertRaises(SystemExit):
            check_written(self.disk, "ext2")

    def test_a_volume_that_needs_repair_does_not_pass(self):
        self.write_as_the_guest_would()
        self.debugfs(f"set_inode_field {PROOF_FILE} links_count 5")
        with self.assertRaises(subprocess.CalledProcessError):
            check_written(self.disk, "ext2")


class Ext2ProfileTests(unittest.TestCase):
    def test_the_workflow_offers_the_profile(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        options = re.search(r"options: \[(desktop,[^\]]*)\]", workflow)[1].split(", ")
        self.assertIn("ext2-volume", options)
        self.assertEqual(workflow.count("fat-volume|ext2-volume)"), 3)
        self.assertIn("e2fsprogs", workflow)


if __name__ == "__main__":
    unittest.main()
