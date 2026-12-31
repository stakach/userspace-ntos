import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci_kvm_data_disk import (COPIED_FILE, COPIED_PROGRAM_OUTPUT, LONG_FILE, LONG_TEXT,
                                      PARTITION_START, PROGRAM_OUTPUT, PROOF_FILE, PROOF_TEXT,
                                      SECTOR, WRITTEN_FILE, WRITTEN_TEXT, check_written, make_disk)
from scripts.ci_kvm_fat import FatVolume

HAVE_TOOLS = all(shutil.which(tool) for tool in ("mkfs.fat", "fsck.fat", "mcopy", "mtype", "mdir"))


@unittest.skipUnless(HAVE_TOOLS, "needs dosfstools and mtools")
class FatDiskTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.disk = Path(directory.name) / "disk.img"
        make_disk(self.disk, "fat")
        self.volume = FatVolume(self.disk, PARTITION_START * SECTOR)

    def write_as_the_guest_would(self):
        for name, text in ((COPIED_FILE, LONG_TEXT), (WRITTEN_FILE, WRITTEN_TEXT),
                           (PROGRAM_OUTPUT, "NAME"), (COPIED_PROGRAM_OUTPUT, "NAME")):
            self.volume.add_file(name, f"{text}\r\n".encode("ascii"))

    def test_the_disk_holds_a_fat32_partition_with_the_proof(self):
        data = self.disk.read_bytes()
        self.assertEqual(data[0x1C2], 0x0C)
        boot = data[PARTITION_START * SECTOR:][:SECTOR]
        self.assertEqual(boot[82:90], b"FAT32   ")
        self.assertEqual(int.from_bytes(boot[28:32], "little"), PARTITION_START)
        self.assertEqual(self.volume.read_file(PROOF_FILE), f"{PROOF_TEXT}\r\n".encode("ascii"))
        self.assertEqual(self.volume.read_file(LONG_FILE), f"{LONG_TEXT}\r\n".encode("ascii"))
        self.assertIsNone(self.volume.read_file("other.txt"))

    def test_a_disk_with_all_files_passes(self):
        self.write_as_the_guest_would()
        check_written(self.disk, "fat")

    def test_a_missing_file_does_not_pass(self):
        with self.assertRaises(SystemExit):
            check_written(self.disk, "fat")

    def test_a_volume_that_needs_repair_does_not_pass(self):
        self.write_as_the_guest_would()
        with self.disk.open("r+b") as disk:
            disk.seek(PARTITION_START * SECTOR)
            boot = disk.read(SECTOR)
            fat = int.from_bytes(boot[14:16], "little") * SECTOR
            # A cluster that belongs to no file, in the first table only.
            disk.seek(PARTITION_START * SECTOR + fat + 4 * 100000)
            disk.write(b"\xFF\xFF\xFF\x0F")
        with self.assertRaises(subprocess.CalledProcessError):
            check_written(self.disk, "fat")


class FatProfileTests(unittest.TestCase):
    def test_the_workflow_makes_the_disk_and_checks_it_at_the_end(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        options = re.search(r"options: \[(desktop,[^\]]*)\]", workflow)[1].split(", ")
        self.assertIn("fat-volume", options)
        self.assertIn("ntfs-volume|exfat-volume|fat-volume)", workflow)
        self.assertIn("exfat-volume|fat-volume) interact_args=", workflow)
        for tools in ("dosfstools", "mtools"):
            self.assertIn(tools, workflow)
        self.assertGreater(workflow.index("--check-written native-kvm-data-disk.img"),
                           workflow.rindex('"${data_disk_args[@]}"'))

    def test_one_file_has_a_name_that_needs_long_entries(self):
        self.assertGreater(len(COPIED_FILE), len("12345678.123"))


if __name__ == "__main__":
    unittest.main()
