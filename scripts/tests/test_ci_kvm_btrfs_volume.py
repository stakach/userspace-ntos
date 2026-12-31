import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci_kvm_btrfs import BtrfsVolume
from scripts.ci_kvm_data_disk import (COPIED_FILE, COPIED_PROGRAM_OUTPUT, LONG_FILE, LONG_TEXT,
                                      PARTITION_START, PROGRAM_OUTPUT, PROOF_FILE, PROOF_TEXT,
                                      SECTOR, WRITTEN_FILE, WRITTEN_TEXT, check_written, make_disk)

START = PARTITION_START * SECTOR
SUPERBLOCK = START + 0x10000
HAVE_TOOLS = all(shutil.which(tool) for tool in ("mkfs.btrfs", "btrfs"))


@unittest.skipUnless(HAVE_TOOLS, "needs btrfs-progs")
class BtrfsDiskTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.disk = Path(directory.name) / "disk.img"

    def make_as_the_guest_would_leave_it(self):
        """No tool adds a file to an existing volume, so the volume is made with all of them."""
        texts = {PROOF_FILE: PROOF_TEXT, LONG_FILE: LONG_TEXT, COPIED_FILE: LONG_TEXT,
                 WRITTEN_FILE: WRITTEN_TEXT, PROGRAM_OUTPUT: "NAME", COPIED_PROGRAM_OUTPUT: "NAME"}
        make_disk(self.disk, "btrfs")
        volume = self.disk.with_name("volume.img")
        with volume.open("wb") as image:
            image.truncate(self.disk.stat().st_size - START)
        BtrfsVolume(volume).format(
            {name: f"{text}\r\n".encode("ascii") for name, text in texts.items()})
        with self.disk.open("r+b") as disk:
            disk.seek(START)
            disk.write(volume.read_bytes())

    def damage(self, contents):
        data = self.disk.read_bytes()
        at = data.index(contents, START)
        with self.disk.open("r+b") as disk:
            disk.seek(at)
            disk.write(bytes((contents[0] ^ 1,)))

    def test_the_disk_holds_a_btrfs_partition_with_the_proof(self):
        make_disk(self.disk, "btrfs")
        data = self.disk.read_bytes()
        self.assertEqual(data[0x1C2], 0x83)
        self.assertEqual(data[SUPERBLOCK + 0x40:SUPERBLOCK + 0x48], b"_BHRfS_M")
        volume = BtrfsVolume(self.disk, START)
        self.assertEqual(volume.read_file(PROOF_FILE), f"{PROOF_TEXT}\r\n".encode("ascii"))
        self.assertEqual(volume.read_file(LONG_FILE), f"{LONG_TEXT}\r\n".encode("ascii"))
        self.assertIsNone(volume.read_file("other.txt"))

    def test_a_disk_with_all_files_passes(self):
        self.make_as_the_guest_would_leave_it()
        check_written(self.disk, "btrfs")

    def test_a_missing_file_does_not_pass(self):
        make_disk(self.disk, "btrfs")
        with self.assertRaises(SystemExit):
            check_written(self.disk, "btrfs")

    def test_a_volume_that_needs_repair_does_not_pass(self):
        self.make_as_the_guest_would_leave_it()
        self.damage(b"This is line 001")
        with self.assertRaises((subprocess.CalledProcessError, SystemExit)):
            check_written(self.disk, "btrfs")
        with self.assertRaises(subprocess.CalledProcessError):
            BtrfsVolume(self.disk, START).check()


class BtrfsProfileTests(unittest.TestCase):
    def test_the_workflow_offers_the_profile(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        options = re.search(r"options: \[(desktop,[^\]]*)\]", workflow)[1].split(", ")
        self.assertIn("btrfs-volume", options)
        self.assertEqual(workflow.count("ext2-volume|btrfs-volume)"), 3)
        self.assertIn("btrfs-progs", workflow)


if __name__ == "__main__":
    unittest.main()
