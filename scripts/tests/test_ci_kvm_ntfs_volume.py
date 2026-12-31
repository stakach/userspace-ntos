import json
import re
import struct
import unittest
from pathlib import Path

from scripts.ci_kvm_data_disk import (PARTITION_TYPES, PROOF_FILE, PROOF_FILE_SIZE,
                                      PROOF_TEXT, partition_table, qemu_arguments)
from scripts.ci_kvm_interaction import DEFAULT_SCRIPT
from scripts.ci_kvm_visual_proof import contains_file_text, contains_listed_file

SCRIPT = DEFAULT_SCRIPT.with_name("kvm_ntfs_volume_interaction_steps.json")
TYPED = f"type d:\\{PROOF_FILE}\n"
COMMAND = f"C:\\Users\\User>{TYPED}"


class NtfsVolumeTests(unittest.TestCase):
    def test_the_table_names_one_partition(self):
        sector = partition_table(PARTITION_TYPES["ntfs"], 2048, 131072)
        self.assertEqual((len(sector), sector[510:]), (512, b"\x55\xAA"))
        self.assertNotEqual(sector[0x1B8:0x1BC], bytes(4), "NT signs a disk without a signature")
        entry = sector[0x1BE:0x1CE]
        self.assertEqual(entry[4], PARTITION_TYPES["ntfs"])
        self.assertEqual(struct.unpack_from("<II", entry, 8), (2048, 131072))
        self.assertEqual(sector[0x1CE:0x1FE], bytes(48))

    def test_the_disk_joins_the_boot_disk_s_controller(self):
        self.assertIn("ide-hd,drive=datadisk,bus=ahci0.1", qemu_arguments("x.img"))

    def test_a_disc_is_in_a_drive_that_cannot_write(self):
        drive, device = qemu_arguments("x.iso")[1:4:2]
        self.assertIn("media=cdrom,readonly=on", drive)
        self.assertEqual(device, "ide-cd,drive=datadisk,bus=ahci0.1,id=discdrive")

    def test_only_the_text_after_its_command_passes(self):
        self.assertTrue(contains_file_text(COMMAND + PROOF_TEXT + "\n", PROOF_FILE, PROOF_TEXT))
        # Run 52265636320: OCR read the small "l" of the console font as a capital one.
        self.assertTrue(contains_file_text(
            COMMAND + PROOF_TEXT.replace("line", "Line") + "\n", PROOF_FILE, PROOF_TEXT))
        for text in (COMMAND, PROOF_TEXT + COMMAND, PROOF_TEXT,
                     COMMAND + "The system cannot find the path specified.",
                     COMMAND + f"d:\\{PROOF_FILE} - The system cannot find the path specified.",
                     COMMAND.replace("type", "dir") + PROOF_TEXT):
            with self.subTest(text=text):
                self.assertFalse(contains_file_text(text, PROOF_FILE, PROOF_TEXT))

    def test_a_gap_that_the_text_recognition_got_wrong_is_still_a_gap(self):
        # As read from the listing in run 52590148737.
        for entry in ("47_changed.txt", "47 changed. txt"):
            text = "Directory of d:\\\n\n12/29/2026 06:58 PM\n\n" + entry
            self.assertTrue(contains_listed_file(text, "d", "changed.txt", 47), entry)
        for entry in ("47changed.txt", "47_unchanged.txt", "147_changed.txt", "47 changed txt"):
            text = "Directory of d:\\\n\n12/29/2026 06:58 PM\n\n" + entry
            self.assertFalse(contains_listed_file(text, "d", "changed.txt", 47), entry)

    def test_the_pointer_can_cover_a_letter_of_the_heading(self):
        # As read from the listing in run 52925966484.
        text = "C:\\Users\\User>dir d:\\\n\nDireckory of d:\\\n\nSAM\n\n41 proof.txt\n"
        self.assertTrue(contains_listed_file(text, "d", "proof.txt", 41))

    def test_the_pointer_can_spoil_the_word_of_the_heading(self):
        # As read from the listing in run 52935035434.
        text = "C:\\Users\\User>dir d:\\\n\npidtctory of d:\\\n\n09:01 AM\n\n41 proof.txt\n"
        self.assertTrue(contains_listed_file(text, "d", "proof.txt", 41))
        self.assertFalse(contains_listed_file(text.replace(" of d:", " of c:"), "d", "proof.txt", 41))

    def test_a_listing_must_name_the_file_with_its_size(self):
        heading = "C:\\Users\\User>dir d:\\\n Volume in drive D is PROOF\n Directory of d:\\\n"
        line = f"12/28/2026  02:01 AM                {PROOF_FILE_SIZE} {PROOF_FILE}\n"
        listed = lambda text: contains_listed_file(text, "d", PROOF_FILE, PROOF_FILE_SIZE)
        self.assertTrue(listed(heading + line))
        for text in (heading + "File not found\n", line + heading, line,
                     heading + line.replace(f" {PROOF_FILE_SIZE} ", " 0 "),
                     heading.replace("of d:", "of c:") + line):
            with self.subTest(text=text):
                self.assertFalse(listed(text))

    def test_the_profile_ends_the_desktop_steps_with_a_polled_read(self):
        desktop = json.loads(DEFAULT_SCRIPT.read_text())["steps"]
        steps = json.loads(SCRIPT.read_text())["steps"]
        self.assertEqual(steps[:len(desktop)], desktop)
        self.assertEqual(steps[-1]["name"], "volume-file")
        self.assertEqual(steps[-1]["actions"], [{"type": TYPED}])
        self.assertEqual(steps[-2]["name"], "volume-directory")
        self.assertEqual(steps[-2]["actions"], [{"type": "dir d:\\\n"}])
        self.assertGreater(steps[-2]["wait_seconds"], steps[-2]["readiness_poll_seconds"])
        self.assertGreater(steps[-1]["wait_seconds"], steps[-1]["readiness_poll_seconds"])

    def test_the_workflow_makes_and_attaches_the_disk(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        options = re.search(r"options: \[(desktop,[^\]]*)\]", workflow)[1].split(", ")
        self.assertIn("ntfs-volume", options)
        self.assertIn(f"scripts/{SCRIPT.name}", workflow)
        self.assertIn("scripts/ci_kvm_data_disk.py --file-system", workflow)
        self.assertIn("disc-volume", options)
        self.assertIn(f"ntfs-volume|disc-volume) interact_args=(--interact scripts/{SCRIPT.name})",
                      workflow)
        self.assertIn("--data-disk native-kvm-data-disk.iso", workflow)
        self.assertIn("xorriso", workflow)
        self.assertEqual(workflow.count('"${data_disk_args[@]}"'), 2, "both boots have the disk")


if __name__ == "__main__":
    unittest.main()
