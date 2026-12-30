import io
import json
import re
import struct
import unittest
from pathlib import Path

from scripts.ci_kvm_data_disk import (COPIED_FILE, COPIED_PROGRAM_OUTPUT, LONG_FILE, LONG_TEXT,
                                      PROGRAM_COMMANDS, PROGRAM_OUTPUT, WRITTEN_FILE,
                                      WRITTEN_TEXT, check_program, describe_difference)
from scripts.ci_kvm_exfat import (BITMAP, ENTRY, FILE, NO_FAT_CHAIN, Volume, file_entries,
                                  name_hash, set_checksum)
from scripts.ci_kvm_interaction import DEFAULT_SCRIPT
from scripts.ci_kvm_visual_proof import contains_file_text

NTFS_SCRIPT = DEFAULT_SCRIPT.with_name("kvm_ntfs_volume_interaction_steps.json")
SCRIPT = DEFAULT_SCRIPT.with_name("kvm_exfat_volume_interaction_steps.json")
START = 0x2000
FAT, HEAP, CLUSTER, CLUSTERS, ROOT = 0x200, 0x400, 0x400, 16, 3


def empty_volume():
    """Sixteen clusters of two sectors: the bitmap in the first, then the root directory."""
    image = bytearray(START + HEAP + CLUSTERS * CLUSTER)
    image[START + 3:START + 11] = b"EXFAT   "
    struct.pack_into("<5I", image, START + 80, FAT // 512, 1, HEAP // 512, CLUSTERS, ROOT)
    image[START + 108:START + 110] = bytes((9, 1))
    struct.pack_into("<2I", image, START + FAT + 8, 0xFFFFFFFF, 0xFFFFFFFF)
    image[START + HEAP] = 0b11
    struct.pack_into("<B19xIQ", image, START + HEAP + CLUSTER, BITMAP, 2, 2)
    return io.BytesIO(bytes(image))


class ExfatVolumeTests(unittest.TestCase):
    def test_a_file_that_was_added_is_read_back_under_any_case(self):
        image = empty_volume()
        volume = Volume(image, START)
        long_name = "a name that needs two entries.txt"
        volume.add_file("proof.txt", b"text")
        volume.add_file(long_name, bytes(range(200)) * 10)
        again = Volume(image, START)
        self.assertEqual(again.read_file("PROOF.txt"), b"text")
        self.assertEqual(again.read_file(long_name), bytes(range(200)) * 10)
        self.assertIsNone(again.read_file("other.txt"))
        # Three clusters more are taken.
        self.assertEqual(image.getvalue()[START + HEAP], 0b11111)

    def test_a_fragmented_file_is_read_along_its_chain(self):
        image = empty_volume()
        volume = Volume(image, START)
        volume.add_file("f", b"a" * CLUSTER + b"b" * 8)
        data = bytearray(image.getvalue())
        at = START + HEAP + CLUSTER + ENTRY
        entries = bytearray(data[at:at + 3 * ENTRY])
        entries[ENTRY + 1] &= ~NO_FAT_CHAIN
        struct.pack_into("<H", entries, 2, set_checksum(entries))
        data[at:at + 3 * ENTRY] = entries
        # From cluster 4 to 7 instead of 5.
        struct.pack_into("<I", data, START + FAT + 16, 7)
        struct.pack_into("<I", data, START + FAT + 28, 0xFFFFFFFF)
        data[START + HEAP + 5 * CLUSTER:START + HEAP + 5 * CLUSTER + 8] = b"c" * 8
        read = Volume(io.BytesIO(bytes(data)), START).read_file("f")
        self.assertEqual(read, b"a" * CLUSTER + b"c" * 8)

    def test_a_torn_directory_entry_is_not_accepted(self):
        image = empty_volume()
        Volume(image, START).add_file("f", b"x")
        data = bytearray(image.getvalue())
        data[START + HEAP + CLUSTER + ENTRY + 4] ^= 1
        with self.assertRaises(ValueError):
            Volume(io.BytesIO(bytes(data)), START).read_file("f")

    def test_a_volume_of_another_kind_is_refused(self):
        with self.assertRaises(ValueError):
            Volume(io.BytesIO(bytes(4096)))

    def test_the_entries_name_the_file_and_carry_the_specified_sums(self):
        entries = file_entries("abc", 9, 5)
        self.assertEqual((len(entries), entries[0], entries[1]), (3 * ENTRY, FILE, 2))
        self.assertEqual(struct.unpack_from("<H", entries, 2)[0], set_checksum(entries))
        self.assertEqual(name_hash("abc"), name_hash("ABC"))

    def test_the_profile_adds_a_write_and_a_power_off_to_the_ntfs_steps(self):
        # exfat.sys keeps directory entries in memory until it is told to shut down.
        script = json.loads(SCRIPT.read_text())
        power_off = json.loads(DEFAULT_SCRIPT.with_name("kvm_power_off_interaction_steps.json").read_text())
        self.assertEqual((script["end"], script["steps"][-1]),
                         (power_off["end"], power_off["steps"][-1]))
        steps = script["steps"][:-1]
        self.assertEqual(steps[:-1], json.loads(NTFS_SCRIPT.read_text())["steps"])
        written = steps[-1]
        self.assertEqual(written["name"], "volume-write")
        self.assertEqual(written["actions"], [
            {"type": f"type d:\\{LONG_FILE}>d:\\{COPIED_FILE}\n"},
            *({"type": f"{command}\n"} for command in PROGRAM_COMMANDS),
            {"type": f"echo {WRITTEN_TEXT}>d:\\{WRITTEN_FILE}\n"},
            {"type": f"type d:\\{WRITTEN_FILE}\n"}])
        self.assertGreater(written["wait_seconds"], written["readiness_poll_seconds"])

    def test_the_long_file_takes_several_reads_and_never_repeats(self):
        # The guest's `type` reads 512 bytes at a time.
        self.assertGreater(len(LONG_TEXT), 3 * 512)
        self.assertNotEqual((len(LONG_TEXT) + 2) % 512, 0)
        lines = LONG_TEXT.split("\r\n")
        self.assertEqual(len(set(lines)), len(lines))

    def test_a_wrong_file_is_described_by_the_bytes_that_differ(self):
        self.assertEqual(describe_difference(b"abcd", b"abcd"), "")
        self.assertEqual(describe_difference(None, b"abcd"), "is missing")
        self.assertIn("2 bytes and not 4", describe_difference(b"ab", b"abcd"))
        self.assertIn("2 of 4 bytes, from 1 to 2", describe_difference(b"a\0\0d", b"abcd"))

    def test_the_program_has_to_print_the_same_from_both_disks(self):
        def check(here, there):
            volume = Volume(empty_volume(), START)
            for name, text in ((PROGRAM_OUTPUT, here), (COPIED_PROGRAM_OUTPUT, there)):
                if text is not None:
                    volume.add_file(name, text)
            check_program(volume)

        check(b"NAME\r\n", b"NAME\r\n")
        for here, there in ((b"NAME", b""), (b"NAME", None), (b"\r\n", b"\r\n"), (None, b"NAME"),
                            (b"NAME", b"OTHER")):
            with self.assertRaises(SystemExit):
                check(here, there)

    def test_the_text_in_the_echo_command_is_no_proof(self):
        typed = f"C:\\>echo {WRITTEN_TEXT}>d:\\{WRITTEN_FILE}\n\nC:\\>type d:\\{WRITTEN_FILE}\n"
        self.assertFalse(contains_file_text(typed, WRITTEN_FILE, WRITTEN_TEXT))
        self.assertTrue(contains_file_text(typed + WRITTEN_TEXT, WRITTEN_FILE, WRITTEN_TEXT))

    def test_the_workflow_makes_the_disk_and_checks_it_at_the_end(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        options = re.search(r"options: \[(desktop,[^\]]*)\]", workflow)[1].split(", ")
        self.assertIn("exfat-volume", options)
        self.assertIn(f"scripts/{SCRIPT.name}", workflow)
        self.assertIn("exfatprogs", workflow)
        self.assertIn("ntfs-volume|exfat-volume)", workflow)
        self.assertGreater(workflow.index("--check-written native-kvm-data-disk.img"),
                           workflow.rindex('"${data_disk_args[@]}"'))


if __name__ == "__main__":
    unittest.main()
