import pathlib
import subprocess
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from ci_kvm_guest_memory import GuestMemory, file_offset, interaction_failed, save_guest_memory


class GuestMemoryTests(unittest.TestCase):
    def test_only_an_unfinished_or_failed_interaction_keeps_memory(self):
        state = lambda index, failures: types.SimpleNamespace(index=index, failures=failures)
        self.assertFalse(interaction_failed(None, 8))
        self.assertFalse(interaction_failed(state(8, 0), 8))
        self.assertTrue(interaction_failed(state(8, 0), 8, end_missing=True), "it never shut down")
        self.assertTrue(interaction_failed(state(1, 1), 8))
        self.assertTrue(interaction_failed(state(0, 0), 8), "a boot that stops early")

    def test_memory_is_compressed_to_the_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = pathlib.Path(directory) / "memory"
            kept = pathlib.Path(directory) / "kept.zst"
            memory.write_bytes(b"guest")

            def run(command, check, timeout):
                self.assertTrue(check and timeout)
                self.assertEqual((command[0], command[-3], command[-1]),
                                 ("zstd", str(memory), str(kept)))
                kept.write_bytes(b"compressed")

            self.assertTrue(save_guest_memory(memory, kept, run))
            self.assertEqual(memory.read_bytes(), b"guest")

    def test_a_failed_compression_leaves_nothing_and_is_no_error(self):
        with tempfile.TemporaryDirectory() as directory:
            kept = pathlib.Path(directory) / "kept.zst"
            for error in (FileNotFoundError("zstd"), subprocess.TimeoutExpired("zstd", 1),
                          subprocess.CalledProcessError(1, "zstd")):
                def run(*_, **__):
                    kept.write_bytes(b"half")
                    raise error

                self.assertFalse(save_guest_memory(pathlib.Path("memory"), kept, run))
                self.assertFalse(kept.exists())

    def test_the_workflow_keeps_the_memory_of_both_boots(self):
        workflow = (pathlib.Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        kept_apart = workflow.index(
            "mv native-kvm-guest-memory.zst native-kvm-guest-memory-boot1.zst")
        self.assertLess(kept_apart, workflow.index("boot2_args=()"))
        self.assertIn("path: native-kvm-guest-memory*.zst", workflow)


class GuestPageTests(unittest.TestCase):
    """An address is found through the page tables that the guest keeps in its own memory."""

    def setUp(self):
        self.memory = bytearray(16 * 4096)
        self.space = 0x1000
        # One table per level for the pages at 0x10006ffd000 and up, and one 2 MiB page.
        for table, entry in ((0x1000, 0x2003), (0x2000, 0x3003), (0x3000, 0x4003)):
            level = {0x1000: 39, 0x2000: 30, 0x3000: 21}[table]
            self.entry(table, 0x10006ffd000 >> level, entry)
        self.entry(0x4000, 0x10006ffd000 >> 12, 0x7003)
        self.entry(0x4000, 0x10006ffe000 >> 12, 0x5003)
        self.entry(0x3000, 0x10006a00000 >> 21, 0x83)
        self.memory[0x7ff8:0x8000] = (11).to_bytes(8, "little")
        self.memory[0x5000:0x5008] = (12).to_bytes(8, "little")

    def entry(self, table, index, value):
        at = table + 8 * (index & 511)
        self.memory[at:at + 8] = value.to_bytes(8, "little")

    def test_a_read_crosses_pages_and_ends_where_nothing_is_mapped(self):
        data = GuestMemory(self.memory).read(self.space, 0x10006ffdff8, 1 << 20)
        self.assertEqual((data[0], data[8]), (11, 12))
        self.assertEqual(len(data), 8 + 4096)

    def test_a_read_stops_at_its_limit(self):
        data = GuestMemory(self.memory).read(self.space, 0x10006ffdff8, 9)
        self.assertEqual(data, bytes([11, 0, 0, 0, 0, 0, 0, 0, 12]))

    def test_a_large_page_is_followed(self):
        self.assertEqual(GuestMemory(self.memory).read(self.space, 0x10006a05000, 1), b"\x0c")

    def test_nothing_is_read_from_another_address_space_or_a_missing_table(self):
        for space, address in ((0x6000, 0x10006ffe000), (0x7ff000000, 0x10006ffe000), (0x1000, 0x8)):
            self.assertEqual(GuestMemory(self.memory).read(space, address, 64), b"")

    def test_memory_above_the_device_hole_follows_low_memory_in_the_file(self):
        self.assertEqual(file_offset(0x1234, 3 << 30), 0x1234)
        self.assertEqual(file_offset(1 << 32, 3 << 30), 2 << 30)
        self.assertIsNone(file_offset(2 << 30, 3 << 30))
        self.assertIsNone(file_offset(5 << 30, 3 << 30))


if __name__ == "__main__":
    unittest.main()
