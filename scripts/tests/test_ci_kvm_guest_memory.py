import pathlib
import subprocess
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from ci_kvm_guest_memory import interaction_failed, save_guest_memory


class GuestMemoryTests(unittest.TestCase):
    def test_only_an_unfinished_or_failed_interaction_keeps_memory(self):
        state = lambda index, failures: types.SimpleNamespace(index=index, failures=failures)
        self.assertFalse(interaction_failed(None, 8))
        self.assertFalse(interaction_failed(state(8, 0), 8))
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


if __name__ == "__main__":
    unittest.main()
