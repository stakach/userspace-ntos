"""The KVM harness copies the kernel's memory ring into the serial log, whole and in order."""

import io
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_debug_ring import DebugRingLog, HEADER_BYTES, guest_memory_arguments

PADDR = 0x3000
SIZE = 64


class Guest:
    """A guest whose memory is a file, and a kernel that writes the ring in it."""

    def __init__(self, folder):
        self.memory = Path(folder) / "memory"
        self.memory.write_bytes(bytes(PADDR + HEADER_BYTES + SIZE))
        self.log = (Path(folder) / "serial.log").open("w+b", buffering=0)
        self.written = 0

    def announce(self):
        self.log.write(b"early\n[debug-ring] paddr=0x%016x bytes=%d\n" % (PADDR, SIZE))

    def put(self, data):
        with self.memory.open("r+b") as memory:
            for byte in data:
                memory.seek(PADDR + HEADER_BYTES + self.written % SIZE)
                memory.write(bytes([byte]))
                self.written += 1
            memory.seek(PADDR)
            memory.write(self.written.to_bytes(8, "little"))

    def serial(self):
        return Path(self.log.name).read_bytes()


class DebugRingLogTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.guest = Guest(folder.name)
        self.addCleanup(self.guest.log.close)
        self.times, self.now = io.StringIO(), 100.0
        self.ring = DebugRingLog(self.guest.memory, Path(self.guest.log.name), self.guest.log,
                                 self.times, clock=lambda: self.now)
        self.addCleanup(self.ring.close)

    def test_nothing_is_copied_before_the_kernel_announces_the_ring(self):
        self.guest.put(b"unannounced\n")
        self.ring.copy()
        self.assertEqual(self.guest.serial(), b"")
        self.assertEqual(self.ring.failure(), "guest debug ring was never announced")

    def test_a_half_written_announcement_is_not_used(self):
        self.guest.log.write(b"[debug-ring] paddr=0x0000000000003000 bytes=6")
        self.ring.copy()
        self.assertEqual(self.ring.failure(), "guest debug ring was never announced")

    def test_new_bytes_follow_the_port_output_once(self):
        self.guest.announce()
        early = self.guest.serial()
        self.guest.put(b"one\n")
        self.ring.copy()
        self.ring.copy()
        self.guest.put(b"two\n")
        self.ring.copy()
        self.assertEqual(self.guest.serial(), early + b"one\ntwo\n")
        self.assertIsNone(self.ring.failure())

    def test_output_that_wraps_the_ring_stays_in_order(self):
        self.guest.announce()
        early = self.guest.serial()
        text = b""
        for index in range(10):
            line = b"record %02d of the boot\n" % index
            text += line
            self.guest.put(line)
            self.ring.copy()
        self.assertEqual(self.guest.serial(), early + text)
        self.assertIsNone(self.ring.failure())

    def test_each_copy_records_its_time_and_where_the_log_ends(self):
        self.guest.announce()
        early = len(self.guest.serial())
        self.guest.put(b"one\n")
        self.now = 101.5
        self.ring.copy()
        self.now = 102.0
        self.ring.copy()  # Nothing new, so no line.
        self.guest.put(b"three\n")
        self.now = 104.25
        self.ring.copy()
        self.assertEqual(self.times.getvalue(), f"1.50 {early + 4}\n4.25 {early + 10}\n")

    def test_an_overrun_is_a_failure_and_the_newest_bytes_are_kept(self):
        self.guest.announce()
        early = self.guest.serial()
        self.guest.put(b"x" * 10 + b"y" * SIZE)
        self.ring.copy()
        self.assertEqual(self.guest.serial(), early + b"y" * SIZE)
        self.assertEqual(self.ring.failure(), "guest debug ring lost 10 bytes")

    def test_stopping_copies_what_the_guest_wrote_last(self):
        self.guest.announce()
        self.ring.start()
        self.guest.put(b"last words\n")
        self.ring.stop()
        self.assertTrue(self.guest.serial().endswith(b"last words\n"))
        self.assertIsNone(self.ring.failure())

    def test_a_ring_outside_guest_memory_is_a_failure(self):
        self.guest.log.write(b"[debug-ring] paddr=0x00000000ffff0000 bytes=64\n")
        self.ring.start()
        self.ring.stop()
        self.assertIn("guest debug ring is unreadable", self.ring.failure())

    def test_qemu_backs_all_guest_memory_with_the_shared_file(self):
        self.assertEqual(guest_memory_arguments(Path("/dev/shm/guest"), "3072M"), [
            "-object",
            "memory-backend-file,id=guest-memory,size=3072M,mem-path=/dev/shm/guest,share=on,align=2M",
            "-machine", "memory-backend=guest-memory"])


if __name__ == "__main__":
    unittest.main()
