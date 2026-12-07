"""The QMP mouse gate accepts only consumed guest button transitions."""

from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_mouse_receipt import LEFT_DOWN, LEFT_UP, MouseClassReceipt


class MouseClassReceiptTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.serial = Path(self.directory.name) / "serial.log"
        self.serial.write_bytes(b"[mouse-class-record] sequence=1 buttons=0x1 "
                                b"last-x=0x0 last-y=0x0 index=0 batch=1 consumed=1\n")
        self.receipt = MouseClassReceipt(self.serial)

    def tearDown(self):
        self.directory.cleanup()

    def append(self, sequence, buttons, *, index=0, batch=1, consumed=1):
        with self.serial.open("ab") as serial:
            serial.write((f"[mouse-class-record] sequence={sequence} "
                          f"buttons=0x{buttons:08x} last-x=0x00000000 "
                          f"last-y=0x00000000 index={index} "
                          f"batch={batch} consumed={consumed}\n").encode())

    def append_motion(self, sequence, x, y, *, index=0, batch=1, consumed=1):
        with self.serial.open("ab") as serial:
            serial.write((f"[mouse-class-record] sequence={sequence} "
                          f"buttons=0x00000000 last-x=0x{x & 0xffffffff:08x} "
                          f"last-y=0x{y & 0xffffffff:08x} index={index} "
                          f"batch={batch} consumed={consumed}\n").encode())

    @staticmethod
    def button(down):
        return {"type": "btn", "data": {"button": "left", "down": down}}

    def test_exact_consumed_press_and_release_after_initial_offset(self):
        self.append(2, LEFT_DOWN)
        self.assertEqual(self.receipt.wait_for(self.button(True), 0.01), 2)
        self.append(3, LEFT_UP)
        self.assertEqual(self.receipt.wait_for(self.button(False), 0.01), 3)

    def test_unconsumed_record_cannot_confirm_press(self):
        self.append(2, LEFT_DOWN, index=1, batch=2, consumed=1)
        with self.assertRaisesRegex(RuntimeError, "mouse class receipt invalid"):
            self.receipt.wait_for(self.button(True), 0.01)

    def test_wrong_transition_does_not_confirm_press(self):
        self.append(2, LEFT_UP)
        with self.assertRaisesRegex(RuntimeError, "mouse left down class receipt mismatch"):
            self.receipt.wait_for(self.button(True), 0.01)

    def test_no_new_record_times_out_without_replaying_press(self):
        with self.assertRaisesRegex(RuntimeError, "mouse left down missing class receipt"):
            self.receipt.wait_for(self.button(True), 0.001)

    def test_split_axis_records_confirm_one_exact_relative_packet(self):
        self.append_motion(2, 4, 0)
        self.append_motion(3, 0, -3)
        self.assertEqual(self.receipt.wait_for_motion(4, -3, 0.01), 3)

    def test_mismatched_or_missing_motion_never_confirms_packet(self):
        self.append_motion(2, -4, 0)
        with self.assertRaisesRegex(RuntimeError, "mouse motion.*mismatch"):
            self.receipt.wait_for_motion(4, 0, 0.01)
        with self.assertRaisesRegex(RuntimeError, "mouse motion missing class receipt"):
            self.receipt.wait_for_motion(4, 0, 0.001)


if __name__ == "__main__":
    unittest.main()
