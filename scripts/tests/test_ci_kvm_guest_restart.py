import json
import re
import unittest
from pathlib import Path

from scripts.ci_kvm_guest_restart import (GUEST_RESTART, await_orderly_restart, orderly_restart)
from scripts.ci_kvm_interaction import DEFAULT_SCRIPT, parse_script

PROFILE = DEFAULT_SCRIPT.with_name("kvm_restart_interaction_steps.json")
RECORDS = [b"[shutdown] requested value=1 status=0x0x00000000\n",
           b"[shutdown] device-told value=1099511627777 status=0x0x00000000\n",
           b"[shutdown] registry-flushed value=0 status=0x0x00000000\n",
           b"[shutdown] volumes-flushed value=0 status=0x0x00000000\n",
           b"[shutdown] stop value=1 status=0x0x00000000\n"]


class GuestRestartTests(unittest.TestCase):
    def test_a_whole_requested_restart_is_orderly(self):
        self.assertTrue(orderly_restart(b"boot\n" + b"".join(RECORDS)))
        self.assertTrue(orderly_restart(b"".join(RECORDS).replace(b"\n", b"\r\n")))

    def test_a_fault_or_a_partial_shutdown_is_not(self):
        whole = b"".join(RECORDS)
        for serial in (b"", b"boot\n", whole.replace(b"stop value=1", b"stop value=2"),
                       whole.replace(b"flushed value=0 status=0x0x00000000",
                                     b"flushed value=0 status=0x0xc0000185"),
                       b"".join(reversed(RECORDS)),
                       *(whole.replace(RECORDS[index], b"") for index in (0, 2, 3, 4))):
            with self.subTest(serial=serial):
                self.assertFalse(orderly_restart(serial))

    def test_late_log_lines_are_awaited_for_a_bounded_time(self):
        now = [0.0]
        def sleep(seconds):
            now[0] += seconds
        self.assertTrue(await_orderly_restart(
            lambda: b"".join(RECORDS) if now[0] >= 3 else b"", lambda: now[0], sleep))
        now[0] = 0.0
        self.assertFalse(await_orderly_restart(lambda: b"", lambda: now[0], sleep))
        self.assertLessEqual(now[0], 11)

    def test_the_profile_adds_the_restart_to_the_desktop_steps(self):
        desktop, restart = (json.loads(path.read_text()) for path in (DEFAULT_SCRIPT, PROFILE))
        self.assertEqual(restart.pop("end"), GUEST_RESTART)
        step = restart["steps"].pop()
        self.assertEqual(restart, desktop)
        self.assertEqual(step["actions"], [{"type": "shutdown -r -t 0\n"}])

    def test_only_a_known_end_is_accepted(self):
        document = json.loads(PROFILE.read_text())
        self.assertEqual(parse_script(document).end, GUEST_RESTART)
        self.assertIsNone(parse_script(json.loads(DEFAULT_SCRIPT.read_text())).end)
        with self.assertRaises(ValueError):
            parse_script({**document, "end": "power-off"})

    def test_the_workflow_offers_the_profile(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        self.assertTrue(re.search(r"options: \[desktop,[^\]]*\brestart\b[^\]]*\]", workflow))
        self.assertIn(f"scripts/{PROFILE.name}", workflow)


if __name__ == "__main__":
    unittest.main()
