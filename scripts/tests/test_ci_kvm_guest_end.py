import json
import re
import tempfile
import unittest
from pathlib import Path

from scripts.ci_kvm_guest_end import (GUEST_ENDS, GUEST_POWER_OFF, GUEST_RESTART,
                                      HOST_LOG_TAIL_BYTES, await_orderly_end, host_log,
                                      orderly_end)
from scripts.ci_kvm_interaction import DEFAULT_SCRIPT, parse_script

PROFILES = {end: DEFAULT_SCRIPT.with_name(f"kvm_{name}_interaction_steps.json")
            for end, name in ((GUEST_RESTART, "restart"), (GUEST_POWER_OFF, "power_off"))}
COMMANDS = {GUEST_RESTART: "shutdown -r -t 0\n", GUEST_POWER_OFF: "shutdown -s -t 0\n"}
OFFERED = {GUEST_RESTART: "restart", GUEST_POWER_OFF: "power-off"}


def records(action):
    return [b"[shutdown] requested value=%d status=0x0x00000000\n" % action,
            b"[shutdown] device-told value=1099511627777 status=0x0x00000000\n",
            b"[shutdown] registry-flushed value=0 status=0x0x00000000\n",
            b"[shutdown] volumes-flushed value=0 status=0x0x00000000\n",
            b"[shutdown] power-devices value=31 status=0x0x00000000\n",
            b"[shutdown] device-power value=1099511627778 status=0x0xc0000001\n",
            b"[shutdown] stop value=%d status=0x0x00000000\n" % action]


RESTART = records(1)
POWER_OFF = records(2)[:-1]  # the guest is gone before it can log the stop
TRACE = b"qemu_system_shutdown_request reason=6\n"


class GuestEndTests(unittest.TestCase):
    def test_a_whole_requested_end_is_orderly(self):
        self.assertTrue(orderly_end(GUEST_RESTART, b"boot\n" + b"".join(RESTART)))
        self.assertTrue(orderly_end(GUEST_RESTART, b"".join(RESTART).replace(b"\n", b"\r\n")))
        for prefix in (b"", b"warning: x\n", b"4711@1700000000.5:"):
            self.assertTrue(orderly_end(GUEST_POWER_OFF, b"".join(POWER_OFF), prefix + TRACE))

    def test_a_fault_or_a_partial_shutdown_is_not(self):
        whole = b"".join(RESTART)
        for serial in (b"", b"boot\n", whole.replace(b"stop value=1", b"stop value=2"),
                       whole.replace(b"flushed value=0 status=0x0x00000000",
                                     b"flushed value=0 status=0x0xc0000185"),
                       b"".join(reversed(RESTART)),
                       *(whole.replace(RESTART[index], b"") for index in (0, 2, 3, 4, 6))):
            with self.subTest(serial=serial):
                self.assertFalse(orderly_end(GUEST_RESTART, serial))

    def test_a_power_off_needs_the_request_that_qemu_saw(self):
        whole = b"".join(POWER_OFF)
        for seen in (b"", TRACE.replace(b"6", b"7"), TRACE.replace(b"6", b"65")):
            with self.subTest(seen=seen):
                self.assertFalse(orderly_end(GUEST_POWER_OFF, whole, seen))
        self.assertFalse(orderly_end(GUEST_POWER_OFF, b"".join(RESTART), TRACE))

    def test_the_request_is_found_in_either_file_qemu_logs_to(self):
        """KVM 52169569095: with `-D`, QEMU wrote the request to the interrupt trace."""
        with tempfile.TemporaryDirectory() as directory:
            stderr, trace = Path(directory, "stderr"), Path(directory, "trace")
            self.assertEqual(host_log(stderr, trace), b"")
            stderr.write_bytes(b"error: no newline")
            trace.write_bytes(b"CPU Reset\n" * (HOST_LOG_TAIL_BYTES // 8) + TRACE)
            seen = host_log(stderr, trace)
            self.assertTrue(orderly_end(GUEST_POWER_OFF, b"".join(POWER_OFF), seen))
            self.assertLess(len(seen), HOST_LOG_TAIL_BYTES + 64)
            trace.write_bytes(b"CPU Reset\n")
            self.assertFalse(orderly_end(GUEST_POWER_OFF, b"".join(POWER_OFF),
                                         host_log(stderr, trace)))

    def test_late_log_lines_are_awaited_for_a_bounded_time(self):
        now = [0.0]
        def sleep(seconds):
            now[0] += seconds
        self.assertTrue(await_orderly_end(
            GUEST_RESTART, lambda: b"".join(RESTART) if now[0] >= 3 else b"", bytes,
            lambda: now[0], sleep))
        now[0] = 0.0
        self.assertFalse(await_orderly_end(
            GUEST_RESTART, bytes, bytes, lambda: now[0], sleep))
        self.assertLessEqual(now[0], 11)

    def test_each_profile_adds_its_end_to_the_desktop_steps(self):
        self.assertEqual(set(GUEST_ENDS), set(PROFILES))
        for end, path in PROFILES.items():
            with self.subTest(end=end):
                desktop, profile = (json.loads(p.read_text()) for p in (DEFAULT_SCRIPT, path))
                self.assertEqual(profile.pop("end"), end)
                step = profile["steps"].pop()
                self.assertEqual(profile, desktop)
                self.assertEqual(step["actions"], [{"type": COMMANDS[end]}])

    def test_only_a_known_end_is_accepted(self):
        for end, path in PROFILES.items():
            self.assertEqual(parse_script(json.loads(path.read_text())).end, end)
        self.assertIsNone(parse_script(json.loads(DEFAULT_SCRIPT.read_text())).end)
        with self.assertRaises(ValueError):
            parse_script({**json.loads(PROFILES[GUEST_RESTART].read_text()), "end": "sleep"})

    def test_the_workflow_offers_the_profiles(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        for end, path in PROFILES.items():
            self.assertTrue(re.search(
                rf"options: \[desktop,[^\]]*[ ,]{OFFERED[end]}[,\]]", workflow))
            self.assertIn(f"{OFFERED[end]}) interact_args=(--interact scripts/{path.name})", workflow)


if __name__ == "__main__":
    unittest.main()
