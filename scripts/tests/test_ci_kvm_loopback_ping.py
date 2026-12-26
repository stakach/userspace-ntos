import json
import re
import unittest
from pathlib import Path

from scripts.ci_kvm_interaction import DEFAULT_SCRIPT
from scripts.ci_kvm_visual_proof import contains_loopback_ping

REPLY = "Reply from 127.0.0.1: bytes=32 time<1ms TTL=128\n"
OUTPUT = ("C:\\Users\\User>ping 127.0.0.1\n\nPinging 127.0.0.1 with 32 bytes of data:\n\n"
          + REPLY * 4 + "\nPing statistics for 127.0.0.1:\n"
          "    Packets: Sent = 4, Received = 4, Lost 0 (0% loss),\n")


class LoopbackPingTests(unittest.TestCase):
    def test_four_answered_requests_pass(self):
        self.assertTrue(contains_loopback_ping(OUTPUT))
        self.assertTrue(contains_loopback_ping(OUTPUT.replace("Lost 0", "Lost O")))

    def test_anything_less_fails(self):
        for text in (
            OUTPUT.split("Reply")[0],
            OUTPUT.split("Ping statistics")[0],
            OUTPUT.replace(REPLY, "Request timed out.\n"),
            OUTPUT.replace("Received = 4, Lost 0 (0%", "Received = 3, Lost 1 (25%"),
            OUTPUT.replace("127.0.0.1: bytes", "10.0.0.1: bytes"),
            OUTPUT.replace("bytes=32 time<1ms TTL=128", "Destination host unreachable."),
        ):
            with self.subTest(text=text):
                self.assertFalse(contains_loopback_ping(text))

    def test_the_profile_adds_one_polled_step_to_the_desktop_steps(self):
        desktop = json.loads(DEFAULT_SCRIPT.read_text())
        ping = json.loads(
            DEFAULT_SCRIPT.with_name("kvm_loopback_ping_interaction_steps.json").read_text())
        step = ping["steps"].pop()
        self.assertEqual(ping, desktop)
        self.assertEqual(step["actions"], [{"type": "ping 127.0.0.1\n"}])
        self.assertGreater(step["wait_seconds"], step["readiness_poll_seconds"])

    def test_the_workflow_offers_the_profile(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        self.assertTrue(re.search(r"options: \[desktop,[^\]]*\bloopback-ping\b[^\]]*\]", workflow))
        self.assertIn("scripts/kvm_loopback_ping_interaction_steps.json", workflow)


if __name__ == "__main__":
    unittest.main()
