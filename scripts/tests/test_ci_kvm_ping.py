import json
import re
import unittest
from pathlib import Path

from scripts.ci_kvm_interaction import DEFAULT_SCRIPT
from scripts.ci_kvm_visual_proof import GATEWAY_ADDRESS, LOOPBACK_ADDRESS, contains_ping

PROFILES = {"loopback-ping": LOOPBACK_ADDRESS, "gateway-ping": GATEWAY_ADDRESS}


def reply(address):
    return f"Reply from {address}: bytes=32 time<1ms TTL=128\n"


def output(address):
    return (f"C:\\Users\\User>ping {address}\n\nPinging {address} with 32 bytes of data:\n\n"
            + reply(address) * 4 + f"\nPing statistics for {address}:\n"
            "    Packets: Sent = 4, Received = 4, Lost 0 (0% loss),\n")


def script(profile):
    return f"kvm_{profile.replace('-', '_')}_interaction_steps.json"


class PingTests(unittest.TestCase):
    def test_four_answered_requests_pass(self):
        for address in PROFILES.values():
            self.assertTrue(contains_ping(output(address), address))
            self.assertTrue(contains_ping(output(address).replace("Lost 0", "Lost O"), address))

    def test_anything_less_fails(self):
        for address in PROFILES.values():
            answered = output(address)
            for text in (
                answered.split("Reply")[0],
                answered.split("Ping statistics")[0],
                answered.replace(reply(address), "Request timed out.\n"),
                answered.replace("Received = 4, Lost 0 (0%", "Received = 3, Lost 1 (25%"),
                answered.replace(f"{address}: bytes", "10.0.0.1: bytes"),
                answered.replace("bytes=32 time<1ms TTL=128", "Destination host unreachable."),
            ):
                with self.subTest(text=text):
                    self.assertFalse(contains_ping(text, address))

    def test_the_profiles_end_the_desktop_steps_with_a_polled_ping(self):
        desktop = json.loads(DEFAULT_SCRIPT.read_text())["steps"]
        for profile, address in PROFILES.items():
            steps = json.loads(DEFAULT_SCRIPT.with_name(script(profile)).read_text())["steps"]
            self.assertEqual(steps[:len(desktop)], desktop)
            self.assertEqual(steps[-1]["name"], profile)
            self.assertEqual(steps[-1]["actions"], [{"type": f"ping {address}\n"}])
            self.assertGreater(steps[-1]["wait_seconds"], steps[-1]["readiness_poll_seconds"])

    def test_the_workflow_offers_the_profiles(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        options = re.search(r"options: \[(desktop,[^\]]*)\]", workflow)[1].split(", ")
        for profile in PROFILES:
            self.assertIn(profile, options)
            self.assertIn(f"scripts/{script(profile)}", workflow)


if __name__ == "__main__":
    unittest.main()
