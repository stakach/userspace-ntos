import json
import re
import unittest
from pathlib import Path

from scripts.ci_kvm_interaction import DEFAULT_SCRIPT
from scripts.ci_kvm_visual_proof import (
    GATEWAY_ADDRESS, LOOPBACK_ADDRESS, SECOND_GATEWAY_ADDRESS, contains_ping)

PROFILES = {"loopback-ping": LOOPBACK_ADDRESS, "gateway-ping": GATEWAY_ADDRESS,
            "second-card": SECOND_GATEWAY_ADDRESS}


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

    def test_a_reply_that_ocr_splits_after_from_passes(self):
        # Run 52092958003: the pointer covers the first reply, and the others are cut in two.
        text = ("Reply fron\n\n1.0.2.2: bytes=32 time=1ms\n\n255\n\n"
                + "Reply from\n\n10.0.2.2: bytes=32 time=2ms\n\n255\n\n" * 3
                + "Ping statistics for 10.0.2.2:\n\n"
                "Packets: Sent = 4, Received = 4, Lost @ (0% loss),\n")
        self.assertTrue(contains_ping(text, GATEWAY_ADDRESS))
        self.assertFalse(contains_ping(text.replace("Received = 4", "Received = 3"), GATEWAY_ADDRESS))
        self.assertFalse(contains_ping(text, LOOPBACK_ADDRESS))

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

    def test_the_second_card_asks_for_its_own_address(self):
        """KVM 52801500326: while neither card has an address, the guest sends the DHCP requests
        of both through the first, so the second got an address of the wrong network."""
        path = Path(__file__).resolve().parents[1] / script("second-card")
        typed = [action["type"] for step in json.loads(path.read_text())["steps"]
                 for action in step["actions"] if "type" in action]
        asked = ['ipconfig /release "Network Connection 2"\n',
                 'ipconfig /renew "Network Connection 2"\n']
        self.assertEqual([text for text in typed if text in asked], asked)
        self.assertLess(typed.index(asked[1]), typed.index("ping 10.0.3.2\n"))

    def test_the_workflow_offers_the_profiles(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        options = re.search(r"options: \[(desktop,[^\]]*)\]", workflow)[1].split(", ")
        for profile in PROFILES:
            self.assertIn(profile, options)
            self.assertIn(f"scripts/{script(profile)}", workflow)


if __name__ == "__main__":
    unittest.main()
