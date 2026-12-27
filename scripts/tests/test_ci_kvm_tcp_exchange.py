import json
import re
import unittest
from pathlib import Path

from scripts.ci_kvm_interaction import DEFAULT_SCRIPT
from scripts.ci_kvm_visual_proof import (LOOKUP_NAME, LOOPBACK_ADDRESS, contains_daytime,
                                         contains_lookup)

SCRIPT = DEFAULT_SCRIPT.with_name("kvm_tcp_exchange_interaction_steps.json")
LOOKUP = """C:\\Users\\User>nslookup example.com
Server:  in-addr.arpa
Address:  10.0.2.3

Non-authoritative answer:
Name:    example.com
Address:  104.20.23.154
"""
TELNET = """C:\\Users\\User>telnet 127.0.0.1 13
Telnet Win32 v2.1b2, Copyright (C) 2000 Paul Brannan
Trying 127.0.0.1:13...
Connected to 127.0.0.1. Escape key is ALT-].
"""
TIME = "Sun Dec 27 12:30:59 2026\n"


class TcpExchangeTests(unittest.TestCase):
    def test_an_answered_lookup_passes(self):
        self.assertTrue(contains_lookup(LOOKUP, LOOKUP_NAME))
        self.assertTrue(contains_lookup(LOOKUP.replace("\n", "\n\n"), LOOKUP_NAME))

    def test_a_lookup_without_an_address_of_the_name_fails(self):
        for text in (LOOKUP.split("Non-")[0], LOOKUP.split("Address:  104")[0],
                     LOOKUP.replace("Name:    example.com", "Name:    example.org")):
            with self.subTest(text=text):
                self.assertFalse(contains_lookup(text, LOOKUP_NAME))

    def test_a_received_time_passes(self):
        self.assertTrue(contains_daytime(TELNET + TIME, LOOPBACK_ADDRESS))

    def test_a_connection_without_data_fails(self):
        for text in (TELNET, TIME + TELNET, TELNET.replace(" 13\n", " 17\n") + TIME, TIME):
            with self.subTest(text=text):
                self.assertFalse(contains_daytime(text, LOOPBACK_ADDRESS))

    def test_the_profile_ends_the_desktop_steps_with_polled_exchanges(self):
        desktop = json.loads(DEFAULT_SCRIPT.read_text())["steps"]
        steps = json.loads(SCRIPT.read_text())["steps"]
        self.assertEqual(steps[:len(desktop)], desktop)
        self.assertEqual([step["name"] for step in steps[-2:]], ["udp-lookup", "tcp-daytime"])
        self.assertEqual(steps[-2]["actions"], [{"type": f"nslookup {LOOKUP_NAME}\n"}])
        self.assertEqual(steps[-1]["actions"], [{"type": f"telnet {LOOPBACK_ADDRESS} 13\n"}])
        for step in steps[-2:]:
            self.assertGreater(step["wait_seconds"], step["readiness_poll_seconds"])

    def test_the_workflow_offers_the_profile(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        options = re.search(r"options: \[(desktop,[^\]]*)\]", workflow)[1].split(", ")
        self.assertIn("tcp-exchange", options)
        self.assertIn(f"scripts/{SCRIPT.name}", workflow)


if __name__ == "__main__":
    unittest.main()
