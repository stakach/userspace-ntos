"""The guest's network traffic is part of a run's evidence."""

from pathlib import Path
import unittest

from scripts import ci_kvm_smoke
from scripts.ci_kvm_visual_proof import SECOND_GATEWAY_ADDRESS

ROOT = Path(__file__).resolve().parents[2]


class NetworkCaptureTests(unittest.TestCase):
    def test_the_capture_reads_the_adapter_that_run_specs_attaches(self):
        option, value = ci_kvm_smoke.network_capture_arguments("/evidence/net.pcap")
        self.assertEqual(option, "-object")
        self.assertEqual(value, "filter-dump,id=netcapture,netdev=ntnet0,file=/evidence/net.pcap")
        self.assertIn("-netdev user,id=ntnet0",
                      (ROOT / "rust-micro/scripts/run_specs.sh").read_text())

    def test_a_second_card_has_a_network_and_a_capture_of_its_own(self):
        arguments = ci_kvm_smoke.second_card_arguments("pcnet", "/evidence/second.pcap")
        self.assertEqual(arguments[::2], ["-netdev", "-device", "-object"])
        network, card, capture = arguments[1::2]
        self.assertEqual(network, "user,id=ntnet1,net=10.0.3.0/24")
        self.assertTrue(SECOND_GATEWAY_ADDRESS.startswith("10.0.3."))
        self.assertEqual(card, "pcnet,netdev=ntnet1")
        self.assertEqual(
            capture, "filter-dump,id=netcapture1,netdev=ntnet1,file=/evidence/second.pcap")
        workflow = (ROOT / ".github/workflows/native-kvm-smoke.yml").read_text()
        self.assertRegex(workflow, r'second-card\)\s+data_disk_args=\(--second-card "\$SECOND_CARD"\)')
        offered = f"options: [{', '.join(ci_kvm_smoke.SECOND_CARDS)}]"
        self.assertIn(offered, workflow)

    def test_each_boot_keeps_its_own_capture(self):
        workflow = (ROOT / ".github/workflows/native-kvm-smoke.yml").read_text()
        copied = next(line for line in workflow.splitlines()
                      if "for path in native-kvm-smoke.log" in line)
        for capture in (ci_kvm_smoke.NETWORK_CAPTURE, ci_kvm_smoke.SECOND_NETWORK_CAPTURE):
            self.assertIn(f" {capture.name} ", copied)
            for name in (capture.name, f"{capture.stem}-boot1.pcap"):
                self.assertIn(f"            {name}\n", workflow)


if __name__ == "__main__":
    unittest.main()
