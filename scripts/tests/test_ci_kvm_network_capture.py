"""The guest's network traffic is part of a run's evidence."""

from pathlib import Path
import unittest

from scripts import ci_kvm_smoke

ROOT = Path(__file__).resolve().parents[2]


class NetworkCaptureTests(unittest.TestCase):
    def test_the_capture_reads_the_adapter_that_run_specs_attaches(self):
        option, value = ci_kvm_smoke.network_capture_arguments("/evidence/net.pcap")
        self.assertEqual(option, "-object")
        self.assertEqual(value, "filter-dump,id=netcapture,netdev=ntnet0,file=/evidence/net.pcap")
        self.assertIn("-netdev user,id=ntnet0",
                      (ROOT / "rust-micro/scripts/run_specs.sh").read_text())

    def test_each_boot_keeps_its_own_capture(self):
        workflow = (ROOT / ".github/workflows/native-kvm-smoke.yml").read_text()
        copied = next(line for line in workflow.splitlines()
                      if "for path in native-kvm-smoke.log" in line)
        self.assertIn(ci_kvm_smoke.NETWORK_CAPTURE.name, copied)
        for name in ("native-kvm-network.pcap", "native-kvm-network-boot1.pcap"):
            self.assertIn(f"            {name}\n", workflow)


if __name__ == "__main__":
    unittest.main()
