import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci_kvm_data_disk import PROOF_FILE, PROOF_FILE_SIZE, make_udf_disc

BLOCK = 2048
HAVE_TOOLS = all(shutil.which(tool) for tool in ("genisoimage", "7z"))


class UdfVolumeTests(unittest.TestCase):
    @unittest.skipUnless(HAVE_TOOLS, "needs genisoimage and 7zip")
    def test_only_a_udf_reader_finds_the_file(self):
        with tempfile.TemporaryDirectory() as directory:
            disc = Path(directory) / "disc.iso"
            make_udf_disc(disc)
            marks = [disc.read_bytes()[block * BLOCK + 1:][:5] for block in range(16, 32)]
            self.assertIn(b"NSR02", marks)

            def listing(kind):
                return subprocess.run(["7z", "l", f"-t{kind}", str(disc)], check=True,
                                      capture_output=True, text=True).stdout

            self.assertRegex(listing("udf"), rf"\s{PROOF_FILE_SIZE}\s.*\b{re.escape(PROOF_FILE)}")
            self.assertNotRegex(listing("iso"), re.compile(re.escape(PROOF_FILE), re.IGNORECASE))

    def test_the_workflow_offers_the_profile(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/native-kvm-smoke.yml").read_text()
        options = re.search(r"options: \[(desktop,[^\]]*)\]", workflow)[1].split(", ")
        self.assertIn("udf-volume", options)
        self.assertIn("--file-system udf native-kvm-data-disk.iso", workflow)
        self.assertIn(" genisoimage ", workflow)


if __name__ == "__main__":
    unittest.main()
