import gzip
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import ci_kvm_console_text as console_text
from scripts import ci_kvm_visual_proof as visual

FIXTURES = Path(__file__).parent / "fixtures"
DIRECTORY = "console_glass_53131441657/directory.ppm.gz"
TEXT = r"""LiberNT [Version 0.4.17-amd64-dev 20261013-8e478a2]
(C) Copyright 2026 LiberNT Team.
(C) Copyright 1996-2026 ReactOS Team.

C:\Users\User>ver

Microsoft Windows [Version 10.0.26100.1]

C:\Users\User>md basicproof

C:\Users\User>dir basicproof

 Directory of C:\Users\User\basicproof

01/01/1601  12:00 AM    <DIR>          .
01/01/1601  12:00 AM    <DIR>          ..
               0 File(s)              0 bytes
               2 Dir(s)     415,794,688 bytes free

C:\Users\User>
"""


class ConsoleTextTests(unittest.TestCase):
    def image(self, name, *changes):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        frame = bytearray(gzip.decompress((FIXTURES / name).read_bytes()))
        header = len(frame) - 1024 * 768 * 3
        for x, y, color in changes:
            frame[header + (y * 1024 + x) * 3:header + (y * 1024 + x + 1) * 3] = bytes(color)
        path = Path(directory.name) / "console.ppm"
        path.write_bytes(frame)
        return path

    def test_a_glass_console_is_read_exactly(self):
        # OCR read these dots and zeros differently in every look of KVM 53131441657.
        self.assertEqual(visual._console_texts(self.image(DIRECTORY)), (TEXT,))

    def test_text_is_proved_without_ocr(self):
        image = self.image(DIRECTORY)
        with patch.object(visual.subprocess, "run", side_effect=AssertionError("OCR used")):
            proof = visual.prove_basicproof_directory(image)
        self.assertTrue(proof.passed, proof.error)
        self.assertEqual(proof.ocr_text, TEXT)

    def test_text_over_bright_wallpaper_is_read(self):
        # KVM 53131436417: the wallpaper shines through the lower left of the window.
        text, = visual._console_texts(self.image(
            "console_glass_53131436417/processes.ppm.gz"))
        self.assertNotIn(console_text.UNKNOWN, text)
        self.assertEqual(text.splitlines()[-5:], [
            "conhost.exe                    880           1     12,492 K",
            "charmap.exe                   1060           1     12,460 K",
            "tasklist.exe                  1248           1      4,464 K",
            "", r"C:\Users\User>"])

    def test_the_shine_of_the_wallpaper_is_no_text(self):
        # KVM 53136202717: bright wallpaper behind the lower right corner of the window.
        text, = visual._console_texts(self.image("console_glass_53136202717/corner.ppm.gz"))
        self.assertTrue(text.endswith("\n\nC:\\Users\\User>md basicproof\n"), text)

    def test_a_character_touching_the_title_bar_does_not_move_the_text(self):
        # KVM 53138858320: what is left of two underscores in the console's first row.
        image = self.image("console_glass_53138858320/attrib.ppm.gz")
        self.assertEqual(visual._consoles_of(image), ((153, 152, 823, 592),))
        proof = visual.prove_readonly_attribute(image, "basicproof.txt", readonly=False)
        self.assertTrue(proof.passed, proof.error)
        self.assertIn("ATTRIB [+R | -R] [+A | -A] [+S | -S] [+H | -H] file ...\n", proof.ocr_text)
        self.assertNotIn(console_text.UNKNOWN, proof.ocr_text)

    def test_a_character_touching_the_title_bar_does_not_hide_the_console(self):
        # KVM 53217754375: such an underscore lies where the search looks for the seam.
        image = self.image("console_glass_53217754375/attrib.ppm.gz")
        self.assertEqual(visual._consoles_of(image), ((65, 64, 735, 504),))
        text, = visual._console_texts(image)
        self.assertTrue(text.startswith("CHILD_STDOUT_OK\n"), text)
        self.assertTrue(text.rstrip().endswith("A          C:\\Users\\User\\basicproof.txt"), text)

    def test_a_covered_character_is_unknown(self):
        (left, top), = visual._console_text_origins(*visual.read_ppm(self.image(DIRECTORY)))
        # Something bright in the middle of the first line's "L".
        covered = self.image(DIRECTORY, *((left + x, top + y, (255, 255, 255))
                                          for x in range(3, 7) for y in range(4, 9)))
        first = visual._console_texts(covered)[0].splitlines()[0]
        self.assertEqual(first[0], console_text.UNKNOWN)
        self.assertEqual(first[1:], TEXT.splitlines()[0][1:])

    def test_a_neighbor_may_reach_into_the_edge_of_a_cell(self):
        (left, top), = visual._console_text_origins(*visual.read_ppm(self.image(DIRECTORY)))
        touched = self.image(DIRECTORY, *((left + 8 + x, top + 6, (255, 255, 255))
                                          for x in (0, 7)))
        self.assertEqual(visual._console_texts(touched), (TEXT,))

    def test_each_character_has_its_own_pixels(self):
        font = json.loads(Path(console_text.__file__).with_name(
            "ci_kvm_console_font.json").read_text())
        self.assertEqual(len(set(font.values())), len(font))
        for character, pixels in font.items():
            self.assertEqual(len(pixels), 32, character)
            self.assertEqual(console_text._character(int(pixels, 16), 0), character)


if __name__ == "__main__":
    unittest.main()
