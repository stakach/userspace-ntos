import gzip
import hashlib
import tempfile
import unittest
from pathlib import Path

from scripts.ci_kvm_visual_proof import (
    _contains_start_search_edit_surface, locate_start_search_edit, prove_same_start_search_surface,
)

FIXTURE = Path(__file__).parent / "fixtures" / "start_menu_glass_53120460504"
SEARCH_EDIT = (12, 678, 239, 708)


class GlassStartMenuTests(unittest.TestCase):
    """The Start menu that the compositor draws (#1527).

    `menu` is from KVM 53120460504, `menu-over-console` from 53118992179, where the startup
    console is visible through the menu. Everything outside the menu is black.
    """

    def frame(self, name, *changes):
        header, pixels = gzip.decompress((FIXTURE / f"{name}.ppm.gz").read_bytes()).split(
            b"255\n", 1)
        pixels = bytearray(pixels)
        for (left, top, right, bottom), color in changes:
            for y in range(top, bottom):
                pixels[(y * 1024 + left) * 3:(y * 1024 + right) * 3] = (
                    bytes(color) * (right - left))
        return header + b"255\n", bytes(pixels)

    def located(self, name, *changes):
        return locate_start_search_edit(1024, 768, self.frame(name, *changes)[1])

    def test_the_edit_is_found_through_any_tint(self):
        for name in ("menu", "menu-over-console"):
            with self.subTest(name=name):
                self.assertEqual(self.located(name), SEARCH_EDIT)
                self.assertTrue(_contains_start_search_edit_surface(
                    1024, 768, self.frame(name)[1], SEARCH_EDIT))

    def test_a_covered_menu_is_refused(self):
        for label, area in (
            ("left part", (0, 560, 260, 768)),
            ("upper part", (200, 230, 440, 400)),
            ("right edge", (400, 600, 440, 660)),
            ("click point", (90, 680, 110, 700)),
            ("edit border", (12, 678, 239, 679)),
        ):
            for color in ((0, 0, 0), (240, 240, 240), (4, 69, 150)):
                with self.subTest(label=label, color=color):
                    self.assertIsNone(self.located("menu", (area, color)))

    def test_a_change_behind_the_glass_keeps_the_same_edit(self):
        with tempfile.TemporaryDirectory() as directory:
            before, after = (Path(directory) / f"{name}.ppm"
                             for name in ("menu-over-console", "menu"))
            for path in (before, after):
                path.write_bytes(b"".join(self.frame(path.stem)))
            proof = prove_same_start_search_surface(
                before, hashlib.sha256(before.read_bytes()).hexdigest(), after)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.search_rect, SEARCH_EDIT)


if __name__ == "__main__":
    unittest.main()
