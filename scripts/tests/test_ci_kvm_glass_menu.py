import gzip
import hashlib
import shutil
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from scripts.ci_kvm_visual_proof import (
    _contains_start_search_edit_surface, locate_start_search_edit,
    VisualProof, prove_command_prompt_search_result, prove_foreground_console_present,
    prove_hovered_command_prompt_search_result, prove_same_start_search_surface,
    prove_ready_prompt, prove_start_menu_dismissed, prove_ver_input,
)

FIXTURE = Path(__file__).parent / "fixtures" / "start_menu_glass_53120460504"
MISREAD = Path(__file__).parent / "fixtures" / "console_glass_53127718789"
CONSOLES = Path(__file__).parent / "fixtures" / "console_glass_53118992179"
SEARCH_EDIT = (12, 678, 239, 708)


class GlassStartMenuTests(unittest.TestCase):
    """The Start menu that the compositor draws (#1527).

    `menu` is from KVM 53120460504, `menu-over-console` from 53118992179, where the startup
    console is visible through the menu. In `result` and `result-hovered`, both from 53123137191, the
    menu shows a search result. Everything outside the menu is one flat color.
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

    def test_a_remaining_menu_is_not_dismissed(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("menu", "menu-over-console"):
                path = Path(directory) / f"{name}.ppm"
                path.write_bytes(b"".join(self.frame(name)))
                self.assertFalse(prove_start_menu_dismissed(path).passed, name)

    def test_the_selected_result_is_proved_under_the_pointer(self):
        with tempfile.TemporaryDirectory() as directory:
            before, after = (Path(directory) / f"{name}.ppm"
                             for name in ("result", "result-hovered"))
            for path in (before, after):
                path.write_bytes(b"".join(self.frame(path.stem)))
            digest = hashlib.sha256(before.read_bytes()).hexdigest()
            # Only the pixels are judged here, not what the local OCR reads.
            read = patch.multiple(
                "scripts.ci_kvm_visual_proof",
                prove_command_prompt_search_result=lambda image: VisualProof(
                    True, image_name=image.name, image_sha256=digest),
                _prove_exact_command_query=lambda _image, result: result)
            read.start()
            self.addCleanup(read.stop)
            proof = prove_hovered_command_prompt_search_result(before, digest, after)
            self.assertTrue(proof.passed, proof.error)
            for color in ((43, 68, 113), (104, 141, 178), (0, 0, 0)):
                after.write_bytes(b"".join(
                    self.frame("result-hovered", ((8, 241, 243, 262), color))))
                self.assertFalse(prove_hovered_command_prompt_search_result(
                    before, digest, after).passed, color)


class GlassConsoleTests(unittest.TestCase):
    """Consoles over the wallpaper, as glass.

    `active` and `inactive` are the startup console of KVM 53118992179, `ver-input` is the
    Command Prompt of 53125299914, whose frame and scroll bar were read as characters.
    """

    @unittest.skipUnless(shutil.which("tesseract"), "requires the CI OCR dependency")
    def test_a_typed_command_is_read_without_the_window_frame(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "console.ppm"
            image.write_bytes(gzip.decompress((CONSOLES / "ver-input.ppm.gz").read_bytes()))
            proof = prove_ver_input(image)
            self.assertTrue(proof.passed, proof.ocr_text)

    @unittest.skipUnless(shutil.which("tesseract"), "requires the CI OCR dependency")
    def test_text_misread_on_the_whole_screen_is_read_from_its_own_window(self):
        # KVM 53127718789: among the desktop's words the console's title was lost in one boot
        # and the first search result in the other.
        with tempfile.TemporaryDirectory() as directory:
            for name, prove in (("ready", prove_ready_prompt),
                                ("result", prove_command_prompt_search_result)):
                image = Path(directory) / f"{name}.ppm"
                image.write_bytes(gzip.decompress((MISREAD / f"{name}.ppm.gz").read_bytes()))
                with self.subTest(name=name):
                    proof = prove(image)
                    self.assertTrue(proof.passed, proof.ocr_text)
            self.assertFalse(prove_ready_prompt(image).passed, "a search result is no console")

    def test_an_active_and_an_inactive_console_are_found(self):
        for name in ("active", "inactive"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                image = Path(directory) / "console.ppm"
                image.write_bytes(gzip.decompress((CONSOLES / f"{name}.ppm.gz").read_bytes()))
                self.assertTrue(prove_foreground_console_present(image).passed)
                self.assertTrue(prove_start_menu_dismissed(image).passed)


if __name__ == "__main__":
    unittest.main()
