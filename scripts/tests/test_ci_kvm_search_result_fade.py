"""KVM 51739761355 boot 2: the frame caught the Start menu row while its highlight faded in."""

import gzip
import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest

from scripts.ci_kvm_interaction import InteractionRunner, parse_script
from scripts.ci_kvm_visual_proof import (VisualProof,
                                         prove_hovered_command_prompt_search_result)

# The wallpaper around the menu is one flat color to keep the recorded frames small.
FIXTURE = Path(__file__).parent / "fixtures" / "result_hover_fade_51739761355"
ROW_BORDER = ((7, 240), (243, 240), (7, 263), (243, 263))


@unittest.skipUnless(shutil.which("tesseract"), "requires the CI OCR dependency")
class HighlightFadeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for label in ("neutral", "aim"):
            (self.root / f"{label}.ppm").write_bytes(
                gzip.decompress((FIXTURE / f"{label}.ppm.gz").read_bytes()))

    def prove(self, name="aim.ppm"):
        before = self.root / "neutral.ppm"
        return prove_hovered_command_prompt_search_result(
            before, hashlib.sha256(before.read_bytes()).hexdigest(), self.root / name)

    def altered(self, points, color):
        data = (self.root / "aim.ppm").read_bytes().split(b"\n", 3)
        width, pixels = int(data[1].split()[0]), bytearray(data[3])
        for x, y in points:
            pixels[(y * width + x) * 3:(y * width + x) * 3 + 3] = bytes(color)
        (self.root / "altered.ppm").write_bytes(b"\n".join(data[:3]) + b"\n" + bytes(pixels))
        return self.prove("altered.ppm")

    def test_a_highlight_near_the_end_of_its_fade_proves_the_row(self):
        proof = self.prove()
        self.assertTrue(proof.passed, proof.error)

    def test_colors_off_the_fade_are_refused(self):
        # One border point of another color, or a border and fill at different moments.
        self.assertFalse(self.altered(ROW_BORDER[:1], (134, 100, 168)).passed)
        self.assertFalse(self.altered(ROW_BORDER, (104, 141, 178)).passed)
        self.assertFalse(self.altered(ROW_BORDER, (43, 43, 43)).passed)


class QueryDismissalTests(unittest.TestCase):
    """The menu's first Escape clears a typed query; only the next one closes the menu."""

    def escapes_after_rearm(self, name):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0, "steps": [
            {"name": step, "actions": [{"key": ["ret"]}], "wait_seconds": 60}
            for step in ("start-menu", "search-focus", "command-prompt-search", "command-prompt")]})
        sent = []
        with tempfile.TemporaryDirectory() as directory:
            runner = InteractionRunner(
                script, sent.extend, lambda _name: None, Path(directory) / "log.jsonl",
                clock=lambda: 0.0,
                checks={"start-menu-dismissed": lambda frame: VisualProof(False, image_name=frame)})
            runner.index = [step.name for step in script.steps].index(name)
            runner._rearm_search_sequence("frame.ppm", "start-menu", "test", close_menu=True)
        keys = [event["data"] for events, _pause in sent for event in events]
        return sum(key["down"] and key["key"]["data"] == "esc" for key in keys)

    def test_a_typed_query_takes_two_escapes(self):
        self.assertEqual(self.escapes_after_rearm("command-prompt"), 2)
        self.assertEqual(self.escapes_after_rearm("command-prompt-search"), 2)

    def test_an_empty_query_takes_one_escape(self):
        self.assertEqual(self.escapes_after_rearm("search-focus"), 1)


if __name__ == "__main__":
    unittest.main()
