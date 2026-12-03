"""Recorded #596 hover repaint must not erase or invent a measured pointer."""

import gzip
import hashlib
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_cursor import prove_cursor_position, prove_stable_hover_arrow
from scripts.ci_kvm_ppm import read_ppm


FIXTURES = Path(__file__).with_name("fixtures") / "cursor_46812112335"
TARGET = (20, 16)  # Original framebuffer (100,261), crop origin (80,245).
CROP_SHA256 = {
    "neutral": "71c23a534a31c1e6fa8ce5f8fb88e61036af07f649bdd560cd84a749fff0469b",
    "aim-1": "a3d0e9cd15e830d69847154b4588a66346cccb47eb495fd8a6573e822119d267",
    "aim-34": "0e6a0e092e16037d5fdfc8a088ca2e35c2d62f1688d11bb960d53a80f6180841",
}


class HoverArrowProofTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.frames = {}
        for name in CROP_SHA256:
            raw = gzip.decompress((FIXTURES / f"{name}.ppm.gz").read_bytes())
            self.assertEqual(hashlib.sha256(raw).hexdigest(), CROP_SHA256[name])
            self.frames[name] = Path(self.directory.name) / f"{name}.ppm"
            self.frames[name].write_bytes(raw)
        self.prior = prove_cursor_position(self.frames["neutral"],
                                           self.frames["aim-1"], TARGET)

    def _modified_hover(self, name, edits):
        width, height, original = read_ppm(self.frames["aim-34"])
        pixels = bytearray(original)
        for x, y, rgb in edits:
            offset = (y * width + x) * 3
            pixels[offset:offset + 3] = bytes(rgb)
        frame = Path(self.directory.name) / f"{name}.ppm"
        frame.write_bytes(f"P6\n{width} {height}\n255\n".encode() + pixels)
        return frame

    def _arrow_white_ink(self):
        width, _height, neutral = read_ppm(self.frames["neutral"])
        _width, _height, aim = read_ppm(self.frames["aim-1"])
        ink = []
        for y in range(TARGET[1], TARGET[1] + 20):
            for x in range(TARGET[0], TARGET[0] + 11):
                offset = (y * width + x) * 3
                if aim[offset:offset + 3] == b"\xff\xff\xff" and neutral[offset:offset + 3] != aim[offset:offset + 3]:
                    ink.append((x, y))
        return ink

    def _prove(self, after):
        return prove_stable_hover_arrow(
            self.frames["neutral"], self.frames["aim-1"], after, TARGET, self.prior)

    def test_recorded_first_aim_measures_target_arrow_and_hover_retains_ink(self):
        self.assertEqual(self.prior.position, TARGET)
        self.assertEqual(self.prior.footprint, (11, 20))
        self.assertGreaterEqual(self.prior.achromatic_pixels, 100)
        self.assertEqual(len(self._arrow_white_ink()), 37)
        hovered = prove_cursor_position(
            self.frames["neutral"], self.frames["aim-34"], TARGET)
        self.assertEqual(hovered.position, TARGET)
        self.assertEqual(hovered.footprint, (11, 20))
        proof = self._prove(self.frames["aim-34"])
        self.assertEqual(proof.position, TARGET)
        self.assertEqual(proof.footprint, (11, 20))
        self.assertEqual(proof.image_sha256,
                         hashlib.sha256(self.frames["aim-34"].read_bytes()).hexdigest())

    def test_first_aim_measures_arrow_through_result_row_hover(self):
        # Boot 2 of KVM 47029593126: the first aim at Command Prompt repainted
        # a 236-pixel-wide result row while a real pointer was visible on it.
        # Use the recorded 11x20 arrow ink to separate that pointer from a
        # selection-only repaint, without committing full desktop captures.
        width, height = 352, 80
        row_left, row_right = 60, 296
        row_top, row_bottom = 20, 60
        target = (180, 30)
        neutral = bytearray(bytes((32, 32, 32)) * (width * height))
        hovered = bytearray(neutral)
        for y in range(row_top, row_bottom):
            for x in range(row_left, row_right):
                offset = (y * width + x) * 3
                neutral[offset:offset + 3] = bytes((45, 45, 45))
                hovered[offset:offset + 3] = bytes((22, 65, 150))

        _source_width, _source_height, source_neutral = read_ppm(self.frames["neutral"])
        _source_width, _source_height, source_aim = read_ppm(self.frames["aim-1"])
        with_arrow = bytearray(hovered)
        arrow_pixels = 0
        for dy in range(20):
            for dx in range(11):
                source_offset = ((16 + dy) * _source_width + 20 + dx) * 3
                before = source_neutral[source_offset:source_offset + 3]
                after = source_aim[source_offset:source_offset + 3]
                if sum(abs(before[channel] - after[channel])
                       for channel in range(3)) > 90:
                    offset = ((target[1] + dy) * width + target[0] + dx) * 3
                    with_arrow[offset:offset + 3] = after
                    arrow_pixels += 1
        self.assertEqual(arrow_pixels, 105)

        def save(name, pixels):
            frame = Path(self.directory.name) / f"{name}.ppm"
            frame.write_bytes(f"P6\n{width} {height}\n255\n".encode() + pixels)
            return frame

        baseline = save("result-neutral", neutral)
        selection_only = save("result-hover-only", hovered)
        visible_arrow = save("result-hover-arrow", with_arrow)
        self.assertIsNone(prove_cursor_position(
            baseline, selection_only, target).position,
            "a highlighted result alone is not a measured pointer")
        proof = prove_cursor_position(baseline, visible_arrow, target)
        self.assertEqual(proof.position, target)
        self.assertEqual(proof.footprint, (11, 20))

        two_arrows = bytearray(with_arrow)
        for dy in range(20):
            for dx in range(11):
                source_offset = ((16 + dy) * _source_width + 20 + dx) * 3
                before = source_neutral[source_offset:source_offset + 3]
                after = source_aim[source_offset:source_offset + 3]
                if sum(abs(before[channel] - after[channel])
                       for channel in range(3)) > 90:
                    offset = ((target[1] + dy) * width + target[0] + 20 + dx) * 3
                    two_arrows[offset:offset + 3] = after
        ambiguous = save("result-hover-two-arrows", two_arrows)
        self.assertIsNone(prove_cursor_position(
            baseline, ambiguous, target).position,
            "two pointing silhouettes cannot authorize either cursor position")

    def test_busy_or_shifted_hover_arrow_refuses(self):
        ink = self._arrow_white_ink()
        busy = self._modified_hover("blue-busy", [(x, y, (20, 60, 190)) for x, y in ink])
        shifted = self._modified_hover("shifted", [
            *((x, y, (20, 60, 190)) for x, y in ink),
            *((x + 5, y, (255, 255, 255)) for x, y in ink),
        ])
        self.assertIsNone(self._prove(busy).position)
        self.assertIsNone(self._prove(shifted).position)

    def test_duplicate_target_local_arrow_ink_refuses_ambiguity(self):
        ink = self._arrow_white_ink()
        ambiguous = self._modified_hover(
            "ambiguous", [(x + 20, y, (255, 255, 255)) for x, y in ink])
        self.assertIsNone(self._prove(ambiguous).position)

    def test_no_prior_measured_arrow_refuses(self):
        unknown = prove_cursor_position(self.frames["aim-1"],
                                        self.frames["aim-1"], TARGET)
        self.assertIsNone(self._prove_with_prior(unknown).position)

    def _prove_with_prior(self, prior):
        return prove_stable_hover_arrow(self.frames["neutral"],
                                        self.frames["aim-1"],
                                        self.frames["aim-34"], TARGET, prior)


if __name__ == "__main__":
    unittest.main()
