"""Pixel geometry of the real Explorer search edit, independent of OCR and win32k.

Both fixtures are unscaled P6 crops of x=[17,72), y=[683,702) from 1024x768
QMP frames. The successful source is run 46778547221's
``search_command_46778547221.ppm.gz`` (raw SHA-256
b8474eb1a08e08759f82016ff1e087519882ceb6522643a5311f9a1c43fb6483).
The failed source is run 47245399605's
``native-kvm-interact-05-command-prompt-search-probe-09.ppm`` (raw SHA-256
62b844846ac27ad6767920d38cf86c762918afb8fd801dba55fd63698a2f3afe).
That run's serial lines 65606-65614 authenticate the seven-character edit batch,
its paired advances, owned shared-table HDC, and settled EndPaint. The frame
nevertheless shows a compact partial query. The crops preserve original pixels.

Set NTOS_SEARCH_QUERY_PIXEL_CROP to a new saved crop to check a later run. The
historical failed crop is a permanent counterexample, not a fixture to replace.
"""

import gzip
import hashlib
import os
from pathlib import Path
import unittest


FIXTURES = Path(__file__).with_name("fixtures")
GOOD = FIXTURES / "search_query_pixels_46778547221.ppm.gz"
FAILED = FIXTURES / "search_query_pixels_47245399605.ppm.gz"
GOOD_SHA256 = "a2a04686b5e5b2bfdc5819fae372fff4bc559e5248643c2eb14cb9673bae7ed4"
FAILED_SHA256 = "4325790e4c829d2eb4e86a56eb595c7a6ee630f57e9d8e4536f4b724d8be6183"

WIDTH = 55
HEIGHT = 19
INK_THRESHOLD = 90  # The original edit background is RGB(30, 30, 30).
# Original-frame x cells 19:25, 25:32, 32:42, 42:52, 52:58, 58:65, 65:71.
# These follow the observed ETO_PDY advances 6, 7, 10, 10, 6, 7, 7.
# Exclude x=71 because the insertion caret blinks independently of text paint.
GLYPHS = (("c", 2, 8), ("o", 8, 15), ("m", 15, 25), ("m", 25, 35),
          ("a", 35, 41), ("n", 41, 48), ("d", 48, 54))


def original_pixels(path, expected_sha256=None):
    raw = gzip.decompress(Path(path).read_bytes())
    if expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError(f"saved search crop changed: {path}")
    header, pixels = raw.split(b"\n255\n", 1)
    if header != b"P6\n55 19" or len(pixels) != WIDTH * HEIGHT * 3:
        raise ValueError(f"not an original 55x19 P6 search crop: {path}")
    return pixels


def glyph_ink(pixels, left, right, row_shift=0):
    return {(x, y) for y in range(4, 15) for x in range(left, right)
            if 0 <= y + row_shift < HEIGHT
            and pixels[((y + row_shift) * WIDTH + x) * 3] > INK_THRESHOLD}


def full_query_geometry(candidate, reference):
    """Return the strongest whole-word alignment's per-glyph pixel Dice scores."""
    best = None
    for row_shift in range(-2, 3):
        scores = []
        for _letter, left, right in GLYPHS:
            expected = glyph_ink(reference, left, right)
            observed = glyph_ink(candidate, left, right, row_shift)
            scores.append(2 * len(expected & observed) / (len(expected) + len(observed)))
        if best is None or sum(scores) > sum(best):
            best = scores
    return best


class SearchQueryPixelGeometryTests(unittest.TestCase):
    def test_candidate_has_full_query_pixel_geometry(self):
        reference = original_pixels(GOOD, GOOD_SHA256)
        candidate_path = Path(os.environ.get("NTOS_SEARCH_QUERY_PIXEL_CROP", GOOD))
        candidate = original_pixels(candidate_path)
        scores = full_query_geometry(candidate, reference)
        self.assertTrue(all(score >= 0.7 for score in scores),
                        f"full 'command' glyph geometry absent in {candidate_path}: "
                        f"{list(zip((letter for letter, _, _ in GLYPHS), scores))}")

    def test_saved_partial_query_is_rejected(self):
        reference = original_pixels(GOOD, GOOD_SHA256)
        partial = original_pixels(FAILED, FAILED_SHA256)
        self.assertLess(min(full_query_geometry(partial, reference)), 0.7)


if __name__ == "__main__":
    unittest.main()
