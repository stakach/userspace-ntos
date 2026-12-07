"""Recorded KVM pointer drift from mainline run 45184256752.

Fixtures are x=32..43, y=430..509 crops of the original step-4/step-5 PPMs.
Original boot-1 hashes: c38c1a6fc1226a65d4a8faeef2b33aeb8ca7f3b463cedcf1db2012ac4167873f
and ba1e252025781f2aecdb67d2330541b5a4192958bd05ece806d342b3e0a22a98.
Original boot-2 hashes: 4fc5e271ea947425b90789330b00e3ccbe62132834e04ac2acabf95dda0067ee
and b77ffca21cbb03e0eb00bdb9d05116a60e5e3a6b5fd2a0b980aaa4871ee34489.
The uncut PPMs stay with the KVM run evidence.
"""

import gzip
import hashlib
import sys
from pathlib import Path
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ci_kvm_cursor import measure_cursor_hotspot, cursor_is_at_target, prove_cursor_position
from ci_kvm_ppm import read_ppm


FIXTURES = Path(__file__).with_name("fixtures") / "cursor_45184256752"
OUTSIDE_RADIUS = Path(__file__).with_name("fixtures") / "cursor_45233851099"
ACCELERATED_OVERSHOOT = Path(__file__).with_name("fixtures") / "cursor_46031955425"
CHANGING_ARTWORK = Path(__file__).with_name("fixtures") / "cursor_46207536394"
ANIMATED_BUSY = Path(__file__).with_name("fixtures") / "cursor_46210878658"
SEARCH_IBEAM = Path(__file__).with_name("fixtures")
LOW_CONTRAST_SEARCH_IBEAM = SEARCH_IBEAM / "search_ibeam_46775189670"
ICON_SELECTION = Path(__file__).with_name("fixtures") / "icon_selection_45196431411"
LOW_GAIN = Path(__file__).with_name("fixtures") / "cursor_46217025324"
CHANGING_START_DESKTOP = Path(__file__).with_name("fixtures") / "cursor_47175175535"
LOW_GAIN_SHA256 = {
    "neutral": "d6481e90d3f4626915b58270c18547f5c9516408f450be417fe91b50b2c09690",
    "aim-1": "fcfa8246f978c47b7054a25c2976175737430c869e2d29c8319e3eb7a169534e",
    "aim-36": "b2fec4dec875292dec4f61cb35d6c98f3970c483dbe1b9d35026a76341ab9558",
}
TARGET = (37, 470)
ORIGIN = (32, 430)


class CursorProofTests(unittest.TestCase):
    def test_recorded_start_arrow_lost_against_changing_desktop_baseline(self):
        # KVM 47175175535, crop x=0..159/y=610..767 from the exact saved frames.
        # The cursor remains visibly off Start at (64,710), but later desktop
        # repaint makes neutral-to-aim differencing unmeasurable. No target proof.
        digests = {
            "neutral": "38e0a66ac4dcaff12963be74dc354ed1c195e563568b8e403175d7c04d2eeefb",
            "aim-20": "71b0e8b366b41db0fb307437afd447168623e4f8c52629c2fa43a2a4e093cbee",
            "aim-21": "4f04a6b8d172fa17ba7c587fa944f2a8e5664389d48b709dac4725ec10401808",
        }
        with tempfile.TemporaryDirectory() as directory:
            frames = {}
            for label, digest in digests.items():
                raw = gzip.decompress((CHANGING_START_DESKTOP / f"{label}.ppm.gz").read_bytes())
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                frame = Path(directory) / f"{label}.ppm"
                frame.write_bytes(raw)
                frames[label] = frame
            target = (28, 133)
            measured = prove_cursor_position(frames["neutral"], frames["aim-20"], target)
            self.assertEqual(measured.position, (64, 100))
            self.assertEqual(measured.footprint, (11, 20))
            self.assertFalse(cursor_is_at_target(measured.position, target))
            self.assertIsNone(prove_cursor_position(
                frames["neutral"], frames["aim-21"], target).position)

    def test_recorded_low_contrast_search_ibeam_is_measured_without_placeholder_noise(self):
        # KVM 46775189670: the black I-beam changes an RGB(30,30,30) search
        # background by exactly 30 per channel. Its two settled frames agree,
        # although placeholder glyphs elsewhere in the edit change too.
        digests = {
            "neutral": "493ca449a0acf6a585316470d8ec9af353b1ceab23a7490a34db169ae157f190",
            "aim1": "ce632936f1e154d5070cfa8c7df35e432da8ec43e15aa21586dda707d39c9e30",
            "aim2": "5d8f00587bbf3f1b1ba782391bb3fcbc77106d56b4af1f13c0a3e7a32908c5c1",
            "aim3": "5d8f00587bbf3f1b1ba782391bb3fcbc77106d56b4af1f13c0a3e7a32908c5c1",
        }
        from ci_kvm_cursor import prove_text_cursor_position
        with tempfile.TemporaryDirectory() as directory:
            frames = {}
            for name, digest in digests.items():
                raw = gzip.decompress((LOW_CONTRAST_SEARCH_IBEAM / f"{name}.ppm.gz").read_bytes())
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                frame = Path(directory) / f"{name}.ppm"
                frame.write_bytes(raw)
                frames[name] = frame
            proof = prove_text_cursor_position(
                frames["neutral"], frames["aim2"], frames["aim3"], (24, 24))
            self.assertEqual(proof.position, (24, 24))
            self.assertEqual(proof.footprint, (7, 16))
            self.assertIsNone(prove_text_cursor_position(
                frames["neutral"], frames["aim1"], frames["aim1"], (24, 24)).position)

    def test_recorded_search_ibeam_requires_stable_achromatic_shape(self):
        # KVM 46747425432: precheck5 was taken before the pointer reached the
        # Start search edit. Aim 2 and aim 3 show the same small I-beam at the
        # requested local hotspot (90,15), while a separate caret blinks.
        digests = {
            "precheck5": "48331e66f01798e24758e8f8445a24bf58a2893d9284ac15682bbcce1c6b9ad5",
            "aim2": "1558886e605ad8d476b96119fa61f37891f96152b08536fa4b5238e1cc957b76",
            "aim3": "2bf34ada8247786ae67c6cbf1c848e209ef74b2f95e8ac18b5750b50e1d28253",
        }
        with tempfile.TemporaryDirectory() as directory:
            frames = {}
            pixels = {}
            for name, digest in digests.items():
                raw = gzip.decompress(
                    (SEARCH_IBEAM / f"search_focus_{name}_46747425432.ppm.gz").read_bytes())
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                frame = Path(directory) / f"{name}.ppm"
                frame.write_bytes(raw)
                width, height, pixels[name] = read_ppm(frame)
                self.assertEqual((width, height), (120, 35))
                frames[name] = frame

            for name in ("aim2", "aim3"):
                changed = []
                for y in range(8, 24):
                    for x in range(87, 94):
                        offset = (y * 120 + x) * 3
                        old = pixels["precheck5"]
                        new = pixels[name]
                        if sum(abs(old[offset + channel] - new[offset + channel])
                               for channel in range(3)) > 30:
                            self.assertLess(max(new[offset:offset + 3])
                                            - min(new[offset:offset + 3]), 40)
                            changed.append((x, y))
                self.assertEqual(len(changed), 35)
                self.assertEqual((min(x for x, _ in changed),
                                  min(y for _, y in changed),
                                  max(x for x, _ in changed),
                                  max(y for _, y in changed)), (87, 8, 93, 23))

            # The text-edit-specific proof must use both settled frames. It
            # must not lower the generic pointing-arrow threshold.
            from ci_kvm_cursor import prove_text_cursor_position
            proof = prove_text_cursor_position(
                frames["precheck5"], frames["aim2"], frames["aim3"], (90, 15))
            self.assertEqual(proof.position, (90, 15))
            self.assertEqual(proof.footprint, (7, 16))
            self.assertEqual(proof.achromatic_pixels, 35)
            self.assertTrue(cursor_is_at_target(proof.position, (90, 15)))

    def test_text_cursor_proof_refuses_unchanged_and_blue_busy_frames(self):
        from ci_kvm_cursor import prove_text_cursor_position
        with tempfile.TemporaryDirectory() as directory:
            neutral = Path(directory) / "neutral.ppm"
            neutral.write_bytes(gzip.decompress(
                (SEARCH_IBEAM / "search_focus_precheck5_46747425432.ppm.gz").read_bytes()))
            self.assertIsNone(prove_text_cursor_position(
                neutral, neutral, neutral, (90, 15)).position)
        self.assertIsNone(prove_text_cursor_position(
            ANIMATED_BUSY / "baseline.ppm", ANIMATED_BUSY / "busy.ppm",
            ANIMATED_BUSY / "busy.ppm", (25, 30)).position)

    def test_recorded_low_gain_arrow_is_acquired_before_correction(self):
        # KVM 46217025324 pinned the cursor at (0,767), then requested
        # (925,100). The guest settled at (195,626), outside target-local
        # search. The exact saved frames also contain unrelated UI changes.
        with tempfile.TemporaryDirectory() as directory:
            frames = {}
            for name in ("neutral", "aim-1", "aim-36"):
                frame = Path(directory) / f"{name}.ppm"
                pixels = gzip.decompress((LOW_GAIN / f"{name}.ppm.gz").read_bytes())
                self.assertEqual(hashlib.sha256(pixels).hexdigest(), LOW_GAIN_SHA256[name])
                frame.write_bytes(pixels)
                frames[name] = frame
            for name in ("aim-1", "aim-36"):
                proof = prove_cursor_position(frames["neutral"], frames[name],
                                              (925, 100), neutral=(0, 767))
                self.assertEqual(proof.position, (195, 626))
                self.assertEqual(proof.footprint, (11, 21))
                self.assertGreaterEqual(proof.achromatic_pixels, 100)
                self.assertFalse(cursor_is_at_target(proof.position, (925, 100)))
            unchanged = prove_cursor_position(frames["aim-1"], frames["aim-36"],
                                              (925, 100), neutral=(0, 767))
            self.assertIsNone(unchanged.position,
                              "desktop changes without cursor motion are not an aim")
            width, height, pixels = read_ppm(frames["aim-1"])
            ambiguous = bytearray(pixels)
            # Duplicate the exact pointing arrow into a second point on the
            # motion corridor. Two plausible cursors cannot authorize input.
            for row in range(21):
                source = ((626 + row) * width + 195) * 3
                destination = ((478 + row) * width + 400) * 3
                ambiguous[destination:destination + 33] = pixels[source:source + 33]
            duplicate = Path(directory) / "ambiguous.ppm"
            duplicate.write_bytes(f"P6\n{width} {height}\n255\n".encode() + ambiguous)
            uncertain = prove_cursor_position(frames["neutral"], duplicate,
                                              (925, 100), neutral=(0, 767))
            self.assertIsNone(uncertain.position,
                              "two valid arrow candidates must fail closed")
            target_change = bytearray(pixels)
            for row in range(21):
                source = ((626 + row) * width + 195) * 3
                destination = ((100 + row) * width + 925) * 3
                target_change[destination:destination + 33] = pixels[source:source + 33]
            target_decoy = Path(directory) / "target-decoy.ppm"
            target_decoy.write_bytes(f"P6\n{width} {height}\n255\n".encode()
                                     + target_change)
            target_uncertain = prove_cursor_position(
                frames["neutral"], target_decoy, (925, 100), neutral=(0, 767))
            self.assertIsNone(target_uncertain.position,
                              "target-local UI change cannot hide a real corridor arrow")

    def test_recorded_boot1_click_was_on_target(self):
        position = measure_cursor_hotspot(FIXTURES / "boot1-before.ppm",
                                          FIXTURES / "boot1-after.ppm", ORIGIN)
        self.assertEqual(position, TARGET)
        self.assertTrue(cursor_is_at_target(position, TARGET))

    def test_recorded_boot2_click_missed_icon(self):
        position = measure_cursor_hotspot(FIXTURES / "boot2-before.ppm",
                                          FIXTURES / "boot2-after.ppm", ORIGIN)
        self.assertEqual(position, (37, 446))
        self.assertFalse(cursor_is_at_target(position, TARGET))

    def test_recorded_cursor_beyond_initial_neighborhood_can_be_corrected(self):
        # Mainline run 45233851099: original desktop-clear PPM SHA-256
        # 089bd7607fb57a88412b9bdfad265c7881eb8d1054c0f5f2bf06db9a3195d15b;
        # original step-5 aim PPM SHA-256
        # d5f47a24f77cd8d57c3ced7010879dcdc470909dac1c0dc6c09fc60278012786.
        # The crop spans x=0..79, y=430..534, so hotspot (33,76) is (33,506)
        # on the original screen; the intended click is (37,470).
        proof = prove_cursor_position(OUTSIDE_RADIUS / "before.ppm",
                                      OUTSIDE_RADIUS / "aim.ppm", (37, 40))
        self.assertEqual(proof.position, (33, 76))
        self.assertFalse(cursor_is_at_target(proof.position, (37, 40)))

    def test_icon_selection_change_is_not_a_cursor(self):
        self.assertIsNone(measure_cursor_hotspot(ICON_SELECTION / "aim.ppm",
                                                ICON_SELECTION / "selected.ppm"))

    def test_recorded_acceleration_overshoot_is_measured_from_original_frames(self):
        # Run 46031955425: original baseline SHA-256 8af63714114e876af4646a261dd3e05b
        # a9b8fdd9b75e0a00498dcd4a49e259dc, aim1 ee2536786af21629ee69c5227a59dfa0
        # 53e10a679fc6cb42a0113d86fb26511b, aim2 dc4c6d17c402e56087d1b3e717e0c0c
        # 76109766179c569418079ea5c24440e1d. Crops x=850..1024, y=0..180 retain the
        # original pixels and exclude the old cursor and desktop clock. Target (925,100) is
        # (75,100) here; after requested (+36,-26), aim2 hotspot (1001,46) is (151,46).
        first = prove_cursor_position(ACCELERATED_OVERSHOOT / "baseline.ppm",
                                      ACCELERATED_OVERSHOOT / "aim1.ppm", (75, 100))
        self.assertEqual(first.position, (39, 126))
        proof = prove_cursor_position(ACCELERATED_OVERSHOOT / "baseline.ppm",
                                      ACCELERATED_OVERSHOOT / "aim2.ppm", (75, 100))
        self.assertEqual(proof.position, (151, 46))
        self.assertFalse(cursor_is_at_target(proof.position, (75, 100)))

    def test_recorded_arrow_to_busy_transition_does_not_share_a_hotspot(self):
        # KVM 46207536394: the requested correction was (-12,+9), but the
        # cursor became a busy spinner. Top-left changed from (941,89) to
        # (919,86); treating those as one hotspot falsely reported reverse y
        # motion and aborted before the desktop click.
        arrow = prove_cursor_position(CHANGING_ARTWORK / "baseline.ppm",
                                      CHANGING_ARTWORK / "arrow.ppm", (45, 45))
        busy = prove_cursor_position(CHANGING_ARTWORK / "baseline.ppm",
                                     CHANGING_ARTWORK / "busy.ppm", (45, 45))
        self.assertEqual(arrow.position, (61, 34))
        self.assertEqual(busy.position, (39, 31))
        self.assertEqual(arrow.footprint, (11, 21))
        self.assertEqual(busy.footprint, (21, 14))
        self.assertNotEqual(arrow.footprint, busy.footprint)

    def test_recorded_tall_busy_animation_lacks_pointing_ink(self):
        arrow = prove_cursor_position(ANIMATED_BUSY / "baseline.ppm",
                                      ANIMATED_BUSY / "arrow.ppm", (25, 30))
        busy = prove_cursor_position(ANIMATED_BUSY / "baseline.ppm",
                                     ANIMATED_BUSY / "busy.ppm", (25, 30))
        self.assertEqual(arrow.footprint, (11, 21))
        self.assertEqual(busy.footprint, (15, 21))
        self.assertGreaterEqual(arrow.achromatic_pixels, 100)
        self.assertEqual(busy.achromatic_pixels, 0)


if __name__ == "__main__":
    unittest.main()
