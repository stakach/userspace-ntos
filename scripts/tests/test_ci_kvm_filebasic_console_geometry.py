"""Real FileBasic frames must follow the foreground console when it moves."""

import gzip
import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from scripts import ci_kvm_visual_proof as visual


FIXTURES = Path(__file__).parent / "fixtures"
MOVED_SHA = "32c0c5e3cc3da9713d6e1e19eb77ea35cd64b74cb470dfde889eb6138a9cc733"
BOOT2_SHA = "d1525a4f5925f6349f16c1ce1af33858262dad00a9d8976d656bb7ddce1a2160"


@unittest.skipUnless(shutil.which("tesseract"), "requires the CI OCR dependency")
class FileBasicConsoleGeometryTests(unittest.TestCase):
    def frame(self, directory, filename, digest):
        data = gzip.decompress((FIXTURES / filename).read_bytes())
        self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
        image = Path(directory) / filename.removesuffix(".gz")
        image.write_bytes(data)
        return image

    def test_saved_moved_create_input_proves_exact_foreground_command(self):
        # KVM 49959760287 boot 1 stopped at step 9: old y216 crop read copyright
        # while the unsent `md basicproof` command was painted at y316.
        with tempfile.TemporaryDirectory() as directory:
            image = self.frame(directory, "filebasic_moved_create_49959760287.ppm.gz", MOVED_SHA)
            self.assertEqual(visual._title_anchored_console_crops(image),
                             ((153, 152, 823, 592),))
            proof = visual.prove_basicproof_create_input(image)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.image_sha256, MOVED_SHA)
            self.assertIn("create input crop: C:\\Users\\User>md basicproof", proof.ocr_text)

    def test_all_six_filebasic_regions_follow_title_and_stay_inside_console(self):
        with tempfile.TemporaryDirectory() as directory:
            for filename, digest, console in (
                ("filebasic_moved_create_49959760287.ppm.gz", MOVED_SHA,
                 (153, 152, 823, 592)),
                ("filebasic_boot2_readback_49959760287.ppm.gz", BOOT2_SHA,
                 (66, 64, 736, 504)),
            ):
                image = self.frame(directory, filename, digest)
                self.assertEqual(visual._title_anchored_console_crops(image), (console,))
                for region in (
                    visual.CREATE_INPUT_CROP, visual.CREATE_PROMPT_CROP,
                    visual.CREATE_EXISTING_CROP, visual.DIRECTORY_LIST_CROP,
                    visual.CHILD_COMPLETION_CROP, visual.ATTRIB_READBACK_CROP,
                ):
                    with self.subTest(frame=filename, region=region):
                        left, top, right, bottom = visual._filebasic_console_crop(image, region)
                        self.assertEqual((left, top),
                                         (console[0] + region[0] - 65,
                                          console[1] + region[1] - 65))
                        self.assertLessEqual(console[0], left)
                        self.assertLessEqual(console[1], top)
                        self.assertLessEqual(right, console[2])
                        self.assertLessEqual(bottom, console[3])
                with self.subTest(frame=filename, region="off-window"):
                    with self.assertRaises(ValueError):
                        visual._filebasic_console_crop(image, (70, 216, 900, 243))

    def test_missing_or_ambiguous_title_cannot_authorize_create_return(self):
        with tempfile.TemporaryDirectory() as directory:
            image = self.frame(directory, "filebasic_moved_create_49959760287.ppm.gz", MOVED_SHA)
            for titles in ((), ((153, 152, 823, 592), (66, 64, 736, 504))):
                with self.subTest(titles=titles), patch.object(
                    visual, "_title_anchored_console_crops", return_value=titles
                ):
                    proof = visual.prove_basicproof_create_input(image)
                    self.assertFalse(proof.passed)

    def test_ambiguous_title_cannot_pass_full_frame_filebasic_result(self):
        # Even a plausible sparse transcript may mix text from two windows.
        with tempfile.TemporaryDirectory() as directory:
            image = self.frame(directory, "filebasic_boot2_readback_49959760287.ppm.gz", BOOT2_SHA)
            accepted = visual.VisualProof(True, "plausible full-frame result",
                                          image_name=image.name, image_sha256=BOOT2_SHA)
            for check in (
                lambda: visual.prove_child_stdout_completion(image),
                lambda: visual.prove_basicproof_directory(image),
                lambda: visual.prove_readonly_attribute(image, "basicproof.txt", readonly=True),
            ):
                with self.subTest(check=check), patch.object(visual, "_prove_image",
                                                     return_value=accepted), patch.object(
                    visual, "_title_anchored_console_crops",
                    return_value=((153, 152, 823, 592), (66, 64, 736, 504))
                ):
                    self.assertFalse(check().passed)

    def test_saved_boot2_readback_keeps_exact_path_and_returned_prompt(self):
        with tempfile.TemporaryDirectory() as directory:
            image = self.frame(directory, "filebasic_boot2_readback_49959760287.ppm.gz", BOOT2_SHA)
            present = visual.prove_readonly_attribute(image, "basicproof.txt", readonly=True)
            absent = visual.prove_readonly_attribute(image, "basicproof.txt", readonly=False)
            self.assertTrue(present.passed, present.error)
            self.assertFalse(absent.passed)
            self.assertEqual(present.image_sha256, BOOT2_SHA)
