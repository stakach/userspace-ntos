"""A successful QMP send is not evidence that its intended guest window received input."""

from dataclasses import replace
from pathlib import Path
import gzip
import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import ci_kvm_visual_proof
from scripts.ci_kvm_cursor import CursorProof, prove_cursor_position
from scripts.ci_kvm_interaction import InteractionRunner, parse_script
from scripts.ci_kvm_ppm import crop_ppm
from scripts.ci_kvm_visual_proof import (VisualProof,
                                          contains_command_prompt_search_result,
                                         contains_basicproof_directory,
                                         contains_ready_prompt, contains_start_menu_search_box,
                                         contains_ver_result, prove_basicproof_directory,
                                         prove_child_stdout_completion,
                                         prove_command_prompt_search_result,
                                         prove_pointer_masked_command_prompt_search_result,
                                         prove_readonly_attribute, prove_ready_prompt,
                                         prove_start_menu_dismissed, prove_start_menu_search_box,
                                         prove_same_start_search_surface,
                                         prove_ver_result)


class StartDismissalProofTests(unittest.TestCase):
    def test_archived_full_and_clipped_menu_refuse_dismissal(self):
        # KVM 50849479031 boot 2: full stale menu
        # 814308fc8a8eb7b028f08527bade2f1eecf56855cf52b7526c8c023157c3e6e6,
        # then clipped upper menu
        # 2ab78ebcf46149c3e7c61184179f7c83fdf57c61f40827ee70e4e826b78d9df9.
        # Preserve every pixel of the sampled panel rectangle; outside it,
        # reconstruct the unchanged desktop from the exact archived clear frame.
        fixtures = Path(__file__).parent / "fixtures"
        source = gzip.decompress((fixtures / "foreground_console_48726361502" /
                                  "desktop.ppm.gz").read_bytes())
        self.assertEqual(hashlib.sha256(source).hexdigest(),
                         "b68694dda0cd5d0a10d09252f26d8eff9dfd02a977a475f33858cbce162355aa")
        source_pixels = source.split(b"\n", 3)[3]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cleared = root / "cleared.ppm"
            cleared.write_bytes(source)
            proof = prove_start_menu_dismissed(cleared)
            self.assertTrue(proof.passed)
            self.assertEqual(proof.image_sha256, hashlib.sha256(source).hexdigest())
            self.assertEqual(proof.image_name, cleared.name)
            for label, digest in (
                ("full", "6b2d0c39ea2db17e62b226d95cfdf1b7bc25e1a36dc564aaf28b0dec352781b5"),
                ("clipped", "454e69d6e91ab31c41b661bba0067b4c3dc6ccb734b5470256ca9fa1def31381"),
            ):
                crop = gzip.decompress((fixtures / "start_dismissal_50849479031" /
                                        f"{label}-panel.ppm.gz").read_bytes())
                self.assertEqual(hashlib.sha256(crop).hexdigest(), digest)
                header = crop.split(b"\n", 3)
                self.assertEqual(header[:3], [b"P6", b"250 426", b"255"])
                pixels = bytearray(source_pixels)
                for row in range(426):
                    target = ((290 + row) * 1024 + 140) * 3
                    pixels[target:target + 250 * 3] = header[3][row * 250 * 3:(row + 1) * 250 * 3]
                frame = root / f"{label}.ppm"
                frame.write_bytes(b"P6\n1024 768\n255\n" + bytes(pixels))
                proof = prove_start_menu_dismissed(frame)
                self.assertFalse(proof.passed, label)
                self.assertFalse(proof.fatal)
                self.assertEqual(proof.image_sha256, hashlib.sha256(frame.read_bytes()).hexdigest())

            # The old search cursor may remain at the click point after Escape.
            # Its known footprint must not prevent proof of a cleared menu.
            pixels = bytearray(source_pixels)
            for y in range(690, 708):
                for x in range(100, 111):
                    offset = (y * 1024 + x) * 3
                    pixels[offset:offset + 3] = b"\xff\xff\xff"
            pointer = root / "desktop-with-search-pointer.ppm"
            pointer.write_bytes(b"P6\n1024 768\n255\n" + bytes(pixels))
            self.assertTrue(prove_start_menu_dismissed(pointer).passed)

    def test_startup_console_over_the_upper_rows_does_not_hide_a_dismissed_menu(self):
        # KVM 52177299854 boot 1: the startup console opened while Escape was closing the
        # menu. The menu was gone, but the console covered the upper sampled rows.
        fixtures = Path(__file__).parent / "fixtures"
        desktop = gzip.decompress((fixtures / "foreground_console_48726361502" /
                                   "desktop.ppm.gz").read_bytes()).split(b"\n", 3)[3]

        def frame(label, digest):
            crop = gzip.decompress((fixtures / "start_dismissal_52177299854" /
                                    f"{label}.ppm.gz").read_bytes())
            self.assertEqual(hashlib.sha256(crop).hexdigest(), digest)
            header = crop.split(b"\n", 3)
            self.assertEqual(header[:3], [b"P6", b"680 440", b"255"])
            pixels = bytearray(desktop)
            for row in range(440):
                pixels[row * 1024 * 3:(row * 1024 + 680) * 3] = \
                    header[3][row * 680 * 3:(row + 1) * 680 * 3]
            return pixels

        def fill(pixels, left, right, top, bottom, rgb):
            for y in range(top, bottom):
                pixels[(y * 1024 + left) * 3:(y * 1024 + right) * 3] = bytes(rgb) * (right - left)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def proof(name, pixels):
                path = root / name
                path.write_bytes(b"P6\n1024 768\n255\n" + bytes(pixels))
                return prove_start_menu_dismissed(path)

            console = frame("console",
                            "c34de4d3775bae1f22a21d0226d024740a617727a8ede82896d2c333672e659d")
            self.assertTrue(proof("console.ppm", console).passed)

            # One printed character may lie on a sampled point.
            text = bytearray(console)
            fill(text, 148, 156, 294, 306, (192, 192, 192))
            self.assertTrue(proof("text.ppm", text).passed)

            # Neither half of the menu may remain in front of the console.
            for name, left, right, rgb in (("left.ppm", 0, 250, (43, 43, 43)),
                                           ("right.ppm", 250, 430, (44, 60, 76))):
                menu = bytearray(console)
                fill(menu, left, right, 232, 432, rgb)
                self.assertFalse(proof(name, menu).passed, name)

            # The console never excuses the rows below it.
            lower = bytearray(console)
            fill(lower, 0, 430, 640, 720, (0, 0, 0))
            self.assertFalse(proof("lower.ppm", lower).passed)

            # The half-closed menu with only the console's border painted.
            closing = frame("closing-menu",
                            "260cdee6e0a6600898654a8f7953aa086eb2ac8f05d4cdc5ce6a5e90ac712aba")
            self.assertFalse(proof("closing.ppm", closing).passed)

            # Black without a console title is not a console.
            untitled = bytearray(console)
            fill(untitled, 0, 680, 0, 26, (0, 79, 182))
            self.assertFalse(proof("untitled.ppm", untitled).passed)


class ResultPanelPointerTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("tesseract"), "requires the CI OCR dependency")
    def test_recorded_arrow_over_one_panel_sample_keeps_exact_result_pending(self):
        # KVM 48740770448 boot 1: at step 6 the arrow covers only the pinned
        # (100,300) panel sample. The edit, query and result row remain visible.
        # This is an aim receipt, never authorization to click a masked target.
        fixture = Path(__file__).parent / "fixtures" / "result_panel_pointer_48740770448"
        digests = {
            "neutral": "98274d33eb19f148853a55d35b183b11805b576d46cd7a632f8ac75d85638eec",
            "aim": "b7126161fe534cb124303e0c3c12ba30ab609dd5f688c387ee606d380ddc5a03",
        }
        with tempfile.TemporaryDirectory() as directory:
            frames = {}
            for label, digest in digests.items():
                frame = Path(directory) / f"{label}.ppm"
                frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
                self.assertEqual(hashlib.sha256(frame.read_bytes()).hexdigest(), digest)
                frames[label] = frame
            self.assertTrue(prove_command_prompt_search_result(frames["neutral"]).passed)
            self.assertFalse(prove_same_start_search_surface(
                frames["neutral"], digests["neutral"], frames["aim"]).passed)
            cursor = prove_cursor_position(frames["neutral"], frames["aim"], (100, 261))
            self.assertEqual((cursor.position, cursor.footprint), ((95, 285), (11, 20)))
            proof = prove_pointer_masked_command_prompt_search_result(
                frames["neutral"], digests["neutral"], frames["aim"], None, cursor)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.image_sha256, digests["aim"])
            misplaced = CursorProof((180, 285), frames["aim"].name,
                                    digests["aim"], (11, 20), 105)
            self.assertFalse(prove_pointer_masked_command_prompt_search_result(
                frames["neutral"], digests["neutral"], frames["aim"], None,
                misplaced).passed)
            for label, point, color in (
                ("panel", (250, 300), (0, 0, 0)),
                ("query", (35, 690), (30, 30, 30)),
            ):
                altered = bytearray(frames["aim"].read_bytes())
                offset = len(b"P6\n1024 768\n255\n")
                if label == "query":
                    for y in range(683, 701):
                        for x in range(18, 180):
                            pixel = offset + (y * 1024 + x) * 3
                            altered[pixel:pixel + 3] = bytes(color)
                else:
                    pixel = offset + (point[1] * 1024 + point[0]) * 3
                    altered[pixel:pixel + 3] = bytes(color)
                bad = Path(directory) / f"{label}.ppm"
                bad.write_bytes(altered)
                bad_cursor = CursorProof(cursor.position, bad.name,
                                         hashlib.sha256(altered).hexdigest(),
                                         cursor.footprint, cursor.achromatic_pixels)
                self.assertFalse(prove_pointer_masked_command_prompt_search_result(
                    frames["neutral"], digests["neutral"], bad, None,
                    bad_cursor).passed, label)


class SearchFocusFrameTests(unittest.TestCase):
    def test_recorded_nonempty_edit_caret_moves_with_query(self):
        # KVM 47333561119: the observer retained exact seven-character edit
        # text and focus, while the scanout showed a partial query. The caret
        # had moved to x=72; the fixed empty-edit x=19 probe misread it as lost.
        # These crops preserve x=[12,210), y=[678,701) from original QMP frames.
        fixtures = Path(__file__).parent / "fixtures"
        cases = (
            ("search_focus_query_caret_47333561119.ppm.gz",
             "b886525023c8668c3fecfa96ee6d944a6c3d8276e44a02a83e895cb0c1f42eaf", True),
            ("search_focus_query_blink_47333561119.ppm.gz",
             "8990a4b9840e8ce01794d538db3fe051a46044c2faf6684190ae581e0f018cf1", False),
        )
        for name, digest, focused in cases:
            with self.subTest(frame=name):
                crop = gzip.decompress((fixtures / name).read_bytes())
                self.assertEqual(hashlib.sha256(crop).hexdigest(), digest)
                magic, dimensions, maximum, pixels = crop.split(b"\n", 3)
                self.assertEqual((magic, dimensions, maximum),
                                 (b"P6", b"198 23", b"255"))
                self.assertEqual(ci_kvm_visual_proof.contains_search_focus_caret(
                    198, 23, pixels, origin=(12, 678)), focused)

    def test_recorded_late_caret_after_first_click(self):
        # KVM 46213514957: the 68.96 s post-click probe had no caret, but the
        # 84.18 s frame showed one before any second button packet was sent.
        # Full-frame SHA-256: 91543ea54afe2238ec49ef79d2a39d2d1ebc402d931f45cdeecfcac222b7b4
        # and 5017f0d305ba5860549d7c5e19daea1cb6c3162cda49cda51be9cbc2fd2795d9.
        fixtures = Path(__file__).parent / "fixtures"
        for name, digest, focused in (
            ("search_focus_no_caret_46213514957.ppm.gz",
             "a107697d4382a57f45bd5f727ef5d0173c58ae251ee5cbc0ad455cada636ce31", False),
            ("search_focus_delayed_caret_46213514957.ppm.gz",
             "3f97e3dc38e6b672b5f6345d8c88576aa07a5b43f9b237a9b295076573722d62", True),
        ):
            with self.subTest(frame=name):
                crop = gzip.decompress((fixtures / name).read_bytes())
                self.assertEqual(hashlib.sha256(crop).hexdigest(), digest)
                magic, dimensions, maximum, pixels = crop.split(b"\n", 3)
                self.assertEqual((magic, dimensions, maximum), (b"P6", b"12 23", b"255"))
                self.assertEqual(ci_kvm_visual_proof.contains_search_focus_caret(
                    12, 23, pixels, origin=(12, 678)), focused)

    def test_recorded_unfocused_placeholder_cannot_prove_focus(self):
        # Exact source frames, cropped to x=12..23, y=678..700. The failed
        # 46199510408 click landed inside the edit but left its placeholder and
        # no caret; both 46193293774 successful boots show the insertion caret.
        # Original SHA-256: failed f56cf2fb78b1d04b6af801a6782b68b9f746ae1e419ee51857b6adb6cc57b1bc;
        # boot1 97505438002601f5b9af0f1eb0684c7691bf1d7529caf49b9c9334ab694242f8;
        # boot2 d1ff66cf61b4a0f81a7de590c988e07f93d941741c1ed73704694ac23e168953.
        fixture = Path(__file__).parent / "fixtures"
        cases = (
            ("search_focus_unfocused_46199510408.ppm.gz", False),
            ("search_focus_focused_boot1_46193293774.ppm.gz", True),
            ("search_focus_focused_boot2_46193293774.ppm.gz", True),
        )
        for name, expected in cases:
            with self.subTest(frame=name):
                crop = gzip.decompress((fixture / name).read_bytes())
                magic, dimensions, max_value, pixels = crop.split(b"\n", 3)
                self.assertEqual((magic, dimensions, max_value),
                                 (b"P6", b"12 23", b"255"))
                self.assertEqual(
                    ci_kvm_visual_proof.contains_search_focus_caret(
                        12, 23, pixels, origin=(12, 678)), expected)


class HoveredSearchResultTests(unittest.TestCase):
    def test_recorded_pointer_masked_result_is_transient_only(self):
        # KVM 47512230463, boot 1: OCR lost the Command Prompt result at
        # aim6 although the menu and query remained unchanged. Preserve only
        # the left 550 pixels of each source frame; reconstruct the inert right
        # side so this fixture stays small. Original full-frame SHA-256s:
        # aim5 5aae1fe7b9b2f736ee9d9d1eef34243dee3989da29bcadaa52cf97b54224eebd
        # aim6 3af58fb784a1a380203df6c685ed215e4b8a5ce75f523bee89d9d4ac91dfa1f8
        fixture = Path(__file__).parent / "fixtures" / "search_result_pointer_mask_47512230463"
        crops = {
            "aim5": "b2f22ab3e5ff3e3127e7d06c9c5c65dacee281d684fabcd0946290087db68b42",
            "aim6": "52a17653744efbb3994a8a50696ace4c3e754743eeb0a928aa36121c2ca86a21",
        }
        with tempfile.TemporaryDirectory() as directory:
            frames = {}
            for label, digest in crops.items():
                crop = gzip.decompress((fixture / f"{label}-left550.ppm.gz").read_bytes())
                self.assertEqual(hashlib.sha256(crop).hexdigest(), digest)
                pixels = crop.split(b"\n", 3)[3]
                rows = [pixels[y * 550 * 3:(y + 1) * 550 * 3] + b"\0" * (474 * 3)
                        for y in range(768)]
                frame = Path(directory) / f"{label}.ppm"
                frame.write_bytes(b"P6\n1024 768\n255\n" + b"".join(rows))
                frames[label] = frame
            before, after = frames["aim5"], frames["aim6"]
            before_sha = hashlib.sha256(before.read_bytes()).hexdigest()
            after_sha = hashlib.sha256(after.read_bytes()).hexdigest()
            self.assertTrue(prove_command_prompt_search_result(before).passed)
            self.assertFalse(prove_command_prompt_search_result(after).passed)
            prior = CursorProof((108, 224), before.name, before_sha, (10, 18), 80)
            current = CursorProof((105, 234), after.name, after_sha, (11, 22), 116)
            proof = ci_kvm_visual_proof.prove_pointer_masked_command_prompt_search_result(
                before, before_sha, after, prior, current)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.image_sha256, after_sha)
            self.assertFalse(ci_kvm_visual_proof.prove_pointer_masked_command_prompt_search_result(
                before, "0" * 64, after, prior, current).passed)
            stale_cursor = CursorProof(prior.position, prior.image_name, "0" * 64,
                                       prior.footprint, prior.achromatic_pixels)
            self.assertFalse(ci_kvm_visual_proof.prove_pointer_masked_command_prompt_search_result(
                before, before_sha, after, stale_cursor, current).passed)
            low_prior = CursorProof(prior.position, prior.image_name, before_sha,
                                    prior.footprint, 0)
            low_current = CursorProof(current.position, current.image_name, after_sha,
                                      current.footprint, 0)
            self.assertFalse(ci_kvm_visual_proof.prove_pointer_masked_command_prompt_search_result(
                before, before_sha, after, low_prior, current).passed)
            self.assertFalse(ci_kvm_visual_proof.prove_pointer_masked_command_prompt_search_result(
                before, before_sha, after, prior, low_current).passed)
            changed = bytearray(after.read_bytes())
            header = len(b"P6\n1024 768\n255\n")
            offset = header + (250 * 1024 + 200) * 3
            changed[offset:offset + 3] = b"\xff\xff\xff"
            covered = Path(directory) / "covered.ppm"
            covered.write_bytes(changed)
            altered_cursor = CursorProof(current.position, covered.name,
                                         hashlib.sha256(changed).hexdigest(),
                                         current.footprint, current.achromatic_pixels)
            self.assertFalse(ci_kvm_visual_proof.prove_pointer_masked_command_prompt_search_result(
                before, before_sha, covered, prior, altered_cursor).passed)
            changed = bytearray(after.read_bytes())
            offset = header + (690 * 1024 + 410) * 3
            changed[offset:offset + 3] = b"\xff\xff\xff"
            hidden = Path(directory) / "hidden.ppm"
            hidden.write_bytes(changed)
            hidden_cursor = CursorProof(current.position, hidden.name,
                                         hashlib.sha256(changed).hexdigest(),
                                         current.footprint, current.achromatic_pixels)
            self.assertFalse(ci_kvm_visual_proof.prove_pointer_masked_command_prompt_search_result(
                before, before_sha, hidden, prior, hidden_cursor).passed)

    def test_recorded_pointer_over_result_keeps_exact_frame_and_query_gate(self):
        # KVM 46932383017: the measured arrow crossed the selected result
        # letters between these frames. OCR loses "Prompt" in the latter.
        fixture = Path(__file__).parent / "fixtures" / "search_hover_46932383017"
        digests = {
            "aim1": "ad875b1ee80501688eb330be5c9288d42a91fcbcc5637be34b16d26ab503f762",
            "aim2": "f78a05a376606ff5cf1201684e18f187c8a01e44880431c7330a899e6fa422f5",
        }
        with tempfile.TemporaryDirectory() as directory:
            frames = {}
            for label, digest in digests.items():
                frame = Path(directory) / f"{label}.ppm"
                frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
                self.assertEqual(hashlib.sha256(frame.read_bytes()).hexdigest(), digest)
                frames[label] = frame
            self.assertTrue(prove_command_prompt_search_result(frames["aim1"]).passed)
            self.assertFalse(prove_command_prompt_search_result(frames["aim2"]).passed)
            hovered = ci_kvm_visual_proof.prove_hovered_command_prompt_search_result(
                frames["aim1"], digests["aim1"], frames["aim2"])
            self.assertTrue(hovered.passed, hovered.error)
            self.assertEqual(hovered.image_sha256, digests["aim2"])
            self.assertFalse(ci_kvm_visual_proof.prove_hovered_command_prompt_search_result(
                frames["aim1"], "0" * 64, frames["aim2"]).passed)
            self.assertFalse(ci_kvm_visual_proof.prove_hovered_command_prompt_search_result(
                frames["aim2"], digests["aim2"], frames["aim1"]).passed)


BOOT1_OCR = ("C:\\Windows\\svstem32\\cmd.exe\n"
             "LiberNT [Version 0.4.17-amd64-dev 26261013-8e478a2]\n"
             "C:\\Users\\User>ver\n"
             "Microsoft Windows [Version 10.0.26100.1]\n"
             "C:\\Users\\User>\n")
BOOT2_OCR = ("C:\\Windows\\svstem32\\cmd.exe\n"
             "ReactOS Applications Manager\n"
             "Name Version Description\n"
             "Welcome to ReactOS Applications Manager!\n")
READY_PROMPT_OCR = ("CAWindows\\svstem32\\emd.exe\n"
                    "‘Command Prompt\n"
                    "LiberNT [Version 0.4.17-amd64-dev 20261013-8e478a2]\n"
                    "C:\\Users\\User>\n"
                    "Command\nPrompt\n")
# Run 45220839653 boot 1, original step-6 PPM SHA
# bd680e8be300fbd1b6c7eebc541b3899676fbdc3bc5bda3f99dda43a48121d21.
RECORDED_READY_COMMA_OCR = ("CAWindows\\svstem32\\emd.exe\n"
                            "‘Command Prompt\n"
                            "LiberNT [Version 0.4.17-amd64-dev 20261013-8e478a2]\n"
                            "(C) Copyright 2026 LiberNT Team.\n"
                            "(C) Copyright 1996-2026 ReactOS Team.\n"
                            "C:\\Users\\User>,\n")
OLD_APPLAUNCH_OCR = ("C:\\Windows\\system32\\cmd.exe\n"
                     "APPLAUNCH_NO_DISK\nAPPLAUNCH_DONE\n"
                     "Command\nPrompt\n")
RECORDED_SPILLOVER_OCR = (Path(__file__).with_name("fixtures") /
                          "ready_prompt_45248027167.txt").read_text()
RECORDED_BOOT2_VER_OCR = (Path(__file__).with_name("fixtures") /
                          "ver_boot2_45256201173.txt").read_text()


class VisualProofTests(unittest.TestCase):
    def test_recorded_lost_start_target_rearms_without_claiming_coverage(self):
        # KVM 47371163319 probe 07: cmd.exe is visible at x=132..801,
        # y=132..565, while the Start search target (100,690) is wallpaper.
        # The exact x=0..439, y=248..719 crop retains the expected Start panel
        # and edit pixels plus the console client; OCR supplies the recorded
        # console title from outside this bounded crop. Original full PPM SHA-256:
        # 70df1c6e80018393c48e0ad8d7f47ca2cbf228ce994703c1f8a8b7ac7d75f2c5.
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_menu_absent_47371163319.ppm.gz")
        crop = gzip.decompress(fixture.read_bytes())
        self.assertEqual(hashlib.sha256(crop).hexdigest(),
                         "0ac8542d5c7d4009c547ccba85129dd7ffe886c34ed48fd46fd801e2de11e062")
        magic, dimensions, maximum, pixels = crop.split(b"\n", 3)
        self.assertEqual((magic, dimensions, maximum),
                         (b"P6", b"440 472", b"255"))
        frame = bytearray(1024 * 768 * 3)
        for y in range(472):
            source = y * 440 * 3
            target = (y + 248) * 1024 * 3
            frame[target:target + 440 * 3] = pixels[source:source + 440 * 3]
        for x in (95, 100, 105):
            offset = (690 * 1024 + x) * 3
            self.assertEqual(tuple(frame[offset:offset + 3])[:2],
                             (0 if x != 95 else 1, 30))

        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "start-absent.ppm"
            image.write_bytes(b"P6\n1024 768\n255\n" + bytes(frame))
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess(
                    [], 0, "‘C\\Windows\\system32\\cmd.exe\n", "")
                proof = prove_start_menu_search_box(image)
            self.assertFalse(proof.passed)
            self.assertEqual(proof.error, "Start menu search box not visible")
            self.assertEqual(ocr.call_count, 1)

            script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                                   "steps": [{"name": "start-menu",
                                              "actions": [{"verified_click": [28, 743]}],
                                              "wait_seconds": 60,
                                              "readiness_poll_seconds": 2}]})
            performed = []
            runner = InteractionRunner(script, performed.append,
                                       lambda _name: None,
                                       Path(directory) / "interaction.jsonl",
                                       lambda: 44.34)
            runner.step_started_at = 0
            runner.step_deadline = 60
            with self.assertRaisesRegex(RuntimeError, "lacks exact wait proof"):
                runner._rearm_lost_start(script.steps[0], image.name, proof, 44.34)
            self.assertEqual(performed, [], "unproved clearance must not send input")
            self.assertFalse((Path(directory) / "interaction.jsonl").exists(),
                             "unproved clearance must not record a rearm")

    def test_start_that_is_still_painting_over_a_console_is_looked_at_again(self):
        # KVM 51683616761: the menu had a measured edit but not its prompt text yet.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu",
                                          "actions": [{"verified_click": [28, 743]}],
                                          "wait_seconds": 60, "readiness_poll_seconds": 2}]})
        covered = VisualProof(False, "C:\\Windows\\system32\\cmd.exe\nControl Panel",
                              "Start menu search box not visible", "frame.ppm", "digest")
        painting = replace(covered, search_rect=(12, 694, 239, 724))
        with tempfile.TemporaryDirectory() as directory:
            for proof, waits in ((painting, False), (covered, True)):
                runner = InteractionRunner(
                    script, lambda _actions: None, lambda _name: None,
                    Path(directory) / "interaction.jsonl", lambda: 26,
                    checks={"start-menu": lambda _name, proof=proof: proof,
                            "foreground-console-cleared": lambda _name: proof})
                self.assertEqual(runner._rearm_lost_start(
                    script.steps[0], "frame.ppm", proof, 26), waits)

    @unittest.skipUnless(shutil.which("tesseract"), "requires the CI OCR dependency")
    def test_recorded_command_search_accepts_exact_query_with_end_caret(self):
        # KVM 46778547221 visibly shows Command Prompt and `command` in the edit;
        # the 2x OCR joins its insertion caret as `command]`.
        fixture = Path(__file__).parent / "fixtures" / "search_command_46778547221.ppm.gz"
        raw = gzip.decompress(fixture.read_bytes())
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "b8474eb1a08e08759f82016ff1e087519882ceb6522643a5311f9a1c43fb6483")
        with tempfile.TemporaryDirectory() as directory:
            frame = Path(directory) / "recorded-command-search.ppm"
            frame.write_bytes(raw)
            proof = prove_command_prompt_search_result(frame)
        self.assertTrue(proof.passed, proof.ocr_text + "\n" + proof.error)
        self.assertEqual(proof.image_sha256, hashlib.sha256(raw).hexdigest())
        self.assertIn("search query crop 3x: command", proof.ocr_text)

    @patch("scripts.ci_kvm_visual_proof._filebasic_console_crop",
           new=lambda _image, region: region)
    def test_saved_second_boot_directory_persistence_is_a_real_completion(self):
        # KVM 46064001108 boot 1 created and listed basicproof. Boot 2's
        # original step-8 frame shows the exact existing-directory result and
        # an empty returned prompt; the next step must still list the directory.
        fixture = Path(__file__).parent / "fixtures"
        persisted = gzip.decompress((fixture / "create_boot2_46064001108.ppm.gz").read_bytes())
        image = Path("native-kvm-interact-08-basicproof-create-probe-05.ppm")
        original_sha = "2d2db60f4952da36267d1f9ac75217018613323ca51fb14b72779270df73990e"
        sparse = ("C:\\Users\\User>md basicproof\n"
                  "A subdirectory or file basicproof already exists.\n"
                  "C:\\Users\\User>\n")
        with patch("scripts.ci_kvm_visual_proof._prove_image",
                   return_value=ci_kvm_visual_proof.VisualProof(
                       False, sparse, "md basicproof did not return to an empty prompt",
                       image.name, original_sha)), \
             patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=persisted) as crop:
            proof = ci_kvm_visual_proof.prove_basicproof_create_completion(
                image, expect_existing=True)
        self.assertTrue(proof.passed, proof.error)
        self.assertEqual(proof.image_sha256, original_sha)
        crop.assert_called_with(image, 70, 220, 480, 286)
        boot1 = gzip.decompress((fixture / "create_boot1_46064001108.ppm.gz").read_bytes())
        with patch("scripts.ci_kvm_visual_proof._prove_image",
                   return_value=ci_kvm_visual_proof.VisualProof(
                       True, "C:\\Users\\User>md basicproof\nC:\\Users\\User>\n",
                       image_name=image.name, image_sha256="boot1-sha")), \
             patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=boot1):
            self.assertFalse(ci_kvm_visual_proof.prove_basicproof_create_completion(
                image, expect_existing=True).passed)
        self.assertFalse(ci_kvm_visual_proof.contains_persisted_basicproof_directory(
            "C:\\Users\\User>md basicproof\nSyntax error - md\nC:\\Users\\User>\n"))
        self.assertFalse(ci_kvm_visual_proof.contains_persisted_basicproof_directory(
            "C:\\Users\\User>md basicproof\n"
            "A subdirectory or file basicproof already exists.\n"
            "C:\\Other>\n"))
        self.assertFalse(ci_kvm_visual_proof.contains_persisted_basicproof_directory(
            "C:\\Users\\User>md basicproof\n"
            "A subdirectory or file basicproof already exists.\n"
            "C:\\Users\\User>dir basicproof\n"))

    @patch("scripts.ci_kvm_visual_proof._filebasic_console_crop",
           new=lambda _image, region: region)
    def test_saved_child_stdout_crop_follows_console_position(self):
        # KVM 46059546967 probe 5 visibly shows child output and a returned
        # prompt at y=484. The old prompt crop at y=558 missed the console.
        fixture = Path(__file__).parent / "fixtures"
        complete = gzip.decompress((fixture / "child_stdout_complete_46059546967.ppm.gz").read_bytes())
        pending = gzip.decompress((fixture / "child_stdout_pending_46059546967.ppm.gz").read_bytes())
        image = Path("native-kvm-interact-12-basicproof-child-stdout-probe-05.ppm")
        sparse = ("C:\\Users\\User>cmd /c echo CHILD_STDOUT_OK\n"
                  "CHILD_STDOUT_OK\nCommand,\n___ C:\\Users\\User>\n")
        original_sha = "77db5143a7a122e90a5eae4660b87a2af1a2fbcb8a599dcc3934bf8c0fe8d8b1"
        with patch("scripts.ci_kvm_visual_proof._prove_image",
                   return_value=ci_kvm_visual_proof.VisualProof(
                       False, sparse, "child stdout marker and returned prompt not visible",
                       image.name, original_sha)), \
             patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=complete) as crop:
            proof = prove_child_stdout_completion(image)
        self.assertTrue(proof.passed, proof.error)
        self.assertEqual(proof.image_sha256, original_sha)
        self.assertIn("CHILD_STDOUT_OK\nC:\\Users\\User>", proof.ocr_text)
        crop.assert_called_with(image, 68, 420, 500, 500)
        with patch("scripts.ci_kvm_visual_proof._prove_image",
                   return_value=ci_kvm_visual_proof.VisualProof(
                       False, "C:\\Users\\User>cmd /c echo CHILD_STDOUT_OK\n",
                       "child stdout marker and returned prompt not visible",
                       image.name, "pending-sha")), \
             patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=pending):
            self.assertFalse(prove_child_stdout_completion(image).passed)

    @patch("scripts.ci_kvm_visual_proof._filebasic_console_crop",
           new=lambda _image, region: region)
    def test_saved_attrib_readback_uses_exact_console_pixels_and_returned_prompt(self):
        # KVM 46055607414 probe 3: the mounted clear completed and this original
        # frame rendered `A C:\\Users\\User\\basicproof.txt`, but sparse full-frame
        # OCR inserted a space after the dot in the basename.
        sparse = ("C:\\Users\\User>attrib basicproof.txt\n"
                  "A\nC:\\Users\\User\\basicproof. txt\n"
                  "C:\\Users\\User>\n")
        self.assertFalse(ci_kvm_visual_proof.contains_readonly_attribute(
            sparse, "basicproof.txt", readonly=False))
        fixture = Path(__file__).parent / "fixtures"
        complete = gzip.decompress((fixture / "attrib_readback_46055607414.ppm.gz").read_bytes())
        pending = gzip.decompress((fixture / "attrib_pending_46055607414.ppm.gz").read_bytes())
        image = Path("native-kvm-interact-15-basicproof-baseline-readback-probe-03.ppm")
        original_sha = "8c1646207e3958d0ba7bf5dafb5599cc304d12cffcb3a18fc888a0e948f6b558"
        with patch("scripts.ci_kvm_visual_proof._prove_image",
                   return_value=ci_kvm_visual_proof.VisualProof(
                       False, sparse, "exact readback not visible", image.name, original_sha)), \
             patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=complete) as crop:
            proof = prove_readonly_attribute(image, "basicproof.txt", readonly=False)
            self.assertFalse(prove_readonly_attribute(image, "basicproof.txt", readonly=True).passed)
        self.assertTrue(proof.passed, proof.error)
        self.assertEqual(proof.image_sha256, original_sha)
        self.assertIn("A C:\\Users\\User\\basicproof.txt", proof.ocr_text)
        crop.assert_called_with(image, 68, 426, 520, 510, scale=2)
        with patch("scripts.ci_kvm_visual_proof._prove_image",
                   return_value=ci_kvm_visual_proof.VisualProof(
                       False, sparse, "exact readback not visible", image.name, "pending-sha")), \
             patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=pending):
            self.assertFalse(prove_readonly_attribute(image, "basicproof.txt", readonly=False).passed)

    @patch("scripts.ci_kvm_visual_proof._filebasic_console_crop",
           new=lambda _image, region: region)
    def test_saved_create_input_is_verified_before_return_from_its_own_frame(self):
        # Run 46025217921 step 7: the exact command is visible with a block
        # cursor; the subsequent Return never reached the guest.
        original = ("‘Command Prompt\nC:\\Users\\User>ver\n"
                    "Microsoft Windows [Version 10.0.26100.1]\n"
                    "C:\\Users\\User>md basicproof,,\n")
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "native-kvm-interact-07-basicproof-create-input.ppm"
            image.write_bytes(b"P6\n1 1\n255\n\0\0\0")
            sha = hashlib.sha256(image.read_bytes()).hexdigest()
            with patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=b"P6\n1 1\n255\n\0\0\0") as crop, \
                    patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.side_effect = [subprocess.CompletedProcess([], 0, original, ""),
                                   subprocess.CompletedProcess([], 0,
                                       b"C:\\Users\\User>md basicproof,\n", b"")]
                proof = ci_kvm_visual_proof.prove_basicproof_create_input(image)
                self.assertTrue(proof.passed)
                self.assertEqual(proof.image_sha256, sha)
                self.assertIn("create input crop: C:\\Users\\User>md basicproof,",
                              proof.ocr_text)
                crop.assert_called_once()
                self.assertEqual(ocr.call_args.kwargs["input"], b"P6\n1 1\n255\n\0\0\0")
                ocr.side_effect = [subprocess.CompletedProcess([], 0, original, ""),
                                   subprocess.CompletedProcess([], 0,
                                       b"C:\\Users\\User>md basicproo,\n", b"")]
                self.assertFalse(ci_kvm_visual_proof.prove_basicproof_create_input(image).passed)
                ocr.side_effect = [subprocess.CompletedProcess([], 0,
                                       original.replace("‘Command Prompt\n", ""), "")]
                self.assertFalse(ci_kvm_visual_proof.prove_basicproof_create_input(image).passed)
                ocr.side_effect = [subprocess.CompletedProcess([], 0,
                                       original.replace("basicproof,,", "basicproof")
                                       + "C:\\Users\\User>\n", "")]
                self.assertFalse(ci_kvm_visual_proof.prove_basicproof_create_input(image).passed)

    @patch("scripts.ci_kvm_visual_proof._filebasic_console_crop",
           new=lambda _image, region: region)
    def test_saved_missing_return_cannot_prove_create_completion(self):
        prompt = "C:\\Users\\User>"
        complete = prompt + "md basicproof\n_ | " + prompt + "\n"
        pending = prompt + "md basicproof,,\n"
        combined = prompt + "md basicproofdir basicproof\n" + prompt + "\n"
        contains = ci_kvm_visual_proof.contains_basicproof_create_completion
        self.assertTrue(contains(prompt + "md basicproof\n" + prompt))
        self.assertTrue(contains(prompt + "md basicproof,,\n" + prompt))
        self.assertFalse(contains(pending))
        self.assertFalse(contains(combined))
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "native-kvm-interact-08-basicproof-create.ppm"
            image.write_bytes(b"P6\n1 1\n255\n\0\0\0")
            sha = hashlib.sha256(image.read_bytes()).hexdigest()
            with patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=b"P6\n1 1\n255\n\0\0\0") as crop, \
                    patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.side_effect = [subprocess.CompletedProcess([], 0, complete, ""),
                                   subprocess.CompletedProcess([], 0, (prompt + "\n").encode(), b"")]
                proof = ci_kvm_visual_proof.prove_basicproof_create_completion(image)
                self.assertTrue(proof.passed)
                self.assertEqual(proof.image_sha256, sha)
                self.assertIn("create prompt crop: " + prompt, proof.ocr_text)
                crop.assert_called_once()
                ocr.side_effect = [subprocess.CompletedProcess([], 0, pending, ""),
                                   subprocess.CompletedProcess([], 0,
                                       (prompt + "md basicproof,,\n").encode(), b"")]
                self.assertFalse(ci_kvm_visual_proof.prove_basicproof_create_completion(image).passed)
                ocr.side_effect = [subprocess.CompletedProcess([], 0, combined, "")]
                self.assertFalse(ci_kvm_visual_proof.prove_basicproof_create_completion(image).passed)
                ocr.side_effect = [subprocess.CompletedProcess([], 0,
                                       prompt + "md basicproof\n" + prompt + "\n", ""),
                                   subprocess.CompletedProcess([], 0,
                                       (prompt + "dir basicproof\n").encode(), b"")]
                stale = ci_kvm_visual_proof.prove_basicproof_create_completion(image)
                self.assertFalse(stale.passed)
                self.assertEqual(stale.image_sha256, sha)
                self.assertIn("create prompt crop: " + prompt + "dir basicproof",
                              stale.ocr_text)
                ocr.side_effect = [subprocess.CompletedProcess([], 0,
                                       prompt + "md basicproof\n" + prompt +
                                       "\nA subdirectory or file basicproof already exists.\n", "")]
                self.assertFalse(ci_kvm_visual_proof.prove_basicproof_create_completion(image).passed)

    @patch("scripts.ci_kvm_visual_proof._filebasic_console_crop",
           new=lambda _image, region: region)
    def test_recorded_child_stdout_requires_marker_and_cropped_empty_prompt(self):
        # Run 46018329889 probe 05: the original frame visibly has both lines,
        # but sparse full-frame OCR joins desktop glyphs to the prompt.
        recorded = ("C:\\Users\\User>cmd /c echo CHILD_STDOUT_OK\n"
                    "CHILD_STDOUT_OK\n_ | C:\\Users\\User>\n")
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "child.ppm"
            image.write_bytes(b"P6\n1 1\n255\n\0\0\0")
            expected_sha = hashlib.sha256(image.read_bytes()).hexdigest()
            with patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=b"P6\n1 1\n255\n\0\0\0") as crop, \
                    patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.side_effect = [subprocess.CompletedProcess([], 0, recorded, ""),
                                   subprocess.CompletedProcess([], 0,
                                       b"C:\\Users\\User>cmd /c echo CHILD_STDOUT_OK\n"
                                       b"CHILD_STDOUT_OK\nC:\\Users\\User>\n", b"")]
                proof = prove_child_stdout_completion(image)
                self.assertTrue(proof.passed)
                self.assertEqual(proof.image_sha256, expected_sha)
                self.assertIn("child completion crop: C:\\Users\\User>cmd /c echo CHILD_STDOUT_OK",
                              proof.ocr_text)
                crop.assert_called_once()
                self.assertEqual(ocr.call_args.kwargs["input"], b"P6\n1 1\n255\n\0\0\0")
                ocr.side_effect = [subprocess.CompletedProcess([], 0, recorded, ""),
                                   subprocess.CompletedProcess([], 0,
                                       b"C:\\Users\\User>cmd /c echo CHILD_STDOUT_OK\n"
                                       b"CHILD_STDOUT_OK\nC:\\Users\\User>attrib /?\n", b"")]
                self.assertFalse(prove_child_stdout_completion(image).passed)
                ocr.side_effect = [subprocess.CompletedProcess([], 0, recorded.replace(
                    "\nCHILD_STDOUT_OK\n", "\n"), ""),
                                   subprocess.CompletedProcess([], 0,
                                       b"C:\\Users\\User>cmd /c echo CHILD_STDOUT_OK\n"
                                       b"C:\\Users\\User>\n", b"")]
                self.assertFalse(prove_child_stdout_completion(image).passed)

    @patch("scripts.ci_kvm_visual_proof._filebasic_console_crop",
           new=lambda _image, region: region)
    def test_directory_gate_rejects_recorded_dropped_input_and_missing_directory(self):
        prompt = "C:\\Users\\User>"
        good = (prompt + "dir basicproof\n"
                "Directory of C:\\Users\\User\\basicproof\n"
                "0 File(s) 0 bytes\n" + prompt)
        self.assertTrue(contains_basicproof_directory(good))
        self.assertFalse(contains_basicproof_directory(
            prompt + "if not existproof md basicproof\nSyntax error - md\n"
            + prompt + "dir basicproof\nDirectory of C:\\Users\\User\nFile not found\n"
            + prompt))
        self.assertFalse(contains_basicproof_directory(good.replace(
            "Directory of C:\\Users\\User\\basicproof",
            "Directory of C:\\Users\\User")))
        self.assertFalse(contains_basicproof_directory(good.replace(
            "0 File(s) 0 bytes", "File not found")))
        self.assertFalse(contains_basicproof_directory(
            prompt + "dir basicproof\n0 File(s) 0 bytes\n"
            "Directory of C:\\Users\\User\\basicproof\n" + prompt))
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "directory.ppm"
            image.write_bytes(b"P6\n1 1\n255\n\0\0\0")
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess([], 0, good, "")
                self.assertTrue(prove_basicproof_directory(image).passed)

    @patch("scripts.ci_kvm_visual_proof._filebasic_console_crop",
           new=lambda _image, region: region)
    def test_directory_gate_recovers_saved_zero_count_ocr_with_exact_crop(self):
        # KVM 46044370404 visibly returned from an empty listing. Sparse whole-frame
        # OCR read its actual zero as "@ File(s)" and rejected the real directory.
        prompt = "C:\\Users\\User>"
        sparse = (prompt + "dir basicproof\n"
                  "Directory of C:\\Users\\User\\basicproof\n"
                  "@ File(s)\n0 bytes\n2 Dir(s)\n" + prompt)
        self.assertFalse(contains_basicproof_directory(sparse))
        saved = (Path(__file__).parent / "fixtures" /
                 "directory_46044370404.ppm").read_bytes()
        original = Path("native-kvm-interact-09-basicproof-directory-list-probe-03.ppm")
        with patch("scripts.ci_kvm_visual_proof._prove_image",
                   return_value=ci_kvm_visual_proof.VisualProof(
                       False, sparse, "basicproof directory listing not visible",
                       original.name, "a3e4b5022121c89edb8ac836fd1f978ae52c7bff905f795fe5e633c58e9926d6")), \
             patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=saved):
            proof = prove_basicproof_directory(original)
        self.assertTrue(proof.passed, proof.error)
        self.assertIn("0 File(s)", proof.ocr_text)
        pending = (Path(__file__).parent / "fixtures" /
                   "directory_pending_46044370404.ppm").read_bytes()
        with patch("scripts.ci_kvm_visual_proof._prove_image",
                   return_value=ci_kvm_visual_proof.VisualProof(
                       False, sparse, "basicproof directory listing not visible",
                       original.name, "pending-sha")), \
             patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=pending):
            self.assertFalse(prove_basicproof_directory(original).passed)

    @patch("scripts.ci_kvm_visual_proof._filebasic_console_crop",
           new=lambda _image, region: region)
    def test_directory_gate_second_boot_crop_contains_returned_prompt(self):
        # Original Boot2 probe06 PPM SHA: 1cd9ed43778a9b17a139979df0202c1461f5e1849818938c28ac5c3db4731e0d.
        # The persisted-directory line moves the listing's returned prompt below the
        # first boot's crop. Save the exact original pixels at their original coordinates.
        saved = gzip.decompress((Path(__file__).parent / "fixtures" /
                                 "directory_reboot_46074485050.ppm.gz").read_bytes())
        self.assertEqual(hashlib.sha256(saved).hexdigest(),
                         "770e7b17f5d4a5c4cddb33d77bc67f375682277d279b594b5e270a1a548efa1a")
        sparse = ("C:\\Users\\User>dir basicproof\n"
                  "Directory of C:\\Users\\User\\basicproof\n"
                  "@ File(s)\n2 Dir(s)\nC:\\Users\\User>\n")
        original = Path("native-kvm-interact-09-basicproof-directory-list-probe-06.ppm")
        with tempfile.TemporaryDirectory() as directory:
            cropped = Path(directory) / "original-pixels.ppm"
            cropped.write_bytes(saved)

            def crop_original_pixels(_image, left, top, right, bottom):
                self.assertEqual((left, top, right), (70, 246, 500))
                return crop_ppm(cropped, 0, 0, 430, bottom - top)

            with patch("scripts.ci_kvm_visual_proof._prove_image",
                       return_value=ci_kvm_visual_proof.VisualProof(
                           False, sparse, "basicproof directory listing not visible",
                           original.name,
                           "1cd9ed43778a9b17a139979df0202c1461f5e1849818938c28ac5c3db4731e0d")), \
                 patch("scripts.ci_kvm_visual_proof.crop_ppm",
                       side_effect=crop_original_pixels):
                proof = prove_basicproof_directory(original)
        self.assertTrue(proof.passed, proof.error)
        self.assertIn("C:\\Users\\User>", proof.ocr_text)

    def test_start_menu_and_search_result_require_visible_shell_evidence(self):
        # Pinned LiberNT startmnu2.cpp filters Start Menu shortcut names. Its
        # shortcuts.inf names the cmd.exe Accessories link "Command Prompt".
        menu = "All Programs\nSearch programs and files\nShut down\n"
        recorded_menu = "\u00bb All Programs\n\u00bb\nSearch programs and files\n\u2018Shut down\n"
        joined_menu = "\u00bb allPrograms\n\u2018Search programs and files\n"
        caret_menu = "All Programs\nIsearch programs and files\nShut down\n"
        # LiberNT paints result rows directly, above the edit at the bottom;
        # it does not paint a standalone "Programs" heading in search mode.
        results = "Command Prompt\ncommand\nShut down\n"
        recorded_search = "2) Command Prompt\nUser\n\u00bb\n\u2018command\nShut down\n"
        joined_shutdown = "2) command Prompt\n\u2018command\nShutdown\n"
        punctuated_shutdown = "=) command Prompt\n\u2018command\nShutdown.\n"
        self.assertTrue(contains_start_menu_search_box(menu))
        # Tesseract on the actual 45425894277 Start screenshot includes
        # Explorer's chevron as a prefix to the All Programs line.
        self.assertTrue(contains_start_menu_search_box(recorded_menu))
        # Exact OCR from same-disk reboot 46548942162 joined the word boundary
        # despite the original frame visibly painting both menu controls.
        self.assertTrue(contains_start_menu_search_box(joined_menu))
        # Actual 45443331583 OCR joined the focused edit's insertion caret
        # to the placeholder even though the full menu was visible.
        self.assertTrue(contains_start_menu_search_box(caret_menu))
        self.assertFalse(contains_start_menu_search_box("Command Prompt\nC:\\Users\\User>\n"))
        self.assertTrue(contains_command_prompt_search_result(results))
        # Actual 45439719217 OCR read the shortcut icon as "2)" and the edit
        # caret as a leading quote, though both are plainly visible.
        self.assertTrue(contains_command_prompt_search_result(recorded_search))
        # Exact OCR from same-disk run 46555840825 joined the Shutdown
        # word boundary although the visible Start menu showed both controls.
        self.assertTrue(contains_command_prompt_search_result(joined_shutdown))
        # The same saved framebuffer reads with a trailing punctuation glyph
        # under the local OCR build; the shortcut title remains exact.
        self.assertTrue(contains_command_prompt_search_result(punctuated_shutdown))
        self.assertFalse(contains_command_prompt_search_result(menu))
        self.assertFalse(contains_command_prompt_search_result(
            "command\nNo items match your search.\n"))
        self.assertTrue(contains_command_prompt_search_result(
            "2) Command Prompt\nUser\nShut down\n"))

    def test_saved_start_menu_placeholder_survives_sparse_ocr_misread(self):
        # KVM 46592699463: the original frame paints the Start search edit,
        # but sparse full-frame OCR reads its caret and S as "Igearch".
        fixtures = Path(__file__).parent / "fixtures"
        sparse = (fixtures / "start_menu_46592699463.ocr.txt").read_text()
        digest = "fd4de16526893688436a1bfb818d83fa04afca9a8924fcc1217898db4f8eb93c"
        self.assertFalse(contains_start_menu_search_box(sparse))
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "start-menu.ppm"
            image.write_bytes(gzip.decompress(
                (fixtures / "start_menu_46592699463.ppm.gz").read_bytes()))
            self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), digest)
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.side_effect = (
                    subprocess.CompletedProcess([], 0, sparse, ""),
                    subprocess.CompletedProcess([], 0, "lsearch programs and files\n", ""),
                )
                proof = prove_start_menu_search_box(image)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.image_sha256, digest)
            self.assertIn("Igearch programs and files", proof.ocr_text)
            self.assertIn("search crop: lsearch programs and files", proof.ocr_text)
            self.assertEqual(ocr.call_count, 2)

    def test_saved_partially_drawn_search_edit_has_independent_visual_witness(self):
        # KVM 47109683574: Start and its bordered search edit were visible,
        # but the placeholder had gaps. Full OCR read "Ise rh" and the edit
        # crop read "Se r h programs and files", so exact text OCR rejected it.
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_menu_partial_47109683574.ppm.gz")
        digest = "26d1a393c7c8a4ed389cf4a0c81ba6eebb1df71790585a8505aff49079f6f2a2"
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "partial-start.ppm"
            image.write_bytes(gzip.decompress(fixture.read_bytes()))
            self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), digest)
            def partial_ocr(path):
                with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                    ocr.side_effect = (
                        subprocess.CompletedProcess([], 0,
                            "All Programs\nIse rh programs and files\n", ""),
                        subprocess.CompletedProcess([], 0,
                            "Se r h programs and files\n", ""),
                    )
                    return prove_start_menu_search_box(path)

            proof = partial_ocr(image)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.image_sha256, digest)
            self.assertIn("Se r h programs and files", proof.ocr_text)
            self.assertIn("search edit surface: visible", proof.ocr_text)
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess([], 0, "unreadable\n", "")
                independent = prove_start_menu_search_box(image)
            self.assertTrue(independent.passed, independent.error)
            self.assertEqual(ocr.call_count, 1)

            header = image.read_bytes().split(b"\n", 3)
            self.assertEqual(header[:3], [b"P6", b"1024 768", b"255"])
            for name, rectangle, color in (
                ("covered", (10, 675, 241, 710), (0, 0, 0)),
                ("broken-panel", (250, 300, 251, 301), (0, 0, 0)),
                ("broken-border", (12, 678, 239, 679), (43, 43, 43)),
                ("missing-search-glyph", (217, 683, 234, 702), (30, 30, 30)),
                ("ambiguous-empty-edit", (18, 683, 208, 701), (30, 30, 30)),
            ):
                with self.subTest(name=name):
                    pixels = bytearray(header[3])
                    left, top, right, bottom = rectangle
                    for y in range(top, bottom):
                        for x in range(left, right):
                            offset = (y * 1024 + x) * 3
                            pixels[offset:offset + 3] = bytes(color)
                    candidate = Path(directory) / f"{name}.ppm"
                    candidate.write_bytes(b"\n".join(header[:3]) + b"\n" + pixels)
                    self.assertFalse(partial_ocr(candidate).passed)

            covered_fixture = (Path(__file__).parent / "fixtures" /
                               "start_search_occlusion_47092037439" /
                               "search-occluded.ppm.gz")
            covered = Path(directory) / "prior-covered.ppm"
            covered.write_bytes(gzip.decompress(covered_fixture.read_bytes()))
            self.assertFalse(partial_ocr(covered).passed)

    def test_saved_start_edit_with_only_sea_retains_visual_identity(self):
        # KVM 47667444654: a real bordered edit and search icon were visible
        # before its placeholder finished painting; a startup console covered
        # the menu in the following two probes. No search click was sent.
        fixtures = Path(__file__).parent / "fixtures"
        cases = (
            (7, "14867c510678ea086608de71c094446a6b56c5e08cfc2b5df3c69803f5b3f917", True),
            (8, "ff980b32f4f45e983bfe6b0aee408a03cfd7d108ee0cc004fac10d96b722f0b3", False),
            (9, "54a8262403c2894c9e6e12ad2fa82e805aee43e947c5b1fa63e833d4ec46bfb2", False),
        )

        def sparse_proof(image):
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess([], 0, "Sea\n", "")
                return prove_start_menu_search_box(image)

        with tempfile.TemporaryDirectory() as directory:
            for number, digest, visible in cases:
                with self.subTest(probe=number):
                    image = Path(directory) / f"probe-{number}.ppm"
                    image.write_bytes(gzip.decompress((fixtures / f"start_menu_probe0{number}_47667444654.ppm.gz").read_bytes()))
                    self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), digest)
                    proof = sparse_proof(image)
                    self.assertEqual(proof.passed, visible, proof.error)
                    self.assertEqual(proof.search_rect,
                                     (12, 694, 239, 724) if visible else None)
                    self.assertEqual(proof.image_sha256, digest)

            original = (Path(directory) / "probe-7.ppm").read_bytes()
            header = original.split(b"\n", 3)
            for label, rectangle, color in (
                ("blank-placeholder", (18, 699, 208, 717), (30, 30, 30)),
                ("missing-search-icon", (217, 699, 234, 718), (30, 30, 30)),
                ("broken-border", (12, 694, 239, 695), (43, 43, 43)),
                ("covered-click", (95, 706, 106, 707), (200, 10, 10)),
            ):
                with self.subTest(mutation=label):
                    pixels = bytearray(header[3])
                    left, top, right, bottom = rectangle
                    for y in range(top, bottom):
                        for x in range(left, right):
                            offset = (y * 1024 + x) * 3
                            pixels[offset:offset + 3] = bytes(color)
                    image = Path(directory) / f"{label}.ppm"
                    image.write_bytes(b"\n".join(header[:3]) + b"\n" + pixels)
                    self.assertFalse(sparse_proof(image).passed)

    def test_saved_start_edit_with_only_se_is_still_visible(self):
        # KVM 48720037110 boot 1, probe 9: the full panel, bordered edit and
        # magnifier are painted, but only "Se" of the placeholder has arrived.
        # Probe 8 is the immediately preceding bare desktop; the older console
        # frame covers the edit. Neither can authorize a search click.
        fixtures = Path(__file__).parent / "fixtures"
        cases = (
            ("start_menu_probe09_48720037110.ppm.gz",
             "7a2a4e0e405a35d80896e3fac5ceb3c41436f2852c0cb3548e8146ead91bf069",
             True),
            ("start_menu_probe08_48720037110.ppm.gz",
             "e44bbaff3eedc6e88d7a241e867622733f9002eb8f653a5430d22bdd136780a5",
             False),
            ("start_menu_probe08_47667444654.ppm.gz",
             "ff980b32f4f45e983bfe6b0aee408a03cfd7d108ee0cc004fac10d96b722f0b3",
             False),
        )
        with tempfile.TemporaryDirectory() as directory:
            for name, digest, visible in cases:
                with self.subTest(frame=name):
                    image = Path(directory) / "recorded.ppm"
                    image.write_bytes(gzip.decompress((fixtures / name).read_bytes()))
                    self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), digest)
                    with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                        ocr.side_effect = (
                            subprocess.CompletedProcess([], 0, "All Programs\n", ""),
                            subprocess.CompletedProcess([], 0, "Se\n", ""),
                        )
                        proof = prove_start_menu_search_box(image)
                    self.assertEqual(proof.passed, visible, proof.error)
                    self.assertEqual(proof.search_rect,
                                     (12, 694, 239, 724) if visible else None)
                    self.assertEqual(proof.image_sha256, digest)

    def test_saved_shifted_start_search_edit_requires_its_real_visible_surface(self):
        # KVM 47460221596 probe 05: the full Start panel and search edit are
        # visible, but the edit moved from y678..707 to y694..723. The recorded
        # OCR read the placeholder as "\\s a ch" and the old crop as "~".
        fixtures = Path(__file__).parent / "fixtures"
        shifted_fixture = fixtures / "start_menu_shifted_47460221596.ppm.gz"
        old_fixture = fixtures / "start_menu_partial_47109683574.ppm.gz"
        covered_fixture = (fixtures / "start_search_occlusion_47092037439" /
                           "search-occluded.ppm.gz")
        with tempfile.TemporaryDirectory() as directory:
            for label, fixture, digest, full_ocr, crop_ocr, expected in (
                ("shifted", shifted_fixture,
                 "2b59d95150c64a2f1c89d63dddd775ba81e13e137ae19ce827c348496a6233c0",
                 "All Programs\n\\s a ch programs and files\n", "~\n", True),
                ("old", old_fixture,
                 "26d1a393c7c8a4ed389cf4a0c81ba6eebb1df71790585a8505aff49079f6f2a2",
                 "All Programs\nIse rh programs and files\n",
                 "Se r h programs and files\n", True),
                ("console-covered", covered_fixture, None,
                 "All Programs\nSearch programs and files\n",
                 "Search programs and files\n", False),
            ):
                with self.subTest(frame=label):
                    image = Path(directory) / f"{label}.ppm"
                    image.write_bytes(gzip.decompress(fixture.read_bytes()))
                    if digest is not None:
                        self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), digest)
                    with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                        ocr.side_effect = [
                            subprocess.CompletedProcess([], 0, full_ocr, ""),
                            subprocess.CompletedProcess([], 0, crop_ocr, ""),
                        ]
                        proof = prove_start_menu_search_box(image)
                    self.assertEqual(proof.passed, expected, proof.error)

    def test_saved_start_search_edit_geometry_owns_the_next_click(self):
        fixtures = Path(__file__).parent / "fixtures"
        cases = (
            ("start_menu_shifted_47460221596.ppm.gz", (12, 694, 239, 724)),
            ("start_menu_partial_47109683574.ppm.gz", (12, 678, 239, 708)),
            ("start_search_occlusion_47092037439/search-occluded.ppm.gz", None),
        )
        locate = getattr(ci_kvm_visual_proof, "locate_start_search_edit", None)
        self.assertIsNotNone(locate, "the visual owner must locate the real edit")
        for name, expected in cases:
            with self.subTest(frame=name):
                data = gzip.decompress((fixtures / name).read_bytes())
                _, dimensions, _, pixels = data.split(b"\n", 3)
                width, height = map(int, dimensions.split())
                rect = locate(width, height, pixels)
                self.assertEqual(rect, expected)
                if rect is not None:
                    left, top, right, bottom = rect
                    self.assertTrue(left < 100 < right and top < top + 12 < bottom)
                    if top == 694:
                        self.assertFalse(top < 690 < bottom,
                                         "the former text click is above the shifted edit")

    def test_recorded_taskbar_clip_keeps_the_search_click_row_visible(self):
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_search_taskbar_clip_47523832773.ppm.gz")
        frame = gzip.decompress(fixture.read_bytes())
        self.assertEqual(hashlib.sha256(frame).hexdigest(),
                         "a054dcc054415e84e975ece79c5af6238fe0de93755c4e06944819dad0650bae")
        magic, dimensions, maximum, raw = frame.split(b"\n", 3)
        self.assertEqual((magic, maximum), (b"P6", b"255"))
        width, height = map(int, dimensions.split())
        expected = (12, 694, 239, 724)
        self.assertEqual(ci_kvm_visual_proof.locate_start_search_edit(width, height, raw),
                         expected, "boot 2 has an unobscured click row above the taskbar")
        self.assertTrue(ci_kvm_visual_proof._search_click_point_visible(
            width, height, raw, expected))
        self.assertTrue(ci_kvm_visual_proof._contains_start_search_edit_surface(
            width, height, raw, expected))
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "boot2-start-menu.ppm"
            image.write_bytes(frame)
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.side_effect = [
                    subprocess.CompletedProcess([], 0, "All Programs\n", ""),
                    subprocess.CompletedProcess([], 0, "Search programs and files\n", ""),
                ]
                proof = prove_start_menu_search_box(image)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.search_rect, expected)

        def repaint(x0, x1, y0, y1, color, source=raw):
            pixels = bytearray(source)
            for y in range(y0, y1):
                for x in range(x0, x1):
                    start = (y * width + x) * 3
                    pixels[start:start + 3] = color
            return pixels

        for name, pixels, error in (
            ("click row covered", repaint(95, 106, 704, 709, b"\0\x1e\x58"),
             "Start search click point covered"),
            ("top border absent", repaint(12, 239, 694, 695, b"+++"),
             "Start menu search box not visible"),
            ("taskbar seam absent", repaint(0, width, 720, 721, b"\0\x1e\x58"),
             "Start menu search box not visible"),
            ("foreign seam below taskbar", repaint(
                0, width, 721, 722, b"+++",
                repaint(0, width, 720, 721, b"\0\x1e\x58")),
             "Start menu search box not visible"),
        ):
            with self.subTest(name=name):
                self.assertIsNone(ci_kvm_visual_proof.locate_start_search_edit(
                    width, height, pixels))
                with tempfile.TemporaryDirectory() as directory:
                    image = Path(directory) / "unverified-edit.ppm"
                    image.write_bytes(frame[:len(frame) - len(raw)] + pixels)
                    with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                        ocr.return_value = subprocess.CompletedProcess(
                            [], 0, "All Programs\nSearch programs and files\n", "")
                        proof = prove_start_menu_search_box(image)
                self.assertFalse(proof.passed)
                self.assertEqual(proof.error, error)

    def test_small_foreground_overlay_at_search_click_point_is_rejected(self):
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_menu_partial_47109683574.ppm.gz")
        frame = gzip.decompress(fixture.read_bytes())
        header = frame.split(b"\n", 3)
        digest = hashlib.sha256(frame).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            visible = Path(directory) / "visible.ppm"
            visible.write_bytes(frame)
            pixels = bytearray(header[3])
            for y in range(685, 696):
                for x in range(95, 106):
                    offset = (y * 1024 + x) * 3
                    pixels[offset:offset + 3] = bytes((0, 30, 88))
            covered = Path(directory) / "center-covered.ppm"
            covered.write_bytes(b"\n".join(header[:3]) + b"\n" + pixels)
            for full_text, crop_text in (
                ("unreadable\n", None),
                ("All Programs\nSearch programs and files\n", None),
                ("All Programs\nIse rh programs and files\n",
                 "Search programs and files\n"),
            ):
                with self.subTest(full_text=full_text, crop_text=crop_text), \
                     patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                    texts = [full_text] + ([crop_text] if crop_text else [])
                    ocr.side_effect = [subprocess.CompletedProcess([], 0, text, "")
                                       for text in texts]
                    self.assertFalse(prove_start_menu_search_box(covered).passed)

            # Repaint the recorded 46747425432 I-beam's changed pixels at
            # their original screen coordinates, rather than inventing a
            # cursor color or footprint for the positive aim-frame case.
            cursor_fixture = Path(__file__).parent / "fixtures"
            before_crop = gzip.decompress((cursor_fixture /
                "search_focus_precheck5_46747425432.ppm.gz").read_bytes()).split(b"\n", 3)[3]
            aim_crop = gzip.decompress((cursor_fixture /
                "search_focus_aim2_46747425432.ppm.gz").read_bytes()).split(b"\n", 3)[3]
            cursor = bytearray(header[3])
            for y in range(8, 24):
                for x in range(87, 94):
                    crop_offset = (y * 120 + x) * 3
                    if before_crop[crop_offset:crop_offset + 3] != aim_crop[crop_offset:crop_offset + 3]:
                        offset = ((675 + y) * 1024 + 10 + x) * 3
                        cursor[offset:offset + 3] = aim_crop[crop_offset:crop_offset + 3]
            aim = Path(directory) / "cursor-aim.ppm"
            aim.write_bytes(b"\n".join(header[:3]) + b"\n" + cursor)
            self.assertTrue(prove_same_start_search_surface(
                visible, digest, aim).passed)
            self.assertFalse(prove_same_start_search_surface(
                visible, digest, covered).passed)

    def test_boot2_pointer_mask_on_search_border_keeps_exact_surface(self):
        # KVM 47657222346 boot 2 retained the menu/edit at both refused frames.
        # The moving arrow changed one sampled border pixel at precheck 3
        # (SHA a4f9d0720db5af46de14aff83542ddc1ac63f1340d7719acca7e2935834efa82)
        # and the lower border plus adjacent outside pixel at aim 2
        # (SHA 9e25337094775bb4dcb7415e9f762779ac760f71d1de3f9c32f79da724e5e6c6).
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_menu_partial_47109683574.ppm.gz")
        frame = gzip.decompress(fixture.read_bytes())
        header = frame.split(b"\n", 3)
        digest = hashlib.sha256(frame).hexdigest()

        def changed_pixel(pixels, x, y, color):
            offset = (y * 1024 + x) * 3
            pixels[offset:offset + 3] = bytes((color, color, color))

        with tempfile.TemporaryDirectory() as directory:
            visible = Path(directory) / "visible.ppm"
            visible.write_bytes(frame)
            for name, changes in (
                ("upper-arrow", ((200, 678, 213),)),
                ("lower-arrow", ((100, 707, 12), (100, 708, 19))),
            ):
                with self.subTest(mask=name):
                    pixels = bytearray(header[3])
                    for x, y, color in changes:
                        changed_pixel(pixels, x, y, color)
                    masked = Path(directory) / f"{name}.ppm"
                    masked.write_bytes(b"\n".join(header[:3]) + b"\n" + pixels)
                    self.assertIsNone(ci_kvm_visual_proof.locate_start_search_edit(
                        1024, 768, pixels))
                    proof = prove_same_start_search_surface(visible, digest, masked)
                    self.assertTrue(proof.passed, proof.error)
                    self.assertEqual(proof.search_rect, (12, 678, 239, 708))

            pixels = bytearray(header[3])
            changed_pixel(pixels, 200, 678, 213)
            changed_pixel(pixels, 160, 678, 213)
            doubled = Path(directory) / "double-border-change.ppm"
            doubled.write_bytes(b"\n".join(header[:3]) + b"\n" + pixels)
            self.assertFalse(prove_same_start_search_surface(
                visible, digest, doubled).passed)
            self.assertFalse(prove_same_start_search_surface(
                visible, "stale digest", doubled).passed)

    def test_saved_focus_neutral_panel_masks_keep_prior_exact_search_edit(self):
        # KVM 47676983852: a verified Start edit survived both focus-neutral
        # captures. The pointer shadow covered panel sample (250,650) first;
        # rearm hovered All Programs and changed sample (100,650). The edit
        # itself remained at (12,678,239,708) and no focus click was sent.
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_search_panel_mask_47676983852")
        cases = (
            ("first-start", "cb4cf388b204f9be58f34882d5b415d75bcf20869737213e4bdf525659948ae4",
             "first-focus-neutral", "0ebe403678a9f9f0a3b6d066daadde8ed0caad37d90b5de7ce8ab8ae1308e3d7"),
            ("rearm-start", "d85a4104e3ee0a7c35a60d46a8fc66b96319d16c25e71656f1fe547bebe47dcb",
             "rearm-focus-neutral", "5ae391e0c8f873c548f5e65bf9435dfdd9b7f8bcf61adf8f1c24377f141d245f"),
        )

        def mutate(frame, points, color):
            header = frame.split(b"\n", 3)
            pixels = bytearray(header[3])
            for x, y in points:
                offset = (y * 1024 + x) * 3
                pixels[offset:offset + 3] = bytes(color)
            return b"\n".join(header[:3]) + b"\n" + pixels

        with tempfile.TemporaryDirectory() as directory:
            for before_name, before_sha, after_name, after_sha in cases:
                with self.subTest(transition=before_name):
                    before = Path(directory) / f"{before_name}.ppm"
                    after = Path(directory) / f"{after_name}.ppm"
                    before.write_bytes(gzip.decompress((fixture / f"{before_name}.ppm.gz").read_bytes()))
                    after.write_bytes(gzip.decompress((fixture / f"{after_name}.ppm.gz").read_bytes()))
                    self.assertEqual(hashlib.sha256(before.read_bytes()).hexdigest(), before_sha)
                    self.assertEqual(hashlib.sha256(after.read_bytes()).hexdigest(), after_sha)
                    before_pixels = before.read_bytes().split(b"\n", 3)[3]
                    after_pixels = after.read_bytes().split(b"\n", 3)[3]
                    rect = (12, 678, 239, 708)
                    self.assertEqual(ci_kvm_visual_proof.locate_start_search_edit(
                        1024, 768, before_pixels), rect)
                    self.assertIsNone(ci_kvm_visual_proof.locate_start_search_edit(
                        1024, 768, after_pixels),
                        "the strict initial menu locator must refuse the masked panel sample")
                    proof = prove_same_start_search_surface(before, before_sha, after)
                    self.assertTrue(proof.passed, proof.error)
                    self.assertEqual(proof.search_rect, rect)

                    self.assertFalse(prove_same_start_search_surface(
                        before, "changed prior SHA", after).passed)
                    negatives = (
                        ("covered-click", [(x, 690) for x in range(95, 106)], (220, 10, 10)),
                        ("dismissed-edit", [(x, y) for y in range(678, 708)
                                            for x in range(12, 239)], (2, 25, 77)),
                        ("changed-geometry", [(12, 678), (50, 678)], (43, 43, 43)),
                        ("unrelated-panel", [(300, 300)], (220, 10, 10)),
                    )
                    for label, points, color in negatives:
                        with self.subTest(transition=before_name, mutation=label):
                            rejected = Path(directory) / f"{after_name}-{label}.ppm"
                            rejected.write_bytes(mutate(after.read_bytes(), points, color))
                            self.assertFalse(prove_same_start_search_surface(
                                before, before_sha, rejected).passed)
                    # One changed panel anchor is insufficient by itself. The
                    # pointer must visibly draw nearby, or the All Programs
                    # row must have the coherent hover border and fill.
                    mask_anchor, mask_color = (
                        ((250, 650), (11, 12, 12)) if before_name == "first-start"
                        else ((100, 650), (64, 82, 100)))
                    fake = Path(directory) / f"{after_name}-fake-mask.ppm"
                    fake.write_bytes(mutate(before.read_bytes(), [mask_anchor], mask_color))
                    self.assertFalse(prove_same_start_search_surface(
                        before, before_sha, fake).passed)

    def test_saved_focus_neutral_left_edge_cursor_masks_only_one_anchor(self):
        # KVM 51070244903 boot 1: a lagging neutral arrow covers (2,650),
        # but the Start edit remains complete at the same shifted rectangle.
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_search_left_edge_cursor_51070244903")
        before_bytes = gzip.decompress((fixture / "start.ppm.gz").read_bytes())
        after_bytes = gzip.decompress((fixture / "neutral.ppm.gz").read_bytes())
        before_sha = "2f4dac88d96a7604758cea07706013ac7566b7eb0a5a7242749d79cfa8952144"
        after_sha = "e394b06b4b116040b73257bfd8390f7119b20f496d0b4195e424476529d8809b"
        self.assertEqual(hashlib.sha256(before_bytes).hexdigest(), before_sha)
        self.assertEqual(hashlib.sha256(after_bytes).hexdigest(), after_sha)
        rect = (12, 694, 239, 724)
        for frame in (before_bytes, after_bytes):
            self.assertEqual(ci_kvm_visual_proof.locate_start_search_edit(
                1024, 768, frame.split(b"\n", 3)[3]), rect)
        with tempfile.TemporaryDirectory() as directory:
            before = Path(directory) / "start.ppm"
            after = Path(directory) / "neutral.ppm"
            before.write_bytes(before_bytes)
            after.write_bytes(after_bytes)
            cursor = prove_cursor_position(before, after, (2, 650))
            self.assertEqual(cursor.position, (0, 647))
            self.assertEqual(cursor.footprint, (11, 20))
            self.assertEqual(cursor.image_sha256, after_sha)
            proof = prove_same_start_search_surface(before, before_sha, after)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.search_rect, rect)
            self.assertEqual(proof.image_sha256, after_sha)
            self.assertFalse(prove_same_start_search_surface(
                before, "stale SHA", after).passed)

            def changed(frame, point, color):
                header = frame.split(b"\n", 3)
                pixels = bytearray(header[3])
                x, y = point
                offset = (y * 1024 + x) * 3
                pixels[offset:offset + 3] = bytes(color)
                return b"\n".join(header[:3]) + b"\n" + pixels

            for label, frame, point, color in (
                ("fake-anchor", before_bytes, (2, 650), (190, 190, 190)),
                ("other-anchor", after_bytes, (263, 690), (0, 0, 0)),
                ("unrelated-menu-paint", after_bytes, (45, 500), (218, 0, 0)),
                ("edit-changed", after_bytes, (180, 710), (218, 0, 0)),
                ("click-covered", after_bytes, (95, 706), (218, 0, 0)),
            ):
                with self.subTest(label=label):
                    candidate = Path(directory) / f"{label}.ppm"
                    candidate.write_bytes(changed(frame, point, color))
                    self.assertFalse(prove_same_start_search_surface(
                        before, before_sha, candidate).passed)

    def test_left_edge_cursor_mask_accepts_the_arrow_leaving(self):
        # #1003, KVM 51587036233 boot 1: the arrow covered (2,650) in the first of two
        # frames and had moved away in the second. Saved arrivals, replayed backwards.
        fixtures = Path(__file__).parent / "fixtures"

        def replay(name, directory, change=None):
            """Prove the saved arrow frame against the arrow-free frame that follows it."""
            covered, clear = (gzip.decompress((fixtures / name / f"{part}.ppm.gz").read_bytes())
                              for part in ("neutral", "start"))
            if change is not None:
                (x, y), color = change
                header = clear.split(b"\n", 3)
                pixels = bytearray(header[3])
                offset = (y * 1024 + x) * 3
                self.assertNotEqual(bytes(pixels[offset:offset + 3]), bytes(color))
                pixels[offset:offset + 3] = bytes(color)
                clear = b"\n".join(header[:3]) + b"\n" + pixels
            before, after = Path(directory) / "covered.ppm", Path(directory) / "clear.ppm"
            before.write_bytes(covered)
            after.write_bytes(clear)
            return prove_same_start_search_surface(
                before, hashlib.sha256(covered).hexdigest(), after)

        left_edge = "start_search_left_edge_cursor_51070244903"
        with tempfile.TemporaryDirectory() as directory:
            proof = replay(left_edge, directory)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.search_rect, (12, 694, 239, 724))
            proof = replay("start_search_caret_blink_51542400726", directory)
            self.assertTrue(proof.passed, proof.error)
            # Backwards, this pair loses painted placeholder text: a real change.
            self.assertFalse(replay(
                "start_search_placeholder_completion_51525095279", directory).passed)
            for label, change in (
                ("other-anchor", ((263, 690), (0, 0, 0))),
                ("unrelated-menu-paint", ((45, 500), (218, 0, 0))),
                ("edit-changed", ((180, 710), (218, 0, 0))),
                ("click-covered", ((95, 706), (218, 0, 0))),
            ):
                with self.subTest(label=label):
                    self.assertFalse(replay(left_edge, directory, change).passed)

    def test_left_edge_cursor_mask_accepts_completed_placeholder_ink(self):
        # KVM 51525095279 boot 1: the neutral arrow covers (2,650) while the edit
        # finishes painting "Search programs an" -> "Search programs and files".
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_search_placeholder_completion_51525095279")
        before_bytes = gzip.decompress((fixture / "start.ppm.gz").read_bytes())
        after_bytes = gzip.decompress((fixture / "neutral.ppm.gz").read_bytes())
        before_sha = "43080f8cd64466eae584848e3b49bca7fb9c4a4ed075356cd027cf46ed6636e5"
        after_sha = "e1ce2cc89cf80f463e3a83fa1ce13faae4c35d562f22912067f37a6136e608b5"
        self.assertEqual(hashlib.sha256(before_bytes).hexdigest(), before_sha)
        self.assertEqual(hashlib.sha256(after_bytes).hexdigest(), after_sha)
        with tempfile.TemporaryDirectory() as directory:
            before = Path(directory) / "start.ppm"
            after = Path(directory) / "neutral.ppm"
            before.write_bytes(before_bytes)
            after.write_bytes(after_bytes)
            proof = prove_same_start_search_surface(before, before_sha, after)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.search_rect, (12, 694, 239, 724))

            header = after_bytes.split(b"\n", 3)
            before_pixels = before_bytes.split(b"\n", 3)[3]
            ink = next((x, y) for y in range(699, 718) for x in range(17, 210)
                       if min(before_pixels[(y * 1024 + x) * 3:][:3]) >= 110)
            for label, point, color in (
                ("colored-ink", (180, 710), (218, 0, 0)),
                ("ink-removed", ink, (43, 43, 43)),
                ("outside-text", (60, 720), (190, 190, 190)),
                ("unrelated-menu-paint", (45, 500), (190, 190, 190)),
            ):
                with self.subTest(label=label):
                    pixels = bytearray(header[3])
                    offset = (point[1] * 1024 + point[0]) * 3
                    self.assertNotEqual(bytes(pixels[offset:offset + 3]), bytes(color))
                    pixels[offset:offset + 3] = bytes(color)
                    candidate = Path(directory) / f"{label}.ppm"
                    candidate.write_bytes(b"\n".join(header[:3]) + b"\n" + pixels)
                    self.assertFalse(prove_same_start_search_surface(
                        before, before_sha, candidate).passed)

    def test_left_edge_cursor_mask_accepts_a_caret_blink(self):
        # KVM 51542400726 boot 1: the neutral arrow covers (2,650) while the focused
        # edit's insertion caret, an inverted column at x=19, blinks off.
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_search_caret_blink_51542400726")
        before_bytes = gzip.decompress((fixture / "start.ppm.gz").read_bytes())
        after_bytes = gzip.decompress((fixture / "neutral.ppm.gz").read_bytes())
        before_sha = "268eef1e6466f73c739c2b256db211889300de60ea16ddba6ccd0bcd850306d5"
        after_sha = "fc69991970b05e8450b6e01050d5cb85b7822623d25e2927bf44be7eaae8c6e3"
        self.assertEqual(hashlib.sha256(before_bytes).hexdigest(), before_sha)
        self.assertEqual(hashlib.sha256(after_bytes).hexdigest(), after_sha)
        header = after_bytes.split(b"\n", 3)

        def frame(changes):
            pixels = bytearray(header[3])
            for (x, y), color in changes.items():
                offset = (y * 1024 + x) * 3
                self.assertNotEqual(bytes(pixels[offset:offset + 3]), bytes(color))
                pixels[offset:offset + 3] = bytes(color)
            return b"\n".join(header[:3]) + b"\n" + pixels

        ink = next((x, y) for y in range(684, 700) for x in range(24, 200)
                   if min(header[3][(y * 1024 + x) * 3:][:3]) >= 110)
        with tempfile.TemporaryDirectory() as directory:
            before = Path(directory) / "start.ppm"
            after = Path(directory) / "neutral.ppm"
            before.write_bytes(before_bytes)
            after.write_bytes(after_bytes)
            proof = prove_same_start_search_surface(before, before_sha, after)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.search_rect, (12, 678, 239, 708))
            for label, changes in (
                ("not-inverted", {(19, 690): (90, 90, 90)}),
                ("partial-column", {(19, 690): (225, 225, 225)}),
                ("ink-removed", {ink: (30, 30, 30)}),
                ("unrelated-menu-paint", {(45, 500): (190, 190, 190)}),
            ):
                with self.subTest(label=label):
                    candidate = Path(directory) / f"{label}.ppm"
                    candidate.write_bytes(frame(changes))
                    self.assertFalse(prove_same_start_search_surface(
                        before, before_sha, candidate).passed)

    def test_query_repaint_keeps_border_mask_without_placeholder_ink(self):
        # Genuine boot 1 query frame from KVM 47657222346. The exact edit
        # rectangle is present, but query repaint lowers the old placeholder
        # glyph census below its initial-discovery threshold.
        fixture = (Path(__file__).parent / "fixtures" /
                   "search_query_repaint_47657222346.ppm.gz")
        frame = gzip.decompress(fixture.read_bytes())
        digest = "8a711b03bcdd58fe5427b23328fcfcc8cf178b76837d79d6d5750abad4ad370b"
        self.assertEqual(hashlib.sha256(frame).hexdigest(), digest)
        header = frame.split(b"\n", 3)
        rect = (12, 678, 239, 708)
        self.assertEqual(ci_kvm_visual_proof.locate_start_search_edit(
            1024, 768, header[3]), rect)
        self.assertFalse(ci_kvm_visual_proof._contains_start_search_edit_surface(
            1024, 768, header[3], rect))
        with tempfile.TemporaryDirectory() as directory:
            visible = Path(directory) / "query.ppm"
            visible.write_bytes(frame)
            pixels = bytearray(header[3])
            offset = (678 * 1024 + 200) * 3
            pixels[offset:offset + 3] = bytes((213, 213, 213))
            masked = Path(directory) / "query-pointer-border.ppm"
            masked.write_bytes(b"\n".join(header[:3]) + b"\n" + pixels)
            self.assertIsNone(ci_kvm_visual_proof.locate_start_search_edit(
                1024, 768, pixels))
            proof = prove_same_start_search_surface(visible, digest, masked)
            self.assertTrue(proof.passed, proof.error)
            self.assertEqual(proof.search_rect, rect)

            for y in range(685, 696):
                for x in range(95, 106):
                    offset = (y * 1024 + x) * 3
                    pixels[offset:offset + 3] = bytes((0, 30, 88))
            covered = Path(directory) / "query-covered.ppm"
            covered.write_bytes(b"\n".join(header[:3]) + b"\n" + pixels)
            self.assertFalse(prove_same_start_search_surface(
                visible, digest, covered).passed)

    def test_start_menu_crop_cannot_replace_missing_menu_or_placeholder(self):
        frame = b"P6\n1 1\n255\n\0\0\0"
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "start-menu.ppm"
            image.write_bytes(frame)
            with patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=frame), \
                 patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.side_effect = (
                    subprocess.CompletedProcess([], 0, "All Programs\nIgearch programs and files\n", ""),
                    subprocess.CompletedProcess([], 0, "unrelated search result\n", ""),
                )
                rejected = prove_start_menu_search_box(image)
                self.assertFalse(rejected.passed)
                self.assertEqual(ocr.call_count, 1)
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess(
                    [], 0, "Igearch programs and files\n", "")
                rejected = prove_start_menu_search_box(image)
                self.assertFalse(rejected.passed)
                self.assertEqual(ocr.call_count, 1)

    def test_ppm_crop_preserves_exact_original_pixels_at_double_size(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "frame.ppm"
            image.write_bytes(b"P6\n4 2\n255\n" + bytes(range(24)))
            crop = crop_ppm(image, 1, 0, 3, 2, scale=2)
            header = b"P6\n4 4\n255\n"
            self.assertEqual(crop[:len(header)], header)
            self.assertEqual(crop[len(header):],
                             bytes([3, 4, 5] * 2 + [6, 7, 8] * 2) * 2 +
                             bytes([15, 16, 17] * 2 + [18, 19, 20] * 2) * 2)
            with self.assertRaises(ValueError):
                crop_ppm(image, 1, 0, 5, 2, scale=2)

    def test_shell_search_proofs_retain_original_frame_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "native-kvm-interact-03-command-prompt-search.ppm"
            image.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" /
                "search_command_46778547221.ppm.gz").read_bytes()))
            expected_sha = hashlib.sha256(image.read_bytes()).hexdigest()
            invalid_image = Path(directory) / "invalid-command-prompt-search.ppm"
            invalid_image.write_bytes(b"P6\n1 1\n255\n\0\0\0")
            menu_image = Path(directory) / "native-kvm-interact-03-start-menu.ppm"
            menu_image.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" /
                "start_menu_partial_47109683574.ppm.gz").read_bytes()))
            menu_sha = hashlib.sha256(menu_image.read_bytes()).hexdigest()
            with patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=b"P6\n1 1\n255\n\0\0\0") as crop, \
                    patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess(
                    [], 0, "All Programs\nSearch programs and files\n", "")
                menu = prove_start_menu_search_box(menu_image)
                self.assertTrue(menu.passed)
                self.assertEqual(menu.image_sha256, menu_sha)
                # OCR alone cannot authorize a query crop from a frame with
                # no visible, pixel-backed Start search edit.
                ocr.return_value = subprocess.CompletedProcess(
                    [], 0, "2) Command Prompt\nUser\nShut down\n", "")
                self.assertFalse(prove_command_prompt_search_result(invalid_image).passed)
                ocr.side_effect = [
                    # Full-frame OCR from run 45446936802 mangled the tiny
                    # edit text, while the same frame's crop reads command.
                    subprocess.CompletedProcess([], 0, "2) Command Prompt\nUser\neanncst|\nShut down\n", ""),
                    subprocess.CompletedProcess([], 0, b"command\n", b""),
                ]
                result = prove_command_prompt_search_result(image)
                self.assertTrue(result.passed)
                self.assertEqual(result.image_sha256, expected_sha)
                self.assertIn("search query crop: command", result.ocr_text)
                crop.assert_called_once_with(image, 17, 683, 210, 702, scale=2)
                self.assertEqual(ocr.call_args.args[:2], (["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "7"],))
                self.assertEqual(ocr.call_args.kwargs["input"], b"P6\n1 1\n255\n\0\0\0")
                ocr.side_effect = [
                    subprocess.CompletedProcess([], 0, "2) Command Prompt\nUser\nShut down\n", ""),
                    subprocess.CompletedProcess([], 0, b"Search programs and files\n", b""),
                    subprocess.CompletedProcess([], 0, b"Search programs and files\n", b""),
                ]
                missing = prove_command_prompt_search_result(image)
                self.assertFalse(missing.passed)
                self.assertIn("Search programs and files", missing.ocr_text)
                self.assertEqual(missing.image_sha256, expected_sha)
                ocr.side_effect = [
                    subprocess.CompletedProcess([], 0, "2) Command Prompt\nUser\nShut down\n", ""),
                    subprocess.CompletedProcess([], 0, b"command]\n", b""),
                    subprocess.CompletedProcess([], 0, b"commandx\n", b""),
                ]
                foreign = prove_command_prompt_search_result(image)
                self.assertFalse(foreign.passed)
                self.assertIn("search query crop 3x: commandx", foreign.ocr_text)

    def test_console_edge_read_as_an_underscore_keeps_the_prompt(self):
        # KVM run 51732027543 boot 1: every crop read the console's left edge as "_", so a
        # correct screen failed the last checkpoint.
        transcript = ("Command Prompt\n\n(seal lal\n\n"
                      "LiberNT [Version 0.4.17-amd64-dev 26261013-8e478a2]\n\n"
                      "_C:\\Users\\User>ver\n\n"
                      "Microsoft Windows [Version 10.0.26100.1]\n\nC:\\Users\\User>\n")
        self.assertTrue(contains_ver_result(transcript))
        self.assertFalse(contains_ver_result(transcript.replace("_C:", "a_C:")))
        self.assertFalse(contains_ver_result(transcript.replace("_C:", "____C:")))

    def test_recorded_boot2_ver_ignores_separate_punctuation_spillover(self):
        # Original boot-2 step-7 PPM SHA-256 from mainline run 45256201173:
        # 5d81ceacaabece252cef893f1435a9cf28f1a3ecb39a04767caef4611abf29a2.
        # Both the command and version are visible; PSM 11 joined an unrelated glyph.
        self.assertTrue(contains_ver_result(RECORDED_BOOT2_VER_OCR))
        self.assertFalse(contains_ver_result(RECORDED_BOOT2_VER_OCR.replace(
            "C:\\Users\\User>ver", "C:\\Users\\User>dir")))
        self.assertFalse(contains_ver_result(RECORDED_BOOT2_VER_OCR.replace(
            "Microsoft Windows [Version 10.0.26100.1]", "Version unavailable")))
        self.assertFalse(contains_ver_result("Command Prompt\nabc C:\\Users\\User>ver\n"
                                             "Microsoft Windows [Version 10.0.26100.1]\n"))
        self.assertFalse(contains_ver_result("Command Prompt\n!!!! C:\\Users\\User>ver\n"
                                             "Microsoft Windows [Version 10.0.26100.1]\n"))

    def test_recorded_46562361186_ver_keeps_command_and_version_evidence(self):
        # Exact full-frame OCR from the 7/7 desktop interaction, original PPM SHA-256:
        # 9277ffd2b2c6914982870dab183e969c6604b124e4a31469f22780c8d0c18351.
        # The original framebuffer visibly spells Microsoft Windows; sparse OCR loses
        # its narrow i and inserts spaces around the version punctuation.
        transcript = ("Command Prompt\nC:\\Users\\User>ver\n"
                      "Mcrosoft Windows [Version 10. 0. 26100. 1]\n"
                      "C:\\Users\\User>\n")
        self.assertTrue(contains_ver_result(transcript))
        # The same PPM decoded by the local Tesseract package reads Wondows.
        self.assertTrue(contains_ver_result(transcript.replace("Windows [Version", "Wondows [Version")))
        self.assertFalse(contains_ver_result(transcript.replace(">ver", ">dir")))
        self.assertFalse(contains_ver_result(transcript.replace("Mcrosoft Windows", "Unrelated text")))
        self.assertFalse(contains_ver_result(transcript.replace("[Version 10. 0. 26100. 1]", "[Version unknown]")))

    def test_recorded_ready_prompt_ignores_separate_punctuation_spillover(self):
        # Original full step-6 PPM SHA-256 from mainline run 45248027167:
        # 2cb84c651432283ecf1e3e4bcae3209a2326a5ddb285712b6ff8d54df7e835dc.
        # PSM 11 joins an unrelated desktop glyph into the prompt's OCR line.
        self.assertTrue(contains_ready_prompt(RECORDED_SPILLOVER_OCR))
        self.assertFalse(contains_ready_prompt(OLD_APPLAUNCH_OCR))
        self.assertFalse(contains_ready_prompt("Command Prompt\nabc C:\\Users\\User>,\n"))
        self.assertFalse(contains_ready_prompt("Command Prompt\n(;} C:\\Users\\User>,ver\n"))
        self.assertFalse(contains_ready_prompt("Command Prompt\n!!!! C:\\Users\\User>,\n"))

    def test_recorded_ready_prompt_ocr_comma_caret_is_not_a_typed_command(self):
        self.assertTrue(contains_ready_prompt(RECORDED_READY_COMMA_OCR))
        self.assertFalse(contains_ready_prompt("Command Prompt\nC:\\Users\\User>,ver\n"))
        self.assertFalse(contains_ready_prompt(OLD_APPLAUNCH_OCR))

    def test_ready_prompt_distinguishes_recorded_foreground_from_old_window(self):
        self.assertTrue(contains_ready_prompt(READY_PROMPT_OCR))
        self.assertFalse(contains_ready_prompt(OLD_APPLAUNCH_OCR))
        self.assertFalse(contains_ready_prompt("Command Prompt\nC:\\Users\\User>ver\n"))
        self.assertFalse(contains_ready_prompt("C:\\Users\\User>\nCommand Prompt\n"))

    def test_ready_prompt_proof_retains_original_ppm_hash_and_ocr(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "native-kvm-interact-05-command-prompt.ppm"
            image.write_bytes(b"P6\n1 1\n255\n\0\0\0")
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess([], 0, READY_PROMPT_OCR, "")
                proof = prove_ready_prompt(image)
            self.assertTrue(proof.passed)
            self.assertEqual(proof.image_sha256, hashlib.sha256(image.read_bytes()).hexdigest())
            self.assertIn("C:\\Users\\User>", proof.ocr_text)
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess([], 0, OLD_APPLAUNCH_OCR, "")
                rejected = prove_ready_prompt(image)
            self.assertFalse(rejected.passed)
            self.assertEqual(rejected.image_sha256, proof.image_sha256)

    def test_saved_overlapped_console_needs_foreground_crop(self):
        # KVM 46576041183 reached Explorer, but sparse OCR misread the new
        # console's prompt. The preceding Start result still shows an older
        # console and must never be accepted as the newly launched one.
        fixtures = Path(__file__).parent / "fixtures"
        cases = (
            ("command_prompt_search_before_46576041183.ppm.gz",
             "6b1637ae7df7ea496ac045885fa1d24ba36d29f4a72c133d4081fa429484349c",
             "‘Command Prompt\nAPPLAUNCH_DONE\n",
             "APPLAUNCH_NO_DISK\nAPPLAUNCH_DONE\n", False),
            ("command_prompt_ready_after_46576041183.ppm.gz",
             "0c2c3de782d8ef82371ab41c4e5a5913e949f6403339223230298d5daa23e6c5",
             "‘Command Prompt\nLiberNT [Version 0.4.17]\nC:\\Ubers\\ User,\n",
             "Command Prompt\nLiberNT [Version 0.4.17]\nC:\\Users\\User>,\n", True),
        )
        with tempfile.TemporaryDirectory() as directory:
            for filename, digest, sparse, foreground, expected in cases:
                with self.subTest(frame=filename):
                    image = Path(directory) / filename.removesuffix(".gz")
                    image.write_bytes(gzip.decompress((fixtures / filename).read_bytes()))
                    self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), digest)
                    with patch("scripts.ci_kvm_visual_proof._title_anchored_console_crops",
                               return_value=()), \
                         patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                        ocr.side_effect = (
                            subprocess.CompletedProcess([], 0, sparse, ""),
                            subprocess.CompletedProcess([], 0, foreground, ""),
                            subprocess.CompletedProcess([], 0, foreground, ""),
                        )
                        proof = prove_ready_prompt(image)
                    self.assertEqual(proof.passed, expected)
                    self.assertEqual(proof.image_sha256, digest)
                    if expected:
                        self.assertEqual(len(ocr.call_args_list), 2)
                        self.assertEqual(ocr.call_args_list[1].args[0][-1], "6")
                        self.assertEqual(ocr.call_args_list[1].kwargs["input"],
                                         crop_ppm(image, 130, 130, 760, 610))
                        self.assertIn("C:\\Users\\User>", proof.ocr_text)

    @unittest.skipUnless(shutil.which("tesseract"), "requires the CI OCR dependency")
    def test_moved_ready_console_keeps_title_banner_and_prompt_in_one_frame(self):
        # KVM 49662291236 probe 14: cmd moved to x45,y44. Full-frame sparse
        # OCR joins desktop text to the prompt; the fixed fallback crops cut
        # off its title and drive letter. The guest showed a ready console.
        fixture = (Path(__file__).parent / "fixtures" /
                   "command_prompt_moved_ready_49662291236.ppm.gz")
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "ready.ppm"
            image.write_bytes(gzip.decompress(fixture.read_bytes()))
            self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(),
                             "d112bfbd030872971b43e976b7c9a26303d9d9b73ee6c7facefff7041c2554b6")
            proof = prove_ready_prompt(image)
            self.assertTrue(proof.passed, proof.ocr_text)
            self.assertEqual(proof.image_sha256,
                             hashlib.sha256(image.read_bytes()).hexdigest())

    @unittest.skipUnless(shutil.which("tesseract"), "requires the CI OCR dependency")
    def test_moved_ver_console_keeps_command_and_result_in_one_frame(self):
        # KVM 49670491679 boot 1 visibly returned from ver. Full-frame OCR
        # joined a desktop glyph to Microsoft and rejected the exact result.
        fixture = (Path(__file__).parent / "fixtures" /
                   "ver_moved_49670491679.ppm.gz")
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "ver.ppm"
            image.write_bytes(gzip.decompress(fixture.read_bytes()))
            digest = "cf82f6b32e51c7b5fb2a0c4429f26558e6cb9bc02fa3429b69eeb84d739ed7b3"
            self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), digest)
            proof = prove_ver_result(image)
            self.assertTrue(proof.passed, proof.ocr_text)
            self.assertEqual(proof.image_sha256, digest)
            ready = Path(directory) / "ready.ppm"
            ready.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" /
                "foreground_console_overlapped_49670491679" / "ready.ppm.gz").read_bytes()))
            self.assertFalse(prove_ver_result(ready).passed,
                             "a ready prompt alone cannot satisfy the ver result")

    @unittest.skipUnless(shutil.which("tesseract"), "requires the CI OCR dependency")
    def test_saved_top_left_ready_console_proves_prompt(self):
        # KVM 47527280586 probe 15 has a real foreground ready console whose
        # title and banner are above the older fallback crop. The CI runner's
        # sparse OCR differed from this host's version, so replay its exact
        # transcript while OCRing every crop from original saved pixels.
        fixtures = Path(__file__).parent / "fixtures"
        with tempfile.TemporaryDirectory() as directory:
            before = Path(directory) / "before.ppm"
            before.write_bytes(gzip.decompress(
                (fixtures / "command_prompt_search_before_46576041183.ppm.gz").read_bytes()))
            self.assertFalse(prove_ready_prompt(before).passed)

            image = Path(directory) / "ready.ppm"
            image.write_bytes(gzip.decompress(
                (fixtures / "command_prompt_top_left_ready_47527280586.ppm.gz").read_bytes()))
            sparse = (fixtures / "command_prompt_top_left_sparse_47527280586.txt").read_text()
            original_run = subprocess.run

            def recorded_sparse_then_live_crop(*args, **kwargs):
                if kwargs.get("input") == image.read_bytes():
                    return subprocess.CompletedProcess(args[0], 0, sparse.encode(), b"")
                return original_run(*args, **kwargs)

            with patch("scripts.ci_kvm_visual_proof.subprocess.run",
                       side_effect=recorded_sparse_then_live_crop):
                proof = prove_ready_prompt(image)
            self.assertTrue(proof.passed, proof.ocr_text)
            self.assertEqual(
                proof.image_sha256,
                "9b3badc53564e70cd54c9806befdda896352460d8d52660569bdbb9c3fce34ea",
            )
            self.assertIn("C:\\Users\\User>", proof.ocr_text)

    def test_cropped_old_or_typed_prompt_cannot_prove_ready(self):
        image_bytes = b"P6\n1 1\n255\n\0\0\0"
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "console.ppm"
            image.write_bytes(image_bytes)
            for sparse, foreground in (
                ("old console title only\n", "LiberNT [Version 0.4]\nC:\\Users\\User>\n"),
                ("Command Prompt\n", "LiberNT [Version 0.4]\nC:\\Users\\User>ver\n"),
                ("Command Prompt\n", "C:\\Users\\User>\n"),
            ):
                with self.subTest(sparse=sparse, foreground=foreground), \
                     patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=image_bytes), \
                     patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                    ocr.side_effect = (
                        subprocess.CompletedProcess([], 0, sparse, ""),
                        subprocess.CompletedProcess([], 0, foreground, ""),
                        subprocess.CompletedProcess([], 0, foreground, ""),
                    )
                    self.assertFalse(prove_ready_prompt(image).passed)

    def test_ready_title_banner_and_prompt_must_share_one_crop(self):
        image_bytes = b"P6\n1 1\n255\n\0\0\0"
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "console.ppm"
            image.write_bytes(image_bytes)
            with patch("scripts.ci_kvm_visual_proof.crop_ppm", return_value=image_bytes), \
                 patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.side_effect = (
                    subprocess.CompletedProcess([], 0, "Command Prompt\n", ""),
                    subprocess.CompletedProcess([], 0,
                                            "Command Prompt\nLiberNT [Version 0.4]\n", ""),
                    subprocess.CompletedProcess([], 0, "C:\\Users\\User>\n", ""),
                )
                proof = prove_ready_prompt(image)
            self.assertFalse(proof.passed)
            self.assertEqual(len(ocr.call_args_list), 3)

    def test_recorded_boot_one_result_is_visible_but_obscured_boot_two_is_not(self):
        self.assertTrue(contains_ver_result(BOOT1_OCR))
        self.assertFalse(contains_ver_result(BOOT2_OCR))
        self.assertFalse(contains_ver_result(
            "Microsoft Windows [Version 10.0.26100.1]\nC:\\Users\\User>ver\n"))
        self.assertFalse(contains_ver_result("C:\\Users\\User>ver\n"))
        self.assertFalse(contains_ver_result(
            "C:\\Users\\User>\nver\nMicrosoft Windows [Version 10.0.26100.1]\n"))

    def test_original_ppm_is_inspected_and_ocr_text_is_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "native-kvm-interact-05-ver.ppm"
            image.write_bytes(b"P6\n1 1\n255\n\0\0\0")
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess([], 0, BOOT1_OCR, "")
                proof = prove_ver_result(image)
            self.assertTrue(proof.passed)
            self.assertIn("Microsoft Windows", proof.ocr_text)
            self.assertEqual(proof.image_name, image.name)
            self.assertEqual(proof.image_sha256, hashlib.sha256(image.read_bytes()).hexdigest())
            self.assertEqual(ocr.call_args.args[0][:3],
                             ["tesseract", "stdin", "stdout"])
            self.assertEqual(ocr.call_args.kwargs["input"], image.read_bytes())

    def test_missing_result_or_ocr_failure_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "ver.ppm"
            self.assertTrue(prove_ver_result(image).fatal)
            image.write_bytes(b"P6\n1 1\n255\n\0\0\0")
            with patch("scripts.ci_kvm_visual_proof.subprocess.run") as ocr:
                ocr.return_value = subprocess.CompletedProcess([], 0, BOOT2_OCR, "")
                proof = prove_ver_result(image)
                self.assertFalse(proof.passed)
                self.assertFalse(proof.fatal)
                self.assertEqual(proof.error, "typed ver and response not both visible")
                self.assertIn("Applications Manager", proof.ocr_text)
                ocr.side_effect = FileNotFoundError("tesseract")
                unavailable = prove_ver_result(image)
                self.assertIn("OCR unavailable", unavailable.error)
                self.assertTrue(unavailable.fatal)
                ocr.side_effect = subprocess.TimeoutExpired("tesseract", 20)
                timeout = prove_ver_result(image)
                self.assertIn("OCR unavailable", timeout.error)
                self.assertTrue(timeout.fatal)


if __name__ == "__main__":
    unittest.main()
