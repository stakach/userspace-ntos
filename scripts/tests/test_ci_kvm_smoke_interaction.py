"""Scripted desktop interaction: strict step parsing, exact PS/2 event paths, safe pacing."""

import copy
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from scripts.ci_kvm_interaction import (
    BUSY_CURSOR_SETTLE_SECONDS,
    DEFAULT_SCRIPT, START_CONSOLE_TITLE, InteractionRunner, Script, action_batches, chord_batches,
    held_click_batches, load_script,
    measured_low_gain, neutral_batches, neutral_cursor_point, parse_script, pointer_batches, relative_deltas,
    relative_pointer_batches,
    screenshot_name, text_chords,
)
from scripts.ci_kvm_smoke import (DESKTOP_EPOCH_SEALED_RECORD, SerialPanicDetector,
                                  send_input_batches)
from scripts.ci_kvm_cursor import (CursorProof, cursor_is_at_target,
                                   measure_cursor_hotspot, prove_cursor_position,
                                   prove_text_cursor_position)
from scripts.ci_kvm_visual_proof import (VisualProof, contains_search_focus_caret,
                                         prove_foreground_console_cleared,
                                         prove_foreground_console_present,
                                         prove_command_prompt_search_result,
                                         prove_hovered_command_prompt_search_result,
                                         prove_pointer_masked_command_prompt_search_result,
                                         prove_ready_prompt, prove_search_focus,
                                         prove_same_start_search_surface,
                                         prove_start_menu_dismissed, prove_start_menu_search_box)


OCCLUSION_CROP_SHA256 = {
    "search": "a4feab291480f8f180103864aad6ff21e13e7581f3cc0ee247b2e4d5f9b403f9",
    "neutral": "d8b0054adca4256a64242d36170a10036eb1780f4f9abce837c535fe737f819a",
    "aim": "02724dc5a7c77e039948528ba0eb0f2cfd4de2590c04bd379b82e65ffdfa9fec",
}


def recorded_occlusion_frames(root):
    fixture = Path(__file__).parent / "fixtures" / "command_prompt_occlusion_46842825836"
    frames = {}
    for label, digest in OCCLUSION_CROP_SHA256.items():
        frame = root / f"{label}.ppm"
        frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
        if hashlib.sha256(frame.read_bytes()).hexdigest() != digest:
            raise AssertionError(f"recorded {label} crop changed")
        frames[label] = frame
    return frames


def recorded_start_search_occlusion_frames(root):
    # KVM 47092037439: the search edit was visible at the Start checkpoint,
    # then a startup console covered it before the step-4 measured click.
    fixture = (Path(__file__).parent / "fixtures" /
               "start_search_occlusion_47092037439")
    digests = {
        "start-visible": "af7b859b5448174c9654bff33f8744565db931eabb0da559e77431a7fe699fb2",
        "search-occluded": "a44fb8236bba30ab7f97c2425505fd8cd0525465896fac36cc3b552511913d84",
    }
    frames = {}
    for label, digest in digests.items():
        frame = root / f"{label}.ppm"
        frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
        if hashlib.sha256(frame.read_bytes()).hexdigest() != digest:
            raise AssertionError(f"recorded {label} frame changed")
        frames[label] = frame
    return frames


def recorded_foreground_console_frames(root):
    # KVM 48726361502 boot 2: the search menu disappears before the startup
    # console has a readable title; Alt+F4 later reaches the guest input class,
    # yet a fresh post-chord frame still shows that same console window.
    fixture = Path(__file__).parent / "fixtures" / "foreground_console_48726361502"
    digests = {
        "menu": "3cf56793438f064c4374445d13f26a078184f44cf61a9033de411e0b720b5064",
        "bare": "97ab86aa4e620a25fbd2c8eead30b001016cd68c3e5420c47c1b2846b1225a89",
        "desktop": "b68694dda0cd5d0a10d09252f26d8eff9dfd02a977a475f33858cbce162355aa",
        "partial": "fa5238209d1e4064d54f67eedda71a295814ded95b7972a7288dcabc27ed5546",
        "titled": "6df3c61c2bde5a632fc19a0ef6596938e8fba5a747aa50bbc1e47e767e4cd52b",
        "after-alt": "d35fc5280e47336ef6fda50cbfbdabe5214d5e6bb8a6fc31faa853ab16190f2e",
    }
    frames = {}
    for label, digest in digests.items():
        frame = root / f"{label}.ppm"
        frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
        if hashlib.sha256(frame.read_bytes()).hexdigest() != digest:
            raise AssertionError(f"recorded {label} frame changed")
        frames[label] = frame
    return frames


def recorded_dismissed_start_frame():
    path = (Path(__file__).parent / "fixtures" /
            "foreground_console_48726361502" / "desktop.ppm.gz")
    data = gzip.decompress(path.read_bytes())
    if hashlib.sha256(data).hexdigest() != "b68694dda0cd5d0a10d09252f26d8eff9dfd02a977a475f33858cbce162355aa":
        raise AssertionError("recorded desktop frame changed")
    return data


def recorded_start_search_edit_proof(path, visible_frame):
    """Identify the saved, lossless crop used by runner transition tests.

    This 450x712 crop is not a production desktop proof. Its fixed fixture
    digest is checked when loaded, and only its exact visible pixels authorize
    the runner's recorded edit rectangle.
    """
    data = path.read_bytes()
    visible = data == visible_frame.read_bytes()
    return VisualProof(visible, image_name=path.name,
                       image_sha256=hashlib.sha256(data).hexdigest(),
                       search_rect=(12, 678, 239, 708) if visible else None)


class RecordedStartReflowTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("tesseract"), "requires the CI OCR dependency")
    def test_visible_menu_reflow_settles_before_search_aim(self):
        # KVM 48750382347 boot 1: the full Start menu moved up 16 pixels
        # between its checkpoint and the step-4 neutral capture. No click was
        # sent in that run. A stable second full frame must set the new target.
        fixture = Path(__file__).parent / "fixtures" / "start_search_reflow_48750382347"
        digests = {
            "start": "7f50661ee87e8ea3fba8e1eeedc54feb54987241ee610a1381caa6207f9806d3",
            "neutral": "1d9d6e0697d3d9acbbe0868bdc5ac8866d79a0697662fb3167d15fa39e7c26c0",
        }
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu", "actions": [],
                                          "wait_seconds": 0},
                                         {"name": "search-focus", "actions": [
                                   {"verified_text_click": [100, 690]}],
                                   "wait_seconds": 10, "readiness_poll_seconds": 1}]})
        class ReachedAim(Exception):
            pass
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = {}
            for label, digest in digests.items():
                frame = root / f"{label}.ppm"
                frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
                self.assertEqual(hashlib.sha256(frame.read_bytes()).hexdigest(), digest)
                frames[label] = frame
            start = prove_start_menu_search_box(frames["start"])
            neutral = prove_start_menu_search_box(frames["neutral"])
            self.assertTrue(start.passed)
            self.assertTrue(neutral.passed)
            self.assertEqual(start.search_rect, (12, 694, 239, 724))
            self.assertEqual(neutral.search_rect, (12, 678, 239, 708))
            calls = []
            target_motion = pointer_batches((100, 690), script.screen)
            def perform(batch):
                calls.append(batch)
                if batch == target_motion:
                    raise ReachedAim
            def capture(name):
                (root / name).write_bytes(frames["neutral"].read_bytes())
            now = [0.0]
            runner = InteractionRunner(
                script, perform, capture, root / "interaction.jsonl", clock=lambda: now[0],
                checks={"start-menu": lambda name: prove_start_menu_search_box(root / name),
                        "search-focus": lambda _name: VisualProof(False)},
                cursor_probe=lambda *_args: None,
                text_cursor_probe=lambda *_args: None,
                search_surface=lambda before, digest, after:
                    prove_same_start_search_surface(root / before, digest, root / after),
            )
            runner.checkpoints["start-menu"] = start
            runner.arm(now[0])
            runner._restart_at(1, frames["start"].name, ("search-focus",))
            now[0] = runner.next_at
            self.assertIsNone(runner.step_deadline)
            with self.assertRaises(ReachedAim):
                runner.advance(now[0])
            self.assertEqual(calls[-1], target_motion)
            self.assertEqual(runner.checkpoints["start-menu"].search_rect,
                             (12, 678, 239, 708))
            self.assertFalse(any(event["type"] == "btn" for batch in calls
                                 for events, _pause in batch for event in events))
            unsettled_batches = []
            def unsettled_capture(name):
                (root / name).write_bytes(frames["start"].read_bytes())
            unsettled = InteractionRunner(
                script, unsettled_batches.append, unsettled_capture,
                root / "unsettled.jsonl", clock=lambda: 0.0,
                checks={"start-menu": lambda name: prove_start_menu_search_box(root / name)},
            )
            unsettled.checkpoints["start-menu"] = start
            self.assertIsNone(unsettled._settle_search_edit_reflow(
                frames["neutral"].name, "unsettled", deadline=10.0))
            self.assertEqual(unsettled.checkpoints["start-menu"].search_rect,
                             (12, 694, 239, 724))
            self.assertFalse(any(event["type"] == "btn" for batch in unsettled_batches
                                 for events, _pause in batch for event in events))


class RecordedMovedHoverArrowTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("tesseract"), "requires the CI OCR dependency")
    def test_first_result_aim_keeps_recorded_panel_pointer_pending(self):
        # KVM 48740770448 boot 1: the neutral frame proves the exact result,
        # but has no measured prior cursor. The first aim's arrow covers only
        # one Start panel sample while the result and query remain visible.
        fixture = (Path(__file__).parent / "fixtures" /
                   "result_panel_pointer_48740770448")
        digests = {
            "neutral": "98274d33eb19f148853a55d35b183b11805b576d46cd7a632f8ac75d85638eec",
            "aim": "b7126161fe534cb124303e0c3c12ba30ab609dd5f688c387ee606d380ddc5a03",
        }
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "command-prompt", "actions": [
                                   {"verified_click": [100, 261]}], "wait_seconds": 0}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = {}
            for label, digest in digests.items():
                frame = root / f"{label}.ppm"
                frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
                self.assertEqual(hashlib.sha256(frame.read_bytes()).hexdigest(), digest)
                frames[label] = frame
            cursor = prove_cursor_position(frames["neutral"], frames["aim"], (100, 261))
            self.assertEqual((cursor.position, cursor.footprint), ((95, 285), (11, 20)))
            batches = []
            runner = InteractionRunner(
                script, batches.append, lambda _name: None, root / "interaction.jsonl",
                clock=lambda: 0.0,
                checks={"command-prompt-search":
                        lambda name: prove_command_prompt_search_result(root / name)},
                search_hover=lambda before, digest, after:
                    prove_hovered_command_prompt_search_result(root / before, digest, root / after),
                search_pointer_masked=lambda before, digest, after, prior, current:
                    prove_pointer_masked_command_prompt_search_result(
                        root / before, digest, root / after, prior, current),
            )
            self.assertTrue(runner._search_result_visible(frames["neutral"].name))
            self.assertIsNone(runner.search_result_reference_cursor)
            self.assertTrue(runner._search_result_visible(
                frames["aim"].name, allow_hover=True, cursor=cursor))
            self.assertTrue(runner.pointer_masked_active)
            receipts = [json.loads(line) for line in
                        (root / "interaction.jsonl").read_text().splitlines()]
            self.assertEqual(receipts[-1]["event"], "target-visibility")
            self.assertTrue(receipts[-1]["pointer_masked"])
            self.assertFalse(receipts[-1]["passed"])
            self.assertFalse(any(event["type"] == "btn" for batch in batches
                                 for events, _pause in batch for event in events))

    def test_pointer_masked_result_continues_aim_but_never_authorizes_button(self):
        # KVM 47512230463: the aim5 result was proven; aim6's measured arrow
        # masked its glyphs at (105,234) while still 27 px short of the click.
        target = (100, 261)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "command-prompt", "actions": [
                                   {"verified_click": list(target)}], "wait_seconds": 0}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            batches = []
            receipts = []

            def capture(name):
                (root / name).write_bytes(name.encode())

            def digest(name):
                return hashlib.sha256((root / name).read_bytes()).hexdigest()

            def visible(name):
                masked = name.endswith("-aim-2.ppm") or name.endswith("-aim-3.ppm")
                return VisualProof(not masked, error="result text masked" if masked else "",
                                   image_name=name, image_sha256=digest(name))

            def cursor(_before, after, _target):
                position, footprint = (
                    ((108, 224), (11, 22)) if after.endswith("-aim-1.ppm") else
                    ((105, 234), (11, 22)) if after.endswith("-aim-2.ppm") else
                    ((100, 261), (11, 22)))
                return CursorProof(position, after, digest(after), footprint, 110)

            def masked(before, before_sha, after, previous, current):
                buttons = sum(event["type"] == "btn" for batch in batches
                              for events, _pause in batch for event in events)
                receipts.append((before, before_sha, after, previous, current, buttons))
                return VisualProof(True, image_name=after, image_sha256=digest(after))

            runner = InteractionRunner(
                script, batches.append, capture, root / "interaction.jsonl",
                clock=lambda: 0.0, checks={"command-prompt-search": visible},
                cursor_probe=cursor, search_pointer_masked=masked)
            runner.last_capture = "prior.ppm"
            self.assertTrue(runner._verified_click(script.steps[0], target))
            self.assertEqual(len(receipts), 2)
            self.assertEqual(receipts[0][0].split("-aim-")[-1], "1.ppm")
            self.assertEqual(receipts[0][4].position, (105, 234))
            self.assertEqual([receipt[5] for receipt in receipts], [0, 0])
            entries = [json.loads(line) for line in
                       (root / "interaction.jsonl").read_text().splitlines()]
            masked_entries = [e for e in entries if e.get("pointer_masked")]
            self.assertEqual(len(masked_entries), 2)
            self.assertTrue(all(not e["passed"] for e in masked_entries))
            self.assertEqual(sum(event["type"] == "btn" for batch in batches
                                 for events, _pause in batch for event in events), 2)
            self.assertEqual(runner.search_result_rearms, 0)

    def test_pointer_mask_at_target_still_refuses_button_without_live_result(self):
        target = (100, 261)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "command-prompt", "actions": [
                                   {"verified_click": list(target)}], "wait_seconds": 0}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            batches = []

            def capture(name):
                (root / name).write_bytes(name.encode())

            def digest(name):
                return hashlib.sha256((root / name).read_bytes()).hexdigest()

            def visible(name):
                passed = name.endswith("-neutral.ppm") or name.endswith("-aim-1.ppm")
                return VisualProof(passed, image_name=name, image_sha256=digest(name))

            def cursor(_before, after, _target):
                position = (108, 224) if after.endswith("-aim-1.ppm") else target
                return CursorProof(position, after, digest(after), (11, 22), 110)

            runner = InteractionRunner(
                script, batches.append, capture, root / "interaction.jsonl",
                clock=lambda: 0.0, checks={"command-prompt-search": visible},
                cursor_probe=cursor,
                search_pointer_masked=lambda _before, _digest, after, _prior, _current:
                    VisualProof(True, image_name=after, image_sha256=digest(after)))
            runner.last_capture = "prior.ppm"
            with self.assertRaisesRegex(RuntimeError, "bounded samples"):
                runner._verified_click(script.steps[0], target)
            self.assertFalse(any(event["type"] == "btn" for batch in batches
                                 for events, _pause in batch for event in events))

    def test_pointer_crossing_highlight_keeps_exact_measured_arrow(self):
        # KVM 46932383017: the result-row repaint makes neutral-to-aim2
        # differencing ambiguous, although aim1 contains a measured arrow.
        fixture = Path(__file__).parent / "fixtures" / "search_hover_46932383017"
        hashes = {
            "neutral": "d59a56575c565fa25f9bd78a8ceeef659b8ba5bc8753fcd70997f2576385600a",
            "aim1": "ad875b1ee80501688eb330be5c9288d42a91fcbcc5637be34b16d26ab503f762",
            "aim2": "f78a05a376606ff5cf1201684e18f187c8a01e44880431c7330a899e6fa422f5",
        }
        with tempfile.TemporaryDirectory() as directory:
            frames = {}
            for label, digest in hashes.items():
                frame = Path(directory) / f"{label}.ppm"
                frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
                self.assertEqual(hashlib.sha256(frame.read_bytes()).hexdigest(), digest)
                frames[label] = frame
            target = (100, 261)
            prior = prove_cursor_position(frames["neutral"], frames["aim1"], target)
            self.assertEqual(prior.position, (94, 277))
            self.assertEqual(prior.footprint, (11, 20))
            direct = prove_cursor_position(frames["neutral"], frames["aim2"], target)
            self.assertEqual(direct.position, (100, 249))
            self.assertEqual(direct.footprint, (11, 20))
            self.assertFalse(cursor_is_at_target(direct.position, target))
            from scripts import ci_kvm_cursor
            moved = ci_kvm_cursor.prove_moved_hover_arrow(
                frames["neutral"], frames["aim1"], frames["aim2"], target, prior)
            # The actual arrow is twelve pixels high; claiming the requested
            # coordinate here would authorize an unmeasured click.
            self.assertEqual(moved.position, (100, 249))
            self.assertFalse(cursor_is_at_target(moved.position, target))
            self.assertEqual(moved.image_sha256, hashes["aim2"])

            stale = CursorProof(prior.position, prior.image_name, "0" * 64,
                                prior.footprint, prior.achromatic_pixels)
            self.assertIsNone(ci_kvm_cursor.prove_moved_hover_arrow(
                frames["neutral"], frames["aim1"], frames["aim2"],
                target, stale).position)

            # A changed arrow must fail even when its surrounding hover row
            # and most of its previously measured white ink still match.
            data = frames["aim2"].read_bytes().split(b"\n", 3)
            width = int(data[1].split()[0])
            pixels = bytearray(data[3])
            for dy in range(20):
                for dx in range(11):
                    offset = ((249 + dy) * width + 100 + dx) * 3
                    if pixels[offset:offset + 3] == b"\xff\xff\xff":
                        pixels[offset:offset + 3] = b"\x00\x00\x00"
                        break
                else:
                    continue
                break
            altered = Path(directory) / "altered.ppm"
            altered.write_bytes(b"\n".join(data[:3]) + b"\n" + bytes(pixels))
            self.assertIsNone(ci_kvm_cursor.prove_moved_hover_arrow(
                frames["neutral"], frames["aim1"], altered,
                target, prior).position)

    def test_runner_retains_result_and_refuses_click_at_measured_shortfall(self):
        fixture = Path(__file__).parent / "fixtures" / "search_hover_46932383017"
        target = (100, 261)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "command-prompt", "actions": [
                                   {"verified_click": list(target)}], "wait_seconds": 0}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            emitted = []
            captures = []

            def capture(name):
                label = ("neutral" if name.endswith("-neutral.ppm") else
                         "aim1" if name.endswith("-aim-1.ppm") else
                         "aim2" if name.endswith("-aim-2.ppm") else None)
                if label is None:
                    raise RuntimeError("inspection stopped after recorded hover frame")
                (root / name).write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
                captures.append(name)

            runner = InteractionRunner(
                script, emitted.append, capture, root / "interaction.jsonl",
                clock=lambda: 0.0,
                checks={"command-prompt-search":
                        lambda name: prove_command_prompt_search_result(root / name)},
                search_hover=lambda before, digest, after:
                    prove_hovered_command_prompt_search_result(
                        root / before, digest, root / after),
                cursor_probe=lambda before, after, position:
                    prove_cursor_position(root / before, root / after, position))
            runner.last_capture = "prior.ppm"
            original_cwd = Path.cwd()
            try:
                os.chdir(root)
                with self.assertRaisesRegex(RuntimeError, "inspection stopped"):
                    runner._verified_click(script.steps[0], target)
            finally:
                os.chdir(original_cwd)
            self.assertEqual(len(captures), 3)
            self.assertTrue(runner.hover_result_active)
            self.assertEqual(runner.cursor_receipts[-1]["position"], [100, 249])
            self.assertEqual(runner.cursor_receipts[-1]["footprint"], [11, 20])
            self.assertEqual(runner.cursor_receipts[-1]["image_sha256"],
                             hashlib.sha256((root / captures[-1]).read_bytes()).hexdigest())
            self.assertFalse(any(event.get("type") == "btn" for batch in emitted
                                 for events, _pause in batch for event in events))


class RecordedStartOverlayConsoleTests(unittest.TestCase):
    def test_proved_start_overlay_resumes_search_without_console_disappearance(self):
        # KVM 49968320761 boot 1: the verified Start click opened the search
        # menu over APPLAUNCH. The background console never retired, so the
        # old wallpaper-clearance gate consumed its entire 180-second budget.
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_overlay_console_49968320761")
        digests = {
            "console": "8c3c0ed789ec52bcf36704848f533ddd2120a9806984cc24de872697c27f0648",
            "menu": "81fdb8d3eebefe44c16a60999e1b54930453c57bdafb9412e560a0b384c8e512",
        }
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [
                                       {"verified_click": [28, 743]}],
                                    "wait_seconds": 60},
                                   {"name": "search-focus", "actions": [
                                       {"verified_text_click": [100, 690]}],
                                    "wait_seconds": 60,
                                    "readiness_poll_seconds": 1.5}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = {}
            for label, digest in digests.items():
                frame = root / f"{label}.ppm"
                frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
                self.assertEqual(hashlib.sha256(frame.read_bytes()).hexdigest(), digest)
                frames[label] = frame
            source = prove_start_menu_search_box(frames["console"])
            menu = prove_start_menu_search_box(frames["menu"])
            self.assertFalse(source.passed)
            self.assertTrue(menu.passed)
            self.assertEqual(menu.search_rect, (12, 678, 239, 708))
            self.assertFalse(prove_foreground_console_cleared(
                frames["console"], source.image_sha256, frames["menu"]).passed)
            emitted = []
            clock = [120.17]

            def capture(name):
                (root / name).write_bytes(frames["menu"].read_bytes())

            runner = InteractionRunner(
                script, emitted.append, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                checks={"start-menu": lambda name: prove_start_menu_search_box(root / name),
                        "foreground-console-cleared": lambda before, digest, after:
                            prove_foreground_console_cleared(root / before, digest,
                                                             root / after)})
            runner.arm(0)
            runner.acted = True  # the measured Start click was already sent
            runner.step_started_at = 116.88
            runner.step_deadline = 176.88
            self.assertTrue(runner._begin_foreground_transient(
                frames["console"].name, source.image_sha256))
            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertFalse(runner.halted)
            self.assertEqual(runner.index, 1, "proved Start edit must reach measured focus gate")
            self.assertEqual(runner.checkpoints["start-menu"].image_sha256,
                             digests["menu"])
            self.assertEqual(emitted, [], "foreground wait must not send input")

            # A fresh screenshot with the same background console and no
            # original-pixel search edit must remain in the input-free wait.
            clock[0] = 120.17
            def capture_without_menu(name):
                (root / name).write_bytes(frames["console"].read_bytes())
            blocked = InteractionRunner(
                script, emitted.append, capture_without_menu,
                root / "blocked-interaction.jsonl", clock=lambda: clock[0],
                checks={"start-menu": lambda name: prove_start_menu_search_box(root / name),
                        "foreground-console-cleared": lambda before, digest, after:
                            prove_foreground_console_cleared(root / before, digest,
                                                             root / after)})
            blocked.arm(0)
            blocked.acted = True
            self.assertTrue(blocked._begin_foreground_transient(
                frames["console"].name, source.image_sha256))
            clock[0] = blocked.next_at
            blocked.advance(clock[0])
            self.assertFalse(blocked.halted)
            self.assertEqual(blocked.index, 0)
            self.assertIsNotNone(blocked._pending_foreground_transient)
            self.assertEqual(emitted, [])


class RecordedShiftedConsoleClearanceTests(unittest.TestCase):
    def test_recorded_shifted_console_remains_a_nonfatal_foreground_wait(self):
        # KVM 48780702072 boot 1: cmd.exe's real title was at y=132..158,
        # beyond the clearance proof's old fixed title scan. The first wait
        # frame still painted the console even though its title was absent.
        fixture = (Path(__file__).parent / "fixtures" /
                   "shifted_foreground_console_48780702072")
        digests = {
            "titled": "37e515fbdca4b2a4d13385a1bc510506366474e708750f62936b2e9d8f999aa0",
            "still-visible": "f15e840b244cd916697015109595dd0d89dd6165a966752fa34e9de20512b422",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for label, digest in digests.items():
                frame = root / f"{label}.ppm"
                frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
                self.assertEqual(hashlib.sha256(frame.read_bytes()).hexdigest(), digest)
            titled = root / "titled.ppm"
            still_visible = root / "still-visible.ppm"
            source = prove_start_menu_search_box(titled)
            self.assertIsNotNone(START_CONSOLE_TITLE.search(source.ocr_text))
            proof = prove_foreground_console_cleared(titled, digests["titled"], still_visible)
            self.assertFalse(proof.passed)
            self.assertFalse(proof.fatal, proof.error)
            self.assertEqual(proof.error, "console window still covers desktop")
            self.assertEqual(proof.image_sha256, digests["still-visible"])


class RecordedSearchFocusLossTests(unittest.TestCase):
    def test_same_edit_focus_retry_leaves_first_console_wait_available(self):
        # In boot 1 of KVM 48899575571, one focus retry preceded the first console.
        with tempfile.TemporaryDirectory() as directory:
            inputs = []
            runner = InteractionRunner(
                load_script(DEFAULT_SCRIPT), inputs.append, lambda _name: None,
                Path(directory) / "interaction.jsonl", clock=lambda: 3.0,
                checks={
                    "start-menu": lambda frame: VisualProof(
                        False, r"C:\Windows\system32\cmd.exe",
                        "Start menu search box not visible", frame, "console-sha"),
                    "foreground-console-cleared": lambda *_args: VisualProof(False),
                }, search_surface=stable_search_surface)
            runner.arm(0)
            runner.index = 3
            runner.step_deadline = 60
            runner._search_focus_click_skipped = True
            runner._search_focus_absent = 1
            rect = (12, 678, 239, 708)
            runner._search_focus_precheck = ("precheck.ppm", "prior-sha", rect)
            off = VisualProof(False, error="search insertion caret absent",
                              image_name="blink.ppm", image_sha256="visible-search-edit-sha",
                              search_rect=rect)
            self.assertTrue(runner._rearm_skipped_search_focus(
                runner.script.steps[3], "blink.ppm", off, 3.0))
            self.assertEqual(runner.index, 3)
            self.assertEqual(runner._search_focus_retry_deadline, 60)
            self.assertEqual(runner.search_result_rearms, 0)
            runner.index = 5
            self.assertTrue(runner._begin_foreground_transient("console.ppm", "console-sha"))
            self.assertEqual(inputs, [])

    def test_rearmed_console_focus_waits_for_fresh_caret_on_unchanged_edit(self):
        fixture = Path(__file__).parent / "fixtures" / "search_caret_after_console_48894552624"
        script = Script((1024, 768), 0, load_script(DEFAULT_SCRIPT).steps[:4])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            on = gzip.decompress((fixture / "on.ppm.gz").read_bytes())
            off = gzip.decompress((fixture / "off.ppm.gz").read_bytes())
            (root / "precheck.ppm").write_bytes(on)
            precheck = prove_search_focus(root / "precheck.ppm")
            self.assertTrue(precheck.passed)
            self.assertEqual(precheck.image_sha256,
                             "e5385433a30e823782de263369fb3b308ca51e47d9e77fb3b31e654b501bb7ad")
            self.assertEqual(hashlib.sha256(off).hexdigest(),
                             "52100449c1fbdfa10374a523b830b614d39790226e19916762b0df08ff2276cc")
            frames = iter((off, off, on))
            now = [2.0]
            inputs = []
            runner = InteractionRunner(
                script, inputs.append,
                lambda name: (root / name).write_bytes(next(frames)),
                root / "interaction.jsonl", clock=lambda: now[0],
                checks={"search-focus": lambda name: prove_search_focus(root / name)},
                search_surface=lambda before, digest, after:
                    prove_same_start_search_surface(root / before, digest, root / after))
            runner.arm(0)
            runner.index = 3
            runner.acted = True
            runner.step_started_at = 0
            runner.step_deadline = 60
            runner.next_at = now[0]
            runner.search_result_rearms = 1
            runner._search_focus_click_skipped = True
            runner._search_focus_precheck = (
                precheck.image_name, precheck.image_sha256, precheck.search_rect)

            for _ in range(2):
                runner.advance(now[0])
                self.assertFalse(runner.halted)
                self.assertEqual(runner.index, 3)
                self.assertEqual(runner.step_deadline, 60)
                self.assertEqual(inputs, [])
                now[0] = runner.next_at
            runner.advance(now[0])
            self.assertTrue(runner.finished)
            self.assertTrue(runner.checkpoints["search-focus"].passed)
            self.assertEqual(runner.search_result_rearms, 1)
            self.assertEqual(inputs, [])

    def test_recorded_caret_blink_gets_off_phase_probe_before_rearm(self):
        # KVM 48764280335 boot 2: a real focused edit had its caret on in the
        # neutral frame, off in probes 2.02 seconds apart, then on again in the
        # rearm precheck. Sampling the same blink phase twice falsely rearmed.
        fixture = Path(__file__).parent / "fixtures" / "search_caret_blink_48764280335"
        digests = {
            "on": "842bc559b8e17a75f88d4a09229ee163dfd8860796667a0329edc185d3153ad4",
            "off": "e2123c60d66d45c8bdfb940adc148d9812b20ae4df9ba69821287c9b61f60341",
        }
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu", "actions": [],
                                          "wait_seconds": 0},
                                         {"name": "search-focus", "actions": [],
                                          "wait_seconds": 30,
                                          "readiness_poll_seconds": 2}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = {}
            for label, digest in digests.items():
                data = gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes())
                self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                frames[label] = data
            (root / "neutral.ppm").write_bytes(frames["on"])
            self.assertTrue(prove_search_focus(root / "neutral.ppm").passed)
            clock = [2.0]
            sent = []
            def capture(name):
                # The recorded off frame recurs at +4s. A shorter, staggered
                # probe samples the genuine on phase before any rearm or input.
                (root / name).write_bytes(frames["off" if clock[0] in (2.0, 4.0)
                                                 else "on"])
            runner = InteractionRunner(
                script, sent.append, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                checks={"search-focus": lambda name: prove_search_focus(root / name)})
            runner.arm(0)
            runner.index = 1
            runner.acted = True
            runner.step_started_at = 0
            runner.step_deadline = 30
            runner.next_at = 2
            runner._search_focus_click_skipped = True
            runner._search_focus_precheck = ("neutral.ppm", digests["on"],
                                             (12, 678, 239, 708))
            runner.advance(clock[0])
            self.assertFalse(runner.halted)
            self.assertLess(runner.next_at, 3.0,
                            "the next probe must not repeat the two-second blink phase")
            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertTrue(runner.finished)
            self.assertEqual(runner.failures, 0)
            self.assertEqual(runner.search_result_rearms, 0)
            self.assertEqual(sent, [], "a prefocused edit needs no click or key")

    def test_boot_loop_does_not_round_a_blink_probe_up_to_a_whole_second(self):
        # KVM 51734624472: the caret blinks with a 1.06-second period. The runner asked for
        # its second probe 0.6 seconds after the first, but the boot loop slept one second,
        # so both frames caught the off half and a focused edit was rearmed.
        blink = lambda at: at % 1.06 < 0.53
        clock = [0.0]
        frames = {}
        def capture(name):
            frames[name] = clock[0]
        with tempfile.TemporaryDirectory() as directory:
            script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                                   "steps": [{"name": "start-menu", "actions": [],
                                              "wait_seconds": 0},
                                             {"name": "search-focus", "actions": [],
                                              "wait_seconds": 30,
                                              "readiness_poll_seconds": 2}]})
            runner = InteractionRunner(
                script, lambda _batches: None, capture, Path(directory) / "log.jsonl",
                clock=lambda: clock[0],
                checks={"search-focus": lambda name: VisualProof(
                    blink(frames[name]), error="" if blink(frames[name])
                    else "search insertion caret absent", image_name=name,
                    image_sha256=f"sha-{name}")},
                search_surface=stable_search_surface)
            runner.arm(0)
            runner.index, runner.acted = 1, True
            runner.step_started_at, runner.step_deadline = 0, 30
            clock[0] = runner.next_at = 2.8
            self.assertFalse(blink(2.8) or blink(3.8), "one second apart: both off")
            runner._search_focus_click_skipped = True
            runner._search_focus_precheck = ("neutral.ppm", "sha-neutral",
                                             (12, 678, 239, 708))
            for _ in range(2):
                runner.advance(clock[0])
                clock[0] += runner.loop_pause(clock[0], 1)
            self.assertTrue(runner.finished)
            self.assertEqual(runner.search_result_rearms, 0)

    def test_start_origin_transient_can_resume_proved_menu_without_click(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [
                                       {"verified_click": [28, 743]}],
                                    "wait_seconds": 60},
                                   {"name": "search-focus", "actions": [
                                       {"verified_text_click": [100, 690]}],
                                    "wait_seconds": 60,
                                    "readiness_poll_seconds": 1.5}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_foreground_console_frames(root)
            emitted = []
            clock = [1.5]
            def capture(name):
                (root / name).write_bytes(frames["menu"].read_bytes())
            runner = InteractionRunner(
                script, emitted.append, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                checks={"start-menu": lambda name: prove_start_menu_search_box(root / name),
                        "foreground-console-cleared": lambda before, digest, after:
                            prove_foreground_console_cleared(root / before, digest,
                                                             root / after)})
            runner.arm(0)
            runner.acted = True  # the original measured Start click already occurred
            runner.step_started_at = 0
            runner.step_deadline = 60
            titled = frames["titled"]
            title_proof = prove_start_menu_search_box(titled)
            self.assertTrue(runner._begin_foreground_transient(
                titled.name, title_proof.image_sha256))
            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertFalse(runner.halted)
            self.assertEqual(runner.index, 1)
            self.assertEqual(runner.search_result_rearms, 1)
            self.assertEqual(emitted, [], "a newly visible Start menu needs no click")
            self.assertEqual(runner.checkpoints["start-menu"].image_sha256,
                             hashlib.sha256(frames["menu"].read_bytes()).hexdigest())

    def test_result_poll_waits_for_recorded_foreground_console(self):
        # The same Run console can arrive while the typed query's result is
        # polling. A failed result frame with its exact title must enter the
        # shared input-free wait before a generic focus rearm can act.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [],
                                    "wait_seconds": 60},
                                   {"name": "search-focus", "actions": [],
                                    "wait_seconds": 60},
                                   {"name": "command-prompt-search", "actions": [],
                                    "wait_seconds": 60,
                                    "readiness_poll_seconds": 1.5}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            titled = recorded_foreground_console_frames(root)["titled"]
            emitted = []
            def capture(name):
                (root / name).write_bytes(titled.read_bytes())
            runner = InteractionRunner(
                script, emitted.append, capture, root / "interaction.jsonl",
                clock=lambda: 1.5,
                checks={"start-menu": lambda name: prove_start_menu_search_box(root / name),
                        "command-prompt-search": lambda name:
                            prove_command_prompt_search_result(root / name),
                        "foreground-console-cleared": lambda before, digest, after:
                            prove_foreground_console_cleared(root / before, digest,
                                                             root / after)})
            runner.arm(0)
            runner.index = 2
            runner.acted = True
            runner.step_started_at = 0
            runner.step_deadline = 60
            runner.next_at = 1.5
            runner.advance(1.5)
            self.assertIsNotNone(runner._pending_foreground_transient)
            self.assertEqual(runner.index, 2)
            self.assertEqual(emitted, [], "a proved console gets no input")
            self.assertFalse(runner.halted)

    def test_recorded_console_waits_without_input_before_start_rearm(self):
        # Run 48726361502, boot 2: step-4 probes 03/04/07/08. The startup
        # cmd.exe is a legitimate Run script. Wait without input for its
        # occlusion to clear; a bare desktop before its title proves nothing.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [
                                       {"verified_click": [28, 743]}],
                                    "wait_seconds": 60},
                                   {"name": "search-focus", "actions": [
                                       {"verified_text_click": [100, 690]}],
                                    "wait_seconds": 60,
                                    "readiness_poll_seconds": 1.5}]})
        # The bare frame still contains Start; the desktop pointer frame does
        # not. Both predate the console and are counterfactual clear frames for
        # the visual transition, not evidence of this run's actual outcome.
        for after_label, cleared, restart in (("partial", False, 1),
                                              ("after-alt", False, 1),
                                              ("bare", True, 1),
                                              ("menu", True, 1),
                                              ("desktop", True, 0)):
            with self.subTest(after=after_label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                frames = recorded_foreground_console_frames(root)
                emitted = []
                captures = []
                clock = [1.5]
                def capture(name):
                    captures.append(name)
                    (root / name).write_bytes(frames[after_label].read_bytes())
                runner = InteractionRunner(
                    script, emitted.append, capture, root / "interaction.jsonl",
                    clock=lambda: clock[0],
                    checks={"start-menu": lambda name: prove_start_menu_search_box(root / name),
                            "search-focus": lambda name: prove_search_focus(root / name),
                            "foreground-console-cleared": lambda before, digest, after:
                                prove_foreground_console_cleared(root / before, digest,
                                                                 root / after)})
                runner.arm(0)
                runner.index = 1
                runner.acted = True
                runner.step_started_at = 0
                runner.step_deadline = 60

                for label in ("menu", "bare", "partial"):
                    frame = frames[label]
                    proof = prove_start_menu_search_box(frame)
                    self.assertIsNone(START_CONSOLE_TITLE.search(proof.ocr_text), label)
                    self.assertFalse(runner._begin_foreground_transient(
                        frame.name, proof.image_sha256), label)
                self.assertEqual(emitted, [], "no title authorizes no console input")

                titled = frames["titled"]
                focus = prove_search_focus(titled)
                console = prove_start_menu_search_box(titled)
                self.assertFalse(focus.passed)
                self.assertIsNotNone(START_CONSOLE_TITLE.search(console.ocr_text))
                self.assertTrue(runner._rearm_foreground_console_search_focus(
                    script.steps[1], titled.name, focus, 1.5))
                self.assertEqual(runner.index, 1, "title alone cannot rearm Start")
                self.assertEqual(emitted, [])
                self.assertEqual(runner._pending_foreground_transient[2], 181.5)

                clock[0] = runner.next_at
                runner.advance(clock[0])
                self.assertEqual(len(captures), 1, "clearance requires one new frame")
                self.assertEqual(hashlib.sha256((root / captures[0]).read_bytes()).hexdigest(),
                                 hashlib.sha256(frames[after_label].read_bytes()).hexdigest())
                receipts = [json.loads(line) for line in
                            (root / "interaction.jsonl").read_text().splitlines()]
                close = [entry for entry in receipts if entry.get("event") == "foreground-transient"]
                self.assertEqual(len(close), 1)
                self.assertEqual(close[0]["passed"], cleared)
                self.assertEqual(runner.index, restart)
                self.assertEqual(any(entry.get("event") == "rearm" for entry in receipts),
                                 cleared, "only a proved disappearance may restart Start")
                self.assertIsNone(runner._search_focus_retry_deadline)
                self.assertEqual(emitted, [],
                                 "a pending console gets no chord or Start button")
                if cleared:
                    if after_label == "menu":
                        self.assertEqual(runner.checkpoints["start-menu"].image_sha256,
                                         hashlib.sha256(frames["menu"].read_bytes()).hexdigest())
                    self.assertIsNone(runner.step_deadline,
                                      "rearmed step receives a fresh per-step deadline")
                    self.assertEqual(runner.search_result_rearms, 1)
                    with self.assertRaisesRegex(RuntimeError, "second foreground"):
                        runner._begin_foreground_transient(titled.name, focus.image_sha256)
                if not cleared:
                    clock[0] = 181.5
                    runner.advance(clock[0])
                    self.assertTrue(runner.halted,
                                    "an uncleared console must fail at the bounded wait deadline")
                    self.assertEqual(runner.index, 1)
                    self.assertFalse(any(entry.get("event") == "rearm" for entry in
                                         map(json.loads,
                                             (root / "interaction.jsonl").read_text().splitlines())))
                    self.assertEqual(emitted, [])

    def test_foreground_console_covering_search_result_waits_without_input(self):
        # KVM 48709017271 boot 1: an exact step-6 result frame showed a
        # foreground cmd.exe title after the query result was proved earlier.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [],
                                    "wait_seconds": 60},
                                   {"name": "command-prompt", "actions": [
                                       {"verified_click": [100, 261]}],
                                    "wait_seconds": 60}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            emitted = []
            frame = "recorded-result-occluded.ppm"
            def result(name):
                return VisualProof(False, "‘C\\Windows\\system32\\cmd.exe",
                                   "Command Prompt search result not visible",
                                   name, "console-frame-sha")
            def start(name):
                return VisualProof(False, "‘C\\Windows\\system32\\cmd.exe",
                                   "Start menu search box not visible",
                                   name, "console-frame-sha")
            runner = InteractionRunner(script, emitted.append, lambda _name: None,
                                       root / "interaction.jsonl", clock=lambda: 1.5,
                                       checks={"start-menu": start,
                                               "command-prompt-search": result,
                                               "foreground-console-cleared":
                                                   lambda _before, _digest, name: VisualProof(
                                                       False, image_name=name,
                                                       image_sha256="still-open")})
            runner.index = 1
            self.assertFalse(runner._search_result_visible(frame))
            runner._rearm_command_prompt_search(frame)
            self.assertEqual(runner.index, 1)
            self.assertEqual(runner.search_result_rearms, 0)
            self.assertIsNotNone(runner._pending_foreground_transient)
            self.assertEqual(emitted, [],
                             "the legitimate startup console must receive no input")
            self.assertFalse(any(event["type"] == "btn" for batch in emitted
                                 for events, _pause in batch for event in events))

    def test_foreground_console_stealing_search_focus_rearms_after_visual_clearance(self):
        # KVM 48709017271 boot 2: Explorer spawned a startup cmd.exe after the
        # Start search box was proved, but before the search click reached the guest.
        # A missing caret in the console's frame cannot authorize query typing.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [
                                       {"verified_click": [28, 743]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2},
                                   {"name": "search-focus", "actions": [
                                       {"verified_text_click": [100, 690]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 1.5},
                                   {"name": "command-prompt-search", "actions": [
                                       {"type": "command"}], "wait_seconds": 0}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            emitted = []
            captured = []
            clock = [1.5]
            def focus(name):
                return VisualProof(False, "", "search insertion caret absent", name,
                                   "console-frame-sha")
            def start(name):
                closed = "foreground-wait-probe" in name
                return VisualProof(False,
                                   "" if closed else
                                   "C:\\Windows\\system32\\cmd.exe\nAPPLAUNCH_DONE",
                                   "Start menu search box not visible", name,
                                   "clear-frame-sha" if closed else "console-frame-sha")
            runner = InteractionRunner(script, emitted.append, captured.append,
                                       root / "interaction.jsonl", clock=lambda: clock[0],
                                       checks={"start-menu": start,
                                               "search-focus": focus,
                                               "foreground-console-cleared":
                                                   lambda _before, _digest, name: VisualProof(
                                                       True, image_name=name,
                                                       image_sha256="clear-frame-sha")})
            runner.arm(0)
            runner.index = 1
            runner.acted = True  # The measured search click was sent, then lost focus.
            runner.step_started_at = 0
            runner.step_deadline = 60
            runner.next_at = clock[0]
            runner.advance(clock[0])
            self.assertFalse(runner.halted)
            self.assertEqual(runner.index, 1, "Start must wait for a clear proof")
            self.assertEqual(emitted, [])
            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertFalse(runner.halted)
            self.assertEqual(runner.index, 0, "console occlusion must restart at Start")
            self.assertIsNone(runner._search_focus_retry_deadline)
            self.assertEqual(runner.search_result_rearms, 1)
            self.assertEqual(emitted, [])
            self.assertFalse(any(entry.get("event") == "action" and
                                 entry.get("name") == "command-prompt-search"
                                 for entry in map(json.loads,
                                                  (root / "interaction.jsonl").read_text().splitlines())))

    def _untitled_window_at_search_focus(self, root, *, console):
        """Run 52279381730: the window over Start had no title for a whole minute."""
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [
                                       {"verified_click": [28, 743]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2},
                                   {"name": "search-focus", "actions": [
                                       {"verified_text_click": [100, 690]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 1.5}]})
        emitted, clock = [], [1.5]

        def seen(name):
            return "clear-sha" if "foreground-wait-probe" in name else "window-sha"

        runner = InteractionRunner(
            script, emitted.append, lambda _name: None, root / "interaction.jsonl",
            clock=lambda: clock[0],
            checks={"start-menu": lambda name: VisualProof(
                        False, "11:06 AM", "Start menu search box not visible", name, seen(name)),
                    "search-focus": lambda name: VisualProof(
                        False, "", "search insertion caret absent", name, seen(name)),
                    "foreground-console-present": lambda name: VisualProof(
                        console, image_name=name, image_sha256=seen(name)),
                    "foreground-console-cleared": lambda _before, _digest, name: VisualProof(
                        True, image_name=name, image_sha256=seen(name))})
        runner.arm(0)
        runner.index, runner.acted = 1, True
        runner.step_started_at, runner.step_deadline = 0, 60
        runner.next_at = clock[0]
        for _ in range(2):
            runner.advance(clock[0])
            clock[0] = runner.next_at
        self.assertFalse(runner.halted)
        self.assertEqual(emitted, [])
        return runner

    def test_untitled_console_stealing_search_focus_rearms_start(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = self._untitled_window_at_search_focus(Path(directory), console=True)
            self.assertEqual(runner.index, 0)
            self.assertEqual(runner.search_result_rearms, 1)

    def test_menu_lost_without_a_console_does_not_rearm_start(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = self._untitled_window_at_search_focus(Path(directory), console=False)
            self.assertEqual(runner.index, 1)
            self.assertEqual(runner.search_result_rearms, 0)

    def test_foreground_wait_requires_exact_title_frame_and_single_budget(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu", "actions": [],
                                          "wait_seconds": 60},
                                         {"name": "search-focus", "actions": [],
                                          "wait_seconds": 60}]})
        cases = (
            ("C:\\Windows\\system32\\notepad.exe", "frame-sha", 0, None),
            ("C:\\Windows\\system32\\cmd.exe", "other-sha", 0,
             "changed captured frame"),
            ("C:\\Windows\\system32\\cmd.exe", "frame-sha", 1,
             "second foreground console takeover"),
        )
        for title, digest, rearms, expected_error in cases:
            with self.subTest(title=title, digest=digest, rearms=rearms,
                              ), tempfile.TemporaryDirectory() as directory:
                inputs = []
                runner = InteractionRunner(
                    script, inputs.append, lambda _name: None,
                    Path(directory) / "interaction.jsonl", clock=lambda: 1.5,
                    checks={"start-menu": lambda name: VisualProof(
                        False, title, "Start menu search box not visible", name, digest),
                            "foreground-console-cleared": lambda *_args: VisualProof(False)})
                runner.index = 1
                runner.search_result_rearms = rearms
                runner._foreground_transient_used = bool(rearms)
                frame = "captured-probe.ppm"
                if expected_error:
                    with self.assertRaisesRegex(RuntimeError, expected_error):
                        runner._begin_foreground_transient(frame, "frame-sha")
                else:
                    self.assertFalse(runner._begin_foreground_transient(
                        frame, "frame-sha"))
                self.assertEqual(inputs, [],
                                 "unproved or exhausted console cannot receive input")

    def test_focus_readiness_outlives_recorded_late_button_delivery(self):
        # KVM 46926723388 published the search click's button-up near the old
        # 12-second caret deadline. Keep polling for a genuine caret after it.
        fixture = Path(__file__).parent / "fixtures" / "search_focus_loss_46911454368"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            absent = gzip.decompress((fixture / "query_late.ppm.gz").read_bytes())
            focused = gzip.decompress((fixture / "focused.ppm.gz").read_bytes())
            clock = [0.0]
            def capture(name):
                (root / name).write_bytes(focused if clock[0] >= 20.0 else absent)
            loaded = load_script(DEFAULT_SCRIPT)
            script = Script(loaded.screen, loaded.settle_seconds, loaded.steps[:4], loaded.arm)
            runner = InteractionRunner(script, lambda _batches: None, capture,
                                       root / "interaction.jsonl", clock=lambda: clock[0],
                                       checks={"search-focus":
                                               lambda name: prove_search_focus(root / name)})
            runner.arm(0.0)
            runner.index = next(i for i, step in enumerate(script.steps)
                                if step.name == "search-focus")
            runner.acted = True  # The verified click has already been sent.
            runner.step_started_at = 0.0
            runner.step_deadline = script.steps[runner.index].wait_seconds
            runner.next_at = script.steps[runner.index].readiness_poll_seconds
            for _ in range(12):
                if runner.halted or runner.index != 3:
                    break
                clock[0] = runner.next_at
                runner.advance(clock[0])
            self.assertFalse(runner.halted, (root / "interaction.jsonl").read_text())
            self.assertTrue(runner.checkpoints["search-focus"].passed)

    def test_query_delivery_after_recorded_char_latency_still_gets_visual_gate(self):
        # In KVM 46919891478 a sampled Explorer WM_CHAR appeared near the old
        # ten-second deadline. A later exact visual query must still
        # pass promptly, while the timeout remains bounded.
        fixture = (Path(__file__).parent / "fixtures" / "search_focus_loss_46911454368"
                   / "focused.ppm.gz")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frame = gzip.decompress(fixture.read_bytes())
            clock = [0.0]
            def capture(name):
                (root / name).write_bytes(frame)
            def proof(name, passed):
                return VisualProof(passed, image_name=name,
                                   image_sha256=hashlib.sha256((root / name).read_bytes()).hexdigest())
            loaded = load_script(DEFAULT_SCRIPT)
            script = Script(loaded.screen, loaded.settle_seconds, loaded.steps[:5], loaded.arm)
            runner = InteractionRunner(script, lambda _batches: None, capture,
                                       root / "interaction.jsonl", clock=lambda: clock[0],
                                       checks={"command-prompt-search":
                                               lambda name: proof(name, clock[0] >= 20.0),
                                               "search-focus": lambda name: prove_search_focus(root / name)})
            runner.arm(0.0)
            runner.index = next(i for i, step in enumerate(script.steps)
                                if step.name == "command-prompt-search")
            runner.next_at = 0.0
            for _ in range(8):
                if runner.finished:
                    break
                clock[0] = runner.next_at
                runner.advance(clock[0])
            self.assertFalse(runner.halted, (root / "interaction.jsonl").read_text())
            self.assertTrue(runner.finished)
            self.assertEqual(runner.index, len(script.steps))
            self.assertTrue(runner.checkpoints["command-prompt-search"].passed)
            receipts = [json.loads(line) for line in (root / "interaction.jsonl").read_text().splitlines()]
            self.assertGreater(sum(r["event"] == "checkpoint" for r in receipts), 3)

    def test_late_foreground_window_rearms_only_after_repeated_focus_loss(self):
        # KVM 46911454368: the exact search caret was present before typing,
        # then absent in all query probes while a delayed cmd window appeared.
        fixture = Path(__file__).parent / "fixtures" / "search_focus_loss_46911454368"
        digests = {
            "focused": "f26421c62aac578a2c8a55852befcff61a45d0aa264272d01c29f91b923582aa",
            "query_early": "dbf7592fa96766c95f74acb8d86408d222332e8ca0703c9faaef36e6760ac595",
            "query_late": "e1769d154e1b1f0ebdd6ecb9b8af4410b7b8cdb1a0dc55032fea726ae3f97275",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = {}
            for label, digest in digests.items():
                frame = root / f"{label}.ppm"
                frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
                self.assertEqual(hashlib.sha256(frame.read_bytes()).hexdigest(), digest)
                frames[label] = frame
            self.assertTrue(prove_search_focus(frames["focused"]).passed)
            self.assertFalse(prove_search_focus(frames["query_early"]).passed)
            self.assertFalse(prove_search_focus(frames["query_late"]).passed)
            # The menu and edit are still visible in front of the console;
            # sparse OCR missed glyphs, while the separate caret proof fails.
            self.assertTrue(prove_start_menu_search_box(frames["query_late"]).passed)
            self.assertTrue(prove_same_start_search_surface(
                frames["focused"], digests["focused"], frames["query_late"]).passed)

            clock = [0.0]
            actions = []
            def perform(batches):
                actions.extend(event for events, _pause in batches for event in events)
            def capture(name):
                label = "query_early" if "probe-01" in name or "probe-02" in name else "query_late"
                (root / name).write_bytes(frames[label].read_bytes())
            def query_proof(name):
                data = (root / name).read_bytes()
                return VisualProof(False, error="exact search query absent",
                                   image_name=name, image_sha256=hashlib.sha256(data).hexdigest())
            def focus_proof(name):
                return prove_search_focus(root / name)
            def menu_proof(name):
                return prove_start_menu_search_box(root / name)

            script = load_script(DEFAULT_SCRIPT)
            runner = InteractionRunner(script, perform, capture, root / "interaction.jsonl",
                                       clock=lambda: clock[0],
                                       checks={"command-prompt-search": query_proof,
                                               "search-focus": focus_proof,
                                               "start-menu": menu_proof},
                                       search_surface=lambda before, digest, after:
                                           prove_same_start_search_surface(
                                               root / before, digest, root / after))
            runner.arm(0.0)
            runner.checkpoints["search-focus"] = prove_search_focus(frames["focused"])
            runner.index = next(i for i, step in enumerate(script.steps)
                                if step.name == "command-prompt-search")
            runner.next_at = 0.0
            runner.last_capture = frames["focused"].name
            for _ in range(12):
                if runner.halted or runner.index != 4:
                    break
                clock[0] = runner.next_at
                runner.advance(clock[0])

            self.assertFalse(runner.halted)
            self.assertEqual(script.steps[runner.index].name, "search-focus")
            receipts = [json.loads(line) for line in (root / "interaction.jsonl").read_text().splitlines()]
            focus_receipts = [r["passed"] for r in receipts if r["event"] == "query-focus"]
            self.assertGreaterEqual(len(focus_receipts), 2)
            self.assertFalse(any(focus_receipts))
            self.assertEqual([r["reason"] for r in receipts if r["event"] == "rearm"],
                             ["search focus lost after query input"])
            self.assertEqual([r["image_sha256"] for r in receipts
                              if r["event"] == "query-menu"], [digests["query_late"]])
            self.assertTrue(any(event.get("type") == "key" for event in actions))

    def test_missing_query_with_preserved_caret_fails_without_rearm(self):
        fixture = (Path(__file__).parent / "fixtures" / "search_focus_loss_46911454368"
                   / "focused.ppm.gz")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            focused = gzip.decompress(fixture.read_bytes())
            clock = [0.0]
            def capture(name):
                (root / name).write_bytes(focused)
            def proof(name, passed):
                return VisualProof(passed, image_name=name,
                                   image_sha256=hashlib.sha256((root / name).read_bytes()).hexdigest())
            script = load_script(DEFAULT_SCRIPT)
            runner = InteractionRunner(script, lambda _batches: None, capture,
                                       root / "interaction.jsonl", clock=lambda: clock[0],
                                       checks={"command-prompt-search": lambda name: proof(name, False),
                                               "search-focus": lambda name: prove_search_focus(root / name),
                                               "start-menu": lambda name: proof(name, True)})
            runner.arm(0.0)
            runner.index = next(i for i, step in enumerate(script.steps)
                                if step.name == "command-prompt-search")
            runner.next_at = 0.0
            for _ in range(12):
                if runner.halted:
                    break
                clock[0] = runner.next_at
                runner.advance(clock[0])
            self.assertTrue(runner.halted)
            self.assertEqual(runner.failures, 1)
            self.assertEqual(runner.search_result_rearms, 0)
            self.assertNotIn('"event": "rearm"', (root / "interaction.jsonl").read_text())


class RecordedStartSearchOcclusionTests(unittest.TestCase):
    def test_focus_transition_uses_exact_prior_start_frame_after_panel_hover(self):
        # KVM 47676983852: both visible edits were refused before the focus
        # click because a neutral pointer shadow or All Programs hover changed
        # one panel sample. The already accepted Start frame owns the edit.
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_search_panel_mask_47676983852")
        cases = (
            ("first-start", "cb4cf388b204f9be58f34882d5b415d75bcf20869737213e4bdf525659948ae4",
             "first-focus-neutral", "0ebe403678a9f9f0a3b6d066daadde8ed0caad37d90b5de7ce8ab8ae1308e3d7"),
            ("rearm-start", "d85a4104e3ee0a7c35a60d46a8fc66b96319d16c25e71656f1fe547bebe47dcb",
             "rearm-focus-neutral", "5ae391e0c8f873c548f5e65bf9435dfdd9b7f8bcf61adf8f1c24377f141d245f"),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for start_name, start_sha, neutral_name, neutral_sha in cases:
                with self.subTest(transition=start_name):
                    start = root / f"{start_name}.ppm"
                    neutral = root / f"{neutral_name}.ppm"
                    start.write_bytes(gzip.decompress((fixture / f"{start_name}.ppm.gz").read_bytes()))
                    neutral.write_bytes(gzip.decompress((fixture / f"{neutral_name}.ppm.gz").read_bytes()))
                    self.assertEqual(hashlib.sha256(start.read_bytes()).hexdigest(), start_sha)
                    self.assertEqual(hashlib.sha256(neutral.read_bytes()).hexdigest(), neutral_sha)
                    script = load_script(DEFAULT_SCRIPT)
                    runner = InteractionRunner(
                        script, lambda _batches: None, lambda _name: None,
                        root / f"{start_name}-interaction.jsonl",
                        checks={"start-menu": lambda name: VisualProof(
                            False, image_name=name,
                            image_sha256=hashlib.sha256((root / name).read_bytes()).hexdigest())},
                        search_surface=lambda before, digest, after:
                            prove_same_start_search_surface(root / before, digest, root / after))
                    runner.index = next(i for i, step in enumerate(script.steps)
                                        if step.name == "search-focus")
                    runner.checkpoints["start-menu"] = VisualProof(
                        True, image_name=start.name, image_sha256=start_sha,
                        search_rect=(12, 678, 239, 708))
                    visible, digest, rect = runner._search_edit_visible(neutral.name)
                    self.assertTrue(visible)
                    self.assertEqual(digest, neutral_sha)
                    self.assertEqual(rect, (12, 678, 239, 708))
                    runner.checkpoints["start-menu"] = VisualProof(
                        True, image_name=start.name, image_sha256="stale SHA",
                        search_rect=(12, 678, 239, 708))
                    with self.assertRaisesRegex(RuntimeError, "frame identity"):
                        runner._search_edit_visible(neutral.name)
                    runner.checkpoints.clear()
                    self.assertFalse(runner._search_edit_visible(neutral.name)[0],
                                     "without a prior Start frame, initial discovery stays strict")

    def run_occluded_focus(self, directory, *, rearm_count=0,
                           disappear_after="start-menu"):
        root = Path(directory)
        frames = recorded_start_search_occlusion_frames(root)
        self.assertTrue(recorded_start_search_edit_proof(
            frames["start-visible"], frames["start-visible"]).passed)
        self.assertFalse(recorded_start_search_edit_proof(
            frames["search-occluded"], frames["start-visible"]).passed)
        clock = [0.0]
        inputs = []
        def perform(batches):
            inputs.extend((runner.index, event) for events, _pause in batches
                          for event in events)
        def capture(name):
            visible = ((disappear_after == "neutral"
                        and name.endswith("-neutral.ppm"))
                       or (disappear_after == "aim-1"
                           and not name.endswith("-aim-2.ppm")))
            source = frames["start-visible" if visible else "search-occluded"]
            (root / name).write_bytes(source.read_bytes())
            clock[0] += 0.1
        def cursor(_before, after, target):
            return CursorProof(target, after, "measured-arrow", (11, 20), 108)
        def no_caret(name):
            return VisualProof(False, image_name=name,
                               image_sha256=hashlib.sha256((root / name).read_bytes()).hexdigest())
        def same_surface(before, digest, after):
            previous = (root / before).read_bytes()
            current = (root / after).read_bytes()
            proof = recorded_start_search_edit_proof(
                root / after, frames["start-visible"])
            return VisualProof(hashlib.sha256(previous).hexdigest() == digest
                               and proof.passed, image_name=after,
                               image_sha256=proof.image_sha256,
                               search_rect=proof.search_rect)
        script = load_script(DEFAULT_SCRIPT)
        runner = InteractionRunner(
            script, perform, capture, root / "interaction.jsonl",
            clock=lambda: clock[0],
            checks={"start-menu": lambda name: recorded_start_search_edit_proof(
                        root / name, frames["start-visible"]),
                    "start-menu-dismissed": lambda name: prove_start_menu_dismissed(root / name),
                    "search-focus": no_caret},
            cursor_probe=cursor,
            text_cursor_probe=lambda _before, _first, after, target: cursor(None, after, target),
            search_surface=same_surface)
        runner.arm(0.0)
        runner.index = next(i for i, step in enumerate(script.steps)
                            if step.name == "search-focus")
        runner.next_at = 0.0
        runner.last_capture = frames["start-visible"].name
        runner.search_result_rearms = rearm_count
        runner.advance(0.0)
        return runner, inputs

    def test_occluded_search_edit_rearms_before_any_button(self):
        with tempfile.TemporaryDirectory() as directory:
            runner, inputs = self.run_occluded_focus(directory)
            self.assertFalse(any(event["type"] == "btn" for _index, event in inputs))
            self.assertFalse(runner.halted)
            self.assertEqual(runner.script.steps[runner.index].name, "start-menu")
            self.assertIn('"event": "rearm"',
                          (Path(directory) / "interaction.jsonl").read_text())

    def test_second_search_edit_occlusion_fails_without_button(self):
        with tempfile.TemporaryDirectory() as directory:
            runner, inputs = self.run_occluded_focus(directory, rearm_count=1)
            self.assertTrue(runner.halted)
            self.assertEqual(runner.failures, 1)
            self.assertFalse(any(event["type"] == "btn" for _index, event in inputs))

    def test_search_edit_disappearing_after_neutral_or_first_aim_never_gets_button(self):
        for phase in ("neutral", "aim-1"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                runner, inputs = self.run_occluded_focus(
                    directory, disappear_after=phase)
                self.assertFalse(any(event["type"] == "btn" for _index, event in inputs))
                self.assertFalse(runner.halted)
                self.assertEqual(runner.script.steps[runner.index].name, "start-menu")

    def test_rearm_reopens_visible_start_before_fresh_measured_search_click(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_start_search_occlusion_frames(root)
            script = load_script(DEFAULT_SCRIPT)
            clock = [0.0]
            inputs = []
            def perform(batches):
                inputs.extend((runner.index, event) for events, _pause in batches
                              for event in events)
            def capture(name):
                source = frames["search-occluded" if runner.search_result_rearms == 0
                                else "start-visible"]
                data = (recorded_dismissed_start_frame() if "-dismissal-" in name
                        else source.read_bytes())
                (root / name).write_bytes(data)
                clock[0] += 0.1
            def proof(name):
                data = (root / name).read_bytes()
                return VisualProof(False, image_name=name,
                                   image_sha256=hashlib.sha256(data).hexdigest())
            def surface(before, digest, after):
                previous = (root / before).read_bytes()
                proof = recorded_start_search_edit_proof(
                    root / after, frames["start-visible"])
                return VisualProof(hashlib.sha256(previous).hexdigest() == digest
                                   and proof.passed, image_name=after,
                                   image_sha256=proof.image_sha256,
                                   search_rect=proof.search_rect)
            def cursor(_before, after, target):
                return CursorProof(target, after, "measured-arrow", (11, 20), 108)
            runner = InteractionRunner(
                script, perform, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                checks={"start-menu": lambda name: recorded_start_search_edit_proof(
                            root / name, frames["start-visible"]),
                        "start-menu-dismissed": lambda name: prove_start_menu_dismissed(root / name),
                        "search-focus": proof},
                cursor_probe=cursor,
                text_cursor_probe=lambda _before, _first, after, target:
                    cursor(None, after, target),
                search_surface=surface)
            runner.arm(0.0)
            runner.index = next(i for i, step in enumerate(script.steps)
                                if step.name == "search-focus")
            runner.next_at = 0.0
            runner.last_capture = frames["start-visible"].name
            runner.advance(0.0)
            self.assertEqual(script.steps[runner.index].name, "start-menu")
            self.assertFalse(any(event["type"] == "btn" for _index, event in inputs))
            for _ in range(6):
                if any(index == 3 and event["type"] == "btn"
                       for index, event in inputs):
                    break
                clock[0] = max(clock[0], runner.next_at)
                runner.advance(clock[0])
            self.assertFalse(runner.halted,
                             (root / "interaction.jsonl").read_text()[-2000:])
            self.assertTrue(any(index == 2 and event["type"] == "btn"
                                for index, event in inputs), "Start was not reopened")
            self.assertEqual(sum(index == 3 and event["type"] == "btn"
                                 for index, event in inputs), 2)
            receipts = [json.loads(line) for line in
                        (root / "interaction.jsonl").read_text().splitlines()]
            start_pass = next(i for i, receipt in enumerate(receipts)
                              if receipt.get("event") == "checkpoint"
                              and receipt.get("name") == "start-menu"
                              and receipt.get("passed"))
            focus_click = next(i for i, receipt in enumerate(receipts)
                               if receipt.get("event") == "action"
                               and receipt.get("name") == "search-focus"
                               and receipt.get("button_sent"))
            self.assertLess(start_pass, focus_click)
            self.assertTrue(any(receipt["event"] == "cursor-baseline"
                                and receipt["step"] == 4 for receipt in receipts))
            self.assertGreaterEqual(sum(receipt["event"] == "cursor-aim"
                                        and receipt["step"] == 4 for receipt in receipts), 2)


class RecordedStartupConsoleAtTopTests(unittest.TestCase):
    def test_console_in_the_top_left_corner_is_measured_and_its_close_is_proved(self):
        # The window manager can place the startup console at the very top of
        # the screen, where its title occupies rows 1 to 25.
        fixture = Path(__file__).parent / "fixtures" / "startup_console_at_top_51875074216"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for role in ("console", "desktop"):
                (root / f"{role}.ppm").write_bytes(
                    gzip.decompress((fixture / f"{role}.ppm.gz").read_bytes()))
            console, desktop = root / "console.ppm", root / "desktop.ppm"
            still_open = root / "still-open.ppm"
            still_open.write_bytes(console.read_bytes())
            digest = hashlib.sha256(console.read_bytes()).hexdigest()

            present = prove_foreground_console_present(console)
            self.assertTrue(present.passed, present.error)
            self.assertFalse(prove_foreground_console_present(desktop).passed)

            waiting = prove_foreground_console_cleared(console, digest, still_open)
            self.assertFalse(waiting.passed)
            self.assertFalse(waiting.fatal, waiting.error)
            cleared = prove_foreground_console_cleared(console, digest, desktop)
            self.assertTrue(cleared.passed, cleared.error)


class RecordedCommandPromptOcclusionTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("tesseract"), "requires screenshot OCR")
    def test_result_click_recovers_only_from_proved_startup_console(self):
        # A titled window alone could be the intended shell opening normally.
        fixture = Path(__file__).parent / "fixtures" / "startup_console_after_result_48914186772"
        digests = {
            "title-only": "30b6cc6bb3d746ea701eb89b1327decdb56a892078e3ef460a3945edc6804333",
            "app-launch-done": "f53fce5a76e6e3efe2c6cd68c17a7a6cc17cb56322b442d236d3a506a4990e36",
            "desktop-cleared": "e58473f92276be1f9885ce6b967ce5b429fda27b1fb3445eb4d3c689388b419d",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = iter(digests)
            events = []
            captured = []
            clock = [0.0]

            def capture(name):
                role = next(frames)
                data = gzip.decompress((fixture / f"{role}.ppm.gz").read_bytes())
                self.assertEqual(hashlib.sha256(data).hexdigest(), digests[role])
                captured.append(name)
                (root / name).write_bytes(data)

            script = load_script(DEFAULT_SCRIPT)
            runner = InteractionRunner(
                script, events.append, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                serial_offset=lambda: 30 + len(captured),
                command_prompt_click_receiver=lambda _start, _end, through, _point:
                    {"pid": 728, "tid": 732} if through >= 32 else None,
                checks={"start-menu": lambda name: prove_start_menu_search_box(root / name),
                        "command-prompt": lambda name: prove_ready_prompt(root / name),
                        "foreground-console-present": lambda name:
                            prove_foreground_console_present(root / name),
                        "foreground-console-cleared": lambda before, digest, after:
                            prove_foreground_console_cleared(root / before, digest, root / after)})
            runner.arm(0)
            runner.index = next(i for i, step in enumerate(script.steps)
                                if step.name == "command-prompt")
            runner.acted = True
            runner._command_prompt_click = (10, 20, (100, 261))
            runner.search_result_rearms = 1  # Earlier untyped menu repair.
            runner.step_started_at, runner.step_deadline, runner.next_at = 0, 120, 0
            runner.advance(0)
            self.assertIsNone(runner._pending_foreground_transient)
            self.assertEqual(events, [])

            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertIsNotNone(runner._pending_foreground_transient)
            self.assertEqual(runner._pending_foreground_transient[:2],
                             (captured[-1], digests["app-launch-done"]))
            self.assertEqual(runner.search_result_rearms, 1)
            self.assertEqual(events, [])

            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertIsNone(runner._pending_foreground_transient)
            self.assertEqual(runner.search_result_rearms, 2)
            self.assertEqual(script.steps[runner.index].name, "start-menu")
            self.assertEqual(events, [])

    @unittest.skipUnless(shutil.which("tesseract"), "requires screenshot OCR")
    def test_lost_edit_waits_for_the_recorded_startup_console_title(self):
        # Boot 2 of 48903684465 lost the verified edit before the startup
        # console painted its title. The eager Escape spent the only rearm.
        fixture = Path(__file__).parent / "fixtures" / "partial_foreground_console_48903684465"
        digests = {
            "edit": "78b8398fc0840ba428a5adb8fc1cafe76368ce29cc0d1305300ab4f53e9e1a81",
            "partial": "5d91020478145ca9a47b1ba97007b905e484385ad53b697a3b1dc38e565b9d44",
            "titled": "b85671d29cf539317a7a1ff965191c079e11af616d1b680874f474749ced1ff6",
        }
        frames = {role: gzip.decompress((fixture / f"{role}.ppm.gz").read_bytes())
                  for role in digests}
        for role, data in frames.items():
            self.assertEqual(hashlib.sha256(data).hexdigest(), digests[role])

        for title_appears in (True, False):
            with self.subTest(title_appears=title_appears), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                clock = [0.0]
                input_events = []
                captured = []

                def capture(name):
                    role = "edit" if len(captured) < 4 else "partial"
                    if title_appears and len(captured) >= 12:
                        role = "titled"
                    captured.append(name)
                    (root / name).write_bytes(frames[role])

                def perform(batches):
                    for events, pause in batches:
                        input_events.extend((len(captured), event) for event in events)
                        clock[0] += pause

                script = load_script(DEFAULT_SCRIPT)
                runner = InteractionRunner(
                    script, perform, capture, root / "interaction.jsonl", clock=lambda: clock[0],
                    checks={"start-menu": lambda name: prove_start_menu_search_box(root / name),
                            "start-menu-dismissed": lambda name: prove_start_menu_dismissed(root / name),
                            "search-focus": lambda name: prove_search_focus(root / name),
                            "foreground-console-cleared": lambda *_args: self.fail(
                                "clearance polling must start on the next advance")},
                    search_surface=lambda before, digest, after:
                        prove_same_start_search_surface(root / before, digest, root / after),
                    cursor_probe=lambda *_args: self.fail("no aim is safe during the transition"),
                    text_cursor_probe=lambda *_args: self.fail("no text aim is safe either"))
                runner.arm(0)
                runner.index = next(i for i, step in enumerate(script.steps)
                                    if step.name == "search-focus")
                runner.next_at = 0
                runner.last_capture = "prior.ppm"
                runner.advance(0)

                self.assertFalse(runner.halted, runner.last_failure)
                self.assertEqual(len(captured), 13)
                self.assertFalse(any(event["type"] == "btn" for _, event in input_events))
                keys = [count for count, event in input_events if event["type"] == "key"]
                if title_appears:
                    self.assertEqual(keys, [])
                    self.assertEqual(runner.search_result_rearms, 0)
                    self.assertEqual(runner._pending_foreground_transient[:2],
                                     (captured[-1], digests["titled"]))
                else:
                    self.assertEqual(keys, [13, 13])
                    self.assertEqual(runner.search_result_rearms, 1)
                    self.assertIsNone(runner._pending_foreground_transient)

    @unittest.skipUnless(shutil.which("tesseract"), "requires screenshot OCR")
    def test_console_and_visible_search_edit_enter_input_free_wait(self):
        fixture = Path(__file__).parent / "fixtures" / "result_console_48866342185" / "aim.ppm.gz"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frame = root / "aim.ppm"
            frame.write_bytes(gzip.decompress(fixture.read_bytes()))
            digest = hashlib.sha256(frame.read_bytes()).hexdigest()
            self.assertEqual(digest, "9068b72a8be130933d3a9835018c8dde007a80b976402761097de8dd48638c23")
            menu = prove_start_menu_search_box(frame)
            self.assertTrue(menu.passed)
            self.assertIsNotNone(START_CONSOLE_TITLE.search(menu.ocr_text))
            result = prove_command_prompt_search_result(frame)
            self.assertFalse(result.passed)
            self.assertFalse(result.fatal)

            emitted = []
            runner = InteractionRunner(load_script(DEFAULT_SCRIPT), emitted.append,
                                       lambda _name: None, root / "interaction.jsonl",
                                       clock=lambda: 1.5,
                                       checks={
                                           "start-menu": lambda _name: menu,
                                           "command-prompt-search": lambda _name: result,
                                           "foreground-console-present": lambda name:
                                               prove_foreground_console_present(root / name),
                                           "foreground-console-cleared": lambda *_args:
                                               VisualProof(False),
                                       })
            runner.index = 5
            runner.search_result_rearms = 1
            self.assertFalse(runner._search_result_visible(frame.name))
            runner._rearm_command_prompt_search(frame.name)
            self.assertEqual(runner.index, 5)
            self.assertEqual(runner.search_result_rearms, 1)
            self.assertEqual(runner._pending_foreground_transient[:2], (frame.name, digest))
            self.assertEqual(emitted, [])

    def test_occluded_search_result_rearms_before_any_click(self):
        # Run 46842825836: an independently launched cmd.exe moved in front of
        # the Start result between the verified query and the result click.
        # These lossless x=0..639, y=0..709 crops retain the result, console,
        # cursor target, and search edit. Original full-frame SHA-256 values:
        # search 38726b40a96bc59f64c79f29b8c6935a521ec241c2797486e16347b965a35c6a
        # neutral 51b673dd56b921b5a603da078f9d8aad9a16f74d8b24bc83f2b635296e4a2335
        # aim e470271d4a93593e656d55d1093958144ad90cfecfb7d25dda142b140bb6559b
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_occlusion_frames(root)
            # The real neutral-to-aim comparison loses the arrow because the
            # console repaints over the result. No inferred cursor authorizes a button.
            self.assertIsNone(prove_cursor_position(
                frames["neutral"], frames["aim"], (100, 261)).position)

            clock = [0.0]
            inputs = []
            def perform(batches):
                inputs.extend(event for events, _pause in batches for event in events)
            def capture(name):
                label = "neutral" if name.endswith("-neutral.ppm") else "aim"
                (root / name).write_bytes(frames[label].read_bytes())
                clock[0] += 1.0
            def result_visible(name):
                path = root / name
                visible = path.read_bytes() != frames["aim"].read_bytes()
                return VisualProof(visible, image_name=name,
                                   image_sha256=hashlib.sha256(path.read_bytes()).hexdigest())

            script = load_script(DEFAULT_SCRIPT)
            runner = InteractionRunner(
                script, perform, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                checks={"command-prompt-search": result_visible,
                        "start-menu-dismissed": lambda name: prove_start_menu_dismissed(root / name),
                        "command-prompt": lambda _name: VisualProof(False)},
                cursor_probe=lambda before, after, target: prove_cursor_position(
                    root / before, root / after, target))
            runner.arm(0.0)
            runner.index = next(i for i, step in enumerate(script.steps)
                                if step.name == "command-prompt")
            runner.next_at = 0.0
            runner.last_capture = frames["search"].name
            runner.advance(0.0)

            self.assertFalse(any(event["type"] == "btn" for event in inputs))
            self.assertFalse(runner.halted, "one scene transition should allow bounded rearm")
            self.assertEqual(script.steps[runner.index].name, "start-menu")
            self.assertIn('"event": "rearm"', (root / "interaction.jsonl").read_text())
            # Runs 51957959483 and 51959890617: closing the menu alone took 35 of the 120 seconds
            # that all four repeated steps had to share.
            repeated = script.steps[runner.index:runner.index + 4]
            self.assertEqual(repeated[-1].name, "command-prompt")
            self.assertEqual(runner._command_prompt_retry_deadline - clock[0],
                             sum(step.wait_seconds for step in repeated))

    def test_a_half_painted_result_row_is_looked_at_again_before_rearm(self):
        # Run 52419259351, boot 2: the frame caught the row with 14 of its 25 lines highlighted.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_occlusion_frames(root)
            clock = [0.0]
            looked_at = []
            def perform(batches):
                clock[0] += sum(pause for _events, pause in batches)
            def capture(name):
                (root / name).write_bytes(frames["neutral"].read_bytes())
                clock[0] += 1.0
            def result_visible(name):
                looked_at.append(name)
                return VisualProof("-aim-1." not in name, image_name=name,
                                   image_sha256=hashlib.sha256((root / name).read_bytes()).hexdigest())
            script = load_script(DEFAULT_SCRIPT)
            runner = InteractionRunner(
                script, perform, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                checks={"command-prompt-search": result_visible,
                        "command-prompt": lambda _name: VisualProof(False)},
                cursor_probe=lambda before, after, target: prove_cursor_position(
                    root / before, root / after, target))
            runner.arm(0.0)
            runner.index = next(i for i, step in enumerate(script.steps)
                                if step.name == "command-prompt")
            runner.next_at = 0.0
            runner.last_capture = frames["search"].name
            runner.advance(0.0)
            self.assertTrue(any("-aim-2." in name for name in looked_at))
            self.assertEqual(runner.search_result_rearms, 0)
            self.assertNotIn('"event": "rearm"', (root / "interaction.jsonl").read_text())

    def test_second_occlusion_fails_boundedly_without_button(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_occlusion_frames(root)
            clock = [0.0]
            inputs = []
            def perform(batches):
                inputs.extend(event for events, _pause in batches for event in events)
            def capture(name):
                label = "neutral" if name.endswith("-neutral.ppm") else "aim"
                (root / name).write_bytes(frames[label].read_bytes())
                clock[0] += 1.0
            def result_visible(name):
                path = root / name
                return VisualProof(path.read_bytes() != frames["aim"].read_bytes(),
                                   image_name=name,
                                   image_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            script = load_script(DEFAULT_SCRIPT)
            runner = InteractionRunner(
                script, perform, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                checks={"command-prompt-search": result_visible,
                        "command-prompt": lambda _name: VisualProof(False)},
                cursor_probe=lambda before, after, target: prove_cursor_position(
                    root / before, root / after, target))
            runner.arm(0.0)
            runner.index = next(i for i, step in enumerate(script.steps)
                                if step.name == "command-prompt")
            runner.next_at = 0.0
            runner.last_capture = frames["search"].name
            runner.search_result_rearms = 1
            runner.advance(0.0)
            self.assertTrue(runner.halted)
            self.assertEqual(runner.failures, 1)
            self.assertEqual(runner.search_result_rearms, 1)
            self.assertFalse(any(event["type"] == "btn" for event in inputs))
            self.assertIn("disappeared after bounded rearm",
                          (root / "interaction.jsonl").read_text())

    def test_rearm_replays_all_visual_gates_before_fresh_measured_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frames = recorded_occlusion_frames(root)
            clock = [0.0]
            inputs = []
            checks = []
            def perform(batches):
                inputs.append((runner.index, [event for events, _pause in batches
                                              for event in events]))
            def capture(name):
                if name.endswith("-neutral.ppm"):
                    label = "neutral"
                elif "-command-prompt-aim-" in name and runner.search_result_rearms == 0:
                    label = "aim"
                else:
                    label = "search"
                data = (recorded_dismissed_start_frame() if "-dismissal-" in name
                        else frames[label].read_bytes())
                (root / name).write_bytes(data)
                clock[0] += 0.1
            def proof(name, gate):
                checks.append((runner.index, gate, name))
                path = root / name
                visible = not (gate == "command-prompt-search"
                               and (name.endswith("-probe-01.ppm")
                                    or ("-command-prompt-aim-" in name
                                        and runner.search_result_rearms == 0)))
                return VisualProof(visible, image_name=name,
                                   image_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                                   search_rect=(12, 678, 239, 708)
                                   if visible and gate == "start-menu" else None)
            def surface(before, digest, after):
                previous = (root / before).read_bytes()
                current = (root / after).read_bytes()
                # This scripted rearm uses one recorded neutral crop for all
                # steps. It stands in for the same edit surface at focus entry;
                # the following aim frames use the recorded search crop.
                focus_neutral = ("-search-focus-" in after
                                 and after.endswith("-neutral.ppm")
                                 and current == frames["neutral"].read_bytes())
                visible = (hashlib.sha256(previous).hexdigest() == digest
                           and (current == frames["search"].read_bytes()
                                or focus_neutral))
                return VisualProof(visible, image_name=after,
                                   image_sha256=hashlib.sha256(current).hexdigest(),
                                   search_rect=(12, 678, 239, 708) if visible else None)
            script = load_script(DEFAULT_SCRIPT)
            runner = InteractionRunner(
                script, perform, capture, root / "interaction.jsonl",
                clock=lambda: clock[0], checks={
                    "start-menu-dismissed": lambda name: prove_start_menu_dismissed(root / name),
                    **{gate: (lambda name, gate=gate: proof(name, gate))
                    for gate in ("start-menu", "search-focus",
                                 "command-prompt-search", "command-prompt",
                                 "ver-input", "ver")}},
                cursor_probe=lambda _before, after, target:
                    CursorProof(target, after, "fresh-arrow-sha", (11, 21), 110),
                text_cursor_probe=lambda before, prior, after, target:
                    prove_text_cursor_position(root / before, root / prior,
                                               root / after, target),
                search_surface=surface)
            runner.arm(0.0)
            runner.index = next(i for i, step in enumerate(script.steps)
                                if step.name == "command-prompt")
            runner.next_at = 0.0
            runner.last_capture = frames["search"].name
            runner.advance(0.0)
            self.assertEqual(script.steps[runner.index].name, "start-menu")
            self.assertFalse(any(index == 5 and event["type"] == "btn"
                                 for index, batch in inputs for event in batch))
            # The first post-rearm query capture fails. It may retry, but no
            # launch button may be counted until all three visual gates pass.
            while runner.in_progress and len(checks) < 5:
                clock[0] = max(clock[0], runner.next_at)
                runner.advance(clock[0])
            self.assertFalse(any(index == 5 and event["type"] == "btn"
                                 for index, batch in inputs for event in batch))
            for _ in range(15):
                if runner.finished:
                    break
                clock[0] = max(clock[0], runner.next_at)
                runner.advance(clock[0])
            self.assertFalse(runner.halted,
                             (root / "interaction.jsonl").read_text()[-3000:])
            self.assertTrue(runner.finished)
            self.assertEqual(runner.failures, 0)
            # The exact Start checkpoint is reused for the focus transition;
            # it no longer repeats strict initial discovery at the neutral
            # frame. The focus and query gates still run in their old order.
            self.assertEqual([gate for _index, gate, _name in checks[:9]],
                             ["command-prompt-search", "command-prompt-search",
                              "command-prompt-search",
                              "start-menu", "search-focus", "search-focus",
                              "command-prompt-search", "search-focus",
                              "command-prompt-search"])
            self.assertTrue(all(runner.checkpoints[gate].passed for gate in
                                ("start-menu", "search-focus", "command-prompt-search",
                                 "command-prompt", "ver-input")))
            self.assertEqual([receipt["position"] for receipt in runner.cursor_receipts],
                             [[28, 743], [28, 743], [100, 261], [100, 261]])
            self.assertEqual(sum(index == 5 and event["type"] == "btn"
                                 for index, batch in inputs for event in batch), 2)
            receipts = [json.loads(line) for line in
                        (root / "interaction.jsonl").read_text().splitlines()]
            launch = next(i for i, receipt in enumerate(receipts)
                          if receipt.get("event") == "action"
                          and receipt.get("name") == "command-prompt")
            self.assertLess(max(i for i, receipt in enumerate(receipts)
                                if receipt.get("event") == "checkpoint"
                                and receipt.get("name") == "command-prompt-search"
                                and receipt.get("passed")), launch)

    @unittest.skipUnless(shutil.which("tesseract"), "requires screenshot OCR")
    def test_requested_shell_can_open_over_older_launch_console(self):
        # KVM 49670491679 boot 2: the APPLAUNCH console stayed behind the
        # requested ready shell. Waiting for every old console pixel to clear
        # exhausted 180 seconds despite a new, exact ready-prompt frame.
        fixture = (Path(__file__).parent / "fixtures" /
                   "foreground_console_overlapped_49670491679")
        digests = {
            "source": "c14e8796317545946dc6f1f6b1c45575999ed5ed900d350ef3ff5d0a99052016",
            "ready": "6086ceadaf153523f49e6edb43ad7fd742fcd07246f6543f66be0086961227e8",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for label, digest in digests.items():
                frame = root / f"{label}.ppm"
                frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
                self.assertEqual(hashlib.sha256(frame.read_bytes()).hexdigest(), digest)
            self.assertFalse(prove_ready_prompt(root / "source.ppm").passed)
            self.assertTrue(prove_ready_prompt(root / "ready.ppm").passed)
            self.assertFalse(prove_foreground_console_cleared(
                root / "source.ppm", digests["source"], root / "ready.ppm").passed)

            captured = []
            inputs = []
            clock = [10.0]
            surfaces = iter(("source", "ready"))
            def capture(name):
                captured.append(name)
                (root / name).write_bytes((root / f"{next(surfaces)}.ppm").read_bytes())

            script = load_script(DEFAULT_SCRIPT)
            runner = InteractionRunner(
                script, inputs.append, capture, root / "interaction.jsonl",
                clock=lambda: clock[0],
                checks={"start-menu": lambda name: prove_start_menu_search_box(root / name),
                        "command-prompt": lambda name: prove_ready_prompt(root / name),
                        "foreground-console-cleared": lambda before, digest, after:
                            prove_foreground_console_cleared(root / before, digest, root / after)})
            runner.arm(0)
            runner.index = next(i for i, step in enumerate(script.steps)
                                if step.name == "command-prompt")
            runner.acted = True  # The verified result click was already sent.
            runner.step_started_at, runner.step_deadline, runner.next_at = 0, 120, 10
            runner._foreground_transient_used = True
            runner._pending_foreground_transient = (
                "source.ppm", digests["source"], 180, runner.index)
            runner.advance(10)
            self.assertIsNotNone(runner._pending_foreground_transient)
            self.assertEqual(script.steps[runner.index].name, "command-prompt")
            self.assertEqual(inputs, [])
            clock[0] = runner.next_at
            runner.advance(clock[0])
            self.assertEqual(inputs, [], "a foreground wait must not send another click")
            self.assertEqual(len(captured), 2)
            self.assertIsNone(runner._pending_foreground_transient)
            self.assertTrue(runner.checkpoints["command-prompt"].passed)
            self.assertEqual(script.steps[runner.index].name, "ver-input")
            self.assertFalse(runner.halted)


DOCUMENT = {
    "screen": [1024, 768],
    "settle_seconds": 20,
    "steps": [
        {"name": "baseline", "actions": [], "wait_seconds": 0},
        {"name": "start-menu", "actions": [{"click": [28, 743]}], "wait_seconds": 5},
        {"name": "ver", "actions": [{"type": "ver\n"}, {"key": ["ctrl", "esc"]}],
         "wait_seconds": 8},
    ],
}


class FakeInputQmpStream:
    def __init__(self):
        self.commands = []
        self.pending = [b'{"QMP":{}}\n']

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def write(self, data):
        command = json.loads(data)
        self.commands.append(command)
        self.pending.append((json.dumps({"id": command["id"], "return": {}})
                             + "\n").encode())

    def readline(self):
        return self.pending.pop(0)


class SplitMotionQmpStream(FakeInputQmpStream):
    def __init__(self, serial):
        super().__init__()
        self.serial = serial
        self.sequence = 0

    def write(self, data):
        super().write(data)
        command = json.loads(data)
        if command["execute"] != "input-send-event":
            return
        with self.serial.open("ab") as output:
            for event in command["arguments"]["events"]:
                if event["type"] != "rel":
                    continue
                self.sequence += 1
                value = event["data"]["value"] & 0xffffffff
                x = value if event["data"]["axis"] == "x" else 0
                y = value if event["data"]["axis"] == "y" else 0
                output.write((f"[mouse-class-record] sequence={self.sequence} "
                              f"buttons=0x0 last-x=0x{x:08x} "
                              f"last-y=0x{y:08x} index=0 batch=1 consumed=1\n")
                             .encode())


class FakeInputQmpSocket:
    def __init__(self, stream):
        self.stream = stream

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def settimeout(self, _seconds):
        pass

    def connect(self, _path):
        pass

    def makefile(self, *_args, **_kwargs):
        return self.stream


def rel_sum(batches):
    x = y = 0
    for events, _pause in batches:
        for event in events:
            if event["type"] == "rel":
                if event["data"]["axis"] == "x":
                    x += event["data"]["value"]
                else:
                    y += event["data"]["value"]
    return x, y


def keys(batches):
    return [(event["data"]["key"]["data"], event["data"]["down"])
            for events, _pause in batches for event in events]


def visible_search_result(name):
    """Keep isolated cursor tests at a visible, exact-frame launch target."""
    return VisualProof(True, image_name=name, image_sha256="visible-search-result-sha")


def visible_search_edit(name):
    """Isolated cursor tests start with a separately proven visible search edit."""
    return VisualProof(True, image_name=name, image_sha256="visible-search-edit-sha",
                       search_rect=(12, 678, 239, 708))


def stable_search_surface(_before, _digest, after):
    return visible_search_edit(after)


class ParseScriptTests(unittest.TestCase):
    def test_production_profiles_require_measured_search_click_and_caret_checkpoint(self):
        # The recorded 46747425432 I-beam must authorize a measured button
        # before typing. The next step may run only after a captured caret
        # passes the search-focus visual readiness checkpoint.
        for name in ("kvm_interaction_steps.json", "kvm_filebasic_interaction_steps.json",
                     "kvm_processor_route_interaction_steps.json",
                     "kvm_class_output_interaction_steps.json",
                     "kvm_loopback_ping_interaction_steps.json",
                     "kvm_driver_start_interaction_steps.json",
                     "kvm_restart_interaction_steps.json"):
            with self.subTest(profile=name):
                script = load_script(Path(__file__).resolve().parents[1] / name)
                names = [step.name for step in script.steps]
                self.assertIn("search-focus", names)
                index = names.index("search-focus")
                self.assertEqual(names[index - 1], "start-menu")
                self.assertEqual(names[index + 1], "command-prompt-search")
                self.assertEqual(script.steps[index - 1].actions,
                                 (("verified_click", (28, 743)),),
                                 "Start must be measured before sending a button")
                focus = script.steps[index]
                self.assertEqual(focus.actions, (("verified_text_click", (100, 690)),))
                self.assertIsNotNone(focus.readiness_poll_seconds,
                                     "post-click caret proof must precede typing")
                self.assertGreater(focus.wait_seconds, focus.readiness_poll_seconds)

    def test_processor_route_uses_direct_ntdll_caller(self):
        script = load_script(Path(__file__).resolve().parents[1]
                             / "kvm_processor_route_interaction_steps.json")
        step = next(step for step in script.steps if step.name == "processor-route")
        self.assertEqual(step.actions, (("type", "processor_probe.exe\n"),))

    def test_desktop_profiles_prove_search_before_entering_command_prompt(self):
        # Search focus needs a text-specific measured pointer and a captured
        # insertion caret before the exact query/result and measured launch.
        for name in ("kvm_interaction_steps.json", "kvm_filebasic_interaction_steps.json",
                     "kvm_processor_route_interaction_steps.json",
                     "kvm_class_output_interaction_steps.json",
                     "kvm_loopback_ping_interaction_steps.json",
                     "kvm_driver_start_interaction_steps.json",
                     "kvm_restart_interaction_steps.json"):
            with self.subTest(profile=name):
                profile = Path(__file__).resolve().parents[1] / name
                script = load_script(profile)
                names = [step.name for step in script.steps]
                start_index = names.index("start-menu")
                focus = script.steps[start_index + 1]
                search = script.steps[start_index + 2]
                launch = script.steps[start_index + 3]
                self.assertEqual(focus.name, "search-focus")
                self.assertEqual(focus.actions, (("verified_text_click", (100, 690)),))
                self.assertEqual(focus.readiness_poll_seconds, 1.5)
                self.assertEqual(search.name, "command-prompt-search")
                self.assertEqual(search.actions,
                                 (("key", ("ctrl", "a")), ("type", "command")))
                self.assertEqual(search.readiness_poll_seconds, 2.0)
                self.assertEqual(launch.name, "command-prompt")
                self.assertEqual(launch.actions, (("verified_click", (100, 261)),))
                self.assertEqual(launch.readiness_poll_seconds, 4.0)

    def test_default_script_parses(self):
        script = load_script(DEFAULT_SCRIPT)
        self.assertEqual(script.screen, (1024, 768))
        self.assertEqual(script.steps[0].name, "baseline")
        # Prove cursor aim and a real click on neutral wallpaper before opening
        # Start. Gate the measured result click on visible query and result.
        self.assertEqual(script.steps[1].actions,
                         (("verified_click", (925, 100)),))
        self.assertEqual(script.steps[2].actions,
                         (("verified_click", (28, 743)),))
        # Run 45436226805 captured the shell after 10 s while its menu was
        # still absent; 45425894277 had a visible menu after a 60 s settle.
        self.assertEqual(script.steps[2].wait_seconds, 60.0)
        self.assertEqual([step.readiness_poll_seconds for step in script.steps],
                         [None, None, 2.0, 1.5, 2.0, 4.0, 2.0, 4.0])
        # A ready console screenshot is required after the measured click.
        self.assertEqual([step.name for step in script.steps],
                         ["baseline", "desktop-pointer", "start-menu",
                          "search-focus", "command-prompt-search",
                          "command-prompt", "ver-input", "ver"])
        self.assertEqual(script.steps[3].actions, (("verified_text_click", (100, 690)),))
        self.assertEqual(script.steps[4].actions,
                         (("key", ("ctrl", "a")), ("type", "command")))
        self.assertEqual(script.steps[5].actions, (("verified_click", (100, 261)),))
        self.assertEqual(script.steps[6].actions, (("type", "ver"),))
        self.assertEqual(script.steps[7].actions, (("key", ("ret",)),))

    def test_removed_search_retry_option_is_rejected(self):
        profile = json.loads(DEFAULT_SCRIPT.read_text())
        search = next(step for step in profile["steps"]
                      if step["name"] == "command-prompt-search")
        search["retry_actions_once"] = True
        with self.assertRaisesRegex(ValueError, "must be an object"):
            parse_script({"screen": profile["screen"], "settle_seconds": 0,
                          "steps": [search]})

    def test_verified_text_click_requires_post_step_readiness_poll(self):
        # A positive pre-click caret can skip a button, but typing still needs
        # a separate fresh-frame focus checkpoint after the action.
        focus = {"name": "search-focus", "actions": [
            {"verified_text_click": [100, 690]}], "wait_seconds": 12}
        with self.assertRaisesRegex(ValueError, "verified text click requires a readiness poll"):
            parse_script({"screen": [1024, 768], "settle_seconds": 0,
                          "steps": [focus]})

    def test_document_parses_to_ordered_steps(self):
        script = parse_script(DOCUMENT)
        self.assertEqual([step.name for step in script.steps], ["baseline", "start-menu", "ver"])
        self.assertEqual(script.steps[2].actions, (("type", "ver\n"), ("key", ("ctrl", "esc"))))
        self.assertEqual(script.steps[2].wait_seconds, 8.0)
        self.assertEqual(script.settle_seconds, 20.0)
        self.assertEqual(script.arm, "seal")

    def test_arm_mode_selects_seal_or_sealed_idle(self):
        self.assertEqual(parse_script({**DOCUMENT, "arm": "idle"}).arm, "idle")
        self.assertEqual(load_script(DEFAULT_SCRIPT).arm, "seal")
        for bad in ("later", "", 1, None):
            with self.subTest(bad), self.assertRaises(ValueError):
                parse_script({**DOCUMENT, "arm": bad})

    def test_production_script_arms_on_seal_while_installation_continues(self):
        script = load_script(DEFAULT_SCRIPT)
        # KVM 46740216664 sealed a real Explorer desktop at 385 s, but an
        # installer child kept the disk busy through the 600 s deadline. Waiting
        # for whole-guest idle prevented all seven interaction steps from running.
        self.assertEqual(script.arm, "seal")
        self.assertEqual(script.settle_seconds, 10)
        # All three desktop profiles share the seal gate and focus gesture.
        # KVM 46251335393 caught a startup console painting between those steps
        # when the processor route alone armed at the earlier desktop seal.
        processor_route = (Path(__file__).resolve().parents[1]
                           / "kvm_processor_route_interaction_steps.json")
        self.assertEqual(load_script(processor_route).arm, "seal")
        with tempfile.TemporaryDirectory() as directory:
            serial = Path(directory) / "serial.log"
            serial.write_bytes(
                b"[quiesce] Explorer runtime paint milestones complete; boot-progress "
                b"epoch sealed\n[hosted-process] another background child started\n"
            )
            self.assertIsNotNone(SerialPanicDetector(
                serial, DESKTOP_EPOCH_SEALED_RECORD).poll())
            screenshots = []
            now = [100.0]
            interaction = InteractionRunner(
                script, lambda _batches: None, screenshots.append,
                Path(directory) / "interaction.jsonl", clock=lambda: now[0])
            interaction.arm(now[0])
            now[0] = 110.0
            interaction.advance(now[0])
            self.assertEqual(screenshots, ["native-kvm-interact-01-baseline.ppm"])

    def test_recorded_search_ibeam_uses_post_click_focus_proof(self):
        # KVM 46747425432: the Start edit was not focused. Aim 1 measured an
        # arrow at (100,691), then aim 2 changed to an I-beam at the same edit.
        # Arrow-only stabilization waited for 34 frames and never sent a button.
        # These exact-pixel crops came from the three full-screen frames whose
        # SHA-256 values are, respectively:
        # 7afeac3c6659a9f4c1fbe6992cd38273fa0e00e2aed532284c1fd1d6d3c98c5c
        # 0aeccdbd60e5002e332c02e5875c95fe3fa19909633892a96e010477586ab753
        # a2869939d3066ef5325090db93d5a26c26eb5e3008155d20cb020c244a5f0ec7
        fixtures = Path(__file__).parent / "fixtures"
        crops = {
            "precheck5": "48331e66f01798e24758e8f8445a24bf58a2893d9284ac15682bbcce1c6b9ad5",
            "aim1": "5feaa20fdd12c35f9ddb4ab3afec58e5cd3af641950657c0fe7c77500b1ce638",
            "aim2": "1558886e605ad8d476b96119fa61f37891f96152b08536fa4b5238e1cc957b76",
        }
        with tempfile.TemporaryDirectory() as directory:
            frames = {}
            for name, digest in crops.items():
                frame = gzip.decompress(
                    (fixtures / f"search_focus_{name}_46747425432.ppm.gz").read_bytes())
                self.assertEqual(hashlib.sha256(frame).hexdigest(), digest)
                frames[name] = Path(directory) / f"{name}.ppm"
                frames[name].write_bytes(frame)
            self.assertEqual(measure_cursor_hotspot(frames["precheck5"], frames["aim1"],
                                                   origin=(10, 675)), (100, 691))
            self.assertIsNone(measure_cursor_hotspot(frames["precheck5"], frames["aim2"],
                                                     origin=(10, 675)))

        script = load_script(DEFAULT_SCRIPT)
        focus = next(step for step in script.steps if step.name == "search-focus")
        self.assertEqual(focus.actions, (("verified_text_click", (100, 690)),))
        self.assertEqual(focus.readiness_poll_seconds, 1.5)
        launch = next(step for step in script.steps if step.name == "command-prompt")
        self.assertEqual(launch.actions, (("verified_click", (100, 261)),))
        self.assertEqual(launch.readiness_poll_seconds, 4.0)

    def test_seal_armed_launch_reestablishes_focus_after_late_console(self):
        # KVM 45468676396 showed LiberNT's Run\AppLauncher console stealing
        # Enter after Explorer sealed. KVM 46740216664 still had that console
        # foreground on an otherwise usable desktop. Clicking the visually
        # proven result avoids sending Enter to that unrelated console.
        script = load_script(DEFAULT_SCRIPT)
        launch = next(step for step in script.steps if step.name == "command-prompt")
        self.assertEqual(script.arm, "seal")
        self.assertEqual(launch.actions, (("verified_click", (100, 261)),),
                         "a late foreground console can consume an unbound Enter")

    def test_invalid_documents_fail_before_boot(self):
        def mutate(change):
            document = copy.deepcopy(DOCUMENT)
            change(document)
            return document

        cases = {
            "off-screen click": lambda d: d["steps"][1].update(actions=[{"click": [1024, 10]}]),
            "unknown action": lambda d: d["steps"][1].update(actions=[{"wiggle": [1, 1]}]),
            "two actions in one object": lambda d: d["steps"][1].update(
                actions=[{"click": [1, 1], "key": ["esc"]}]),
            "duplicate name": lambda d: d["steps"][2].update(name="baseline"),
            "unsafe name": lambda d: d["steps"][2].update(name="../x"),
            "unmapped text": lambda d: d["steps"][2].update(actions=[{"type": "veré"}]),
            "empty chord": lambda d: d["steps"][2].update(actions=[{"key": []}]),
            "boolean wait": lambda d: d["steps"][0].update(wait_seconds=True),
            "unbounded wait": lambda d: d["steps"][0].update(wait_seconds=601),
            "zero readiness poll": lambda d: d["steps"][1].update(
                readiness_poll_seconds=0),
            "subsecond readiness poll": lambda d: d["steps"][1].update(
                readiness_poll_seconds=0.5),
            "poll beyond deadline": lambda d: d["steps"][1].update(
                readiness_poll_seconds=6),
            "boolean readiness poll": lambda d: d["steps"][1].update(
                readiness_poll_seconds=True),
            "unknown field": lambda d: d.update(extra=1),
            "no steps": lambda d: d.update(steps=[]),
        }
        for label, change in cases.items():
            with self.subTest(label), self.assertRaises(ValueError):
                parse_script(mutate(change))


class EventGenerationTests(unittest.TestCase):
    def test_relative_deltas_are_small_and_exact(self):
        for dx, dy in ((28, -24), (37, -297), (0, 0), (-3, 1), (1023, -767)):
            with self.subTest(dx=dx, dy=dy):
                deltas = relative_deltas(dx, dy, 4)
                self.assertEqual((sum(d[0] for d in deltas), sum(d[1] for d in deltas)), (dx, dy))
                self.assertTrue(all(abs(x) <= 4 and abs(y) <= 4 and (x or y) for x, y in deltas))

    def test_pointer_pins_bottom_left_then_aims_relative(self):
        batches = pointer_batches((28, 743), (1024, 768))
        pin = [batch for batch in batches if any(
            abs(event["data"]["value"]) > 4 for event in batch[0])]
        # Pinning overshoots both edges so the clamped cursor sits at exactly (0, 767).
        self.assertEqual(rel_sum(pin), (-2048, 1536))
        self.assertEqual(rel_sum(batches[len(pin):]), (28, 743 - 767))
        self.assertEqual(batches[:len(pin)], pin)

    def test_start_neutral_is_visible_probe_safe_and_has_bounded_motion(self):
        target = (28, 743)
        neutral = neutral_cursor_point(target, (1024, 768))
        # The bottom-left pin corner lies inside Start's probe (#660).
        self.assertEqual(neutral, (0, 0))
        self.assertLessEqual(len(neutral_batches(neutral, (1024, 768))), 90)
        self.assertEqual(rel_sum(neutral_batches(neutral, (1024, 768))), (-2048, -1536))
        self.assertGreater(max(abs(a - b) for a, b in zip(target, neutral)), 168)

    def test_double_click_is_two_left_clicks_without_movement(self):
        batches = action_batches(("double_click", (37, 470)), (1024, 768))
        buttons = [batch for batch in batches if batch[0][0]["type"] == "btn"]
        self.assertEqual([batch[0][0]["data"]["down"] for batch in buttons],
                         [True, False, True, False])
        self.assertEqual(batches[-4:], buttons)
        self.assertLess(sum(pause for _events, pause in buttons), 0.5)

    def test_a_click_waits_for_motion_to_drain_and_holds_the_press(self):
        # Boot 44559273509 lost a press sent 10 ms behind undrained motion packets.
        batches = action_batches(("click", (28, 743)), (1024, 768))
        last_move, press, release = batches[-3], batches[-2], batches[-1]
        self.assertEqual(last_move[0][0]["type"], "rel")
        self.assertGreaterEqual(last_move[1], 0.3)
        self.assertTrue(press[0][0]["data"]["down"])
        self.assertGreaterEqual(press[1], 0.15)
        self.assertFalse(release[0][0]["data"]["down"])

    def test_chords_release_in_reverse(self):
        self.assertEqual(keys(chord_batches(("ctrl", "esc"))),
                         [("ctrl", True), ("esc", True), ("esc", False), ("ctrl", False)])

    def test_text_maps_to_us_layout_qcodes(self):
        self.assertEqual(text_chords("ver\n"), (("v",), ("e",), ("r",), ("ret",)))
        self.assertEqual(text_chords("C:"), (("shift", "c"), ("shift", "semicolon")))
        self.assertEqual(text_chords("echo x>proof.txt\n")[6], ("shift", "dot"))
        self.assertEqual(keys(action_batches(("type", "v\n"), (1024, 768))),
                         [("v", True), ("v", False), ("ret", True), ("ret", False)])

    def test_qmp_ack_without_class_receipt_holds_the_next_key(self):
        with tempfile.TemporaryDirectory() as directory:
            serial = Path(directory) / "serial.log"
            serial.write_bytes(b"")
            stream = FakeInputQmpStream()
            with (mock.patch("scripts.ci_kvm_smoke.LOG", serial),
                  mock.patch("scripts.ci_kvm_smoke.QMP_SOCKET", Path(directory) / "qmp"),
                  mock.patch("scripts.ci_kvm_smoke.socket.socket",
                             return_value=FakeInputQmpSocket(stream)),
                  mock.patch("scripts.ci_kvm_smoke.KEYBOARD_RECEIPT_TIMEOUT", 0.02,
                             create=True)):
                with self.assertRaisesRegex(RuntimeError, "keyboard.*class receipt"):
                    send_input_batches(chord_batches(("m",)))
            sent = [entry for entry in stream.commands
                    if entry["execute"] == "input-send-event"]
            self.assertEqual(len(sent), 1)

    def test_qmp_ack_without_consumed_mouse_press_holds_release(self):
        with tempfile.TemporaryDirectory() as directory:
            serial = Path(directory) / "serial.log"
            serial.write_bytes(b"")
            stream = FakeInputQmpStream()
            with (mock.patch("scripts.ci_kvm_smoke.LOG", serial),
                  mock.patch("scripts.ci_kvm_smoke.QMP_SOCKET", Path(directory) / "qmp"),
                  mock.patch("scripts.ci_kvm_smoke.socket.socket",
                             return_value=FakeInputQmpSocket(stream)),
                  mock.patch("scripts.ci_kvm_smoke.MOUSE_RECEIPT_TIMEOUT", 0.02,
                             create=True)):
                with self.assertRaisesRegex(RuntimeError, "mouse left down missing class receipt"):
                    send_input_batches(held_click_batches())
            sent = [entry for entry in stream.commands
                    if entry["execute"] == "input-send-event"]
            self.assertEqual(len(sent), 1, "release must not follow an unconfirmed press")

    def test_qmp_ack_without_consumed_mouse_motion_holds_next_packet_and_button(self):
        with tempfile.TemporaryDirectory() as directory:
            serial = Path(directory) / "serial.log"
            serial.write_bytes(b"")
            stream = FakeInputQmpStream()
            batches = relative_pointer_batches(8, -6) + held_click_batches()
            with (mock.patch("scripts.ci_kvm_smoke.LOG", serial),
                  mock.patch("scripts.ci_kvm_smoke.QMP_SOCKET", Path(directory) / "qmp"),
                  mock.patch("scripts.ci_kvm_smoke.socket.socket",
                             return_value=FakeInputQmpSocket(stream)),
                  mock.patch("scripts.ci_kvm_smoke.MOUSE_RECEIPT_TIMEOUT", 0.02)):
                with self.assertRaisesRegex(RuntimeError, "mouse motion missing class receipt"):
                    send_input_batches(batches)
            sent = [entry for entry in stream.commands
                    if entry["execute"] == "input-send-event"]
            self.assertEqual(len(sent), 1,
                             "next movement and button require consumed first movement")

    def test_split_consumed_motion_allows_next_packet(self):
        with tempfile.TemporaryDirectory() as directory:
            serial = Path(directory) / "serial.log"
            serial.write_bytes(b"")
            stream = SplitMotionQmpStream(serial)
            batches = relative_pointer_batches(8, -6)
            with (mock.patch("scripts.ci_kvm_smoke.LOG", serial),
                  mock.patch("scripts.ci_kvm_smoke.QMP_SOCKET", Path(directory) / "qmp"),
                  mock.patch("scripts.ci_kvm_smoke.socket.socket",
                             return_value=FakeInputQmpSocket(stream)),
                  mock.patch("scripts.ci_kvm_smoke.time.sleep", return_value=None)):
                send_input_batches(batches)
            sent = [entry for entry in stream.commands
                    if entry["execute"] == "input-send-event"]
            self.assertEqual(len(sent), len(batches))

    def test_motion_train_deadline_holds_next_packet_and_button(self):
        with tempfile.TemporaryDirectory() as directory:
            serial = Path(directory) / "serial.log"
            serial.write_bytes(b"")
            stream = SplitMotionQmpStream(serial)
            batches = relative_pointer_batches(8, -6) + held_click_batches()
            with (mock.patch("scripts.ci_kvm_smoke.LOG", serial),
                  mock.patch("scripts.ci_kvm_smoke.QMP_SOCKET", Path(directory) / "qmp"),
                  mock.patch("scripts.ci_kvm_smoke.socket.socket",
                             return_value=FakeInputQmpSocket(stream)),
                  mock.patch("scripts.ci_kvm_smoke.MOUSE_MOTION_TRAIN_TIMEOUT", 0.01)):
                with self.assertRaisesRegex(RuntimeError, "motion train exceeded bounded time"):
                    send_input_batches(batches)
            sent = [entry for entry in stream.commands
                    if entry["execute"] == "input-send-event"]
            self.assertEqual(len(sent), 1)

    def test_mismatched_consumed_motion_holds_next_packet_and_button(self):
        with tempfile.TemporaryDirectory() as directory:
            serial = Path(directory) / "serial.log"
            serial.write_bytes(b"")

            class WrongMotionStream(FakeInputQmpStream):
                def write(self, data):
                    super().write(data)
                    if json.loads(data)["execute"] == "input-send-event":
                        with serial.open("ab") as output:
                            output.write(b"[mouse-class-record] sequence=1 buttons=0x0 "
                                         b"last-x=0xfffffffc last-y=0x0 "
                                         b"index=0 batch=1 consumed=1\n")

            stream = WrongMotionStream()
            batches = relative_pointer_batches(8, -6) + held_click_batches()
            with (mock.patch("scripts.ci_kvm_smoke.LOG", serial),
                  mock.patch("scripts.ci_kvm_smoke.QMP_SOCKET", Path(directory) / "qmp"),
                  mock.patch("scripts.ci_kvm_smoke.socket.socket",
                             return_value=FakeInputQmpSocket(stream)),
                  mock.patch("scripts.ci_kvm_smoke.MOUSE_RECEIPT_TIMEOUT", 0.02)):
                with self.assertRaisesRegex(RuntimeError, "mouse motion.*mismatch"):
                    send_input_batches(batches)
            sent = [entry for entry in stream.commands
                    if entry["execute"] == "input-send-event"]
            self.assertEqual(len(sent), 1)


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class InteractionRunnerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.log = Path(self.directory.name) / "interact.jsonl"
        self.clock = FakeClock()
        self.performed, self.captured = [], []

    def tearDown(self):
        self.directory.cleanup()

    def runner(self, perform=None, capture=None):
        return InteractionRunner(parse_script(DOCUMENT), perform or self.performed.append,
                                 capture or self.captured.append, self.log, self.clock)

    def test_misdirected_command_prompt_click_waits_for_clearance_under_original_deadline(self):
        # KVM 50179799432 boot 1, probes 2 and 5. The startup console never
        # painted APPLAUNCH_DONE, but both input messages reached its existing TID.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu", "actions": [],
                                          "wait_seconds": 0},
                                         {"name": "command-prompt", "actions": [
                                             {"verified_click": [100, 261]}],
                                          "wait_seconds": 120, "readiness_poll_seconds": 2}]})
        title = "C:\\Windows\\system32\\cmd.exe"
        visible = "native-kvm-interact-06-command-prompt-probe-02.ppm"
        checks = {
            "command-prompt": lambda name: VisualProof(
                False, title if name == visible else "My Documents",
                "ready Command Prompt not visible", name, name + "-sha"),
            "start-menu": lambda name: VisualProof(
                False, title if name == visible else "My Documents",
                "Start menu search box not visible", name, name + "-sha"),
            "foreground-console-present": lambda name: VisualProof(
                True, image_name=name, image_sha256=name + "-sha"),
            "foreground-console-cleared": lambda _before, _sha, name: VisualProof(
                True, image_name=name, image_sha256=name + "-sha"),
        }
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock, checks=checks,
                                   serial_offset=lambda: 11078076)
        runner.arm(0)
        runner.index = 1
        runner.acted = True
        runner.step_started_at = 165.47
        runner.step_deadline = 285.47
        self.clock.now = 175.13
        observed = []
        runner.command_prompt_click_receiver = lambda *evidence: (
            observed.append(evidence) or {"pid": 728, "generation": 24, "tid": 732})
        runner._command_prompt_click = (10753389, 10760782, (100, 261))
        self.assertTrue(runner._rearm_after_startup_console(
            script.steps[1], visible, checks["command-prompt"](visible), self.clock.now, 11078076))
        self.assertEqual(observed, [(10753389, 10760782, 11078076, (100, 261))])
        self.assertEqual(runner._pending_foreground_transient[2], 285.47)
        self.clock.now = 200.68
        runner.advance(self.clock.now)
        self.assertEqual(runner.index, 0)
        self.assertEqual(runner.search_result_rearms, 1)
        self.assertEqual(self.performed, [], "no input before exact clearance")
        self.clock.now = 285.48
        runner.advance(self.clock.now)
        self.assertTrue(runner.halted, "recovery cannot spend a new input deadline")
        self.assertEqual(self.performed, [])

    def test_recorded_start_icon_contact_can_press_without_center_chasing(self):
        # KVM 48772567565 boot 1: the stable arrow tip was inside the Start
        # icon at (24, 748), but repeated tiny corrections never moved it to
        # the script's exact center (28, 743). Keep the real frame as the
        # pointer witness and require a real button transition at that tip.
        fixture = (Path(__file__).parent / "fixtures" /
                   "start_button_inside_48772567565")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            digests = {
                "neutral": "844537099beedcf7850274b549c2c156ef1f9b2d80555244ffe3fcdfc4015892",
                "aim": "a8ecaebceda3eefdde9e1ab7e02a0eb6cdb5b7ea7fd6df410486d0d464e3d32b",
            }
            for label, digest in digests.items():
                frame = root / f"{label}.ppm"
                frame.write_bytes(gzip.decompress((fixture / f"{label}.ppm.gz").read_bytes()))
                self.assertEqual(hashlib.sha256(frame.read_bytes()).hexdigest(), digest)
            measured = prove_cursor_position(root / "neutral.ppm", root / "aim.ppm",
                                             (28, 743))
            self.assertEqual(measured.position, (24, 748))
            self.assertEqual(measured.footprint, (11, 18))

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "baseline", "actions": [],
                                          "wait_seconds": 0},
                                         {"name": "start-menu", "actions": [
                                             {"verified_click": [28, 743]}],
                                          "wait_seconds": 0}]})
        def perform(batches):
            self.performed.append(batches)
            self.clock.now += sum(pause for _events, pause in batches)
        runner = InteractionRunner(
            script, perform, self.captured.append, self.log, self.clock,
            cursor_probe=lambda _before, name, _target:
                CursorProof(measured.position, name, digests["aim"],
                            measured.footprint, measured.achromatic_pixels))
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0, self.log.read_text())
        self.assertEqual([event["data"]["down"] for batch in self.performed
                          for events, _ in batch for event in events
                          if event["type"] == "btn"], [True, False])

    def test_production_start_refuses_button_when_cursor_stays_short(self):
        production = load_script(DEFAULT_SCRIPT)
        start = next(step for step in production.steps if step.name == "start-menu")
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "baseline", "actions": [],
                                          "wait_seconds": 0},
                                         {"name": "start-menu",
                                          "actions": [{kind: list(argument)}
                                                      for kind, argument in start.actions],
                                          "wait_seconds": 60,
                                          "readiness_poll_seconds": 2}]})
        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log, self.clock,
            cursor_probe=lambda _before, name, _target:
            CursorProof((28, 720), name, "short-of-start", (11, 20), 105),
            checks={"start-menu": visible_search_edit})
        runner.arm(0)
        runner.advance(0)
        self.assertTrue(runner.halted)
        self.assertEqual(runner.index, 1)
        self.assertFalse(any(event["type"] == "btn" for batch in self.performed
                             for events, _ in batch for event in events),
                         "unmeasured or short cursor must never press Start")

    def test_start_cursor_rebaselines_after_recorded_desktop_repaint_then_corrects(self):
        # KVM 47175175535 measured an off-target 11x20 arrow at (64,710).
        # The next frames lost it against the old desktop baseline. A fresh
        # neutral capture must precede any bounded correction or button.
        target = (28, 743)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "baseline", "actions": [], "wait_seconds": 0},
                                         {"name": "start-menu", "actions": [
                                   {"verified_click": list(target)}], "wait_seconds": 0}]})
        fresh = iter(((64, 710), (64, 710), (52, 721), (52, 721),
                      (40, 732), (40, 732), target, target))
        old_samples = 0
        last_position = None
        pressed_at = []

        def perform(batches):
            self.performed.append(batches)
            if any(event["type"] == "btn" for events, _ in batches for event in events):
                pressed_at.append(last_position)
            self.clock.now += sum(pause for _events, pause in batches)

        def capture(name):
            self.captured.append(name)
            if "-aim-" in name:
                self.clock.now += 0.05

        def probe(before, after, _target):
            nonlocal old_samples, last_position
            if "-rebaseline-1-neutral.ppm" in before:
                last_position = next(fresh)
                return CursorProof(last_position, after, "fresh-frame-sha", (11, 20), 90)
            old_samples += 1
            last_position = (64, 710) if old_samples == 1 else None
            return CursorProof(last_position, after, "stale-frame-sha",
                               (11, 20) if last_position else None,
                               90 if last_position else 0)

        runner = InteractionRunner(script, perform, capture, self.log, self.clock,
                                   cursor_probe=probe)
        runner.arm(0)
        with mock.patch("scripts.ci_kvm_interaction.prove_stable_hover_arrow",
                        side_effect=lambda _baseline, _prior, after, _target, _proof:
                        CursorProof(None, after, "stale-frame-sha")):
            runner.advance(0)
        self.assertTrue(runner.finished, runner.summary())
        self.assertEqual(runner.failures, 0, self.log.read_text())
        self.assertEqual(pressed_at, [target])
        self.assertTrue(any("-rebaseline-1-neutral.ppm" in name for name in self.captured))
        self.assertEqual(sum(item["event"] == "cursor-rebaseline" for item in
                             map(json.loads, self.log.read_text().splitlines())), 1)

    def test_a_rebaseline_far_from_the_corner_does_not_spend_its_bound_on_travel(self):
        # KVM 52428524916 lost the arrow while Explorer painted. The paced route to (925, 100)
        # takes most of the settle bound, so the second aim ended before its first frame.
        target = (925, 100)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "baseline", "actions": [], "wait_seconds": 0},
                                         {"name": "desktop-pointer", "actions": [
                                             {"verified_click": list(target)}],
                                          "wait_seconds": 0}]})

        # The seconds QEMU took for each route, and for a pause between two frames.
        routes = {len(pointer_batches(target, script.screen)): 24.7,
                  len(pointer_batches((16, 746), script.screen)): 3.5}

        def perform(batches):
            self.performed.append(batches)
            self.clock.now += routes.get(len(batches), 0.9)

        def capture(name):
            self.captured.append(name)
            self.clock.now += 0.1

        def probe(before, after, _target):
            position = target if "-rebaseline-1-" in before else (
                (885, 129) if after.endswith("-aim-1.ppm") else None)
            return CursorProof(position, after, "frame-sha",
                               (11, 21) if position else None, 110 if position else 0)

        runner = InteractionRunner(script, perform, capture, self.log, self.clock,
                                   cursor_probe=probe)
        runner.arm(0)
        with mock.patch("scripts.ci_kvm_interaction.prove_stable_hover_arrow",
                        side_effect=lambda _baseline, _prior, after, _target, _proof:
                        CursorProof(None, after, "frame-sha")):
            runner.advance(0)
        self.assertEqual(runner.failures, 0, self.log.read_text())
        self.assertTrue(runner.finished, runner.summary())

    def test_start_rebaseline_without_fresh_pointer_proof_still_refuses_button(self):
        target = (28, 743)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "baseline", "actions": [], "wait_seconds": 0},
                                         {"name": "start-menu", "actions": [
                                             {"verified_click": list(target)}], "wait_seconds": 0}]})
        samples = 0

        def perform(batches):
            self.performed.append(batches)
            self.clock.now += sum(pause for _events, pause in batches)

        def capture(name):
            self.captured.append(name)
            if "-aim-" in name:
                self.clock.now += 0.2

        def probe(_before, after, _target):
            nonlocal samples
            samples += 1
            if samples == 1:
                return CursorProof((64, 710), after, "off-target-sha", (11, 20), 90)
            return CursorProof(None, after, "unmeasurable-sha")

        runner = InteractionRunner(script, perform, capture, self.log, self.clock,
                                   cursor_probe=probe)
        runner.arm(0)
        with mock.patch("scripts.ci_kvm_interaction.prove_stable_hover_arrow",
                        side_effect=lambda _baseline, _prior, after, _target, _proof:
                        CursorProof(None, after, "unmeasurable-sha")):
            runner.advance(0)
        self.assertEqual(runner.failures, 1)
        self.assertIn("bounded time", self.log.read_text())
        self.assertEqual(sum(item["event"] == "cursor-rebaseline" for item in
                             map(json.loads, self.log.read_text().splitlines())), 1)
        self.assertFalse(any(event["type"] == "btn" for batches in self.performed
                             for events, _ in batches for event in events))

    def test_search_edit_click_cannot_type_until_post_click_caret_is_proved(self):
        # A plain click may address an edit whose pointer has become an I-beam,
        # but its QMP acknowledgement alone says nothing about guest focus.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "search-focus", "actions": [{"click": [100, 690]}],
                                    "wait_seconds": 6, "readiness_poll_seconds": 1.5},
                                   {"name": "command-prompt-search",
                                    "actions": [{"type": "command"}], "wait_seconds": 0}]})
        proofs = iter((False, True))
        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log, self.clock,
            checks={"search-focus": lambda name: VisualProof(
                next(proofs), image_name=name, image_sha256="captured-focus-frame-sha")})
        runner.arm(0)
        runner.advance(0)
        self.assertFalse(any(event["type"] == "key" for batch in self.performed
                             for events, _ in batch for event in events))
        self.clock.now = 2
        runner.advance(2)
        self.assertFalse(any(event["type"] == "key" for batch in self.performed
                             for events, _ in batch for event in events))
        self.clock.now = 4
        runner.advance(4)
        self.assertTrue(runner.checkpoints["search-focus"].passed)
        self.assertEqual(runner.checkpoints["search-focus"].image_sha256,
                         "captured-focus-frame-sha")
        self.assertTrue(any(event["type"] == "key" for batch in self.performed
                            for events, _ in batch for event in events))

    def test_recorded_blinking_search_focus_skips_uncertain_click(self):
        # KVM 46254068625: the neutral frame already had the Start edit caret,
        # while a later aim frame lacked it because the caret blinked. The
        # I-beam over placeholder text was too sparse for safe pointer proof.
        # Neither a missed blink nor QMP motion may authorize a button.
        # Full-frame hashes: neutral 6abcf6896fa94b226e2dc9c296ce993804e16c7e805b0b882b7f2cf95839f22d,
        # aim-35 ade516e98225f4a628a97a9a474da807380bdc494df4ee213179a8b5adc71b79.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "search-focus", "actions": [
                                       {"verified_click_if_needed": [100, 690]}],
                                    "wait_seconds": 30, "readiness_poll_seconds": 1.5},
                                   {"name": "command-prompt-search", "actions": [
                                       {"type": "command"}], "wait_seconds": 0}]})
        fixtures = Path(__file__).parent / "fixtures"
        frames = iter(("search_focus_aim35_46254068625.ppm.gz",
                       "search_focus_neutral_46254068625.ppm.gz",
                       "search_focus_aim35_46254068625.ppm.gz",
                       "search_focus_neutral_46254068625.ppm.gz"))
        crop_hashes = {"search_focus_aim35_46254068625.ppm.gz":
                       "a107697d4382a57f45bd5f727ef5d0173c58ae251ee5cbc0ad455cada636ce31",
                       "search_focus_neutral_46254068625.ppm.gz":
                       "3f97e3dc38e6b672b5f6345d8c88576aa07a5b43f9b237a9b295076573722d62"}

        def prove(name):
            fixture = next(frames)
            crop = gzip.decompress((fixtures / fixture).read_bytes())
            digest = hashlib.sha256(crop).hexdigest()
            self.assertEqual(digest, crop_hashes[fixture])
            _, _, _, pixels = crop.split(b"\n", 3)
            return VisualProof(contains_search_focus_caret(
                12, 23, pixels, origin=(12, 678)), image_name=name,
                image_sha256=digest)

        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log, self.clock,
            checks={"search-focus": prove, "start-menu": visible_search_edit},
            cursor_probe=lambda *_args: self.fail("focused edit must not aim or click"),
            search_surface=stable_search_surface)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.index, 1, "query waits for a second focus receipt")
        self.assertFalse(any(event["type"] in ("btn", "key") for batch in self.performed
                             for events, _ in batch for event in events))
        self.clock.now = 2
        runner.advance(2)
        self.assertEqual(runner.index, 1, "a blinking post-step caret still gates input")
        self.assertFalse(any(event["type"] == "key" for batch in self.performed
                             for events, _ in batch for event in events))
        self.clock.now = 4
        runner.advance(4)
        self.assertEqual(runner.failures, 0)
        self.assertTrue(runner.finished)
        self.assertFalse(any(event["type"] == "btn" for batch in self.performed
                             for events, _ in batch for event in events))
        self.assertEqual(sum(event["type"] == "key" for batch in self.performed
                             for events, _ in batch for event in events), 14)
        receipts = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual([receipt["passed"] for receipt in receipts
                          if receipt["event"] == "focus-precheck"], [False, True])
        self.assertEqual([receipt["button_sent"] for receipt in receipts
                          if receipt.get("kind") == "verified_click_if_needed"], [False])

    def test_recorded_prefocused_search_edit_skips_verified_text_click(self):
        # KVM 46792194842: the neutral frame already showed the insertion caret.
        # The production text-click action nevertheless forced a button, after
        # which two identical frames had no caret and the seven-step gate stopped.
        # The recorded earlier blink pair exercises the same physical focus
        # evidence and requires a second positive frame before typing.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "search-focus", "actions": [
                                       {"verified_text_click": [100, 690]}],
                                    "wait_seconds": 30, "readiness_poll_seconds": 1.5},
                                   {"name": "command-prompt-search", "actions": [
                                       {"type": "command"}], "wait_seconds": 0}]})
        fixtures = Path(__file__).parent / "fixtures"
        frames = iter(("search_focus_aim35_46254068625.ppm.gz",
                       "search_focus_neutral_46254068625.ppm.gz",
                       "search_focus_aim35_46254068625.ppm.gz",
                       "search_focus_neutral_46254068625.ppm.gz"))

        def prove(name):
            crop = gzip.decompress((fixtures / next(frames)).read_bytes())
            _, _, _, pixels = crop.split(b"\n", 3)
            return VisualProof(contains_search_focus_caret(
                12, 23, pixels, origin=(12, 678)), image_name=name,
                image_sha256=hashlib.sha256(crop).hexdigest())

        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log, self.clock,
            checks={"search-focus": prove, "start-menu": visible_search_edit},
            cursor_probe=lambda *_args: self.fail("focused edit must not aim or click"),
            text_cursor_probe=lambda *_args: self.fail("focused edit needs no text pointer"),
            search_surface=stable_search_surface)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.index, 1)
        self.assertFalse(any(event["type"] in ("btn", "key") for batch in self.performed
                             for events, _ in batch for event in events))
        self.clock.now = 2
        runner.advance(2)
        self.assertFalse(any(event["type"] == "key" for batch in self.performed
                             for events, _ in batch for event in events))
        self.clock.now = 4
        runner.advance(4)
        self.assertEqual(runner.failures, 0)
        self.assertTrue(runner.finished)
        self.assertFalse(any(event["type"] == "btn" for batch in self.performed
                             for events, _ in batch for event in events))
        self.assertEqual(sum(event["type"] == "key" for batch in self.performed
                             for events, _ in batch for event in events), 14)
        receipts = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual([receipt["passed"] for receipt in receipts
                          if receipt["event"] == "focus-precheck"], [False, True])
        self.assertEqual([receipt["button_sent"] for receipt in receipts
                          if receipt.get("kind") == "verified_text_click"], [False])

    def test_low_gain_requires_matching_axes_and_pointing_arrow(self):
        neutral, target = (0, 767), (925, 100)
        gain = measured_low_gain(neutral, target, (195, 626), (11, 21), 112)
        self.assertAlmostEqual(gain, 0.211, places=2)
        self.assertIsNone(measured_low_gain(neutral, target, (195, 500),
                                            (11, 21), 112))
        self.assertIsNone(measured_low_gain(neutral, target, (195, 626),
                                            (7, 19), 112))
        self.assertIsNone(measured_low_gain(neutral, target, (195, 626),
                                            (11, 21), 0))

    def test_measured_click_waits_for_cursor_at_target(self):
        # The verified action remains available for pointing cursors even though
        # the text-edit profiles use an independently checked post-click caret.
        focus = {"name": "search-focus", "actions": [{"verified_click": [100, 690]}],
                 "wait_seconds": 30, "readiness_poll_seconds": 1.5}
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "baseline", "actions": [],
                                          "wait_seconds": 0}, focus]})
        measured = iter(((100, 680), (100, 680), (100, 690), (100, 690)))
        def probe(_neutral, frame, _target):
            self.assertFalse(any(event["type"] == "btn"
                                 for batch in self.performed for events, _ in batch
                                 for event in events),
                             "no button packet before the target is measured")
            return CursorProof(next(measured), frame, "frame-sha", (7, 19), 20)
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock, cursor_probe=probe,
                                   checks={"search-focus": lambda name: VisualProof(
                                       True, image_name=name, image_sha256="focused-sha"),
                                           "start-menu": visible_search_edit},
                                   search_surface=stable_search_surface)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual([receipt["position"] for receipt in runner.cursor_receipts],
                         [[100, 680], [100, 680], [100, 690], [100, 690]])
        self.assertEqual([event["data"]["down"]
                          for events, _ in self.performed[-1] for event in events
                          if event["type"] == "btn"], [True, False])

    def test_recorded_delayed_search_caret_never_replays_click_or_types_early(self):
        # The exact no-caret and later caret crops from KVM 46213514957 model
        # one delayed effect of the original, measured click.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "baseline", "actions": [], "wait_seconds": 0},
                                         {"name": "search-focus",
                                          "actions": [{"verified_click_if_needed": [100, 690]}],
                                          "wait_seconds": 30, "readiness_poll_seconds": 1.5},
                                         {"name": "command-prompt-search",
                                          "actions": [{"type": "command"}], "wait_seconds": 0}]})
        fixtures = Path(__file__).parent / "fixtures"

        def prove(name):
            frame = ("search_focus_delayed_caret_46213514957.ppm.gz" if self.clock.now >= 18
                     else "search_focus_no_caret_46213514957.ppm.gz")
            crop = gzip.decompress((fixtures / frame).read_bytes())
            _, _, _, pixels = crop.split(b"\n", 3)
            passed = contains_search_focus_caret(12, 23, pixels, origin=(12, 678))
            return VisualProof(passed, image_name=name,
                               image_sha256=hashlib.sha256(crop).hexdigest())

        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log, self.clock,
            checks={"search-focus": prove, "start-menu": visible_search_edit},
            cursor_probe=lambda _before, name, target: CursorProof(
                target, name, "cursor-sha", (10, 18), 81),
            search_surface=stable_search_surface)
        runner.arm(0)
        runner.advance(0)
        for second in (2, 4, 8, 16):
            self.clock.now = second
            runner.advance(second)
            self.assertEqual(runner.index, 1, "no typing before exact caret proof")
            self.assertFalse(any(event["type"] == "key" for batch in self.performed
                                 for events, _ in batch for event in events))
        self.clock.now = 24
        runner.advance(24)
        buttons = [event["data"]["down"] for batch in self.performed
                   for events, _ in batch for event in events if event["type"] == "btn"]
        self.assertEqual(buttons, [True, False], "one measured click, no replay")
        self.assertEqual(runner.failures, 0)
        self.assertTrue(runner.finished)
        receipts = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual([receipt["passed"] for receipt in receipts
                          if receipt["event"] == "focus-precheck"], [False] * 5)
        self.assertEqual(len([r for r in receipts
                              if r.get("kind") == "verified_click_if_needed"
                              and r.get("button_sent")]), 1)
        self.assertEqual(len([r for r in receipts if r.get("kind") == "type"]), 1)
        self.assertFalse(any(r["event"] == "readiness-retry" for r in receipts))
        self.assertTrue(runner.checkpoints["search-focus"].passed)
        self.assertEqual(runner.checkpoints["search-focus"].image_sha256,
                         "3f97e3dc38e6b672b5f6345d8c88576aa07a5b43f9b237a9b295076573722d62")

    def test_search_focus_halts_without_query_after_caret_deadline(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "search-focus", "actions": [{"verified_click": [100, 690]}],
                                    "wait_seconds": 6, "readiness_poll_seconds": 2},
                                   {"name": "command-prompt-search",
                                    "actions": [{"type": "command"}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   cursor_probe=lambda _before, name, target:
                                   CursorProof(target, name, "cursor-sha", (10, 18), 81),
                                   checks={"search-focus": lambda name: VisualProof(
                                       False, error="caret absent", image_name=name,
                                       image_sha256="frame-sha"),
                                           "start-menu": visible_search_edit},
                                   search_surface=stable_search_surface)
        runner.arm(0)
        runner.advance(0)
        for second in (2, 4, 6):
            self.clock.now = second
            runner.advance(second)
        self.assertTrue(runner.halted)
        self.assertEqual(runner.failures, 1)
        buttons = [event["data"]["down"] for batch in self.performed
                   for events, _ in batch for event in events if event["type"] == "btn"]
        self.assertEqual(buttons, [True, False], "no second click on absent caret")
        self.assertEqual(runner.index, 1, "query remains gated on exact caret proof")

    def test_loop_pause_is_the_longest_one_unless_a_probe_is_due_sooner(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 5,
                               "steps": [{"name": "type", "actions": [{"type": "m"}],
                                          "wait_seconds": 1}]})
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock)
        self.assertEqual(runner.loop_pause(0, 1), 1, "not armed")
        runner.arm(0)
        self.assertEqual(runner.loop_pause(0, 1), 1)
        self.assertAlmostEqual(runner.loop_pause(4.4, 1), 0.6)
        self.assertEqual(runner.loop_pause(5, 1), 1, "work left behind does not spin the loop")
        runner.halted = True
        self.assertEqual(runner.loop_pause(4.4, 1), 1)

    def test_serial_offsets_bracket_input_and_screenshot(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "type", "actions": [{"type": "m"}],
                                          "wait_seconds": 1}]})
        serial = Path(self.directory.name) / "serial.log"
        serial.write_bytes(b"boot\n")

        def perform(_batches):
            with serial.open("ab") as output:
                output.write(b"class-record\n")

        def capture(_name):
            with serial.open("ab") as output:
                output.write(b"read-terminal\n")

        runner = InteractionRunner(script, perform, capture, self.log, self.clock,
                                   serial_offset=lambda: serial.stat().st_size)
        runner.arm(0)
        runner.advance(0)
        self.clock.now = 1
        runner.advance(1)
        events = [json.loads(line) for line in self.log.read_text().splitlines()]
        action = next(event for event in events if event["event"] == "action")
        screenshot = next(event for event in events if event["event"] == "screenshot")
        self.assertEqual(serial.read_bytes()[:action["serial_bytes"]],
                         b"boot\nclass-record\n")
        self.assertEqual(serial.read_bytes()[:screenshot["serial_bytes"]],
                         b"boot\nclass-record\nread-terminal\n")

    def test_start_menu_visual_readiness_advances_before_wait_ceiling(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [{"click": [28, 743]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2},
                                   {"name": "ver", "actions": [{"type": "ver\n"}],
                                    "wait_seconds": 0}]})
        proof = lambda name: VisualProof(True, "Start menu search visible", "", name,
                                         "start-sha")
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   checks={"start-menu": proof})
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(len(self.performed), 1)
        self.clock.now = 2
        runner.advance(2)
        self.assertEqual(runner.checkpoints["start-menu"].image_name, self.captured[0])
        self.assertIn("-probe-", self.captured[0])
        self.assertEqual(self.captured[-1], "native-kvm-interact-02-ver.ppm")
        self.assertEqual(len(self.performed), 2, "visible Start must permit the next action at 2 s")
        receipt = next(entry for entry in map(json.loads, self.log.read_text().splitlines())
                       if entry["event"] == "checkpoint" and entry["name"] == "start-menu")
        self.assertEqual((receipt["attempt"], receipt["ready_after_seconds"]), (1, 2))
        self.assertEqual(receipt["image_sha256"], "start-sha")

    def test_console_title_waits_then_rearms_start_with_fresh_deadline(self):
        # KVM 47203897498: probe 05 lacked the Start search target while the
        # desktop populated; probe 09 also showed a startup cmd title.
        # The old run spent its whole 60-second Start budget polling and never
        # returned to a measured Start click.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "start-menu", "actions": [
                                       {"verified_click": [28, 743]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2},
                                   {"name": "search-focus", "actions": [],
                                    "wait_seconds": 2, "readiness_poll_seconds": 1},
                                   {"name": "command-prompt-search", "actions": [
                                       {"type": "command"}], "wait_seconds": 0}]})
        checks = iter((
            (False, "Start menu search box not visible", "My Documents\nTask Manager"),
            (False, "Start menu search box not visible",
             "My Documents\n‘C\\Windows\\system32\\cmd.exe\nAPPLAUNCH_DONE"),
            (False, "Start menu search box not visible",
             "My Documents\n‘C\\Windows\\system32\\cmd.exe\nAPPLAUNCH_DONE"),
            (False, "Start menu search box not visible", "My Documents"),
            # The second aim looks once more before its button.
            (False, "Start menu search box not visible", "My Documents"),
            (True, "", "Search programs and files"),
        ))
        def start_proof(name):
            passed, error, transcript = next(checks)
            return VisualProof(passed, transcript, error, name, name + "-sha")

        def perform(batches):
            self.performed.append(batches)
            self.clock.now += sum(pause for _events, pause in batches)

        measured = []
        def probe(before, name, target):
            measured.append((before, name, target))
            return CursorProof(target, name, name + "-sha", (11, 20), 90)

        runner = InteractionRunner(
            script, perform, self.captured.append, self.log, self.clock,
            checks={"start-menu": start_proof,
                    "foreground-console-cleared": lambda _before, _digest, name:
                        VisualProof(True, image_name=name, image_sha256=name + "-sha"),
                    "search-focus": lambda name: VisualProof(
                        False, error="caret absent", image_name=name,
                        image_sha256=name + "-sha")},
            cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        original_deadline = runner.step_deadline
        self.clock.now = runner.next_at
        runner.advance(self.clock.now)  # probe 05: no console title proof
        self.assertEqual(runner.search_result_rearms, 0)
        self.clock.now = runner.next_at
        runner.advance(self.clock.now)  # probe 09: cmd title visible, Start absent
        self.assertEqual(runner.search_result_rearms, 0)
        self.assertEqual(runner.index, 1)
        self.assertTrue(runner.acted)
        self.assertIsNotNone(runner._pending_foreground_transient)
        self.clock.now = runner.next_at
        runner.advance(self.clock.now)  # fresh visual clearance, no input
        self.assertEqual(runner.search_result_rearms, 1)
        self.assertIsNone(runner.step_deadline)
        self.assertEqual(runner.index, 1)
        self.assertFalse(runner.acted)
        self.clock.now = runner.next_at
        runner.advance(self.clock.now)  # fresh neutral/aim and second Start press
        self.assertGreater(runner.step_deadline, original_deadline)
        self.assertTrue(any("rearm-1-start-attempt-2-neutral" in name
                            for name in self.captured))
        self.assertTrue(any("rearm-1-start-attempt-2-neutral" in before and
                            "rearm-1-start-attempt-2-aim" in after
                            for before, after, _target in measured),
                        "the second button needs fresh measured pointer frames")
        buttons = [event for batches in self.performed for events, _ in batches
                   for event in events if event["type"] == "btn" and event["data"]["down"]]
        self.assertEqual(len(buttons), 2)
        self.clock.now = runner.next_at
        runner.advance(self.clock.now)
        self.assertTrue(runner.checkpoints["start-menu"].passed)
        self.assertEqual(runner.index, 2)
        self.assertFalse(any(event["type"] == "key" for batches in self.performed
                             for events, _ in batches for event in events),
                         "a Start retry never credits the absent search caret")

    def test_kvm_47504608734_console_title_rearm_uses_captured_ocr(self):
        # Probe 07 captured an absent Start search box and this exact OCR title
        # while the original 60-second deadline still had time for one retry.
        titles = (
            ("‘C\\Windows\\system32\\cmd.exe", 1),
            ("CAWindows\\system32\\cmd.exe", 1),
            ("C:AWindows\\system32\\cmd.exe", 0),
            ("C\\Windows\\system32\\notepad.exe", 0),
        )
        for title, expected_rearms in titles:
            with self.subTest(title=title), tempfile.TemporaryDirectory() as directory:
                clock = FakeClock()
                performed, captured = [], []
                log = Path(directory) / "interaction.jsonl"
                script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                                       "steps": [
                                           {"name": "baseline", "actions": [],
                                            "wait_seconds": 0},
                                           {"name": "start-menu", "actions": [
                                               {"verified_click": [28, 743]}],
                                            "wait_seconds": 60,
                                            "readiness_poll_seconds": 2}]})

                def perform(batches):
                    performed.append(batches)
                    clock.now += sum(pause for _events, pause in batches)

                def absent(name):
                    return VisualProof(False, title,
                                       "Start menu search box not visible",
                                       name, name + "-sha")

                runner = InteractionRunner(
                    script, perform, captured.append, log, clock,
                    checks={"start-menu": absent,
                            "foreground-console-cleared": lambda _before, _digest, name:
                                VisualProof(False, image_name=name,
                                            image_sha256=name + "-sha")},
                    cursor_probe=lambda _before, name, target:
                    CursorProof(target, name, name + "-sha", (11, 20), 90))
                runner.arm(0)
                runner.advance(0)
                original_deadline = runner.step_deadline
                clock.now = runner.next_at
                runner.advance(clock.now)

                self.assertLess(clock.now, original_deadline)
                self.assertEqual(runner.search_result_rearms, 0)
                self.assertEqual(runner._pending_foreground_transient is not None,
                                 bool(expected_rearms))
                receipts = [json.loads(line) for line in log.read_text().splitlines()]
                self.assertEqual(sum(entry["event"] == "rearm" for entry in receipts),
                                 0)
                self.assertEqual(sum(event["type"] == "btn" and event["data"]["down"]
                                     for batches in performed for events, _ in batches
                                     for event in events), 1,
                                 "rearm must request a fresh measured Start click")
                if expected_rearms:
                    clock.now = runner.next_at
                    runner.advance(clock.now)
                    self.assertEqual(sum(event["type"] == "btn" and event["data"]["down"]
                                         for batches in performed for events, _ in batches
                                         for event in events), 1,
                                     "temporary startup console receives no retry click")
                self.assertEqual(runner.step_deadline, original_deadline)

    def test_kvm_51636926659_menu_opening_during_the_second_aim_is_not_clicked_shut(self):
        # The startup console cleared before the first click's menu was up. The
        # menu then opened under the second aim, and the second button closed it.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "start-menu", "actions": [
                                       {"verified_click": [28, 743]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2}]})

        def perform(batches):
            self.performed.append(batches)
            self.clock.now += sum(pause for _events, pause in batches)

        def start(name):
            if "start-attempt-2" in name and "neutral" not in name:
                return VisualProof(True, "Search programs and files", "", name, name + "-sha")
            title = "" if "foreground-wait" in name else "C\\Windows\\system32\\cmd.exe"
            return VisualProof(False, title,
                               "Start menu search box not visible", name, name + "-sha")

        runner = InteractionRunner(
            script, perform, self.captured.append, self.log, self.clock,
            checks={"start-menu": start,
                    "foreground-console-cleared": lambda _before, _digest, name:
                        VisualProof(True, image_name=name, image_sha256=name + "-sha")},
            cursor_probe=lambda _before, name, target:
            CursorProof(target, name, name + "-sha", (11, 20), 90))
        runner.arm(0)
        runner.advance(0)
        for _ in range(100):
            if runner.finished:
                break
            self.clock.now = runner.next_at
            runner.advance(self.clock.now)

        self.assertEqual(runner.start_attempts, 2)
        self.assertEqual(runner.failures, 0)
        self.assertTrue(runner.checkpoints["start-menu"].passed)
        buttons = [event for batches in self.performed for events, _ in batches
                   for event in events if event["type"] == "btn" and event["data"]["down"]]
        self.assertEqual(len(buttons), 1, "a second click would close the open menu")
        actions = [entry for entry in map(json.loads, self.log.read_text().splitlines())
                   if entry["event"] == "action"]
        self.assertEqual([entry["button_sent"] for entry in actions], [True, False])

    def test_retried_start_without_visual_proof_halts_without_search_input(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "start-menu", "actions": [
                                       {"verified_click": [28, 743]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2},
                                   {"name": "search-focus", "actions": [
                                       {"verified_text_click": [100, 690]}],
                                    "wait_seconds": 2, "readiness_poll_seconds": 1},
                                   {"name": "command-prompt-search", "actions": [
                                       {"type": "command"}], "wait_seconds": 0}]})
        def perform(batches):
            self.performed.append(batches)
            self.clock.now += sum(pause for _events, pause in batches)
        def absent(name):
            return VisualProof(False,
                               "‘C\\Windows\\system32\\cmd.exe\nAPPLAUNCH_DONE",
                               "Start menu search box not visible", name, name + "-sha")
        runner = InteractionRunner(
            script, perform, self.captured.append, self.log, self.clock,
            checks={"start-menu": absent,
                    "foreground-console-cleared": lambda _before, _digest, name:
                        VisualProof(False, image_name=name,
                                    image_sha256=name + "-sha")},
            cursor_probe=lambda _before, name, target:
            CursorProof(target, name, name + "-sha", (11, 20), 90))
        runner.arm(0)
        runner.advance(0)
        deadline = runner.step_deadline
        for _ in range(100):
            if runner.finished:
                break
            self.clock.now = runner.next_at
            runner.advance(self.clock.now)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(runner.index, 1)
        self.assertEqual(runner.search_result_rearms, 0)
        self.assertEqual(runner.step_deadline, deadline)
        self.assertEqual(len(self.captured), len(set(self.captured)))
        buttons = [event for batches in self.performed for events, _ in batches
                   for event in events if event["type"] == "btn" and event["data"]["down"]]
        self.assertEqual(len(buttons), 1, "an uncleared startup console receives no retry click")
        self.assertFalse(any(event["type"] == "key" for batches in self.performed
                             for events, _ in batches for event in events))

    def test_ready_command_prompt_advances_before_wait_ceiling(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "command-prompt", "actions": [{"key": ["ret"]}],
                                    "wait_seconds": 120, "readiness_poll_seconds": 4},
                                   {"name": "ver", "actions": [{"type": "ver\n"}],
                                    "wait_seconds": 0}]})
        proof = lambda name: VisualProof(True, "C:\\Users\\User>", "", name,
                                         "prompt-sha")
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   checks={"command-prompt": proof})
        runner.arm(0)
        runner.advance(0)
        self.clock.now = 4
        runner.advance(4)
        self.assertEqual(runner.checkpoints["command-prompt"].image_name, self.captured[0])
        self.assertEqual(self.captured[-1], "native-kvm-interact-02-ver.ppm")
        self.assertEqual(len(self.performed), 2, "ready prompt must permit ver at 4 s")

    def test_failed_visual_probes_retry_then_halt_at_wait_ceiling(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [{"click": [28, 743]}],
                                    "wait_seconds": 6, "readiness_poll_seconds": 2},
                                   {"name": "ver", "actions": [{"type": "ver\n"}],
                                    "wait_seconds": 0}]})
        proof = lambda name: VisualProof(False, "", "Start menu absent", name,
                                         "failed-sha")
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   checks={"start-menu": proof})
        runner.arm(0)
        runner.advance(0)
        self.clock.now = 2
        runner.advance(2)
        self.assertGreaterEqual(len(self.captured), 1, "must probe before the 6 s ceiling")
        self.assertFalse(runner.finished, "a failed early probe may retry")
        self.clock.now = 6
        runner.advance(6)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 1)
        self.assertGreaterEqual(len(self.captured), 2)
        self.assertEqual(len(self.captured), len(set(self.captured)),
                         "each failed probe must retain a distinct screenshot")
        self.assertTrue(all("-probe-" in name for name in self.captured))
        self.assertEqual(len(self.performed), 1, "never type ver without Start proof")

    def test_rearmed_visual_probe_preserves_each_receipt_frame(self):
        # KVM 47489743776 rearmed search after a malformed query. Its first
        # probe-09 receipt still named a file overwritten by the second attempt.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            clock = [0.0]
            captured = []
            script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                                   "steps": [{"name": "visual-gate", "actions": [],
                                              "wait_seconds": 10,
                                              "readiness_poll_seconds": 1}]})

            def capture(name):
                captured.append(name)
                (root / name).write_bytes(f"frame-{len(captured)}".encode())

            def check(name):
                digest = hashlib.sha256((root / name).read_bytes()).hexdigest()
                return VisualProof(False, error="gate not yet visible",
                                   image_name=name, image_sha256=digest)

            runner = InteractionRunner(script, lambda _batches: None, capture,
                                       root / "interaction.jsonl", clock=lambda: clock[0],
                                       checks={"visual-gate": check})
            runner.arm(0)
            runner.advance(0)
            clock[0] = runner.next_at
            runner.advance(clock[0])
            first = captured[-1]
            runner._restart_at(0, first, ("visual-gate",))
            clock[0] = runner.next_at
            runner.advance(clock[0])
            runner.advance(clock[0])
            clock[0] = runner.next_at
            runner.advance(clock[0])

            receipts = [json.loads(line) for line in
                        (root / "interaction.jsonl").read_text().splitlines()
                        if '"event": "checkpoint"' in line]
            self.assertEqual(len(receipts), 2)
            self.assertEqual(len(captured), len(set(captured)))
            for receipt in receipts:
                self.assertEqual(hashlib.sha256((root / receipt["file"]).read_bytes()).hexdigest(),
                                 receipt["image_sha256"])

    def test_final_visual_probe_survives_one_boot_loop_tick_of_scheduling_slack(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [{"click": [28, 743]}],
                                    "wait_seconds": 4, "readiness_poll_seconds": 2},
                                   {"name": "ver", "actions": [{"type": "ver\n"}],
                                    "wait_seconds": 0}]})
        proofs = iter((False, True))
        def prove(name):
            return VisualProof(next(proofs), "Start menu search visible",
                               image_name=name, image_sha256="frame-sha")
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock, checks={"start-menu": prove})
        runner.arm(0)
        runner.advance(0)
        self.clock.now = 2
        runner.advance(2)
        self.clock.now = 4.1  # the bounded boot loop woke just after the scheduled deadline
        runner.advance(4.1)
        self.assertEqual(len(self.captured), 3)
        self.assertEqual(len(self.performed), 2, "the final exact frame must permit the next step")
        self.assertEqual(runner.failures, 0)

    def test_visual_probe_retries_without_repeating_guest_input(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [{"click": [28, 743]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2},
                                   {"name": "ver", "actions": [{"type": "ver\n"}],
                                    "wait_seconds": 0}]})
        proofs = iter(((False, "not ready", "sha1"), (True, "", "sha2")))
        def prove(name):
            ready, error, digest = next(proofs)
            return VisualProof(ready, "search box" if ready else "", error, name, digest)
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   checks={"start-menu": prove})
        runner.arm(0)
        runner.advance(0)
        self.clock.now = 2
        runner.advance(2)
        self.assertEqual(len(self.performed), 1, "no next action before visual proof")
        runner.advance(2)
        self.assertEqual(len(self.captured), 1, "a same-time tick must not repeat OCR")
        self.clock.now = 4
        runner.advance(4)
        self.assertEqual(len(self.performed), 2, "successful retry permits next action")
        self.assertEqual(runner.failures, 0)
        self.assertEqual(len(self.captured), len(set(self.captured)))
        self.assertTrue(all("-probe-" in name for name in self.captured[:-1]))
        self.assertEqual(self.captured[-1], "native-kvm-interact-02-ver.ppm")

    def test_early_probe_capture_error_fails_closed(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [{"click": [28, 743]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2},
                                   {"name": "ver", "actions": [{"type": "ver\n"}],
                                    "wait_seconds": 0}]})
        def broken(_name):
            raise OSError("framebuffer unavailable")
        runner = InteractionRunner(script, self.performed.append, broken, self.log, self.clock,
                                   checks={"start-menu": lambda _name: None})
        runner.arm(0)
        runner.advance(0)
        self.clock.now = 2
        runner.advance(2)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(len(self.performed), 1, "never type ver after capture failure")

    def test_checked_step_without_poll_opt_in_keeps_legacy_wait(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu", "actions": [],
                                          "wait_seconds": 60}]})
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   checks={"start-menu": lambda name: VisualProof(
                                       True, image_name=name, image_sha256="sha")})
        runner.arm(0)
        runner.advance(0)
        self.clock.now = 2
        self.assertEqual(runner.advance(2), [])
        self.assertEqual(self.captured, [])
        self.clock.now = 60
        self.assertEqual(runner.advance(60), ["native-kvm-interact-01-start-menu.ppm"])
        self.assertTrue(runner.finished)

    def test_frame_capture_after_one_tick_slack_cannot_accept_late_proof(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [{"click": [28, 743]}],
                                    "wait_seconds": 6, "readiness_poll_seconds": 2},
                                   {"name": "ver", "actions": [{"type": "ver\n"}],
                                    "wait_seconds": 0}]})
        def slow_capture(name):
            self.captured.append(name)
            self.clock.now = 7.1
        def proof(name):
            return VisualProof(True, "Start menu search visible", image_name=name,
                               image_sha256="sha")
        runner = InteractionRunner(script, self.performed.append, slow_capture,
                                   self.log, self.clock, checks={"start-menu": proof})
        runner.arm(0)
        runner.advance(0)
        self.clock.now = 2
        runner.advance(2)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(len(self.performed), 1)

    def test_slow_ocr_of_an_on_time_frame_keeps_its_capture_time(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu", "actions": [],
                                          "wait_seconds": 6, "readiness_poll_seconds": 2}]})
        def slow_proof(name):
            self.clock.now = 7
            return VisualProof(True, "Start menu search visible", image_name=name,
                               image_sha256="sha")
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock, checks={"start-menu": slow_proof})
        runner.arm(0)
        runner.advance(0)
        self.clock.now = 2
        runner.advance(2)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 0)
        receipt = next(entry for entry in map(json.loads, self.log.read_text().splitlines())
                       if entry["event"] == "checkpoint")
        self.assertEqual(receipt["ready_after_seconds"], 2)

    def test_input_error_does_not_advance_on_visual_proof(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [{"click": [28, 743]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2},
                                   {"name": "ver", "actions": [{"type": "ver\n"}],
                                    "wait_seconds": 0}]})
        def refuse(_batches):
            raise RuntimeError("QMP input-send-event: refused")
        runner = InteractionRunner(script, refuse, self.captured.append,
                                   self.log, self.clock,
                                   checks={"start-menu": lambda name: VisualProof(
                                       True, image_name=name, image_sha256="sha")})
        runner.arm(0)
        runner.advance(0)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(self.captured, [])

    def test_uncertain_input_on_unchecked_step_stops_before_next_action(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "text", "actions": [
                                   {"type": "a"}, {"type": "b"}],
                                   "wait_seconds": 0}]})
        calls = []
        def uncertain(batches):
            calls.append(batches)
            raise RuntimeError("keyboard a make missing class receipt")
        runner = InteractionRunner(script, uncertain, self.captured.append,
                                   self.log, self.clock)
        runner.arm(0)
        runner.advance(0)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.captured, [])

    def test_visual_infrastructure_failure_halts_without_retry(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2},
                                   {"name": "ver", "actions": [{"type": "ver\n"}],
                                    "wait_seconds": 0}]})
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   checks={"start-menu": lambda name: VisualProof(
                                       False, error="OCR unavailable: executable missing",
                                       image_name=name, image_sha256="sha", fatal=True)})
        runner.arm(0)
        runner.advance(0)
        self.clock.now = 2
        runner.advance(2)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(len(self.captured), 1)
        self.assertEqual(self.performed, [])

    def test_polled_success_requires_current_hashed_capture(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [{"click": [28, 743]}],
                                    "wait_seconds": 60, "readiness_poll_seconds": 2},
                                   {"name": "ver", "actions": [{"type": "ver\n"}],
                                    "wait_seconds": 0}]})
        for label, image_name, digest in (("stale frame", "prior-frame.ppm", "sha"),
                                          ("missing hash", None, "")):
            with self.subTest(label):
                performed, captured = [], []
                runner = InteractionRunner(
                    script, performed.append, captured.append, self.log, self.clock,
                    checks={"start-menu": lambda name: VisualProof(
                        True, "search visible", image_name=image_name or name,
                        image_sha256=digest)})
                self.clock.now = 0
                runner.arm(0)
                runner.advance(0)
                self.clock.now = 2
                runner.advance(2)
                self.assertTrue(runner.finished)
                self.assertEqual(runner.failures, 1)
                self.assertEqual(len(performed), 1, "unbound proof must not type ver")
                self.assertEqual(len(captured), 1)
                self.assertFalse(runner.checkpoints["start-menu"].passed)

    def test_readiness_backoff_never_exceeds_eight_seconds(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu", "actions": [],
                                          "wait_seconds": 60,
                                          "readiness_poll_seconds": 2}]})
        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log, self.clock,
            checks={"start-menu": lambda name: VisualProof(
                False, error="not visible", image_name=name, image_sha256="sha")})
        runner.arm(0)
        runner.advance(0)
        for second in (2, 4, 8, 16, 24):
            self.clock.now = second
            runner.advance(second)
        self.assertEqual(len(self.captured), 5)

    def test_polled_step_without_visual_check_never_sends_input(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu",
                                          "actions": [{"click": [28, 743]}],
                                          "wait_seconds": 60,
                                          "readiness_poll_seconds": 2}]})
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock)
        runner.arm(0)
        runner.advance(0)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(self.performed, [])
        self.assertEqual(self.captured, [])

    def test_runs_steps_after_settle_and_waits_between_actions_and_screenshots(self):
        runner = self.runner()
        self.assertFalse(runner.in_progress)
        self.assertEqual(runner.advance(100), [])  # never acts before the desktop seal
        runner.arm(0)
        self.assertTrue(runner.in_progress)
        self.assertEqual(runner.advance(19), [])
        self.clock.now = 20
        self.assertEqual(runner.advance(20), [screenshot_name(1, parse_script(DOCUMENT).steps[0])])
        self.assertEqual(len(self.performed), 1)  # start-menu click sent, waiting 5 s
        self.clock.now = 24
        self.assertEqual(runner.advance(24), [])
        self.clock.now = 25
        self.assertEqual(runner.advance(25), ["native-kvm-interact-02-start-menu.ppm"])
        self.assertEqual(len(self.performed), 3)  # both ver actions sent
        self.assertTrue(runner.in_progress)
        self.clock.now = 33
        self.assertEqual(runner.advance(33), ["native-kvm-interact-03-ver.ppm"])
        self.assertTrue(runner.finished)
        self.assertFalse(runner.in_progress)
        self.assertEqual(self.captured, ["native-kvm-interact-01-baseline.ppm",
                                         "native-kvm-interact-02-start-menu.ppm",
                                         "native-kvm-interact-03-ver.ppm"])
        self.assertEqual(runner.failures, 0)

    def test_input_and_capture_errors_are_recorded_without_more_input(self):
        def refuse(_batches):
            raise RuntimeError("QMP input-send-event: refused")

        def broken(_name):
            raise OSError("socket closed")

        runner = self.runner(refuse, broken)
        runner.arm(0)
        for now in (20, 25, 33):
            self.clock.now = now
            runner.advance(now)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 2)  # baseline screenshot, then first input
        entries = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual([entry["event"] for entry in entries].count("error"), 2)
        self.assertIn("refused", entries[-1]["error"])

    def test_missing_ready_prompt_halts_before_typing_ver_and_retains_proof(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "command-prompt", "actions": [{"type": "cmd\n"}],
                                    "wait_seconds": 0},
                                   {"name": "ver", "actions": [{"type": "ver\n"}],
                                    "wait_seconds": 0}]})
        proof = VisualProof(False, "APPLAUNCH_DONE\n", "ready Command Prompt not visible",
                            "native-kvm-interact-01-command-prompt.ppm", "recorded-image-sha")
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   checks={"command-prompt": lambda _name: proof})
        runner.arm(0)
        runner.advance(0)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.index, 0, "a failed visual step is not completed")
        self.assertEqual(len(self.performed), 1)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(runner.checkpoints["command-prompt"], proof)
        entries = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(entries[-1]["image_sha256"], "recorded-image-sha")
        self.assertEqual(entries[-1]["event"], "checkpoint")

    def test_verified_click_corrects_recorded_boot2_drift_before_press(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "command-prompt", "actions": [
                                       {"verified_click": [37, 470]}],
                                    "wait_seconds": 0}]})
        positions = iter(((37, 446), (37, 446), (37, 458), (37, 458),
                          (37, 470), (37, 470)))
        def probe(_before, after, _target):
            return CursorProof(next(positions), after, "recorded-image-sha", (11, 21), 20)
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   checks={"command-prompt-search": visible_search_result},
                                   cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 0)
        self.assertEqual([rel_sum(batches) for batches in self.performed[2:-1]
                          if rel_sum(batches) != (0, 0)],
                         [(0, 12), (0, 12)])
        self.assertEqual([events[0]["data"]["down"]
                          for events, _pause in self.performed[-1]],
                         [True, False])
        self.assertGreaterEqual(self.performed[-1][0][1], 0.15)
        self.assertEqual([receipt["position"] for receipt in runner.cursor_receipts],
                         [[37, 446], [37, 446], [37, 458], [37, 458],
                          [37, 470], [37, 470]])

    def test_hover_repaint_needs_second_fresh_arrow_receipt_before_click(self):
        # KVM 46812112335 first measured an arrow at the result, then hover
        # highlighted the row and broad-frame differencing lost the pointer.
        target = (100, 261)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "command-prompt", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        observed = []
        def probe(_before, after, _target):
            observed.append(after)
            if len(observed) == 1:
                return CursorProof(target, after, "first-aim-sha", (11, 20), 105)
            return CursorProof(None, after, f"hover-{len(observed)}-sha")

        def hover(_baseline, prior_aim, after, _target, prior_proof):
            self.assertEqual(prior_aim, observed[0])
            self.assertEqual(prior_proof.image_name, observed[0])
            self.assertEqual(after, observed[1])
            return CursorProof(target, after, "second-fresh-sha", (11, 20), 105)

        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   checks={"command-prompt-search": visible_search_result},
                                   cursor_probe=probe)
        with mock.patch("scripts.ci_kvm_interaction.prove_stable_hover_arrow",
                        side_effect=hover) as hover_probe:
            runner.arm(0)
            runner.advance(0)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 0)
        self.assertEqual(len(observed), 2, "two distinct aim frames are required")
        self.assertEqual(hover_probe.call_count, 1)
        self.assertEqual([receipt["image_sha256"] for receipt in runner.cursor_receipts],
                         ["first-aim-sha", "second-fresh-sha"])
        self.assertTrue(all(not any(event["type"] == "btn"
                                    for events, _pause in batches for event in events)
                            for batches in self.performed[:-1]))
        self.assertEqual([events[0]["data"]["down"]
                          for events, _pause in self.performed[-1]], [True, False])

    def test_search_focus_uses_neutral_frame_before_measuring_cursor(self):
        # KVM 46188636535 left the old cursor at Start inside the search-focus
        # probe region. Comparing that frame with the aim image merges both
        # cursor silhouettes and returns no measurable hotspot.
        target = (100, 690)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "search-focus", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        def probe(before, after, _target):
            position = target if before.endswith("-neutral.ppm") else None
            return CursorProof(position, after, "recorded-image-sha", (7, 19), 20)
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock, cursor_probe=probe,
                                   checks={"start-menu": visible_search_edit},
                                   search_surface=stable_search_surface)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertTrue(runner.finished)
        self.assertIn("native-kvm-interact-02-search-focus-neutral.ppm", self.captured)
        self.assertEqual(runner.cursor_receipts[-1]["position"], list(target))
        self.assertEqual([event["data"]["down"]
                          for events, _pause in self.performed[-1] for event in events
                          if event["type"] == "btn"], [True, False])

    def test_verified_click_retries_one_pixel_opposite_drift_without_early_press(self):
        # KVM run 46141984183: the first correction from (957,78) toward
        # (925,100) left x unchanged and measured y one pixel higher. A single
        # noisy frame must not abort the bounded proof or authorize a click.
        target = (925, 100)
        measured = [(957, 78), (957, 77), (945, 85),
                    (933, 94), target]
        positions = iter(position for position in measured for _ in range(2))
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log,
            self.clock,
            cursor_probe=lambda _before, after, _target:
                CursorProof(next(positions), after, "recorded-image-sha", (11, 21), 20))
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertEqual([receipt["position"] for receipt in runner.cursor_receipts],
                         [list(position) for position in measured for _ in range(2)])
        self.assertTrue(all(not any(event["type"] == "btn"
                                    for events, _pause in batches for event in events)
                            for batches in self.performed[:-1]))
        self.assertEqual([events[0]["data"]["down"]
                          for events, _pause in self.performed[-1]], [True, False])

    def test_verified_click_waits_out_recorded_arrow_to_busy_transition(self):
        # Exact desktop-pointer receipts from KVM 46207536394. The second
        # sample is a wider busy cursor, so its top-left pixel is not the
        # arrow hotspot and cannot calibrate motion or authorize a click.
        target = (925, 100)
        proofs = iter((CursorProof((941, 89), "aim-1.ppm", "arrow-sha", (11, 21), 110),
                       CursorProof((941, 89), "aim-1-still.ppm", "arrow-still-sha", (11, 21), 110),
                       CursorProof((919, 86), "aim-2.ppm", "busy-sha", (21, 14), 0),
                       CursorProof(target, "aim-3.ppm", "arrow-again-sha", (11, 21), 110),
                       CursorProof(target, "aim-3-still.ppm", "arrow-again-still-sha", (11, 21), 110)))
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   cursor_probe=lambda _before, _after, _target: next(proofs))
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertEqual(len(runner.cursor_receipts), 5)
        self.assertTrue(runner.finished)
        self.assertTrue(all(not any(event["type"] == "btn"
                                    for events, _pause in batches for event in events)
                            for batches in self.performed[:-1]))
        self.assertEqual([events[0]["data"]["down"]
                          for events, _pause in self.performed[-1]], [True, False])

    def test_verified_click_does_not_treat_initial_busy_spinner_as_pointer_tip(self):
        target = (925, 100)
        proofs = iter((CursorProof(target, "busy-first.ppm", "busy-sha", (21, 14), 0),
                       CursorProof(target, "busy-again.ppm", "busy-sha-2", (21, 14), 0),
                       CursorProof(target, "arrow.ppm", "arrow-sha", (11, 21), 110),
                       CursorProof(target, "arrow-still.ppm", "arrow-still-sha", (11, 21), 110)))
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   cursor_probe=lambda _before, _after, _target: next(proofs))
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertEqual(len(runner.cursor_receipts), 4)
        self.assertTrue(all(not any(event["type"] == "btn"
                                    for events, _pause in batches for event in events)
                            for batches in self.performed[:-1]))
        self.assertEqual([events[0]["data"]["down"]
                          for events, _pause in self.performed[-1]], [True, False])

    def test_verified_click_waits_for_initial_busy_cursor_to_recover_after_thirty_seconds(self):
        # KVM 47375547422: the first 34 aim frames were a blue spinner. A real
        # arrow appeared 20.61s after the 30s timeout, still within the 90s
        # busy-cursor ceiling. Only fresh, stable arrow frames may authorize input.
        target = (925, 100)
        busy_frames = 42  # the 0.8s still-frame waits cross the old 30s deadline
        observations = iter(
            [CursorProof((914 + attempt % 7, 89 + attempt % 6),
                         f"busy-{attempt}.ppm", f"busy-sha-{attempt}",
                         (14 + attempt % 9, 16 + attempt % 7), 0)
             for attempt in range(busy_frames)]
            + [CursorProof(target, "arrow.ppm", "arrow-sha", (11, 21), 110),
               CursorProof(target, "arrow-still.ppm", "arrow-still-sha",
                           (11, 21), 110)])
        actions = []
        observed = []

        def perform(batches):
            actions.append((len(observed), self.clock.now, batches))
            self.clock.now += sum(pause for _events, pause in batches)

        def probe(_before, _after, _target):
            proof = next(observations)
            observed.append(proof)
            return proof

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(
            script, perform, self.captured.append, self.log, self.clock,
            cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)

        self.assertNotIn("guest cursor did not settle within bounded time",
                         self.log.read_text())
        self.assertEqual(runner.failures, 0)
        self.assertTrue(runner.finished)
        self.assertGreater(self.clock.now, 30)
        self.assertLess(self.clock.now, 90)
        self.assertEqual(len(runner.cursor_receipts), busy_frames + 2)
        self.assertTrue(all(receipt["achromatic_pixels"] == 0
                            for receipt in runner.cursor_receipts[:busy_frames]))
        buttons = [(proof_count, at, event["data"]["down"])
                   for proof_count, at, batches in actions for events, _pause in batches
                   for event in events if event["type"] == "btn"]
        self.assertEqual([(proof_count, down) for proof_count, _at, down in buttons],
                         [(busy_frames + 2, True), (busy_frames + 2, False)])
        self.assertTrue(all(at >= 30 for _proof_count, at, _down in buttons))
        self.assertTrue(all(rel_sum(batches) == (0, 0)
                            for proof_count, _at, batches in actions
                            if 0 < proof_count < busy_frames + 2))

    def _replay_exhausted_desktop_corrections_then_busy(self, recovery, name):
        # KVM 47451041420 spent seven corrections on these measured arrows,
        # then showed a blue busy cursor before recovering at (930, 96).
        target = (925, 100)
        arrows = [(845, 157), (869, 140), (869, 140),
                  (997, 48), (997, 48), (990, 53), (990, 53),
                  (978, 62), (978, 62), (966, 71), (966, 71),
                  (954, 79), (954, 79), (942, 88), (942, 88)]
        observations = ([(position, (11, 21), 110) for position in arrows]
                        + [((920, 85), (21, 16), 0)] * 53 + recovery)
        proofs = iter(observations)
        actions = []
        seen = []
        self.clock.now = 0.0

        def perform(batches):
            actions.append((len(seen), self.clock.now, batches))
            self.clock.now += sum(pause for _events, pause in batches)

        def probe(_before, after, _target):
            position, footprint, ink = next(proofs)
            seen.append((position, footprint, ink))
            return CursorProof(position, after, f"{name}-frame-{len(seen)}",
                               footprint, ink)

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, perform, self.captured.append,
                                   self.log.with_name(f"{name}.jsonl"), self.clock,
                                   cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        aim_started = actions[1][1] + sum(pause for _events, pause in actions[1][2])
        return runner, actions, seen, aim_started

    def test_verified_click_rebudgets_once_after_recorded_busy_cursor(self):
        target = (925, 100)
        short = ((930, 96), (11, 21), 110)
        at_target = (target, (11, 21), 110)
        runner, actions, seen, aim_started = (
            self._replay_exhausted_desktop_corrections_then_busy(
                [short, short, at_target, at_target], "post-busy-recovery"))

        self.assertEqual(runner.failures, 0)
        self.assertTrue(runner.finished)
        self.assertFalse(cursor_is_at_target(short[0], target),
                         "the recovered arrow is outside the strict three-pixel margin")
        corrections = [(count, rel_sum(batches)) for count, _at, batches in actions[2:]
                       if rel_sum(batches) != (0, 0)]
        self.assertEqual(len(corrections), 8)
        self.assertEqual(corrections[-1], (70, (-5, 4)),
                         "only two stable recovered arrows may admit a fresh correction")
        self.assertFalse(any(15 < count < 70 and rel_sum(batches) != (0, 0)
                             for count, _at, batches in actions))
        buttons = [(count, at, event["data"]["down"])
                   for count, at, batches in actions for events, _pause in batches
                   for event in events if event["type"] == "btn"]
        self.assertEqual([(count, down) for count, _at, down in buttons],
                         [(72, True), (72, False)])
        self.assertTrue(all(at - aim_started < 90 for _count, at, _down in buttons))
        self.assertEqual(seen[-2:], [at_target, at_target])

    def test_verified_click_post_busy_spinner_and_ambiguous_frames_never_press(self):
        cases = {
            "spinner": [((920, 85), (21, 16), 0)] * 240,
            "ambiguous": [(None, None, 0)] * 240,
        }
        for name, recovery in cases.items():
            with self.subTest(name=name):
                runner, actions, _seen, aim_started = (
                    self._replay_exhausted_desktop_corrections_then_busy(
                        recovery, f"post-busy-{name}"))
                self.assertTrue(runner.halted)
                self.assertEqual(runner.last_failure["error"],
                                 "guest cursor did not settle within bounded time")
                self.assertGreaterEqual(self.clock.now - aim_started, BUSY_CURSOR_SETTLE_SECONDS)
                self.assertFalse(any(event["type"] == "btn"
                                     for _count, _at, batches in actions
                                     for events, _pause in batches for event in events))
                self.assertEqual(sum(rel_sum(batches) != (0, 0)
                                     for _count, _at, batches in actions[2:]), 7)

    def test_verified_click_post_busy_stationary_arrow_stops_before_correction_backlog(self):
        short = ((930, 96), (11, 21), 110)
        spinner = ((920, 85), (21, 16), 0)
        # A second busy interval must not grant another set of corrections.
        recovery = [short, short, spinner, spinner] + [short] * 14
        runner, actions, seen, aim_started = (
            self._replay_exhausted_desktop_corrections_then_busy(
                recovery, "post-busy-shortfall"))

        self.assertTrue(runner.halted)
        self.assertEqual(runner.last_failure["error"],
                         "guest cursor made no visible progress after two corrections")
        self.assertLess(self.clock.now - aim_started, 90)
        self.assertEqual(len(seen), 78)
        self.assertEqual(sum(rel_sum(batches) != (0, 0)
                             for _count, _at, batches in actions[2:]), 10)
        self.assertFalse(any(event["type"] == "btn"
                             for _count, _at, batches in actions
                             for events, _pause in batches for event in events))

    def test_verified_click_adopts_stable_ibeam_after_arrow_enters_edit(self):
        target = (100, 690)
        proofs = iter((CursorProof((95, 678), "arrow.ppm", "arrow-sha", (11, 21), 110),
                       CursorProof((95, 678), "arrow-still.ppm", "arrow-still-sha", (11, 21), 110),
                       CursorProof(target, "ibeam-first.ppm", "ibeam-sha", (7, 19), 20),
                       CursorProof(target, "ibeam-stable.ppm", "ibeam-sha-2", (7, 19), 20)))
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "search-focus", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock,
                                   cursor_probe=lambda _before, _after, _target: next(proofs),
                                   checks={"start-menu": visible_search_edit},
                                   search_surface=stable_search_surface)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertEqual(len(runner.cursor_receipts), 4)
        self.assertEqual(runner.cursor_receipts[2].get("shape_changed"), True)
        self.assertTrue(all(not any(event["type"] == "btn"
                                    for events, _pause in batches for event in events)
                            for batches in self.performed[:-1]))
        self.assertEqual([events[0]["data"]["down"]
                          for events, _pause in self.performed[-1]], [True, False])

    def test_verified_text_click_waits_for_two_ibeam_frames_and_post_click_caret(self):
        target = (100, 690)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "search-focus", "actions": [
                                       {"verified_text_click": list(target)}],
                                    "wait_seconds": 2, "readiness_poll_seconds": 1},
                                   {"name": "command-prompt-search", "actions": [
                                       {"type": "command"}], "wait_seconds": 0}]})
        events = []

        def capture(name):
            events.append(("capture", name))

        def perform(batches):
            if any(event["type"] == "btn" for batch, _ in batches for event in batch):
                events.append(("button", batches))
            elif any(event["type"] == "key" for batch, _ in batches for event in batch):
                events.append(("typing", batches))

        def text_probe(_baseline, previous, current, _target):
            events.append(("text-probe", previous, current))
            if previous.endswith("aim-2.ppm") and current.endswith("aim-3.ppm"):
                return CursorProof(target, current, "stable-ibeam-sha", (7, 16), 35)
            return CursorProof(None, current, "unsettled-sha")

        def caret(name):
            events.append(("caret", name))
            # This fixture begins unfocused. The neutral/precheck frames must
            # fail so the measured I-beam still authorizes one click; only the
            # later readiness frame may pass focus to the typing step.
            focused = not (name.endswith("-neutral.ppm")
                           or "-focus-precheck-" in name)
            return VisualProof(focused, image_name=name,
                               image_sha256="post-click-caret-sha")

        runner = InteractionRunner(
            script, perform, capture, self.log, self.clock,
            checks={"search-focus": caret, "start-menu": visible_search_edit},
            cursor_probe=lambda _base, name, _target: CursorProof(
                (100, 691) if name.endswith("aim-1.ppm") else None,
                name, "arrow-sha", (10, 19) if name.endswith("aim-1.ppm") else None,
                78 if name.endswith("aim-1.ppm") else 0),
            text_cursor_probe=text_probe, search_surface=stable_search_surface)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertEqual([entry[0] for entry in events].count("button"), 1)
        button_index = next(i for i, entry in enumerate(events) if entry[0] == "button")
        self.assertEqual(events[button_index - 1][0:2],
                         ("text-probe", "native-kvm-interact-02-search-focus-aim-2.ppm"))
        self.assertEqual(events[button_index - 1][2],
                         "native-kvm-interact-02-search-focus-aim-3.ppm")
        self.assertEqual([batch[0][0]["data"]["down"]
                          for batch in events[button_index][1]], [True, False])
        self.assertFalse(any(entry[0] == "typing" for entry in events))
        self.clock.now = 1
        runner.advance(1)
        caret_index = next(i for i, entry in enumerate(events)
                           if entry[0] == "caret" and not (
                               entry[1].endswith("-neutral.ppm")
                               or "-focus-precheck-" in entry[1]))
        typing_index = next(i for i, entry in enumerate(events) if entry[0] == "typing")
        self.assertLess(button_index, caret_index)
        self.assertLess(caret_index, typing_index)
        self.assertTrue(runner.checkpoints["search-focus"].passed)

    def test_text_click_aims_inside_the_exact_shifted_search_edit(self):
        # KVM 47460221596: the visible edit moved to y694..723. The script's
        # y690 hint is outside it; only the pixel-proven rectangle may aim input.
        rect = (12, 694, 239, 724)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "search-focus", "actions": [
                                       {"verified_text_click": [100, 690]}],
                                    "wait_seconds": 5, "readiness_poll_seconds": 1}]})
        targets = []

        def edit(name):
            return VisualProof(True, image_name=name,
                               image_sha256="shifted-edit-sha", search_rect=rect)

        def arrow(_before, name, target):
            targets.append(target)
            return CursorProof(target, name, "arrow-sha", (11, 21), 110)

        runner = InteractionRunner(
            script, self.performed.append, self.captured.append,
            self.log, self.clock,
            checks={"start-menu": edit,
                    "search-focus": lambda name: VisualProof(
                        False, image_name=name, image_sha256="unfocused-sha")},
            cursor_probe=arrow,
            text_cursor_probe=lambda _before, _first, name, target:
                CursorProof(target, name, "ibeam-sha", (7, 16), 35),
            search_surface=lambda _before, _digest, after: edit(after))
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertTrue(targets)
        self.assertEqual(set(targets), {(100, 706)})
        self.assertTrue(any(event["type"] == "btn"
                            for batches in self.performed for events, _ in batches
                            for event in events))

    def test_search_edit_moving_during_pointer_aim_rearms_without_click(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "start-menu", "actions": [], "wait_seconds": 0},
                                   {"name": "search-focus", "actions": [
                                       {"verified_text_click": [100, 690]}],
                                    "wait_seconds": 5, "readiness_poll_seconds": 1}]})
        old = (12, 678, 239, 708)
        moved = (12, 694, 239, 724)

        def visible(name, rect):
            return VisualProof(True, image_name=name,
                               image_sha256="exact-frame-sha", search_rect=rect)

        runner = InteractionRunner(
            script, self.performed.append, self.captured.append,
            self.log, self.clock,
            checks={"start-menu": lambda name: visible(name, old),
                    "start-menu-dismissed": lambda name: VisualProof(
                        False, image_name=name, image_sha256="exact-frame-sha"),
                    "search-focus": lambda name: VisualProof(
                        False, image_name=name, image_sha256="exact-frame-sha")},
            cursor_probe=lambda _before, name, target:
                CursorProof(target, name, "arrow-sha", (11, 21), 110),
            text_cursor_probe=lambda _before, _first, name, target:
                CursorProof(target, name, "ibeam-sha", (7, 16), 35),
            search_surface=lambda _before, _digest, after: visible(after, moved))
        runner.arm(0)
        runner.index = 1
        runner.last_capture = "start-menu.ppm"
        runner.advance(0)
        self.assertFalse(runner.halted)
        self.assertEqual(runner.script.steps[runner.index].name, "start-menu")
        self.assertIsNotNone(runner._pending_start_dismissal)
        self.assertFalse(any(event["type"] == "btn"
                             for batches in self.performed for events, _ in batches
                             for event in events))
        self.assertIn('"error": "search edit geometry changed"',
                      self.log.read_text())

    def test_failed_search_surface_logs_its_own_error(self):
        # #1003: a failed proof has no rectangle, which is not a moved edit.
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [{"name": "start-menu", "actions": [],
                                          "wait_seconds": 0}]})
        rect = (12, 678, 239, 708)
        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log, self.clock,
            checks={"start-menu": lambda name: VisualProof(
                True, image_name=name, image_sha256="exact-frame-sha", search_rect=rect)},
            search_surface=lambda _before, _digest, after: VisualProof(
                False, error="Start search panel changed or was covered",
                image_name=after, image_sha256="exact-frame-sha"))
        runner._search_edit_visible("after.ppm", ("before.ppm", "exact-frame-sha", rect))
        self.assertIn('"error": "Start search panel changed or was covered"',
                      self.log.read_text())

    def test_verified_click_settles_recorded_lag_and_busy_animation_before_click(self):
        # KVM 46210878658 produced these first seven observations in 3.24s.
        # Guest motion kept arriving after QMP's aim acknowledgement; then a
        # busy animation consumed the remaining screenshot-count budget.
        target = (925, 100)
        observations = [((869, 140), (11, 21), 112),
                        ((917, 106), (11, 21), 110),
                        ((939, 89), (11, 21), 110),
                        ((938, 90), (11, 21), 110),
                        (None, None, 0), ((918, 88), (19, 21), 0),
                        ((922, 89), (15, 21), 0), (target, (11, 21), 110),
                        (target, (11, 21), 110)]
        proofs = iter(observations)
        performed_at_probe = []

        def perform(batches):
            self.performed.append(batches)
            self.clock.now += sum(pause for _events, pause in batches)

        def probe(_before, after, _target):
            performed_at_probe.append(sum(
                rel_sum(batches) != (0, 0) for batches in self.performed[2:]))
            position, footprint, achromatic_pixels = next(proofs)
            return CursorProof(position, after, "recorded-sha", footprint,
                               achromatic_pixels)

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, perform, self.captured.append,
                                   self.log, self.clock, cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertEqual(len(runner.cursor_receipts), len(observations))
        self.assertTrue(all(receipt.get("non_pointing_shape")
                            for receipt in runner.cursor_receipts[5:7]),
                        "both recorded spinner animation footprints must fail closed")
        self.assertEqual(performed_at_probe[:4], [0, 0, 0, 0],
                         "unsettled arrow frames must not trigger correction")
        self.assertTrue(all(not any(event["type"] == "btn"
                                    for events, _pause in batches for event in events)
                            for batches in self.performed[:-1]))
        self.assertEqual([events[0]["data"]["down"]
                          for events, _pause in self.performed[-1]], [True, False])

    def test_verified_click_rejects_material_opposite_motion_without_press(self):
        target = (925, 100)
        positions = iter(((957, 78), (957, 78), (961, 74), (961, 74)))
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log,
            self.clock,
            cursor_probe=lambda _before, after, _target:
                CursorProof(next(positions), after, "recorded-image-sha", (11, 21), 20))
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(len(runner.cursor_receipts), 4)
        self.assertTrue(all(not any(event["type"] == "btn"
                                    for events, _pause in batches for event in events)
                            for batches in self.performed))
        self.assertIn("opposite the correction", self.log.read_text())

    def test_verified_click_converges_with_measured_threefold_guest_acceleration(self):
        # Run 46031955425: a measured (889,126) hotspot moved to (1001,46)
        # when the runner requested (+36,-26). Every correction must be small
        # and based on a new measurement before a button event can be sent.
        target = (925, 100)
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        position = [889, 126]
        calls = []

        def perform(batches):
            calls.append(batches)
            if len(calls) <= 2:  # neutral corner, then initial target aim
                return
            dx, dy = rel_sum(batches)
            if (dx, dy) != (0, 0):
                position[0] += 3 * dx
                position[1] += 3 * dy

        def probe(_before, after, _target):
            return CursorProof(tuple(position), after, "captured-frame-sha", (11, 21), 20)

        runner = InteractionRunner(script, perform, self.captured.append, self.log,
                                   self.clock, cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertLessEqual(len(runner.cursor_receipts), 14)
        self.assertTrue(cursor_is_at_target(tuple(position), target))
        corrections = calls[2:-1]
        self.assertGreaterEqual(len(corrections), 1)
        self.assertTrue(all(max(map(abs, rel_sum(batches))) <= 12
                            for batches in corrections))
        self.assertEqual([events[0]["data"]["down"]
                          for events, _pause in calls[-1]], [True, False])
        self.assertTrue(all(not any(event["type"] == "btn"
                                    for events, _pause in batches for event in events)
                            for batches in calls[:-1]))
        self.assertTrue(cursor_is_at_target(tuple(runner.cursor_receipts[-1]["position"]),
                                            target))

    def test_verified_click_converges_with_recorded_low_guest_gain(self):
        # KVM 46217025324: the corner-to-target request (925,-667) moved the
        # arrow only (195,-141). Every later 4-unit packet is likewise consumed
        # at 21% gain. A target-local detector and 7x12 raw corrections cannot
        # cover the remaining 730 pixels. A button remains forbidden until a
        # fresh stable arrow receipt is within the strict three-pixel margin.
        target = (925, 100)
        position = [0, 767]
        calls = []
        button_positions = []

        def perform(batches):
            calls.append(batches)
            if len(calls) == 2:
                position[:] = [195, 626]
            elif len(calls) > 2:
                dx, dy = rel_sum(batches)
                position[0] += round(dx * 0.21)
                position[1] += round(dy * 0.21)
            if any(event["type"] == "btn" for events, _pause in batches
                   for event in events):
                button_positions.append(tuple(position))
            self.clock.now += sum(pause for _events, pause in batches)

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(
            script, perform, self.captured.append, self.log, self.clock,
            cursor_probe=lambda _before, after, _target:
                CursorProof(tuple(position), after, "captured-frame-sha", (11, 21), 112))
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertTrue(runner.finished)
        self.assertEqual(len(button_positions), 1)
        self.assertTrue(cursor_is_at_target(button_positions[0], target))
        self.assertLessEqual(self.clock.now - runner.armed_at, 80)
        corrections = [rel_sum(batches) for batches in calls[2:-1]
                       if rel_sum(batches) != (0, 0)]
        self.assertLessEqual(len(corrections), 10)
        self.assertEqual(max(map(abs, corrections[0])), 256)
        self.assertTrue(all(max(map(abs, correction)) <= 512
                            for correction in corrections))
        self.assertTrue(all(0.21 * max(map(abs, correction)) <= 128
                            for correction in corrections))

    def test_recorded_arrow_busy_arrow_waits_passively_for_fresh_target_proof(self):
        # KVM 46221018071: four corrected pairs of stable arrow receipts ended
        # at (937,91). The next move reached the target but showed an animated
        # busy ring for the remaining 25 seconds of the old 30-second bound.
        # Model a longer active interval and require two fresh pointing frames
        # before a click; neither the spinner nor elapsed time authorizes input.
        target = (925, 100)
        arrows = [(973, 65), (961, 74), (949, 83), (937, 91)]
        samples = [(position, (11, 21), 112) for position in arrows for _ in range(2)]
        samples += [((914, 92), ((15, 21), (21, 15), (18, 21))[i % 3], 0)
                    for i in range(60)]
        samples += [(target, (11, 21), 112)] * 2
        sample_number = 0
        movement_while_busy = []
        button_samples = []

        def perform(batches):
            if 9 <= sample_number <= 68 and rel_sum(batches) != (0, 0):
                movement_while_busy.append(rel_sum(batches))
            if any(event["type"] == "btn" for events, _pause in batches
                   for event in events):
                button_samples.append(sample_number)
            self.clock.now += sum(pause for _events, pause in batches)

        def capture(name):
            self.captured.append(name)
            if "-aim-" in name:
                self.clock.now += 0.2

        def probe(_before, after, _target):
            nonlocal sample_number
            position, footprint, ink = samples[sample_number]
            sample_number += 1
            return CursorProof(position, after, "recorded-frame-sha", footprint, ink)

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, perform, capture, self.log, self.clock,
                                   cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertTrue(runner.finished)
        self.assertEqual(sample_number, len(samples))
        self.assertEqual(movement_while_busy, [])
        self.assertEqual(button_samples, [len(samples)])
        self.assertGreater(self.clock.now, 30)
        self.assertLess(self.clock.now, 90)

    def _recover_from_busy(self, recovered):
        """Aim at the desktop while the cursor is busy, then show `recovered` frames."""
        target = (925, 100)
        proofs = [((914, 89), (15, 21), 0)] * 51 + recovered
        samples = 0
        button_samples = []

        def perform(batches):
            if any(event["type"] == "btn" for events, _pause in batches for event in events):
                button_samples.append(samples)
            self.clock.now += sum(pause for _events, pause in batches)

        def capture(name):
            self.captured.append(name)
            if "-aim-" in name:
                self.clock.now += 0.2

        def probe(_before, after, _target):
            nonlocal samples
            position, footprint, ink = proofs[samples]
            samples += 1
            return CursorProof(position, after, "recorded-frame-sha", footprint, ink)

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, perform, capture, self.log, self.clock,
                                   cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        return runner, samples, button_samples

    def test_half_painted_arrow_after_busy_is_sampled_again(self):
        # KVM 51672688385: after 51 busy frames, frame 52 showed 16 of the
        # arrow's 21 rows at the target. The next capture held the whole arrow.
        target = (925, 100)
        runner, samples, buttons = self._recover_from_busy(
            [(target, (11, 16), 95)] + [(target, (11, 21), 110)] * 2)
        self.assertEqual(runner.failures, 0, self.log.read_text())
        self.assertTrue(runner.finished)
        self.assertEqual(buttons, [samples], "only two whole arrows authorize the click")

    def test_different_settled_shape_after_busy_never_clicks(self):
        runner, samples, buttons = self._recover_from_busy([((925, 100), (11, 16), 95)] * 2)
        self.assertEqual(runner.failures, 1)
        self.assertIn("different pointing shape", self.log.read_text())
        self.assertEqual((samples, buttons), (53, []))

    def test_busy_cursor_never_resolves_before_its_bound_without_click(self):
        target = (925, 100)
        samples = 0
        calls = []

        def perform(batches):
            calls.append(batches)
            self.clock.now += sum(pause for _events, pause in batches)

        def capture(name):
            self.captured.append(name)
            if "-aim-" in name:
                self.clock.now += 0.2

        def probe(_before, after, _target):
            nonlocal samples
            samples += 1
            if samples <= 2:
                return CursorProof((937, 91), after, "arrow-sha", (11, 21), 112)
            return CursorProof((914, 92), after, "busy-sha", (20, 19), 0)

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, perform, capture, self.log, self.clock,
                                   cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 1)
        self.assertIn("bounded time", self.log.read_text())
        self.assertGreater(samples, 48)
        self.assertGreaterEqual(self.clock.now, 90)
        self.assertFalse(any(event["type"] == "btn" for batch in calls
                             for events, _pause in batch for event in events))
        corrections = [rel_sum(batch) for batch in calls[2:]
                       if rel_sum(batch) != (0, 0)]
        self.assertEqual(len(corrections), 1,
                         "busy artwork must not cause another physical correction")

    def test_recorded_busy_cursor_recovery_remeasures_before_click(self):
        # KVM 46249095959: three stable arrow positions were corrected toward
        # (925,100), then 65 blue busy frames hid the pointing cursor. The
        # arrow recovered twice at (937,91), still outside the click margin.
        # One more measured correction must precede fresh target proof.
        target = (925, 100)
        arrows = [((973, 66), 112), ((961, 74), 111), ((949, 83), 110)]
        proofs = [(position, (11, 21), ink)
                  for position, ink in arrows for _ in range(2)]
        proofs += [((927, 80), ((21, 16), (22, 15), (20, 20))[i % 3], 0)
                   for i in range(65)]
        proofs += [((937, 91), (11, 21), 110)] * 2
        proofs += [(target, (11, 21), 110)] * 2
        samples = 0
        calls = []
        corrections = []
        button_samples = []

        def perform(batches):
            calls.append(batches)
            movement = rel_sum(batches)
            if len(calls) > 2 and movement != (0, 0):
                corrections.append((samples, movement))
            if any(event["type"] == "btn" for events, _pause in batches
                   for event in events):
                button_samples.append(samples)
            self.clock.now += sum(pause for _events, pause in batches)

        def capture(name):
            self.captured.append(name)
            if "-aim-" in name:
                self.clock.now += 0.2

        def probe(_before, after, _target):
            nonlocal samples
            position, footprint, ink = proofs[samples]
            samples += 1
            return CursorProof(position, after, "recorded-frame-sha", footprint, ink)

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, perform, capture,
                                   self.log, self.clock, cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertTrue(runner.finished)
        self.assertEqual(samples, len(proofs))
        self.assertEqual(len(corrections), 4)
        self.assertFalse(any(7 <= sample <= 72 for sample, _ in corrections),
                         "busy and the first recovered arrow must not move")
        self.assertEqual(corrections[-1], (73, (-12, 9)))
        self.assertTrue(all(max(map(abs, movement)) <= 12
                            for _sample, movement in corrections))
        self.assertEqual(button_samples, [75],
                         "only two stable target arrows authorize the click")
        self.assertTrue(cursor_is_at_target(
            tuple(runner.cursor_receipts[-1]["position"]), target))

    def test_low_gain_correction_refuses_no_progress_without_button(self):
        target = (925, 100)
        calls = []

        def perform(batches):
            calls.append(batches)
            self.clock.now += sum(pause for _events, pause in batches)

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(
            script, perform, self.captured.append, self.log, self.clock,
            cursor_probe=lambda _before, after, _target:
                CursorProof((195, 626), after, "captured-frame-sha", (11, 21), 112))
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 1)
        self.assertIn("no progress", self.log.read_text())
        self.assertEqual(sum(rel_sum(batches) != (0, 0) for batches in calls[2:]), 1)
        self.assertFalse(any(event["type"] == "btn" for batch in calls
                             for events, _pause in batch for event in events))

    def test_low_gain_correction_refuses_changed_pointing_shape_off_target(self):
        target = (925, 100)
        samples = 0
        calls = []

        def perform(batches):
            calls.append(batches)
            self.clock.now += sum(pause for _events, pause in batches)

        def probe(_before, after, _target):
            nonlocal samples
            samples += 1
            if samples <= 2:
                return CursorProof((195, 626), after, "arrow-sha", (11, 21), 112)
            return CursorProof((200, 620), after, "ibeam-sha", (7, 19), 20)

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, perform, self.captured.append,
                                   self.log, self.clock, cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 1)
        self.assertIn("shape changed", self.log.read_text())
        self.assertFalse(any(event["type"] == "btn" for batch in calls
                             for events, _pause in batch for event in events))

    def test_low_gain_correction_refuses_changed_hotspot_at_target(self):
        # The arrow's top-left and an I-beam's top-left are different physical
        # points. A new shape centered near the requested target cannot inherit
        # an arrow correction receipt and authorize a button.
        target = (925, 100)
        samples = 0
        calls = []

        def perform(batches):
            calls.append(batches)
            self.clock.now += sum(pause for _events, pause in batches)

        def probe(_before, after, _target):
            nonlocal samples
            samples += 1
            if samples <= 2:
                return CursorProof((195, 626), after, "arrow-sha", (11, 21), 112)
            return CursorProof(target, after, "ibeam-sha", (7, 19), 20)

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, perform, self.captured.append,
                                   self.log, self.clock, cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 1)
        self.assertIn("shape changed", self.log.read_text())
        self.assertFalse(any(event["type"] == "btn" for batch in calls
                             for events, _pause in batch for event in events))

    def test_low_gain_correction_refuses_reverse_motion_without_button(self):
        target = (925, 100)
        calls = []
        samples = 0

        def perform(batches):
            calls.append(batches)
            self.clock.now += sum(pause for _events, pause in batches)

        def probe(_before, after, _target):
            nonlocal samples
            samples += 1
            position = (195, 626) if samples <= 2 else (192, 629)
            return CursorProof(position, after, "arrow-sha", (11, 21), 112)

        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})
        runner = InteractionRunner(script, perform, self.captured.append,
                                   self.log, self.clock, cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 1)
        self.assertIn("opposite the correction", self.log.read_text())
        self.assertFalse(any(event["type"] == "btn" for batch in calls
                             for events, _pause in batch for event in events))

    def test_verified_click_waits_for_seventh_measured_frame_after_initial_overshoot(self):
        # A live FileBasic boot measured these six hotspots while aiming at neutral wallpaper.
        # The sixth remains outside the strict three-pixel margin, but a final bounded
        # correction can reach the target. No button may precede that seventh receipt.
        target = (925, 100)
        measured = [(881, 132), (973, 65), (967, 70),
                    (955, 79), (943, 87), (931, 96), target]
        positions = iter(position for position in measured for _ in range(2))
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "desktop-pointer", "actions": [
                                       {"verified_click": list(target)}], "wait_seconds": 0}]})

        def probe(_before, after, _target):
            return CursorProof(next(positions), after, "recorded-image-sha", (11, 21), 20)

        runner = InteractionRunner(script, self.performed.append, self.captured.append,
                                   self.log, self.clock, cursor_probe=probe)
        runner.arm(0)
        runner.advance(0)
        self.assertEqual(runner.failures, 0)
        self.assertEqual([receipt["position"] for receipt in runner.cursor_receipts],
                         [list(position) for position in measured for _ in range(2)])
        corrections = [rel_sum(batches) for batches in self.performed[2:-1]
                       if rel_sum(batches) != (0, 0)]
        self.assertEqual(len(corrections), 6)
        self.assertEqual(corrections[-1], (-6, 4))
        self.assertTrue(all(not any(event["type"] == "btn"
                                    for events, _pause in batches for event in events)
                            for batches in self.performed[:-1]))
        self.assertEqual([events[0]["data"]["down"]
                          for events, _pause in self.performed[-1]],
                         [True, False])

    def test_unmeasured_cursor_halts_without_click(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "command-prompt", "actions": [
                                       {"verified_click": [37, 470]}],
                                    "wait_seconds": 0}]})
        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log, self.clock,
            checks={"command-prompt-search": visible_search_result},
            cursor_probe=lambda _before, after, _target: CursorProof(None, after, "sha"))
        runner.arm(0)
        runner.advance(0)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(len(runner.cursor_receipts), 48)
        self.assertTrue(all(not any(event["type"] == "btn"
                                    for events, _pause in batches for event in events)
                            for batches in self.performed))

    def test_bounded_correction_never_clicks_when_cursor_stays_off_target(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "command-prompt", "actions": [
                                       {"verified_click": [37, 470]}],
                                    "wait_seconds": 0}]})
        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log, self.clock,
            checks={"command-prompt-search": visible_search_result},
            cursor_probe=lambda _before, after, _target:
                CursorProof((37, 446), after, "sha", (11, 21), 20))
        runner.arm(0)
        runner.advance(0)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(runner.last_failure["error"],
                         "guest cursor made no visible progress after two corrections")
        self.assertEqual(len(runner.cursor_receipts), 6)
        self.assertEqual(sum(rel_sum(batches) != (0, 0)
                             for batches in self.performed[2:]), 2)
        self.assertTrue(all(not any(event["type"] == "btn"
                                    for events, _pause in batches for event in events)
                            for batches in self.performed))

    def test_missing_search_result_halts_before_enter(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "search-focus", "actions": [
                                       {"click": [100, 690]}], "wait_seconds": 0},
                                   {"name": "command-prompt-search", "actions": [
                                       {"type": "command"}], "wait_seconds": 0},
                                   {"name": "command-prompt", "actions": [
                                       {"key": ["ret"]}], "wait_seconds": 0}]})
        proof = VisualProof(False, error="Command Prompt search result not visible",
                            image_name="search.ppm", image_sha256="recorded-sha")
        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log, self.clock,
            checks={"command-prompt-search": lambda _name: proof})
        runner.arm(0)
        runner.advance(0)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 1)
        self.assertEqual(len(self.performed), 2)  # focus click and query, never Enter
        self.assertFalse(any(event["type"] == "key"
                             and event["data"]["key"]["data"] == "ret"
                             and event["data"]["down"]
                             for batch in self.performed for events, _pause in batch
                             for event in events))
        self.assertEqual(runner.checkpoints["command-prompt-search"], proof)

    def test_visible_search_result_sends_enter_before_ready_prompt_checkpoint(self):
        script = parse_script({"screen": [1024, 768], "settle_seconds": 0,
                               "steps": [
                                   {"name": "baseline", "actions": [], "wait_seconds": 0},
                                   {"name": "command-prompt-search", "actions": [
                                       {"type": "command"}], "wait_seconds": 0},
                                   {"name": "command-prompt", "actions": [
                                       {"key": ["ret"]}], "wait_seconds": 0}]})
        selected = VisualProof(True, image_name="search.ppm", image_sha256="search-sha")
        ready = VisualProof(True, image_name="prompt.ppm", image_sha256="prompt-sha")
        runner = InteractionRunner(
            script, self.performed.append, self.captured.append, self.log, self.clock,
            checks={"command-prompt-search": lambda _name: selected,
                    "command-prompt": lambda _name: ready})
        runner.arm(0)
        runner.advance(0)
        self.assertTrue(runner.finished)
        self.assertEqual(runner.failures, 0)
        self.assertEqual(keys(self.performed[1]), [("ret", True), ("ret", False)])
        entries = [json.loads(line) for line in self.log.read_text().splitlines()]
        selected_index = next(i for i, entry in enumerate(entries)
                              if entry["event"] == "checkpoint"
                              and entry["name"] == "command-prompt-search")
        enter_index = next(i for i, entry in enumerate(entries)
                           if entry["event"] == "action"
                           and entry["name"] == "command-prompt")
        ready_index = next(i for i, entry in enumerate(entries)
                           if entry["event"] == "checkpoint"
                           and entry["name"] == "command-prompt")
        self.assertLess(selected_index, enter_index)
        self.assertLess(enter_index, ready_index)
        self.assertEqual(list(runner.checkpoints), ["command-prompt-search", "command-prompt"])

    def test_seal_detector_finds_the_desktop_record(self):
        path = Path(self.directory.name) / "serial.log"
        path.write_bytes(b"[quiesce] Explorer runtime paint milestones complete; boot-progress "
                         b"epoch sealed\r\n")
        self.assertIsNotNone(SerialPanicDetector(path, DESKTOP_EPOCH_SEALED_RECORD).poll())


if __name__ == "__main__":
    unittest.main()
