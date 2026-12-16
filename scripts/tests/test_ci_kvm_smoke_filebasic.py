"""A guest FileBasic probe must prove a real before/after attribute change."""

import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci_kvm_interaction import (DEFAULT_SCRIPT, InteractionRunner, Script,
                                        load_script, parse_script)
from scripts import ci_kvm_visual_proof
from scripts.ci_kvm_verdict import InteractionOutcome, boot_verdict
from scripts.ci_kvm_visual_proof import VisualProof


FILEBASIC_SCRIPT = Path(__file__).resolve().parents[1] / "kvm_filebasic_interaction_steps.json"
SEALED = b"[quiesce] Explorer runtime paint milestones complete; boot-progress epoch sealed\n"


def native_set(irp, attrs, handle):
    return b"".join(
        (f"[file-set-owner] stage={stage} table=2 slot=3 generation={irp} "
         f"irp={irp} pi=4 tid=5 status=0 file={handle}"
         + (f" stable=100 attrs={attrs}" if stage == "basic-terminal" else "")
         + "\n").encode()
        for stage in ("basic-terminal", "reply", "file-released", "retired")
    )


def mounted_set(irp, attrs, handle, *, path=r"\Users\User\basicproof.txt"):
    target = (f'[mounted-basic-target] stage=park irp={irp} file={handle} '
              f'context=77 mount=3 overlay_mount=4 overlay_file=55 '
              f'exact=1 path="{path}"\n').encode()

    def provider(stage):
        return (f'[mounted-basic-owner] stage={stage} irp={irp} file={handle} '
                f'context=77 mount=3 overlay_mount=4 overlay_file=55 '
                f'status=0 stable=100 attrs={attrs}\n').encode()

    def owner(stage):
        return (f'[file-set-owner] stage={stage} table=2 slot=3 '
                f'generation={irp} irp={irp} pi=4 tid=5 '
                f'status=0 file={handle}\n').encode()

    return target + provider("terminal") + owner("reply") + provider("ack") + owner("retired")


def readback(readonly, *, directory=r"C:\Users\User"):
    flags = "R" if readonly else "A"
    name = directory + r"\basicproof.txt"
    text = (f"{directory}>attrib basicproof.txt\n"
            f"{flags} {name}\n{directory}>\n")
    return VisualProof(True, ocr_text=text)


class FileBasicInteractionTests(unittest.TestCase):
    def test_verdict_rejects_local_set_receipts_despite_visible_target_readbacks(self):
        required = ("basicproof-baseline-readback", "basicproof-readback")
        outcome = InteractionOutcome(
            requested=True, armed=True, completed=14, total=14,
            visual_proof=VisualProof(True), required_checkpoints=required,
            checkpoints={required[0]: readback(False), required[1]: readback(True)})
        serial = SEALED + native_set(101, 16, 81) + native_set(102, 17, 82)
        self.assertFalse(boot_verdict(serial, outcome).passed)

    def test_verdict_rejects_unrelated_mounted_set_despite_visible_target_readbacks(self):
        required = ("basicproof-baseline-readback", "basicproof-readback")
        outcome = InteractionOutcome(
            requested=True, armed=True, completed=14, total=14,
            visual_proof=VisualProof(True), required_checkpoints=required,
            checkpoints={required[0]: readback(False), required[1]: readback(True)})
        other = r"\Users\User\other.txt"
        serial = (SEALED + mounted_set(101, 16, 81, path=other)
                  + mounted_set(102, 17, 82, path=other))
        self.assertFalse(boot_verdict(serial, outcome).passed)

    def test_verdict_rejects_disagreeing_visible_target_directories(self):
        required = ("basicproof-baseline-readback", "basicproof-readback")
        outcome = InteractionOutcome(
            requested=True, armed=True, completed=14, total=14,
            visual_proof=VisualProof(True), required_checkpoints=required,
            checkpoints={required[0]: readback(False),
                         required[1]: readback(True, directory=r"D:\Scratch")})
        serial = SEALED + mounted_set(101, 16, 81) + mounted_set(102, 17, 82)
        self.assertFalse(boot_verdict(serial, outcome).passed)

    def test_profile_keeps_desktop_proof_then_clears_and_sets_one_scratch_file(self):
        desktop = load_script(DEFAULT_SCRIPT)
        profile = parse_script(json.loads(FILEBASIC_SCRIPT.read_text()))

        self.assertEqual((profile.screen, profile.arm, profile.settle_seconds),
                         (desktop.screen, desktop.arm, desktop.settle_seconds))
        self.assertEqual(profile.steps[:len(desktop.steps)], desktop.steps)
        self.assertEqual([step.name for step in profile.steps[len(desktop.steps):]],
                         ["basicproof-create-input", "basicproof-create",
                          "basicproof-directory-list",
                          "basicproof-file-create", "basicproof-file-list",
                          "basicproof-child-stdout", "basicproof-attrib-help",
                          "basicproof-clear-readonly",
                          "basicproof-baseline-readback", "basicproof-set-readonly",
                          "basicproof-readback"])
        self.assertEqual([step.actions for step in profile.steps[len(desktop.steps):]], [
            (("type", "md basicproof"),),
            (("key", ("ret",)),),
            (("type", "dir basicproof\n"),),
            (("type", "if not exist basicproof.txt echo filebasic>basicproof.txt\n"),),
            (("type", "dir basicproof.txt\n"),),
            (("type", "cmd /c echo CHILD_STDOUT_OK\n"),),
            (("type", "attrib /?\n"),),
            (("type", "attrib -R basicproof.txt\n"),),
            (("type", "attrib basicproof.txt\n"),),
            (("type", "attrib +R basicproof.txt\n"),),
            (("type", "attrib basicproof.txt\n"),),
        ])
        self.assertTrue(all(0 < step.wait_seconds <= 120
                            for step in profile.steps[len(desktop.steps):]))
        child_steps = {step.name: step for step in profile.steps}
        for name in ("basicproof-create-input", "basicproof-create",
                     "basicproof-directory-list", "basicproof-child-stdout",
                     "basicproof-attrib-help"):
            with self.subTest(name=name):
                self.assertEqual(child_steps[name].readiness_poll_seconds, 2)
                self.assertGreaterEqual(child_steps[name].wait_seconds,
                                        10 if name == "basicproof-create-input" else
                                        20 if name == "basicproof-create" else
                                        30 if name == "basicproof-directory-list" else 45)

    def test_missing_return_halts_before_directory_input(self):
        profile = load_script(FILEBASIC_SCRIPT)
        steps = {step.name: step for step in profile.steps}
        script = Script(profile.screen, 0, tuple(steps[name] for name in (
            "basicproof-create-input", "basicproof-create", "basicproof-directory-list")))

        class Clock:
            now = 0

            def __call__(self):
                return self.now

        clock = Clock()
        performed, captured = [], []
        with tempfile.TemporaryDirectory() as directory:
            def proof(name):
                return VisualProof(
                    "create-input" in name,
                    "C:\\Users\\User>md basicproof,\n",
                    "Return did not complete md basicproof",
                    name,
                    "original-frame-sha",
                )

            runner = InteractionRunner(
                script, performed.append, captured.append,
                Path(directory) / "interact.jsonl", clock,
                checks={"basicproof-create-input": proof,
                        "basicproof-create": proof,
                        "basicproof-directory-list": proof})
            runner.arm(0)
            runner.advance(0)
            clock.now = 2
            runner.advance(2)  # exact typed line; only now may Return be sent
            clock.now = 4
            runner.advance(4)  # saved run's missing Return: no returned prompt
            clock.now = 23
            runner.advance(23)
            self.assertTrue(runner.finished)
            self.assertEqual(runner.index, 1)
            self.assertEqual(len(performed), 2)
            self.assertEqual(list(runner.checkpoints),
                             ["basicproof-create-input", "basicproof-create"])
            self.assertFalse(any("directory-list" in name for name in captured))
            receipts = [json.loads(line) for line in
                        (Path(directory) / "interact.jsonl").read_text().splitlines()]
            self.assertFalse(any(entry.get("name") == "basicproof-directory-list"
                                 and entry["event"] == "action" for entry in receipts))

    def test_child_steps_require_their_output_then_a_returned_prompt(self):
        stdout = ci_kvm_visual_proof.contains_child_stdout_completion
        help_done = ci_kvm_visual_proof.contains_attrib_help_completion
        prompt = "C:\\Users\\User>"
        self.assertFalse(stdout(prompt + "cmd /c echo CHILD_STDOUT_OK\n"))
        self.assertFalse(stdout(prompt + "cmd /c echo CHILD_STDOUT_OK\n" + prompt))
        self.assertFalse(stdout(prompt + "cmd /c echo CHILD_STDOUT_OK\nCHILD_STDOUT_OK\n"))
        self.assertTrue(stdout(prompt + "cmd /c echo CHILD_STDOUT_OK\nCHILD_STDOUT_OK\n" + prompt))
        self.assertTrue(stdout(prompt + "cmd /c echo CHILD_STDOUT_OK\n"
                               + prompt + "aCHILD_STDOUT_OK\n" + prompt))
        self.assertFalse(help_done(prompt + "attrib /?\n" + prompt))
        self.assertFalse(help_done("Displays or changes file attributes.\n"))
        self.assertTrue(help_done("Displays or changes file attributes.\n"
                                  "Type ATTRIB without a parameter to display the attributes of all files.\n"
                                  + prompt))

    def test_readback_requires_exact_current_directory_path_and_attribute_state(self):
        command = "D:\\Scratch\\Work>attrib basicproof.txt\n"
        result = "     R     D:\\Scratch\\Work\\basicproof.txt\n"
        clear = "           D:\\Scratch\\Work\\basicproof.txt\n"
        returned = "D:\\Scratch\\Work>\n"
        contains = ci_kvm_visual_proof.contains_readonly_attribute

        # A result row alone does not make the prompt safe for the next command.
        self.assertFalse(contains(command + result, "basicproof.txt", readonly=True))

        self.assertTrue(contains(command + result + returned, "basicproof.txt", readonly=True))
        self.assertTrue(contains(command + clear + returned, "basicproof.txt", readonly=False))
        self.assertTrue(contains(command + clear + returned + command + result + returned,
                                 "basicproof.txt", readonly=True))
        self.assertFalse(contains(command + clear + returned + command + result + returned,
                                  "basicproof.txt", readonly=False))
        self.assertTrue(contains(command + "A    R     D:\\Scratch\\Work\\BASICPROOF.TXT\n" + returned,
                                 "basicproof.txt", readonly=True))
        for transcript in (
            "D:\\Scratch\\Work>attrib +R basicproof.txt\n",  # setter is not a readback
            command,  # no result
            command + clear,  # R absent
            command + "     R     D:\\Scratch\\Work\\other\n" + returned,  # another File
            command + "     R     D:\\Other\\basicproof.txt\n" + returned,  # another directory
            command + "     R     D:\\Scratch\\Work\\basicproof.txt2\n" + returned,  # basename prefix
            result + command,  # stale output before the readback command
        ):
            with self.subTest(transcript=transcript):
                self.assertFalse(contains(transcript, "basicproof.txt", readonly=True))
        self.assertFalse(contains(command + result + returned, "basicproof.txt", readonly=False))
        self.assertFalse(contains(command + "     R     D:\\Scratch\\Work\\other\n" + returned,
                                  "basicproof.txt", readonly=False))

    def test_readback_from_drive_root_keeps_its_exact_returned_prompt(self):
        self.assertTrue(ci_kvm_visual_proof.contains_readonly_attribute(
            "C:\\>attrib basicproof.txt\nA C:\\basicproof.txt\nC:\\>\n",
            "basicproof.txt", readonly=False))

    def test_verdict_requires_both_visual_readbacks_for_filebasic_profile(self):
        required = ("basicproof-baseline-readback", "basicproof-readback")
        outcome = dict(requested=True, armed=True, completed=14, total=14,
                       visual_proof=VisualProof(True), required_checkpoints=required)
        self.assertFalse(boot_verdict(SEALED,
                                      InteractionOutcome(**outcome)).passed)
        outcome["checkpoints"] = {required[0]: readback(False),
                                  required[1]: VisualProof(False, error="R absent")}
        self.assertFalse(boot_verdict(SEALED,
                                      InteractionOutcome(**outcome)).passed)
        outcome["checkpoints"][required[1]] = readback(True)
        self.assertFalse(boot_verdict(SEALED,
                                      InteractionOutcome(**outcome)).passed)
        serial = SEALED + mounted_set(101, 16, 81) + mounted_set(102, 17, 82)
        verdict = boot_verdict(serial, InteractionOutcome(**outcome))
        self.assertTrue(verdict.passed, verdict.reasons)
        self.assertTrue(verdict.to_json()["filebasic_receipts"]["passed"])


if __name__ == "__main__":
    unittest.main()
