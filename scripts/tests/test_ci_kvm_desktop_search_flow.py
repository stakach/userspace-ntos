"""Desktop search must prove a typed result after the visible Start menu."""

from pathlib import Path
import unittest

from scripts.ci_kvm_interaction import load_script


class DesktopSearchFlowTests(unittest.TestCase):
    def test_search_focus_is_measured_before_typing_and_result_click(self):
        # KVM 46756249696 sealed Explorer and showed the Start search field, but
        # its unverified click at (100, 690) left the placeholder unchanged.
        # Prove the I-beam, held click, post-click caret, query, and result.
        scripts = Path(__file__).resolve().parents[1]
        for name in (
            "kvm_interaction_steps.json",
            "kvm_filebasic_interaction_steps.json",
            "kvm_processor_route_interaction_steps.json",
            "kvm_class_output_interaction_steps.json",
            "kvm_loopback_ping_interaction_steps.json",
            "kvm_driver_start_interaction_steps.json",
            "kvm_restart_interaction_steps.json",
        ):
            with self.subTest(profile=name):
                steps = load_script(scripts / name).steps
                names = [step.name for step in steps]
                start = names.index("start-menu")
                self.assertEqual(names[start + 1], "search-focus")
                self.assertEqual(steps[start + 1].actions,
                                 (("verified_text_click", (100, 690)),))
                self.assertIsNotNone(steps[start + 1].readiness_poll_seconds)
                self.assertEqual(names[start + 2], "command-prompt-search")
                self.assertEqual(steps[start + 2].actions,
                                 (("key", ("ctrl", "a")), ("type", "command")))
                self.assertEqual(names[start + 3], "command-prompt")
                self.assertEqual(steps[start + 3].actions,
                                 (("verified_click", (100, 261)),))


if __name__ == "__main__":
    unittest.main()
