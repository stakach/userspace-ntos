"""The windowless focus observer must not poll Explorer text on every GUI sample."""

from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
POLICY_DIR = ROOT / "tests" / "native" / "focus_observer"


class FocusSamplingPolicyTests(unittest.TestCase):
    def test_search_target_follows_visible_focused_edit_geometry(self):
        # The old y690 observer point misses KVM 47460221596's edit when its
        # interior moves to y700..717. The same center contract must serve
        # both layouts and refuse malformed or non-Edit candidates.
        source = r"""
#include <stdint.h>
#include "focus_sampling_policy.h"

int main(void) {
    FocusEditPoint point = {0};
    FocusEditRect old = {19, 684, 208, 702};
    FocusEditRect shifted = {19, 700, 208, 718};
    static const uint16_t edit[] = {'E', 'd', 'i', 't', 0};
    static const uint16_t upper[] = {'E', 'D', 'I', 'T', 0};
    static const uint16_t button[] = {'B', 'u', 't', 't', 'o', 'n', 0};
    if (!focus_class_is_edit(edit, 4) || !focus_class_is_edit(upper, 4)) return 1;
    if (focus_class_is_edit(button, 6) || focus_class_is_edit(edit, 3)) return 2;
    if (!focus_edit_point(old, &point) || point.x != 113 || point.y != 693) return 3;
    if (!focus_edit_point(shifted, &point) || point.x != 113 || point.y != 709) return 4;
    if (!(shifted.top > 690)) return 5;
    FocusEditRect empty = {19, 700, 208, 700};
    if (focus_edit_point(empty, &point)) return 6;
    FocusEditRect impossible = {0, 0, 2000000000, 2000000000};
    if (focus_edit_point(impossible, &point)) return 7;
    if (focus_edit_point(old, 0)) return 8;
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            c_file = path / "geometry.c"
            executable = path / "geometry"
            c_file.write_text(source)
            compiled = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-I", str(POLICY_DIR), str(c_file), "-o", str(executable)],
                capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            observed = subprocess.run([str(executable)], capture_output=True, text=True)
            self.assertEqual(observed.returncode, 0,
                             f"edit geometry failed at case {observed.returncode}")

    def test_observer_targets_the_current_edit_not_a_fixed_screen_row(self):
        observer = (POLICY_DIR / "focus_observer.c").read_text()
        self.assertIn("GetClassNameW", observer)
        self.assertIn("GetWindowRect", observer)
        self.assertIn("focus_edit_point(", observer)
        self.assertNotIn("#define SEARCH_Y", observer)

    def test_exact_text_requires_current_explorer_search_edit_before_and_after_query(self):
        source = r"""
#include <stdint.h>
#include "focus_sampling_policy.h"

int main(void) {
    FocusTextIdentity before = {
        .shell = 0x100, .shell_pid = 620,
        .edit_class = 1,
        .target = 0x300fc, .target_tid = 624, .target_pid = 620,
        .focus = 0x300fc, .focus_tid = 624, .focus_pid = 620,
    };
    if (!focus_text_identity_valid(before)) return 1;
    if (!focus_text_identity_stable(before, before)) return 2;
    FocusTextIdentity changed = before;
    changed.focus = 0x300fd;
    if (focus_text_identity_valid(changed)) return 3;
    if (focus_text_identity_stable(before, changed)) return 4;
    changed = before;
    changed.target_pid = 999;
    if (focus_text_identity_valid(changed)) return 5;
    changed = before;
    changed.shell_pid = 999;
    if (focus_text_identity_valid(changed)) return 6;
    changed = before;
    changed.focus_tid = 625;
    if (focus_text_identity_valid(changed)) return 7;
    changed = before;
    changed.shell = 0;
    if (focus_text_identity_valid(changed)) return 8;
    changed = before;
    changed.target = 0x300fd;
    if (focus_text_identity_stable(before, changed)) return 9;
    changed = before;
    changed.shell = 0x101;
    if (focus_text_identity_stable(before, changed)) return 10;
    changed = before;
    changed.edit_class = 0;
    if (focus_text_identity_valid(changed)) return 11;
    if (focus_text_identity_stable(before, changed)) return 12;
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            c_file = path / "identity.c"
            executable = path / "identity"
            c_file.write_text(source)
            compiled = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-I", str(POLICY_DIR), str(c_file), "-o", str(executable)],
                capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            observed = subprocess.run([str(executable)], capture_output=True, text=True)
            self.assertEqual(observed.returncode, 0,
                             f"focus identity failed at case {observed.returncode}")

    def test_background_samples_do_not_send_text_messages(self):
        source = r"""
#include <stdint.h>
#include "focus_sampling_policy.h"

int main(void) {
    FocusSamplingPolicy policy = {0};
    /* The pointer starts over the desktop; an unchanged window needs no text query. */
    if (focus_text_query_due(&policy, 0, 0x100, 0x100)) return 1;
    for (uint32_t sequence = 1; sequence < 100; ++sequence)
        if (focus_text_query_due(&policy, sequence, 0x100, 0x100)) return 2;

    /* Opening Start changes the target and requires one immediate text witness. */
    if (!focus_text_query_due(&policy, 100, 0x200, 0x100)) return 3;
    for (uint32_t sequence = 101; sequence < 110; ++sequence)
        if (focus_text_query_due(&policy, sequence, 0x200, 0x100)) return 4;
    /* A 1-second periodic witness bounds missed user-mode text changes. */
    if (!focus_text_query_due(&policy, 110, 0x200, 0x100)) return 5;
    /* Focus moving into the search child requires an immediate witness. */
    if (!focus_text_query_due(&policy, 111, 0x200, 0x201)) return 6;
    /* Returning to the original desktop target ends text polling. */
    if (focus_text_query_due(&policy, 112, 0x100, 0x100)) return 7;
    /* A later Start opening is a new transition, not an old periodic receipt. */
    if (!focus_text_query_due(&policy, 113, 0x200, 0x100)) return 8;

    FocusSamplingPolicy empty_first = {0};
    if (focus_text_query_due(&empty_first, 0, 0, 0)) return 9;
    if (focus_text_query_due(&empty_first, 1, 0x300, 0x300)) return 10;
    if (!focus_text_query_due(&empty_first, 2, 0x400, 0x300)) return 11;
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            c_file = path / "sampling.c"
            executable = path / "sampling"
            c_file.write_text(source)
            compiled = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-I", str(POLICY_DIR), str(c_file), "-o", str(executable)],
                capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            observed = subprocess.run([str(executable)], capture_output=True, text=True)
            self.assertEqual(observed.returncode, 0,
                             f"sampling policy failed at case {observed.returncode}: "
                             f"{observed.stderr}")


if __name__ == "__main__":
    unittest.main()
