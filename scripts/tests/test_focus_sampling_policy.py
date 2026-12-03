"""The windowless focus observer must not poll Explorer text on every GUI sample."""

from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
POLICY_DIR = ROOT / "tests" / "native" / "focus_observer"


class FocusSamplingPolicyTests(unittest.TestCase):
    def test_exact_text_requires_current_explorer_search_edit_before_and_after_query(self):
        source = r"""
#include <stdint.h>
#include "focus_sampling_policy.h"

int main(void) {
    FocusTextIdentity before = {
        .shell = 0x100, .shell_pid = 620,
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
