"""Read-only Start-menu receipts must distinguish animation from lost ownership."""

from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
OBSERVER = ROOT / "tests" / "native" / "focus_observer"


class MenuObserverPolicyTests(unittest.TestCase):
    def test_unique_owned_popup_can_arm_without_focused_edit(self):
        # KVM 47471728514 never focused EDIT, so the old menu observer stayed
        # unarmed despite a positioned StartMenu2 HWND.
        source = r"""
#include "menu_observer_policy.h"

int main(void) {
    static const uint16_t tray_class[] = {
        'S','h','e','l','l','_','T','r','a','y','W','n','d',0};
    static const uint16_t other_class[] = {'S','h','e','l','l',0};
    if (!menu_class_is_shell_tray(tray_class, 13) ||
        menu_class_is_shell_tray(other_class, 5)) return 9;
    MenuPopupIdentity popup = {
        .shell = 0x2014e, .shell_pid = 628,
        .menu = 0x30100, .menu_tid = 632, .menu_pid = 628,
        .owner = 0x200fa, .owner_tid = 632, .owner_pid = 628,
        .menu_class = 1, .owner_class = 1,
    };
    MenuObserverPolicy policy = {0};
    if (!menu_popup_unique(popup.menu, 0)) return 1;
    if (menu_popup_unique(popup.menu, 0x40100)) return 2;
    if (menu_popup_unique(0, 0)) return 3;
    if (!menu_observer_retain(&policy, popup)) return 4;
    if (!menu_observer_sample_due(&policy, 100)) return 5;
    MenuObservation hidden = menu_observer_observe(&policy, 100, popup,
        1, 0, 0, 0, 0);
    if (!hidden.emit || hidden.phase != MENU_HIDDEN) return 6;
    MenuPopupIdentity foreign = popup;
    foreign.owner_pid = 900;
    if (menu_popup_identity_valid(foreign)) return 7;
    foreign = popup;
    foreign.owner_class = 0;
    if (menu_popup_identity_valid(foreign)) return 10;
    foreign = popup;
    foreign.owner = 0x999;
    MenuObservation refused = menu_observer_observe(&policy, 101, foreign,
        1, 1, MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 255, MENU_LWA_ALPHA);
    if (!refused.emit || refused.phase != MENU_REFUSED ||
        refused.reason != MENU_REFUSAL_IDENTITY) return 8;
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            c_file = path / "pre_focus.c"
            executable = path / "pre_focus"
            c_file.write_text(source)
            compiled = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-I", str(OBSERVER), str(c_file), "-o", str(executable)],
                capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(executable)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0,
                             f"pre-focus popup failed at case {result.returncode}")

    def test_foreground_snapshot_requires_stable_hwnd_tid_and_pid(self):
        # Foreground can change while the menu's alpha/style APIs execute.
        # A reused HWND in a different thread must remain unknown too.
        source = r"""
#include "menu_observer_policy.h"

int main(void) {
    MenuForegroundIdentity console = {0x600fc, 784, 780};
    MenuForegroundIdentity explorer = {0x30100, 632, 628};
    MenuForegroundIdentity wrong_tid = {0x600fc, 785, 780};
    MenuForegroundIdentity wrong_pid = {0x600fc, 784, 781};
    MenuForegroundIdentity no_owner = {0x600fc, 0, 780};
    MenuForegroundIdentity no_pid = {0x600fc, 784, 0};
    MenuForegroundIdentity no_window = {0, 0, 0};
    if (!menu_foreground_stable(console, console)) return 1;
    if (menu_foreground_stable(console, explorer)) return 2;
    if (menu_foreground_stable(console, wrong_tid)) return 3;
    if (menu_foreground_stable(console, wrong_pid)) return 4;
    if (menu_foreground_stable(console, no_owner)) return 5;
    if (menu_foreground_stable(console, no_pid)) return 6;
    if (menu_foreground_stable(no_window, no_window)) return 7;
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            c_file = path / "foreground.c"
            executable = path / "foreground"
            c_file.write_text(source)
            compiled = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-I", str(OBSERVER), str(c_file), "-o", str(executable)],
                capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(executable)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0,
                             f"foreground identity failed at case {result.returncode}")

    def test_sampling_cadence_is_fast_only_during_zero_or_progress(self):
        source = r"""
#include "menu_observer_policy.h"

int main(void) {
    MenuPopupIdentity owner = {
        .shell = 0x2014e, .shell_pid = 628,
        .menu = 0x30100, .menu_tid = 632, .menu_pid = 628,
        .owner = 0x200fa, .owner_tid = 632, .owner_pid = 628,
        .menu_class = 1, .owner_class = 1,
    };
    MenuObserverPolicy policy = {0};
    if (menu_observer_sample_due(&policy, 100)) return 1;
    if (!menu_observer_retain(&policy, owner)) return 2;
    if (!menu_observer_sample_due(&policy, 100)) return 3;
    menu_observer_observe(&policy, 100, owner, 1, 1,
        MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 255, MENU_LWA_ALPHA);
    for (uint32_t n = 101; n < 110; ++n)
        if (menu_observer_sample_due(&policy, n)) return 4;
    if (!menu_observer_sample_due(&policy, 110)) return 5;
    menu_observer_observe(&policy, 110, owner, 1, 0, 0, 0, 0);
    for (uint32_t n = 111; n < 120; ++n)
        if (menu_observer_sample_due(&policy, n)) return 6;
    if (!menu_observer_sample_due(&policy, 120)) return 7;
    MenuObservation zero = menu_observer_observe(&policy, 120, owner, 1, 1,
        MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 0, MENU_LWA_ALPHA);
    if (zero.phase != MENU_ALPHA_ZERO) return 8;
    for (uint32_t n = 121; n < 130; ++n) {
        if (!menu_observer_sample_due(&policy, n)) return 9;
        MenuObservation sample = menu_observer_observe(&policy, n, owner, 1, 1,
            MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 0, MENU_LWA_ALPHA);
        if (sample.phase != MENU_ALPHA_ZERO) return 10;
    }
    if (!menu_observer_sample_due(&policy, 130)) return 11;
    MenuObservation stalled = menu_observer_observe(&policy, 130, owner, 1, 1,
        MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 0, MENU_LWA_ALPHA);
    if (stalled.phase != MENU_ALPHA_ZERO_STALLED) return 12;
    for (uint32_t n = 131; n < 140; ++n)
        if (menu_observer_sample_due(&policy, n)) return 13;
    if (!menu_observer_sample_due(&policy, 140)) return 14;
    MenuObservation progress = menu_observer_observe(&policy, 140, owner, 1, 1,
        MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 80, MENU_LWA_ALPHA);
    if (progress.phase != MENU_ALPHA_PROGRESS || !menu_observer_sample_due(&policy, 141))
        return 15;
    menu_observer_observe(&policy, 141, owner, 1, 1,
        MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 90, MENU_LWA_ALPHA);
    if (!menu_observer_sample_due(&policy, 142)) return 16;
    MenuObservation stable = menu_observer_observe(&policy, 142, owner, 1, 1,
        MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 90, MENU_LWA_ALPHA);
    if (stable.phase != MENU_ALPHA_NONZERO || menu_observer_sample_due(&policy, 143))
        return 17;
    if (!menu_observer_sample_due(&policy, 152)) return 18;
    menu_observer_observe(&policy, 152, owner, 0, 1, 0, 0, 0);
    if (menu_observer_sample_due(&policy, 153) ||
        !menu_observer_sample_due(&policy, 162)) return 19;
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            c_file = path / "cadence.c"
            executable = path / "cadence"
            c_file.write_text(source)
            compiled = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-I", str(OBSERVER), str(c_file), "-o", str(executable)],
                capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(executable)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0,
                             f"sampling cadence failed at case {result.returncode}")

    def test_retained_identity_and_alpha_states_fail_closed(self):
        source = r"""
#include "menu_observer_policy.h"

int main(void) {
    static const uint16_t menu_class[] = {'S','t','a','r','t','M','e','n','u','2',0};
    static const uint16_t other_class[] = {'S','t','a','r','t','M','e','n','u',0};
    if (!menu_class_is_start_menu2(menu_class, 10) ||
        menu_class_is_start_menu2(other_class, 9)) return 21;
    MenuPopupIdentity owner = {
        .shell = 0x2014e, .shell_pid = 628,
        .menu = 0x30100, .menu_tid = 632, .menu_pid = 628,
        .owner = 0x200fa, .owner_tid = 632, .owner_pid = 628,
        .menu_class = 1, .owner_class = 1,
    };
    if (!menu_popup_identity_valid(owner)) return 1;
    MenuObserverPolicy policy = {0};
    if (!menu_observer_retain(&policy, owner)) return 2;
    MenuObservation first = menu_observer_observe(&policy, 1, owner,
        1, 1, MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 0, MENU_LWA_ALPHA);
    if (first.phase != MENU_ALPHA_ZERO || !first.emit) return 3;
    MenuObservation progress = menu_observer_observe(&policy, 2, owner,
        1, 1, MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 80, MENU_LWA_ALPHA);
    if (progress.phase != MENU_ALPHA_PROGRESS || !progress.emit) return 4;
    MenuObservation opaque = menu_observer_observe(&policy, 3, owner,
        1, 1, MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 255, MENU_LWA_ALPHA);
    if (opaque.phase != MENU_OPAQUE || !opaque.emit) return 5;
    MenuObservation hidden = menu_observer_observe(&policy, 4, owner, 1, 0, 0, 0, 0);
    if (hidden.phase != MENU_HIDDEN || !hidden.emit) return 6;
    MenuObservation failed = menu_observer_observe(&policy, 5, owner, 0, 1, 0, 0, 0);
    if (failed.phase != MENU_REFUSED || !failed.emit ||
        failed.reason != MENU_REFUSAL_API) return 7;
    MenuPopupIdentity changed = owner;
    changed.owner = 0x999;
    if (menu_popup_identity_stable(owner, changed)) return 9;
    changed = owner;
    changed.menu_pid = 777;
    if (menu_popup_identity_valid(changed)) return 10;
    changed = owner;
    changed.shell_pid = 777;
    if (menu_popup_identity_valid(changed)) return 12;
    changed = owner;
    changed.menu_class = 0;
    if (menu_popup_identity_valid(changed)) return 20;
    MenuObservation refused = menu_observer_observe(&policy, 6, changed,
        1, 1, MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 255, MENU_LWA_ALPHA);
    if (refused.phase != MENU_REFUSED || !refused.emit ||
        refused.reason != MENU_REFUSAL_IDENTITY) return 13;
    if (!menu_observer_retain(&policy, owner)) return 14;
    MenuObservation zero = menu_observer_observe(&policy, 20, owner,
        1, 1, MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 0, MENU_LWA_ALPHA);
    if (zero.phase != MENU_ALPHA_ZERO) return 15;
    MenuObservation early = menu_observer_observe(&policy, 29, owner,
        1, 1, MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 0, MENU_LWA_ALPHA);
    if (early.phase != MENU_ALPHA_ZERO || early.emit) return 18;
    MenuObservation persistent = menu_observer_observe(&policy, 30, owner,
        1, 1, MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED, 0, MENU_LWA_ALPHA);
    if (persistent.phase != MENU_ALPHA_ZERO_STALLED || !persistent.emit) return 16;
    MenuObservation style = menu_observer_observe(&policy, 31, owner,
        1, 1, MENU_WS_EX_LAYERED, 255, MENU_LWA_ALPHA);
    if (style.phase != MENU_STYLE_MISMATCH || !style.emit) return 17;
    MenuObservation repeated = menu_observer_observe(&policy, 41, owner,
        1, 1, MENU_WS_EX_LAYERED, 255, MENU_LWA_ALPHA);
    if (repeated.phase != MENU_STYLE_MISMATCH || !repeated.emit) return 19;
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            c_file = path / "menu.c"
            executable = path / "menu"
            c_file.write_text(source)
            compiled = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-I", str(OBSERVER), str(c_file), "-o", str(executable)],
                capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(executable)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0,
                             f"menu policy failed at case {result.returncode}")

    def test_native_observer_reads_menu_without_changing_it(self):
        source = (OBSERVER / "focus_observer.c").read_text()
        for api in ("FindWindowExW", "GetWindow", "IsWindowVisible",
                    "GetWindowLongPtrW", "GetLayeredWindowAttributes",
                    "GetForegroundWindow"):
            self.assertIn(api, source)
        self.assertIn("[menu-observer]", source)
        self.assertIn("menu_class_is_start_menu2(", source)
        self.assertIn("if (menu_observer_sample_due(&menu_policy, sequence))", source)
        self.assertIn("MenuPopupIdentity candidate = discover_menu_popup(&found)", source)
        self.assertIn("[menu-observer] DISCOVERY", source)
        self.assertGreaterEqual(source.count("GetForegroundWindow()"), 2)
        self.assertIn("menu_foreground_stable(", source)
        self.assertIn('" foreground_tid="', source)
        self.assertNotIn("SetLayeredWindowAttributes", source)
        self.assertNotIn("SetForegroundWindow", source)


if __name__ == "__main__":
    unittest.main()
