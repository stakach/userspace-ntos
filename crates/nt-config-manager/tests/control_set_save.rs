//! Which numbers an accepted boot uses (ReactOS `base/system/services/controlset.c` `ScmAcceptBoot`).

use nt_config_manager::ControlSetSave;

#[test]
fn the_copy_takes_the_first_number_that_select_does_not_use() {
    for (current, default, failed, last_known_good, saved, retired) in [
        // The first accepted boot: everything still names the set that setup made.
        (1, 1, 0, 1, 2, None),
        (1, 1, 0, 2, 3, Some(2)),
        (1, 1, 0, 3, 2, Some(3)),
        // Select still names the old one as default or failed.
        (1, 2, 0, 2, 3, None),
        (1, 1, 2, 2, 3, None),
        (4, 1, 2, 3, 5, Some(3)),
        // No Last Known Good yet.
        (1, 1, 0, 0, 2, None),
    ] {
        let exists = |number| [current, default, failed, last_known_good].contains(&number);
        let save = ControlSetSave::plan(current, default, failed, last_known_good, exists).unwrap();
        assert_eq!(
            (save.saved, save.retired),
            (saved, retired),
            "{current} {default} {failed}"
        );
    }
}

#[test]
fn control_sets_are_named_with_three_digits() {
    assert_eq!(ControlSetSave::name(2), "ControlSet002");
    assert_eq!(ControlSetSave::name(123), "ControlSet123");
}

#[test]
fn a_boot_without_a_current_control_set_saves_nothing() {
    assert_eq!(ControlSetSave::plan(0, 1, 0, 1, |_| true), None);
    assert_eq!(ControlSetSave::plan(1, 1, 0, 1, |_| false), None);
    assert_eq!(ControlSetSave::plan(1, 1, 0, 1, |_| true), None);
}

/// Keys that `Select` does not describe: a left over set is not overwritten, and a set that is
/// already gone needs no removal.
#[test]
fn only_what_exists_is_kept_or_removed() {
    let save = ControlSetSave::plan(1, 1, 0, 2, |number| [1, 3, 4].contains(&number)).unwrap();
    assert_eq!(
        save,
        ControlSetSave {
            current: 1,
            saved: 5,
            retired: None
        }
    );
}
