//! `NtInitializeRegistry`'s flag rules (LiberNT `NtInitializeRegistry`/`CmpAcceptBoot`; #1101).

use nt_config_manager::{RegistryBoot, RegistryBootStep as Step};

const DENIED: u32 = 0xC000_0022;
const INVALID: u32 = 0xC000_000D;

#[test]
fn the_registry_is_initialized_once_by_smss_or_setup() {
    for flag in [0, 1] {
        let boot = RegistryBoot::new();
        assert!(!boot.is_initialized());
        assert_eq!(boot.enter(flag), Ok(Step::ReadPolicy));
        assert!(boot.is_initialized());
        assert_eq!(boot.enter(0), Err(DENIED));
        assert_eq!(boot.enter(1), Err(DENIED));
    }
}

#[test]
fn a_boot_is_accepted_once_and_never_with_a_control_set_number() {
    let boot = RegistryBoot::new();
    // Windows 11 refuses a number with the accept flag, and that is not an acceptance.
    for flag in [3, 4, 1001, 1002, u32::MAX] {
        assert_eq!(boot.enter(flag), Err(INVALID));
    }
    assert_eq!(boot.enter(2), Ok(Step::NothingToSave));
    assert_eq!(boot.enter(2), Err(DENIED));
}

#[test]
fn only_an_enabled_policy_owes_a_saved_control_set() {
    for (enabled, step) in [
        (None, Step::NothingToSave),
        (Some(0), Step::NothingToSave),
        (Some(2), Step::NothingToSave),
        (Some(1), Step::SaveControlSet),
    ] {
        let boot = RegistryBoot::new();
        assert_eq!(boot.enter(0), Ok(Step::ReadPolicy));
        boot.set_last_known_good_policy(enabled);
        assert_eq!(boot.enter(2), Ok(step), "{enabled:?}");
    }
}

/// `NtInitializeRegistry` takes a USHORT: the caller's upper bits are not part of the flag.
#[test]
fn the_flag_is_the_low_word() {
    assert_eq!(RegistryBoot::flag(0xFFFF_0002), 2);
}

#[test]
fn a_boot_that_could_not_be_saved_can_be_accepted_again() {
    let boot = RegistryBoot::new();
    assert_eq!(boot.enter(2), Ok(Step::NothingToSave));
    boot.withdraw_acceptance();
    assert_eq!(boot.enter(2), Ok(Step::NothingToSave));
    assert_eq!(boot.enter(2), Err(DENIED));
}
