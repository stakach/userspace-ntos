//! A completed callback's wait admission keeps every outcome instead of asserting (#336).

extern crate alloc;

#[path = "../../../components/ntos-executive/src/retained_admissions.rs"]
mod retained_admissions;

use retained_admissions::{Disposition, RetainedAdmissions, RetainedWaitAdmission as A};

#[test]
fn every_admission_outcome_is_retained() {
    let mut owner = RetainedAdmissions::new();
    assert_eq!(owner.retain(1u32, A::Accepted), Ok(Disposition::Admitted));
    assert_eq!(owner.retain(2, A::RefusedNoEffect), Ok(Disposition::RetryLater));
    assert_eq!(owner.retain(3, A::Indeterminate), Ok(Disposition::Quarantined));
    assert_eq!((owner.retrying(), owner.quarantined()), (1, 1));
}

#[test]
fn a_no_effect_refusal_is_retried_and_an_indeterminate_one_never_is() {
    let mut owner = RetainedAdmissions::new();
    owner.retain(10u32, A::RefusedNoEffect).unwrap();
    owner.retain(11, A::RefusedNoEffect).unwrap();
    owner.retain(12, A::Indeterminate).unwrap();
    let mut seen = Vec::new();
    let admitted = owner.retry(|item| {
        seen.push(*item);
        match item {
            10 => A::Accepted,
            11 => A::Indeterminate,
            _ => unreachable!("a quarantined admission is never retried"),
        }
    });
    assert_eq!(admitted, 1);
    seen.sort();
    assert_eq!(seen, [10, 11]);
    assert_eq!((owner.retrying(), owner.quarantined()), (0, 2));
    assert_eq!(owner.retry(|_| unreachable!()), 0);
}

#[test]
fn indeterminate_retry_quarantines_in_place_without_a_second_allocation() {
    let source = include_str!("../../../components/ntos-executive/src/retained_admissions.rs");
    let retry = source.split("pub(crate) fn retry(").nth(1).unwrap();
    let retry = retry.split("pub(crate) fn retrying(").next().unwrap();
    assert!(!retry.contains("try_reserve"), "an uncertain item must not depend on another allocation");

    let mut owner = RetainedAdmissions::new();
    owner.retain(19u32, A::RefusedNoEffect).unwrap();
    assert_eq!(owner.retry(|_| A::Indeterminate), 0);
    assert_eq!((owner.retrying(), owner.quarantined()), (0, 1));
    assert_eq!(owner.retry(|_| panic!("uncertain wait replayed")), 0);
}

#[test]
fn a_pre_effect_reservation_survives_an_unrelated_admission() {
    let mut owner = RetainedAdmissions::new();
    assert!(owner.reserve_one());
    owner.retain(20u32, A::RefusedNoEffect).unwrap();
    assert_eq!(owner.retain_reserved(21, A::Indeterminate), Disposition::Quarantined);
    assert_eq!((owner.retrying(), owner.quarantined()), (1, 1));
    assert_eq!(owner.retry(|_| A::Accepted), 1);
    assert_eq!((owner.retrying(), owner.quarantined()), (0, 1));
    assert!(owner.any(|item| *item == 21));
    assert!(owner.reserve_one());
    owner.cancel_reservation();
}

#[test]
fn callback_wait_admissions_no_longer_assert_accepted() {
    for (file, source) in [
        ("service_sec_image.rs", include_str!("../../../components/ntos-executive/src/service_sec_image.rs")),
        ("executor/syscall.rs", include_str!("../../../components/ntos-executive/src/executor/syscall.rs")),
    ] {
        for admission in ["provider_wait_admit", "lpc_wait_admit", "receive_admit", "service_wait_admit"] {
            assert!(
                !source.contains(&format!("assert!({admission}")),
                "{file} asserts the outcome of {admission}"
            );
        }
    }
}

#[test]
fn lpc_reservation_releases_keep_the_effect_distinction() {
    for (file, source) in [
        ("service_sec_image.rs", include_str!("../../../components/ntos-executive/src/service_sec_image.rs")),
        ("component_resume_maintenance.rs", include_str!("../../../components/ntos-executive/src/component_resume_maintenance.rs")),
        ("component_resume_execute.rs", include_str!("../../../components/ntos-executive/src/component_resume_execute.rs")),
    ] {
        assert!(
            !source.contains("LPC_COMPONENT_WAITS)).cancel(reservation)"),
            "{file} discards an LPC reservation cancel result"
        );
    }
}

#[test]
fn deferred_callback_capacity_refusal_keeps_the_unrecorded_wait_and_reply() {
    let admission = include_str!("../../../components/ntos-executive/src/service_callback_wait_retention.rs");
    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    assert!(admission.contains("-> Result<Disposition, RetainedCallbackWait>"));
    assert!(admission.contains("Err(unrecorded)"));
    assert!(admission.contains("Err(unrecorded)\n"));
    assert!(service.contains("quarantined_wait: Option<RetainedCallbackWait>"));
    assert!(service.contains("admit_or_quarantine_deferred_callback_wait"));
    assert!(service.contains("Some(unrecorded)"));
}
