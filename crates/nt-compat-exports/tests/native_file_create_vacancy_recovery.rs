//! An exact physical File row may recover canonical address vacancy only after
//! its deferred CREATE name owner is reconciled.
#[path = "support/create_name_fixture.rs"]
mod create_name_fixture;
const ROOT: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

#[test]
fn authenticated_file_vacancy_recovery_requires_pending_name_settlement() {
    let entry = ROOT
        .split_once("pub(crate) fn service_hosted_file(")
        .unwrap()
        .1;
    let arm = entry
        .split_once("\n        3 => {")
        .unwrap()
        .1
        .split_once("\n        9 =>")
        .unwrap()
        .0;
    let fixture = HARNESS.replace("/* op3 */", &format!("3 => {{{arm}"));
    create_name_fixture::run(&fixture);
}
const HARNESS: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus(i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(-1);
        pub fn raw(self) -> i32 {
            self.0
        }
    }
}
use nt_status::NtStatus;
static PENDING: AtomicBool = AtomicBool::new(true);
static ALLOW: AtomicBool = AtomicBool::new(false);
static PHYSICAL: AtomicU64 = AtomicU64::new(3);
static CANONICAL: AtomicU64 = AtomicU64::new(0);
static FOREIGN: AtomicBool = AtomicBool::new(false);
static LOOKUP_FAIL: AtomicBool = AtomicBool::new(false);
static RECONCILE: AtomicU64 = AtomicU64::new(0);
static MARK: AtomicU64 = AtomicU64::new(0);
mod hosted_source_irp_ledger {
    use super::*;
    pub unsafe fn reconcile_file_create_name(
        index: usize,
        inst: u64,
        file: u64,
        address: u64,
        gen: u64,
        irp: Option<u64>,
        retiring: bool,
    ) -> Result<(), NtStatus> {
        assert_eq!(
            (index, inst, file, address, gen, irp, retiring),
            (2, 32, 5, 1000, 3, None, true)
        );
        assert!(PENDING.load(Ordering::Relaxed));
        RECONCILE.fetch_add(1, Ordering::Relaxed);
        if ALLOW.load(Ordering::Relaxed) {
            PENDING.store(false, Ordering::Relaxed);
            Ok(())
        } else {
            Err(NtStatus::DEVICE_BUSY)
        }
    }
}
mod hosted_device_allocations {
    use super::*;
    pub fn file_storage_bound_generation(inst: u64, file: u64, address: u64) -> Option<u64> {
        assert_eq!((inst, file, address), (32, 5, 1000));
        let gen = PHYSICAL.load(Ordering::Relaxed);
        (gen != 0).then_some(gen)
    }
    pub fn has_pending_create_name_for_terminal(file: Option<u64>, irp: u64) -> bool {
        assert_eq!((file, irp), (Some(5), 0));
        PENDING.load(Ordering::Relaxed)
    }
    pub fn mark_file_unbound_exact(inst: u64, file: u64, address: u64, gen: u64) -> bool {
        assert_eq!((inst, file, address, gen), (32, 5, 1000, 3));
        MARK.fetch_add(1, Ordering::Relaxed);
        !PENDING.load(Ordering::Relaxed)
    }
}
#[derive(Clone, Copy)]
struct Identity(u64);
impl Identity {
    fn binding_generation(self) -> u64 {
        self.0
    }
}
struct Io;
fn io_manager_mut() -> Io {
    Io
}
impl Io {
    fn hosted_file_identity_at(
        &self,
        domain: u64,
        file: u64,
        address: u64,
    ) -> Result<Option<Identity>, NtStatus> {
        assert_eq!((domain, file, address), (32, 5, 1000));
        if LOOKUP_FAIL.load(Ordering::Relaxed) {
            return Err(NtStatus::DEVICE_BUSY);
        }
        let gen = CANONICAL.load(Ordering::Relaxed);
        Ok((gen != 0).then_some(Identity(gen)))
    }
    fn hosted_file_identity_at_address(
        &self,
        domain: u64,
        address: u64,
    ) -> Result<Option<Identity>, NtStatus> {
        assert_eq!((domain, address), (32, 1000));
        Ok(FOREIGN.load(Ordering::Relaxed).then_some(Identity(9)))
    }
}
fn query() -> (i32, u64, u64, u64) {
    let instance_index = 2;
    let instance = 32;
    let file_id = 5;
    let file = 5;
    let address = 1000;
    let domain = 32;
    let result = match 3 {
        /* op3 */
        _ => unreachable!(),
    };
    match result {
        Ok(info) => (0, info, 0, 0),
        Err(status) => (status.raw(), 0, 0, 0),
    }
}
fn reset() {
    PENDING.store(true, Ordering::Relaxed);
    ALLOW.store(false, Ordering::Relaxed);
    PHYSICAL.store(3, Ordering::Relaxed);
    CANONICAL.store(0, Ordering::Relaxed);
    FOREIGN.store(false, Ordering::Relaxed);
    LOOKUP_FAIL.store(false, Ordering::Relaxed);
    RECONCILE.store(0, Ordering::Relaxed);
    MARK.store(0, Ordering::Relaxed);
}
#[test]
fn vacant_pending_refusal_preserves_exact_physical_owner() {
    reset();
    assert_eq!(query(), (-1, 0, 0, 0));
    assert_eq!(RECONCILE.load(Ordering::Relaxed), 1);
    assert_eq!(MARK.load(Ordering::Relaxed), 0);
    assert!(PENDING.load(Ordering::Relaxed));
}
#[test]
fn vacant_pending_success_marks_only_after_settlement() {
    reset();
    ALLOW.store(true, Ordering::Relaxed);
    assert_eq!(query(), (0, 0, 0, 0));
    assert_eq!(RECONCILE.load(Ordering::Relaxed), 1);
    assert_eq!(MARK.load(Ordering::Relaxed), 1);
    assert!(!PENDING.load(Ordering::Relaxed));
}
#[test]
fn canonical_live_observation_and_ordinary_vacancy_preserved() {
    reset();
    CANONICAL.store(3, Ordering::Relaxed);
    assert_eq!(query(), (0, 3, 0, 0));
    assert_eq!(
        (
            RECONCILE.load(Ordering::Relaxed),
            MARK.load(Ordering::Relaxed)
        ),
        (0, 0)
    );
    reset();
    PENDING.store(false, Ordering::Relaxed);
    assert_eq!(query(), (0, 0, 0, 0));
    assert_eq!(
        (
            RECONCILE.load(Ordering::Relaxed),
            MARK.load(Ordering::Relaxed)
        ),
        (0, 1)
    );
}
#[test]
fn stale_or_foreign_or_failed_observation_has_no_effect() {
    for case in 0..4 {
        reset();
        match case {
            0 => PHYSICAL.store(0, Ordering::Relaxed),
            1 => CANONICAL.store(4, Ordering::Relaxed),
            2 => FOREIGN.store(true, Ordering::Relaxed),
            3 => LOOKUP_FAIL.store(true, Ordering::Relaxed),
            _ => unreachable!(),
        };
        assert_eq!(query(), (-1, 0, 0, 0));
        assert_eq!(
            (
                RECONCILE.load(Ordering::Relaxed),
                MARK.load(Ordering::Relaxed)
            ),
            (0, 0)
        );
    }
}
"#;
