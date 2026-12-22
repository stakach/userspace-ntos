//! Early failed CREATE and ordinary File close cannot unbind before exact name reconciliation.
#[path = "support/create_name_fixture.rs"]
mod create_name_fixture;
const ROOT: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

#[test]
fn authenticated_file_unbind_waits_for_create_name_retirement() {
    let entry = ROOT
        .split_once("pub(crate) fn service_hosted_file(")
        .unwrap()
        .1;
    let arm = entry
        .split_once("\n        2 => ")
        .unwrap()
        .1
        .split_once("\n        3 => {")
        .unwrap()
        .0;
    let fixture = HARNESS.replace("/* op2 */", &format!("2 => {arm}"));
    create_name_fixture::run(&fixture);
}
const HARNESS: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus(i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(-1);
    }
}
use nt_status::NtStatus;
static ALLOW: AtomicBool = AtomicBool::new(false);
static PENDING: AtomicBool = AtomicBool::new(true);
static RECONCILE: AtomicU64 = AtomicU64::new(0);
static UNBIND: AtomicU64 = AtomicU64::new(0);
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
        RECONCILE.fetch_add(1, Ordering::Relaxed);
        if ALLOW.load(Ordering::Relaxed) {
            Ok(())
        } else {
            Err(NtStatus::DEVICE_BUSY)
        }
    }
}
mod hosted_device_allocations {
    use super::*;
    pub fn has_pending_create_name_for_terminal(file: Option<u64>, irp: u64) -> bool {
        assert_eq!((file, irp), (Some(5), 0));
        PENDING.load(Ordering::Relaxed)
    }
    pub fn mark_file_unbound_exact(inst: u64, file: u64, address: u64, gen: u64) -> bool {
        assert_eq!((inst, file, address, gen), (32, 5, 1000, 3));
        MARK.fetch_add(1, Ordering::Relaxed);
        true
    }
}
struct Io;
fn io_manager_mut() -> Io {
    Io
}
impl Io {
    fn unbind_authenticated_hosted_file(
        &self,
        domain: u64,
        file: u64,
        address: u64,
        gen: u64,
    ) -> Result<(), NtStatus> {
        assert_eq!((domain, file, address, gen), (32, 5, 1000, 3));
        UNBIND.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn hosted_file_identity_at_address(&self, _: u64, _: u64) -> Result<Option<u64>, NtStatus> {
        Ok(None)
    }
}
fn unbind() -> Result<u64, NtStatus> {
    let instance_index = 2;
    let instance = 32;
    let file_id = 5;
    let file = 5;
    let address = 1000;
    let request_id = 3;
    let domain = 32;
    match 2 {
        /* op2 */
        _ => unreachable!(),
    }
}
#[test]
fn refusal_has_no_unbind_or_storage_mark_effect() {
    PENDING.store(true, Ordering::Relaxed);
    ALLOW.store(false, Ordering::Relaxed);
    for c in [&RECONCILE, &UNBIND, &MARK] {
        c.store(0, Ordering::Relaxed)
    }
    assert_eq!(unbind(), Err(NtStatus::DEVICE_BUSY));
    assert_eq!(RECONCILE.load(Ordering::Relaxed), 1);
    assert_eq!(UNBIND.load(Ordering::Relaxed), 0);
    assert_eq!(MARK.load(Ordering::Relaxed), 0);
    ALLOW.store(true, Ordering::Relaxed);
    assert_eq!(unbind(), Ok(0));
    assert_eq!(UNBIND.load(Ordering::Relaxed), 1);
    assert_eq!(MARK.load(Ordering::Relaxed), 1);
}
#[test]
fn ordinary_unbind_does_not_take_source_lock() {
    PENDING.store(false, Ordering::Relaxed);
    ALLOW.store(false, Ordering::Relaxed);
    for c in [&RECONCILE, &UNBIND, &MARK] {
        c.store(0, Ordering::Relaxed)
    }
    assert_eq!(unbind(), Ok(0));
    assert_eq!(RECONCILE.load(Ordering::Relaxed), 0);
    assert_eq!(UNBIND.load(Ordering::Relaxed), 1);
    assert_eq!(MARK.load(Ordering::Relaxed), 1);
}
"#;
