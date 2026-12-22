//! Execute the native CREATE terminal authority helper, independent of delivery effects.
#[path = "support/create_name_fixture.rs"]
mod create_name_fixture;
const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
#[test]
fn terminal_authority() {
    let body = OWNERS
        .split_once("fn reconcile_terminal_create_name(")
        .unwrap()
        .1
        .split_once("\n}\n")
        .unwrap()
        .0;
    let fixture = HARNESS.replace(
        "/* selector */",
        &format!("fn reconcile_terminal_create_name({body}\n}}"),
    );
    create_name_fixture::run(&fixture);
}
const HARNESS: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const INVALID_HANDLE: Self = Self(-1);
        pub const INVALID_PARAMETER: Self = Self(-2);
        pub const PENDING: Self = Self(0x103);
        pub fn is_success(self) -> bool {
            self.0 >= 0
        }
    }
}
use nt_status::NtStatus;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Id(u64);
impl Id {
    fn raw(self) -> u64 {
        self.0
    }
}
mod nt_io_manager {
    #[derive(Clone, Copy, Eq, PartialEq)]
    pub enum IrpCompletionOrigin {
        Driver,
        TransportFault,
        NoBackendEntry,
    }
    #[derive(Clone, Copy)]
    pub struct CompletedIrp {
        pub major: u8,
        pub id: super::Id,
        pub file_id: Option<super::Id>,
        pub status: super::NtStatus,
        pub completion_origin: IrpCompletionOrigin,
    }
}
use nt_io_manager::{CompletedIrp, IrpCompletionOrigin};
mod major {
    pub fn is_create_major(m: u8) -> bool {
        m == 0
    }
}
#[derive(Clone, Copy)]
struct DriverInstance {
    index: usize,
    domain: u64,
}
fn instance(i: usize) -> Option<DriverInstance> {
    Some(DriverInstance {
        index: i,
        domain: i as u64 + 30,
    })
}
fn instance_domain_identity(i: DriverInstance) -> Option<u64> {
    Some(i.domain)
}
#[derive(Clone, Copy)]
struct Authority {
    instance: usize,
    domain: u64,
    current: bool,
}
impl Authority {
    fn live(self) -> bool {
        self.current
    }
}
struct Row {
    irp_id: Option<Id>,
    authorities: Vec<Authority>,
}
static mut ROW: Option<Row> = None;
fn row(_: u64) -> &'static mut Row {
    unsafe { ROW.as_mut().unwrap() }
}
static PENDING: AtomicBool = AtomicBool::new(false);
static BIND: AtomicU64 = AtomicU64::new(3);
static CALLS: AtomicU64 = AtomicU64::new(0);
static RETIRING: AtomicBool = AtomicBool::new(false);
mod hosted_device_allocations {
    use super::*;
    pub fn has_pending_create_name_for_terminal(f: Option<u64>, i: u64) -> bool {
        PENDING.load(Ordering::Relaxed) && (f == Some(5) || i == 7)
    }
    pub fn pending_create_name_for_file(
        inst: DriverInstance,
        f: u64,
        i: u64,
    ) -> Result<Option<(u64, u64)>, NtStatus> {
        if inst.index != 2 || !PENDING.load(Ordering::Relaxed) {
            return Ok(None);
        }
        if f != 5 || i != 7 {
            return Err(NtStatus::INVALID_HANDLE);
        }
        Ok(Some((1000, 3)))
    }
}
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
    fn hosted_file_identity_at(&self, d: u64, f: Id, a: u64) -> Result<Option<Identity>, NtStatus> {
        assert_eq!((d, f, a), (32, Id(5), 1000));
        Ok(Some(Identity(BIND.load(Ordering::Relaxed))))
    }
}
mod hosted_source_irp_ledger {
    use super::*;
    pub unsafe fn reconcile_file_create_name(
        idx: usize,
        inst: DriverInstance,
        f: u64,
        a: u64,
        g: u64,
        i: Option<u64>,
        ret: bool,
    ) -> Result<(), NtStatus> {
        assert_eq!(
            (idx, inst.index, inst.domain, f, a, g, i),
            (2, 2, 32, 5, 1000, 3, Some(7))
        );
        CALLS.fetch_add(1, Ordering::Relaxed);
        RETIRING.store(ret, Ordering::Relaxed);
        PENDING.store(false, Ordering::Relaxed);
        Ok(())
    }
}
/* selector */
fn reset(p: bool, a: Vec<Authority>) {
    unsafe {
        ROW = Some(Row {
            irp_id: Some(Id(7)),
            authorities: a,
        })
    };
    PENDING.store(p, Ordering::Relaxed);
    BIND.store(3, Ordering::Relaxed);
    CALLS.store(0, Ordering::Relaxed);
    RETIRING.store(false, Ordering::Relaxed)
}
fn terminal() -> CompletedIrp {
    CompletedIrp {
        major: 0,
        id: Id(7),
        file_id: Some(Id(5)),
        status: NtStatus(0),
        completion_origin: IrpCompletionOrigin::Driver,
    }
}
fn authority(i: usize, c: bool) -> Authority {
    Authority {
        instance: i,
        domain: i as u64 + 30,
        current: c,
    }
}
#[test]
fn ordinary_synthetic_without_pending_storage() {
    reset(false, vec![]);
    let mut t = terminal();
    t.completion_origin = IrpCompletionOrigin::NoBackendEntry;
    assert_eq!(reconcile_terminal_create_name(1, &t), Ok(()));
    assert_eq!(CALLS.load(Ordering::Relaxed), 0)
}
#[test]
fn exact_forwarded_reparse_preserves_name() {
    reset(true, vec![authority(1, true), authority(2, true)]);
    let mut t = terminal();
    t.status = NtStatus(0x104);
    assert_eq!(reconcile_terminal_create_name(1, &t), Ok(()));
    assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    assert!(!RETIRING.load(Ordering::Relaxed))
}
#[test]
fn failed_create_retiring() {
    reset(true, vec![authority(2, true)]);
    let mut t = terminal();
    t.status = NtStatus(-99);
    assert_eq!(reconcile_terminal_create_name(1, &t), Ok(()));
    assert!(RETIRING.load(Ordering::Relaxed))
}
#[test]
fn synthetic_stale_or_wrong_binding_stays_pending() {
    reset(true, vec![authority(2, true)]);
    let mut t = terminal();
    t.completion_origin = IrpCompletionOrigin::TransportFault;
    assert!(reconcile_terminal_create_name(1, &t).is_err());
    assert_eq!(CALLS.load(Ordering::Relaxed), 0);
    reset(true, vec![authority(2, true)]);
    BIND.store(4, Ordering::Relaxed);
    assert!(reconcile_terminal_create_name(1, &terminal()).is_err());
    assert_eq!(CALLS.load(Ordering::Relaxed), 0);
    reset(true, vec![authority(2, false)]);
    assert!(reconcile_terminal_create_name(1, &terminal()).is_err());
    assert_eq!(CALLS.load(Ordering::Relaxed), 0);
    assert!(PENDING.load(Ordering::Relaxed))
}
#[test]
fn wrong_identity_cannot_hide_pending() {
    reset(true, vec![authority(2, true)]);
    let mut t = terminal();
    t.file_id = Some(Id(6));
    assert!(reconcile_terminal_create_name(1, &t).is_err());
    assert_eq!(CALLS.load(Ordering::Relaxed), 0);
    reset(true, vec![authority(2, true)]);
    let mut t = terminal();
    t.id = Id(8);
    assert!(reconcile_terminal_create_name(1, &t).is_err());
    assert_eq!(CALLS.load(Ordering::Relaxed), 0)
}
"#;
