//! Folding the registry log needs buffers for the whole volume. A refusal before any write gives
//! everything back and is tried again later (#1519).
mod compiled_module;

const NATIVE: &str =
    include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold/native.rs");
const WRITABLE: &str = include_str!("../../../components/ntos-executive/src/writable_fs.rs");

fn item<'a>(source: &'a str, start: &str) -> &'a str {
    let tail = &source[source.find(start).unwrap_or_else(|| panic!("missing {start}"))..];
    &tail[..tail.find("\n}\n").unwrap() + 3]
}

const SUPPORT: &str = r#"
use std::cell::RefCell;
thread_local! { static LOG: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) }; }
pub fn log(entry: &'static str) { LOG.with(|log| log.borrow_mut().push(entry)); }
pub fn taken() -> Vec<&'static str> { LOG.with(|log| core::mem::take(&mut *log.borrow_mut())) }
pub fn monotonic_time_100ns() -> u64 { 1_000 }
pub type SectionMountId = u32;
pub mod nt_fs {
    pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
    pub const STATUS_DATA_ERROR: u32 = 0xC000_003E;
    pub struct RegistryWalContinuation;
    #[derive(Clone, Copy, PartialEq, Debug)]
    pub struct WalSnapshotManifest(pub u32);
    pub struct VerifiedPairedWalSnapshot;
    pub struct RecheckedPairedWalSnapshot;
    impl RecheckedPairedWalSnapshot {
        pub fn manifest(&self) -> WalSnapshotManifest { WalSnapshotManifest(7) }
        pub fn into_pair(self) -> VerifiedPairedWalSnapshot { VerifiedPairedWalSnapshot }
    }
}
pub mod nt_config_client { #[derive(Debug)] pub struct PreparedSystemHiveCheckpoint; }
thread_local! { pub static CM_BUSY: core::cell::Cell<bool> = const { core::cell::Cell::new(false) }; }
pub fn config_manager_channel_idle() -> bool { !CM_BUSY.get() }
pub unsafe fn config_manager_abort_system_hive_checkpoint(
    _: &nt_config_client::PreparedSystemHiveCheckpoint) -> Result<(), i32> { log("cm"); Ok(()) }
pub mod system_snapshot_capacity {
    pub unsafe fn abandon_fold() -> Result<(), u32> { crate::log("fence"); Ok(()) }
}
pub mod snapshot_capture {
    pub struct CapturedSnapshot;
    impl Drop for CapturedSnapshot { fn drop(&mut self) { crate::log("image"); } }
}
pub mod snapshot_storage {
    pub const BUSY: u32 = 0x8000_0011;
    pub struct Lease(pub u32);
    impl Lease { pub fn identity(&self) -> &u32 { &self.0 } }
    impl Drop for Lease { fn drop(&mut self) { crate::log("lease"); } }
    thread_local! { pub static REFUSES: core::cell::Cell<bool> = const { core::cell::Cell::new(false) }; }
    pub fn install_wal_continuation(_: &Lease, token: crate::nt_fs::RegistryWalContinuation,
        pair: crate::nt_fs::VerifiedPairedWalSnapshot)
        -> Result<(), (u32, crate::nt_fs::RegistryWalContinuation, crate::nt_fs::VerifiedPairedWalSnapshot)>
    {
        if REFUSES.get() { return Err((0xC000_0010, token, pair)); }
        crate::log("proofs");
        Ok(())
    }
}
"#;

const PRELUDE: &str = r#"
use super::*;
use core::sync::atomic::{AtomicU64, Ordering};
pub static NO_MEMORY_UNTIL_100NS: AtomicU64 = AtomicU64::new(0);
pub const ADMISSION_RETRY_100NS: u64 = 5;
#[derive(Clone, Copy)]
pub struct FailureReceipt { pub stage: &'static [u8], pub status: u32 }
pub enum StalledState { BeforeCommit {
    _lease: snapshot_storage::Lease, _token: nt_fs::RegistryWalContinuation,
    _pair: nt_fs::VerifiedPairedWalSnapshot, _image: Option<snapshot_capture::CapturedSnapshot>,
    _prepared: Option<nt_config_client::PreparedSystemHiveCheckpoint>, _recheck_id: u64,
    receipt: FailureReceipt,
} }
pub enum Work {
    AdmissionPending { prepared: Option<nt_config_client::PreparedSystemHiveCheckpoint>,
        manifest: nt_fs::WalSnapshotManifest, mount: SectionMountId, retry_after_100ns: u64,
        last_status: u32, source_recheck_id: Option<u64>, trigger: &'static [u8] },
    Stalled(StalledState),
}
fn block(status: u32) -> u32 { log("blocked"); status }
fn trace_failure(_: FailureReceipt, _: u64, _: SectionMountId, _: bool, _: bool) {}
pub fn refuse(slot: &mut Option<Work>, status: u32) -> u32 {
    refuse_before_commit(slot, 9, snapshot_storage::Lease(3), nt_fs::RegistryWalContinuation,
        nt_fs::RecheckedPairedWalSnapshot, Some(nt_config_client::PreparedSystemHiveCheckpoint),
        Some(snapshot_capture::CapturedSnapshot), b"cadence", b"staged-capture", status)
}
"#;

const CASES: &str = r#"
use module::*;

#[test]
fn a_refusal_for_memory_returns_everything() {
    let mut slot = None;
    let no_memory = nt_fs::STATUS_INSUFFICIENT_RESOURCES;
    assert_eq!(refuse(&mut slot, no_memory), no_memory);
    // The image buffer is shared under the lease, and the proofs are published under it.
    assert_eq!(taken(), ["image", "proofs", "lease", "cm", "fence"]);
    assert!(slot.is_none(), "the next due fold starts over");
    assert_eq!(NO_MEMORY_UNTIL_100NS.load(std::sync::atomic::Ordering::Relaxed), 1_005);
}

#[test]
fn a_busy_configuration_manager_is_told_later() {
    CM_BUSY.set(true);
    let mut slot = None;
    assert_eq!(refuse(&mut slot, nt_fs::STATUS_INSUFFICIENT_RESOURCES), snapshot_storage::BUSY);
    assert_eq!(taken(), ["image", "proofs", "lease"]);
    let Some(Work::AdmissionPending { prepared: Some(_), manifest, mount: 3, retry_after_100ns: 1_005,
        last_status: nt_fs::STATUS_INSUFFICIENT_RESOURCES, source_recheck_id: Some(9), trigger: b"cadence" }) = slot
        else { panic!("the fold is not waiting") };
    assert_eq!(manifest, nt_fs::WalSnapshotManifest(7));
}

#[test]
fn any_other_refusal_keeps_every_owner() {
    let mut slot = None;
    assert_eq!(refuse(&mut slot, nt_fs::STATUS_DATA_ERROR), nt_fs::STATUS_DATA_ERROR);
    assert_eq!(taken(), ["blocked"]);
    assert!(matches!(slot, Some(Work::Stalled(StalledState::BeforeCommit { _image: Some(_), _prepared: Some(_), .. }))));
}

#[test]
fn proofs_that_cannot_be_returned_are_kept() {
    snapshot_storage::REFUSES.set(true);
    let mut slot = None;
    assert_eq!(refuse(&mut slot, nt_fs::STATUS_INSUFFICIENT_RESOURCES), 0xC000_0010);
    assert_eq!(taken(), ["image", "blocked"]);
    assert!(matches!(slot, Some(Work::Stalled(_))));
}
"#;

#[test]
fn a_fold_that_gets_no_memory_keeps_nothing() {
    let module = format!("{PRELUDE}\n{}{}", item(NATIVE, "fn release_unwritten_fold("),
        item(NATIVE, "fn refuse_before_commit("));
    compiled_module::run("fold_without_memory", &[], SUPPORT, &module, CASES);
}

#[test]
fn a_volume_that_cannot_be_copied_for_lack_of_memory_says_so() {
    let recheck = item(NATIVE, "unsafe fn advance_recheck()");
    let import = recheck.split("from_volume_snapshot(baseline.as_slice())").nth(1).unwrap();
    let import = &import[..import.find("let live_mark").unwrap()];
    assert!(import.contains("OutOfMemory => nt_fs::STATUS_INSUFFICIENT_RESOURCES"));
    assert!(import.contains("drop(baseline)"), "its buffer returns while the lease is held");
}

#[test]
fn only_memory_reads_as_insufficient_resources() {
    let status = item(WRITABLE, "fn snapshot_store_error_status(");
    let arm = status.split("nt_fs::STATUS_INSUFFICIENT_RESOURCES").next().unwrap();
    assert!(arm.contains("OutOfMemory"));
    assert!(!arm.contains("OutOfSpace") && !arm.contains("InvalidGeometry"));
}
