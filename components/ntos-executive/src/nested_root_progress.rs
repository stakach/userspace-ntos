//! The nested root progress pass: root-global storage progress a parked receive can drive.
//!
//! A native SYSTEM WAL fold, a provider registry edit, a mutable-hive journal and a background
//! snapshot holder each progress only from the root's outer loop unless a receive that retains
//! a parent drives them in its own frame. This pass is the one ordered list of those steps,
//! with their readiness predicates. Its host decides how a step brackets its global service
//! call (the pump parks and restores its exact parent) and owns the step diagnostics.

use super::file_pump_diagnostic::Stage;
use super::shared_ingress::owner::runtime::nested::NestedRestoreTicket;

/// What one nested root progress pass did.
pub(super) enum NestedRootProgress {
    /// A step progressed; its caller takes another pass before any receive.
    Progressed,
    /// No step had work, or none progressed; its caller goes on to its remaining work.
    Idle,
    /// The pass stopped at a step's bracket or service; its caller must not receive.
    Stopped(NestedRootStop),
}

/// Why a step stopped the pass.
pub(super) enum NestedRootStop {
    /// No native effect is uncertain: the bracket was refused or the service failed.
    Wall,
    /// The host's restore was refused; the exact refusal ticket, if one was claimed.
    RestoreRefused(Option<NestedRestoreTicket>),
}

/// How a pass's caller runs each global service call and records its steps.
pub(super) trait NestedProgressHost {
    /// A diagnostic scope held for one stage.
    type StageGuard;

    unsafe fn enter_stage(&self, stage: Stage) -> Self::StageGuard;
    unsafe fn note_progress(&self, stage: Stage, progressed: bool);
    /// Run one global service call with the host's own context out of its way, and put that
    /// context back before returning.
    unsafe fn bracket<R>(&self, service: impl FnOnce() -> R) -> Result<R, NestedRootStop>;
    unsafe fn trace_fold(&self, event: &'static [u8]);
    /// Whether the host has scheduler work of its own (background holder evidence only).
    unsafe fn scheduler_work_pending(&self) -> bool;
    unsafe fn trace_background_holder(&self, gates: (bool, bool, bool, bool), serviced: usize);
}

pub(super) unsafe fn nested_root_progress_pass(
    host: &impl NestedProgressHost,
) -> NestedRootProgress {
    // A native SYSTEM fold may finish its second physical slot while this IRP Receive
    // retains the parent Call. Release its exact CM checkpoint and reserve before a
    // dependent registry writer retries; the generic outer finalizer cannot run here.
    let wal_ack_pending = {
        let _stage = host.enter_stage(Stage::WalAckReady);
        crate::writable_fs::system_wal_fold_ack_pending()
    };
    if wal_ack_pending {
        let _stage = host.enter_stage(Stage::NestedWalAck);
        let progressed = match host.bracket(|| {
            let progressed =
                crate::writable_fs::redrive_retained_system_wal_fold_after_native_completion();
            host.note_progress(Stage::NestedWalAck, progressed);
            progressed
        }) {
            Ok(progressed) => progressed,
            Err(stop) => return NestedRootProgress::Stopped(stop),
        };
        if progressed { return NestedRootProgress::Progressed; }
    }
    // Timer delivery only records a due fold while the outer service loop is retained.
    // Enter CM and native snapshot I/O here with the exact Receive parent parked; the
    // cadence gate prevents a recursive CM call from admitting the same fold again.
    let wal_fold_pending = {
        let _stage = host.enter_stage(Stage::WalFoldReady);
        crate::service_sec_image::system_wal_fold_work_pending()
    };
    if wal_fold_pending {
        let _stage = host.enter_stage(Stage::NestedWalFold);
        host.trace_fold(b"fold-enter");
        let result = match host.bracket(|| {
            let result = crate::service_sec_image::service_due_system_wal_fold();
            host.trace_fold(b"fold-service-return");
            result
        }) {
            Ok(result) => result,
            Err(stop) => return NestedRootProgress::Stopped(stop),
        };
        host.trace_fold(b"fold-restore-return");
        match result {
            Ok(true) => return NestedRootProgress::Progressed,
            Ok(false) => {},
            Err(_) => return NestedRootProgress::Stopped(NestedRootStop::Wall),
        }
    }
    let registry_stage = host.enter_stage(Stage::Registry);
    let progressed = crate::registry_mutation_work::redrive_provider();
    // A parked driver or win32k lane may wait on a mutable-hive edit (#424).
    if crate::mutable_hive_mutation_work::redrive_nested() {
        drop(registry_stage);
        return NestedRootProgress::Progressed;
    }
    drop(registry_stage);
    // A retained CM mutation can use all sixteen steps and still have a local terminal
    // phase to run. Take another fair, bounded pass before entering a blocking Receive.
    // A stalled or ineligible owner returns false, so it cannot spin this pump.
    if progressed && crate::registry_mutation_work::wake_due(crate::monotonic_time_100ns()) != 0 {
        return NestedRootProgress::Progressed;
    }
    let header_recheck = {
        let _stage = host.enter_stage(Stage::RegistryHeaderReady);
        crate::registry_mutation_work::pending_provider_header_recheck()
    };
    if let Some(id) = header_recheck {
        let _stage = host.enter_stage(Stage::NestedRegistryRecheck);
        let _message = crate::ipc_message::SavedMessageBuffer::capture();
        let serviced = match host.bracket(|| {
            let serviced = crate::driver_launch::service_mounted_native_registry_recheck(id);
            host.note_progress(Stage::NestedRegistryRecheck, serviced != 0);
            serviced
        }) {
            Ok(serviced) => serviced,
            Err(stop) => return NestedRootProgress::Stopped(stop),
        };
        if serviced != 0 { return NestedRootProgress::Progressed; }
    }
    let registry_wal = {
        let _stage = host.enter_stage(Stage::RegistryWalReady);
        crate::registry_mutation_work::pending_provider_native_wal_io()
    };
    if let Some(id) = registry_wal {
        let _stage = host.enter_stage(Stage::NestedRegistryWal);
        let _message = crate::ipc_message::SavedMessageBuffer::capture();
        let serviced = match host.bracket(|| {
            let serviced = crate::driver_launch::service_mounted_native_registry_wal(id);
            host.note_progress(Stage::NestedRegistryWal, serviced != 0);
            serviced
        }) {
            Ok(serviced) => serviced,
            Err(stop) => return NestedRootProgress::Stopped(stop),
        };
        if serviced != 0 { return NestedRootProgress::Progressed; }
    }
    // The mutable-hive journal a parked provider's edit (or the hosted edit ahead of it)
    // waits on: drive its exact commands here, as the SYSTEM WAL commands above (#424).
    let hive_wal = {
        let _stage = host.enter_stage(Stage::RegistryWalReady);
        crate::mutable_hive_mutation_work::pending_nested_hive_wal_io()
    };
    if let Some(id) = hive_wal {
        let _stage = host.enter_stage(Stage::NestedHiveWal);
        let _message = crate::ipc_message::SavedMessageBuffer::capture();
        let serviced = match host.bracket(|| {
            let serviced = crate::driver_launch::service_mounted_native_mutable_hive_wal(id);
            host.note_progress(Stage::NestedHiveWal, serviced != 0);
            serviced
        }) {
            Ok(serviced) => serviced,
            Err(stop) => return NestedRootProgress::Stopped(stop),
        };
        if serviced != 0 { return NestedRootProgress::Progressed; }
    }
    // A background snapshot owner (lazy checkpoint or SYSTEM fold) holding the reserve can
    // only otherwise progress from the outer loop, while foreground work in this frame (a
    // provider registry write) waits on that reserve. Drive the holder here, with the exact
    // parent parked, exactly as the registry recheck and WAL commands above are driven.
    if crate::driver_launch::mounted_native_background_holder_ready() {
        let _stage = host.enter_stage(Stage::NestedBackgroundHolder);
        let _message = crate::ipc_message::SavedMessageBuffer::capture();
        let gates = (
            host.scheduler_work_pending(),
            crate::driver_launch::mounted_native_block_nested_ready(),
            crate::writable_fs::native_snapshot_io::background_outer_io_queued(),
            crate::mounted_volume::mounted_sector_claimable() == Some(true),
        );
        let serviced = match host.bracket(|| {
            let serviced = crate::driver_launch::service_mounted_native_background_holder();
            host.note_progress(Stage::NestedBackgroundHolder, serviced != 0);
            serviced
        }) {
            Ok(serviced) => serviced,
            Err(stop) => return NestedRootProgress::Stopped(stop),
        };
        host.trace_background_holder(gates, serviced);
        if serviced != 0 { return NestedRootProgress::Progressed; }
    }
    NestedRootProgress::Idle
}
