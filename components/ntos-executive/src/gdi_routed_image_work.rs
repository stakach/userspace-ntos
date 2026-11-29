//! Retained GDI system-image acquisition from the selected installed-image reader.
//!
//! The provider's original Call owns its Reply through packet capture, image loading, and
//! any mounted File read and native completion ACK of its `MountedImageClosure`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity};
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};

use crate::{
    allocator, mounted_image_closure::{ClosureStep, MountedImageClosure},
    spawn_hosts, win32k_glue, win32k_subsystem, ExecNtHandler,
};
use spawn_hosts::shared_ingress::owner::runtime::{self, PhysicalDomain, PhysicalSource};

const INVALID: u32 = 0xc000_000d;
const RESOURCES: u32 = 0xc000_009a;
const CANCELLED: u32 = 0xc000_0120;
const RETRY_100NS: u64 = 1_000_000;

pub(crate) enum SubmitResult {
    Ready((i32, u64)),
    Deferred,
}

enum Phase {
    Capture,
    WaitNative,
    Acquire,
    ReadyReply,
    ReplyEntered,
}

struct Work {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    caller: NativeHandleCaller,
    reference: Option<NativeThreadProcessReference>,
    source: PhysicalSource,
    reader: nt_fs::InstalledImageReader,
    packet: u64,
    length: u64,
    generation: u64,
    captured: Option<win32k_subsystem::ProviderPoolPacketLease>,
    boot_name: Option<alloc::string::String>,
    closure: Option<MountedImageClosure>,
    entered_effect: bool,
    phase: Phase,
    status: i32,
    module: u64,
    indeterminate: bool,
}

static mut WORK: Vec<Work> = Vec::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT_RETRY: AtomicU64 = AtomicU64::new(0);

pub(crate) unsafe fn submit_routed_gdi_image(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64,
    caller: NativeHandleCaller, source: PhysicalSource, packet: u64, length: u64,
    generation: u64, reader: nt_fs::InstalledImageReader,
) -> SubmitResult {
    use nt_pe_loader::system_image_request;
    let _durable = allocator::enter_durable();
    if length != system_image_request::PACKET_BYTES as u64 || generation == 0 {
        return SubmitResult::Ready((INVALID as i32, 0));
    }
    let Ok(token) = runtime::next_service_wait_token()
    else { return SubmitResult::Ready((RESOURCES as i32, 0)); };
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    if rows.try_reserve(1).is_err() {
        return SubmitResult::Ready((RESOURCES as i32, 0));
    }
    rows.push(Work {
        route, dispatch, reply, token, caller, reference: None, source, reader,
        packet, length, generation, captured: None, boot_name: None, closure: None,
        entered_effect: false,
        phase: Phase::Capture, status: 0, module: 0, indeterminate: false,
    });
    if runtime::park_retained_service(route, token).is_err() {
        rows.pop().expect("unparked GDI image owner");
        return SubmitResult::Ready((RESOURCES as i32, 0));
    }
    NEXT_RETRY.store(crate::monotonic_time_100ns(), Ordering::Release);
    SubmitResult::Deferred
}

pub(crate) fn next_deadline() -> Option<u64> {
    // An uncertain native effect must keep its owner, but cannot make autonomous progress.
    // Other queued requests remain eligible while an indeterminate owner is retained.
    unsafe { (&*core::ptr::addr_of!(WORK)).iter().any(|work| !work.indeterminate) }
        .then(|| NEXT_RETRY.load(Ordering::Acquire))
}

pub(crate) fn has_outstanding() -> bool {
    ACTIVE.load(Ordering::Acquire)
        || unsafe { !(&*core::ptr::addr_of!(WORK)).is_empty() }
}

pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}

enum Step { Progress, Wait, Finished }

impl Work {
    unsafe fn finish_cancelled(&mut self, handler: &mut ExecNtHandler) -> Step {
        if runtime::acknowledge_retained_service_cancellation(
            self.route, self.dispatch, self.reply, self.token,
        ).is_err() {
            self.indeterminate = true;
            return Step::Wait;
        }
        if let Some(mut reference) = self.reference.take() {
            reference.release(&mut handler.pm)
                .expect("cancelled GDI provider requestor retirement");
        }
        // The native mapping and load reference have no teardown operation yet. Keep their
        // exact provider/image owner after the Call is cancelled, without arming a retry timer.
        if self.closure.as_ref().is_some_and(MountedImageClosure::mapped_effect)
            || self.module != 0 || self.entered_effect
        {
            self.indeterminate = true;
            return Step::Wait;
        }
        Step::Finished
    }

    unsafe fn advance(&mut self, handler: &mut ExecNtHandler) -> Step {
        if self.indeterminate { return Step::Wait; }
        let cancelled = runtime::retained_service_cancelled(
            self.route, self.dispatch, self.reply, self.token,
        );
        if cancelled {
            match self.phase {
                Phase::Capture | Phase::WaitNative => {
                    self.status = CANCELLED as i32;
                    self.phase = Phase::ReadyReply;
                    return Step::Progress;
                }
                Phase::Acquire if !self.closure.as_ref().is_some_and(MountedImageClosure::reading) => {
                    if let Some(closure) = self.closure.as_mut() {
                        closure.abandon_pending_map(self.source.pml4);
                    }
                    self.status = CANCELLED as i32;
                    self.phase = Phase::ReadyReply;
                    return Step::Progress;
                }
                Phase::ReadyReply | Phase::ReplyEntered => {
                    return self.finish_cancelled(handler);
                }
                // The mounted File owner must drain its exact I/O first.
                Phase::Acquire => self.closure.as_mut()
                    .expect("Acquire owns its mounted image closure").request_cancel(),
            }
        }
        if self.reference.is_none()
            && matches!(self.phase, Phase::Capture | Phase::WaitNative | Phase::Acquire)
        {
            match handler.pm.reference_native_requestor(self.caller) {
                Ok(reference) => self.reference = Some(reference),
                Err(status) => {
                    self.status = status as i32;
                    self.phase = Phase::ReadyReply;
                    return Step::Progress;
                }
            }
        }
        // The saved physical source and packet generation are authority for the first copy.
        // After Reply entry, only the exact saved route/dispatch/Reply/token may retire it;
        // revalidating a live packet then could strand a committed acknowledgement.
        if !cancelled && matches!(self.phase, Phase::Capture | Phase::WaitNative | Phase::Acquire)
            && (runtime::physical_source(self.route).ok() != Some(self.source)
            || !matches!(self.source.domain, PhysicalDomain::Provider { domain, .. }
                if crate::win32k_provider_domain_is_current(domain)))
        {
            self.indeterminate = true;
            return Step::Wait;
        }
        if !cancelled && matches!(self.phase, Phase::WaitNative | Phase::Acquire) {
            let lease = self.captured.expect("mapped GDI image work owns its exact packet lease");
            match win32k_subsystem::try_provider_pool_packet_lease_live(lease) {
                Ok(true) => {},
                Ok(false) | Err(win32k_subsystem::RootPoolError::InvalidIdentity) => {
                    self.indeterminate = true;
                    return Step::Wait;
                }
                Err(win32k_subsystem::RootPoolError::BusyNoEffect) => return Step::Wait,
                Err(_) => {
                    self.indeterminate = true;
                    return Step::Wait;
                }
            }
        }
        match &mut self.phase {
            Phase::Capture => {
                use nt_pe_loader::system_image_request::{self, Request};
                match win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
                    self.packet, self.length as usize, self.generation,
                ) {
                    Ok((lease, bytes)) => {
                        let Some(request) = system_image_request::decode(&bytes) else {
                            self.status = INVALID as i32;
                            self.phase = Phase::ReadyReply;
                            return Step::Progress;
                        };
                        self.captured = Some(lease);
                        match request {
                            Request::Load(root) => {
                                match self.reader {
                                    nt_fs::InstalledImageReader::BootReader => {
                                        self.boot_name = Some(root);
                                        self.phase = Phase::Acquire;
                                    }
                                    nt_fs::InstalledImageReader::MountedVolume => {
                                        let Ok(closure) = MountedImageClosure::new(&root) else {
                                            self.status = INVALID as i32;
                                            self.phase = Phase::ReadyReply;
                                            return Step::Progress;
                                        };
                                        self.closure = Some(closure);
                                        self.phase = Phase::WaitNative;
                                    }
                                }
                            }
                            Request::Unload(handle) => {
                                // The load-reference mutation has no rollback operation. A
                                // cancellation after entry retains this exact work for audit.
                                self.entered_effect = true;
                                self.status = win32k_glue::image_loader::unload(handle);
                                self.phase = Phase::ReadyReply;
                            }
                        }
                        Step::Progress
                    }
                    Err(win32k_subsystem::RootPoolError::BusyNoEffect) => Step::Wait,
                    Err(win32k_subsystem::RootPoolError::InvalidIdentity) => {
                        self.status = INVALID as i32;
                        self.phase = Phase::ReadyReply;
                        Step::Progress
                    }
                    Err(win32k_subsystem::RootPoolError::InsufficientResources) => {
                        self.status = RESOURCES as i32;
                        self.phase = Phase::ReadyReply;
                        Step::Progress
                    }
                    Err(win32k_subsystem::RootPoolError::Indeterminate) => {
                        self.indeterminate = true;
                        Step::Wait
                    }
                }
            }
            Phase::WaitNative => {
                if cancelled {
                    self.status = CANCELLED as i32;
                    self.phase = Phase::ReadyReply;
                    return Step::Progress;
                }
                let route = crate::fs_loader::exec_fs_mount_identity().and_then(
                    crate::fs_loader::exec_block_route_kind,
                );
                if route == Some(nt_fs::BlockSourceKind::Native) {
                    self.phase = Phase::Acquire;
                    Step::Progress
                } else {
                    Step::Wait
                }
            }
            Phase::Acquire if self.boot_name.is_some() => {
                if self.source.pml4 == 0 {
                    self.status = 0xc000_00a3u32 as i32;
                    self.phase = Phase::ReadyReply;
                    return Step::Progress;
                }
                // A dependency may map before a later pool refusal. Retain this exact owner
                // across Busy and cancellation once loading has been entered.
                self.entered_effect = true;
                let name = self.boot_name.as_ref().expect("BootReader GDI image name");
                let Ok((status, module)) = win32k_glue::image_loader::load_boot_and_publish(
                    name, self.source.pml4,
                ) else { return Step::Wait; };
                self.status = status;
                self.module = module;
                self.phase = Phase::ReadyReply;
                Step::Progress
            }
            Phase::Acquire => match self.closure.as_mut()
                .expect("Acquire owns its mounted image closure").advance(self.source.pml4) {
                ClosureStep::Progress => Step::Progress,
                ClosureStep::Wait => Step::Wait,
                ClosureStep::Indeterminate => {
                    self.indeterminate = true;
                    Step::Wait
                }
                ClosureStep::Failed(status) => {
                    self.status = status as i32;
                    self.phase = Phase::ReadyReply;
                    Step::Progress
                }
                ClosureStep::Mapped => {
                    let Ok((status, module)) = win32k_glue::image_loader::load_catalog_and_publish(
                        self.closure.as_ref().expect("mapped GDI closure").root(),
                        self.source.pml4,
                        self.closure.as_ref().expect("mapped GDI closure").catalog(),
                    ) else { return Step::Wait; };
                    self.status = status;
                    self.module = module;
                    self.phase = Phase::ReadyReply;
                    Step::Progress
                }
            },
            Phase::ReadyReply => {
                if runtime::retained_service_cancelled(
                    self.route, self.dispatch, self.reply, self.token,
                ) {
                    return self.finish_cancelled(handler);
                }
                if self.reference.as_ref().is_some_and(|reference|
                    reference.validate(&handler.pm).is_err())
                {
                    self.status = CANCELLED as i32;
                    self.module = 0;
                }
                self.phase = Phase::ReplyEntered;
                if runtime::wake_gdi_image_service(
                    self.route, self.dispatch, self.reply, self.token,
                    self.status, self.module,
                ).is_err() && matches!(runtime::retained_service_reply_not_entered(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    self.phase = Phase::ReadyReply;
                    return Step::Wait;
                }
                Step::Progress
            }
            Phase::ReplyEntered => {
                if !matches!(runtime::reconcile_retained_service_reply(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    if runtime::retained_service_cancelled(
                        self.route, self.dispatch, self.reply, self.token,
                    ) {
                        return self.finish_cancelled(handler);
                    }
                    return Step::Wait;
                }
                runtime::retire_stopped_acknowledged_retained_service(
                    self.route, self.dispatch, self.reply, self.token,
                ).expect("acknowledged GDI provider Reply retirement");
                if let Some(reference) = self.reference.as_mut() {
                    reference.release(&mut handler.pm)
                        .expect("acknowledged GDI provider requestor retirement");
                }
                Step::Finished
            }
        }
    }
}

pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) -> bool {
    if ACTIVE.swap(true, Ordering::AcqRel) { return false; }
    let _durable = allocator::enter_durable();
    let mut work = {
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        if rows.is_empty() {
            ACTIVE.store(false, Ordering::Release);
            return false;
        }
        rows.remove(0)
    };
    let mut progressed = false;
    let mut finished = false;
    for _ in 0..8 {
        match work.advance(handler) {
            Step::Progress => progressed = true,
            Step::Finished => { progressed = true; finished = true; break; }
            Step::Wait => break,
        }
    }
    if !finished { (&mut *core::ptr::addr_of_mut!(WORK)).push(work); }
    NEXT_RETRY.store(crate::monotonic_time_100ns().saturating_add(RETRY_100NS), Ordering::Release);
    ACTIVE.store(false, Ordering::Release);
    progressed
}
