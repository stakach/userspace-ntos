//! Authenticated native win32k process query and exact shared-pool response publication.

use super::*;
use crate::process_information_bridge::{
    decode_request, encode_response, HEADER_SIZE, MAX_OUTPUT_BYTES,
};
use crate::process_information_capture::{capture_process_information, ProcessImageEvidence};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spawn_hosts::shared_ingress::owner::runtime;

const INVALID_HANDLE: u32 = nt_process::STATUS_INVALID_HANDLE;
const INVALID_PARAMETER: u32 = nt_process::STATUS_INVALID_PARAMETER;
const DEVICE_NOT_READY: u32 = 0xC000_00A3;
const RESOURCES: u32 = nt_process::STATUS_INSUFFICIENT_RESOURCES;
const RETRY_100NS: u64 = 1_000_000;

pub(crate) enum ProcessQuerySubmit {
    Ready(i32),
    Deferred,
}

struct Packet {
    lease: win32k_subsystem::ProviderPoolPacketLease,
    bytes: Vec<u8>,
    pin: win32k_subsystem::SharedPoolPin,
}

enum Phase {
    Capture,
    Publish,
    Release,
    ReadyReply,
    ReplyEntered,
}

struct Work {
    channel: spawn_hosts::PumpChannel,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    source: runtime::PhysicalSource,
    reply: u64,
    token: u64,
    badge: u64,
    mi: u64,
    address: u64,
    length: u64,
    generation: u64,
    packet: Option<Packet>,
    phase: Phase,
    status: i32,
    indeterminate: bool,
}

// Submission runs inside the root executor's component pump; redrive runs in that same root
// executor's maintenance pass. The passive worker does not enter either path (#382).
static mut WORK: Vec<Work> = Vec::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT_RETRY: AtomicU64 = AtomicU64::new(0);

enum Step { Progress, Wait, Finished }

impl Work {
    unsafe fn cancel(&mut self) -> Step {
        if runtime::acknowledge_retained_service_cancellation(
            self.route, self.dispatch, self.reply, self.token,
        ).is_err() {
            self.indeterminate = true;
            return Step::Wait;
        }
        Step::Finished
    }

    unsafe fn advance(&mut self, handler: &ExecNtHandler) -> Step {
        if self.indeterminate { return Step::Wait; }
        let cancelled = runtime::retained_service_cancelled(
            self.route, self.dispatch, self.reply, self.token,
        );
        if cancelled {
            match self.phase {
                Phase::Capture | Phase::ReadyReply | Phase::ReplyEntered => return self.cancel(),
                Phase::Publish => {
                    // No publication has entered. Retire only the exact acquired pin.
                    self.phase = Phase::Release;
                }
                Phase::Release => {}
            }
        }
        // After Reply entry the lane may already have advanced. The retained wait, not the
        // current lane binding, is authority for acknowledgement and semantic retirement.
        if !matches!(self.phase, Phase::ReplyEntered)
            && (runtime::physical_source(self.route).ok() != Some(self.source)
                || runtime::dispatch(self.route).ok() != Some(self.dispatch)
                || runtime::current_reply(self.route).ok() != Some(self.reply))
        {
            self.indeterminate = true;
            return Step::Wait;
        }
        match self.phase {
            Phase::Capture => {
                if self.badge != self.route.badge()
                    || self.mi != ((win32k_subsystem::W32_PROCESS_QUERY_LABEL << 12) | 4)
                {
                    self.indeterminate = true;
                    return Step::Wait;
                }
                // The initiating scope owns the caller reference through this parked job.
                // Resolve its original dispatch instead of asking for a fresh caller scope.
                let caller = match crate::provider_registry_caller::resolve_retained(
                    self.route, self.dispatch, self.channel.pml4,
                ) {
                    Ok(caller) => caller,
                    Err(status) => {
                        self.status = status as i32;
                        self.phase = Phase::ReadyReply;
                        return Step::Progress;
                    }
                };
                let Some(logical) = self.channel.logical_caller else {
                    self.status = INVALID_HANDLE as i32;
                    self.phase = Phase::ReadyReply;
                    return Step::Progress;
                };
                if caller.effective_process() != logical.thread().process_id()
                    || !validate_provider_logical_caller(logical)
                {
                    self.status = INVALID_HANDLE as i32;
                    self.phase = Phase::ReadyReply;
                    return Step::Progress;
                }
                let Some(effective) = crate::win32k_glue::current_query_process(
                    logical, self.channel.pml4,
                ) else {
                    self.status = INVALID_HANDLE as i32;
                    self.phase = Phase::ReadyReply;
                    return Step::Progress;
                };
                if handler.hosted_process_generation(effective.pi) != Some(
                    match effective.process.generation {
                        nt_user_host::process_identity::ProcessGeneration::Hosted(generation) => generation,
                        _ => {
                            self.status = INVALID_HANDLE as i32;
                            self.phase = Phase::ReadyReply;
                            return Step::Progress;
                        }
                    }
                ) || handler.pm_pid_for_pi(effective.pi) != Some(effective.process.pid) {
                    self.status = INVALID_HANDLE as i32;
                    self.phase = Phase::ReadyReply;
                    return Step::Progress;
                }
                let (lease, mut bytes, pin) = match win32k_subsystem::
                    try_capture_and_pin_root_provider_pool_packet(
                        self.address, self.length as usize, self.generation,
                    ) {
                    Ok(packet) => packet,
                    Err(win32k_subsystem::RootPoolError::BusyNoEffect) => return Step::Wait,
                    Err(win32k_subsystem::RootPoolError::InvalidIdentity) => {
                        self.status = INVALID_HANDLE as i32;
                        self.phase = Phase::ReadyReply;
                        return Step::Progress;
                    }
                    Err(win32k_subsystem::RootPoolError::InsufficientResources) => {
                        self.status = RESOURCES as i32;
                        self.phase = Phase::ReadyReply;
                        return Step::Progress;
                    }
                    Err(win32k_subsystem::RootPoolError::Indeterminate) => {
                        self.indeterminate = true;
                        return Step::Wait;
                    }
                };
                let status = (|| {
                    let request = decode_request(&bytes).map_err(|_| INVALID_PARAMETER)?;
                    let captured = capture_process_information(
                        &handler.pm,
                        effective.process.pid,
                        request.handle,
                        request.class,
                        request.output_address,
                        request.output_length,
                        |target_pid| image_evidence_for_process(handler, target_pid),
                    );
                    encode_response(
                        &mut bytes, request, captured.status, captured.return_length,
                        &captured.bytes,
                    ).map_err(|_| INVALID_PARAMETER)?;
                    Ok::<(), u32>(())
                })();
                self.packet = Some(Packet { lease, bytes, pin });
                match status {
                    Ok(()) => self.phase = Phase::Publish,
                    Err(status) => {
                        self.status = status as i32;
                        self.phase = Phase::Release;
                    }
                }
                Step::Progress
            }
            Phase::Publish => {
                let packet = self.packet.as_ref().expect("captured process query packet");
                match win32k_subsystem::try_publish_root_provider_pool_packet(
                    packet.lease, &packet.bytes,
                ) {
                    Ok(()) => {
                        self.phase = Phase::Release;
                        Step::Progress
                    }
                    Err(win32k_subsystem::RootPoolError::BusyNoEffect) => Step::Wait,
                    Err(_) => {
                        // The response may have touched shared memory. Keep the exact pin.
                        self.indeterminate = true;
                        Step::Wait
                    }
                }
            }
            Phase::Release => {
                let packet = self.packet.as_ref().expect("pinned process query packet");
                match win32k_subsystem::try_release_root_provider_pool_packet_pin(
                    packet.lease, packet.pin,
                ) {
                    Ok(()) => {
                        self.packet = None;
                        self.phase = Phase::ReadyReply;
                        Step::Progress
                    }
                    Err(win32k_subsystem::RootPoolError::BusyNoEffect) => Step::Wait,
                    Err(_) => {
                        // An uncertain release does not authorize another release or packet reuse.
                        self.indeterminate = true;
                        Step::Wait
                    }
                }
            }
            Phase::ReadyReply => {
                if cancelled { return self.cancel(); }
                self.phase = Phase::ReplyEntered;
                if runtime::wake_service(
                    self.route, self.dispatch, self.reply, self.token, self.status,
                ).is_err() && matches!(runtime::retained_service_reply_not_entered(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    self.phase = Phase::ReadyReply;
                    return Step::Wait;
                }
                Step::Progress
            }
            Phase::ReplyEntered => {
                if cancelled { return self.cancel(); }
                if !matches!(runtime::reconcile_retained_service_reply(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    return Step::Wait;
                }
                runtime::retire_stopped_acknowledged_retained_service(
                    self.route, self.dispatch, self.reply, self.token,
                ).expect("acknowledged process query Reply retirement");
                Step::Finished
            }
        }
    }
}

pub(crate) fn next_deadline() -> Option<u64> {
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

pub(crate) unsafe fn redrive(handler: &ExecNtHandler) -> bool {
    if ACTIVE.swap(true, Ordering::AcqRel) { return false; }
    let _durable = crate::allocator::enter_durable();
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

/// The stack sizes, committed and reserved, in the headers of a process's image.
pub(crate) unsafe fn image_stack_sizes(
    handler: &ExecNtHandler,
    pid: nt_process::ProcessId,
) -> Option<(u64, u64)> {
    let information = image_evidence_for_process(handler, pid)?.image_information;
    let size = |offset| u64::from_le_bytes(information[offset..offset + 8].try_into().unwrap());
    Some((size(0x18), size(0x10)))
}

unsafe fn image_evidence_for_process<'a>(
    handler: &'a ExecNtHandler,
    target_pid: nt_process::ProcessId,
) -> Option<ProcessImageEvidence<'a>> {
    let mut selected = None;
    for pi in 0..MAX_PI {
        if handler.pm_pid_for_pi(pi) == Some(target_pid) {
            if selected.replace(pi).is_some() {
                return None;
            }
        }
    }
    let pi = selected?;
    let image = handler.hosted_process_image(pi)?;
    let generation = handler.hosted_process_generation(pi)?;
    if generation == 0 || image.pi != pi || image.generation != generation || image.top_badge == 0 {
        return None;
    }
    let ctx = handler.loop_ctx?.for_process(pi)?;
    if ctx.owner_pid != target_pid || ctx.owner_generation != generation {
        return None;
    }
    let _reader = crate::hosted_loaded_images::HostedImageReadScope::capture(
        ctx.hosted_loaded_images,
        nt_exe_image::SpawnTarget::from_image(image),
    ).ok()?;
    let (pe, _) = (&*ctx.hosted_loaded_images).pe_and_pool_for_image(image)?;
    let image_size = pe.size_of_image();
    let file_size = u32::try_from(pe.bytes().len()).ok()?;
    let (subsystem_major, subsystem_minor) = pe.subsystem_version();
    let mut information = nt_dll_registry::image_info(
        ctx.img_base,
        pe.entry_point_rva(),
        image_size,
        false,
    );
    information[0x10..0x18].copy_from_slice(&pe.size_of_stack_reserve().to_le_bytes());
    information[0x18..0x20].copy_from_slice(&pe.size_of_stack_commit().to_le_bytes());
    information[0x20..0x24].copy_from_slice(&(pe.subsystem() as u32).to_le_bytes());
    information[0x24..0x26].copy_from_slice(&subsystem_minor.to_le_bytes());
    information[0x26..0x28].copy_from_slice(&subsystem_major.to_le_bytes());
    information[0x38..0x3c].copy_from_slice(&file_size.to_le_bytes());
    Some(ProcessImageEvidence {
        process_id: target_pid,
        image,
        dos_path: unsafe { handler.process_dos_image_path(target_pid) },
        image_information: information,
    })
}

/// The pump owns the reply cap and has already authenticated the physical badge. This service
/// binds it again to the exact native caller, selected attach owner, and pool allocation identity.
pub(crate) unsafe fn service_win32k_process_query_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet: u64,
    packet_length: u64,
    packet_generation: u64,
    reserved2: u64,
) -> ProcessQuerySubmit {
    let reject = |status: u32| ProcessQuerySubmit::Ready(status as i32);
    if packet_generation == 0
        || reserved2 != 0
        || packet_length < HEADER_SIZE as u64
        || packet_length > (HEADER_SIZE + MAX_OUTPUT_BYTES) as u64
    {
        return reject(INVALID_PARAMETER);
    }
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi,
        (win32k_subsystem::W32_PROCESS_QUERY_LABEL << 12) | 4,
    ) {
        Ok(owner) => owner,
        Err(status) => return reject(status),
    };
    if crate::provider_service_ingress::physical_win32k_provider(channel, route, dispatch).is_err() {
        return reject(INVALID_HANDLE);
    }
    let Some(logical) = channel.logical_caller else { return reject(INVALID_HANDLE); };
    if caller.effective_process() != logical.thread().process_id()
        || !validate_provider_logical_caller(logical)
    {
        return reject(INVALID_HANDLE);
    }
    let Some(effective) = crate::win32k_glue::current_query_process(logical, channel.pml4) else {
        return reject(INVALID_HANDLE);
    };
    let handler_ptr = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler_ptr.is_null() {
        return reject(DEVICE_NOT_READY);
    }
    let handler = &*handler_ptr;
    if handler.hosted_process_generation(effective.pi) != Some(match effective.process.generation {
        nt_user_host::process_identity::ProcessGeneration::Hosted(generation) => generation,
        _ => return reject(INVALID_HANDLE),
    }) || handler.pm_pid_for_pi(effective.pi) != Some(effective.process.pid)
    {
        return reject(INVALID_HANDLE);
    }
    // Reserve the semantic row and physical wait before any pin, copy, or reply effect. Its
    // exact packet generation is checked again under one nonblocking lock in the root pass.
    let source = match runtime::physical_source(route) {
        Ok(source) if source.tcb == channel.tcb && source.pml4 == channel.pml4 => source,
        _ => return reject(INVALID_HANDLE),
    };
    let token = match runtime::next_service_wait_token() {
        Ok(token) => token,
        Err(_) => return reject(RESOURCES),
    };
    let _durable = crate::allocator::enter_durable();
    if (&mut *core::ptr::addr_of_mut!(WORK)).try_reserve(1).is_err() {
        return reject(RESOURCES);
    }
    if runtime::park_retained_service(route, token).is_err() {
        return reject(RESOURCES);
    }
    (&mut *core::ptr::addr_of_mut!(WORK)).push(Work {
        channel: *channel, route, dispatch, source, reply: reply_cap, token, badge, mi,
        address: packet, length: packet_length, generation: packet_generation,
        packet: None, phase: Phase::Capture, status: 0, indeterminate: false,
    });
    NEXT_RETRY.store(crate::monotonic_time_100ns(), Ordering::Release);
    ProcessQuerySubmit::Deferred
}
