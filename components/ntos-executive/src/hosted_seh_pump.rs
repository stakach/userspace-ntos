//! One-shot native SEH exchanges retained inside the owning hosted IRP pump.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity};
use nt_unwind::{
    exception_walk::{
        FirstRaiseStep, HandlerContexts, HandlerInvocation, SecondChanceReason, SuspendedDispatch,
        WalkOutcome, WalkStep,
    },
    hardware_fault,
    raw_context::RawContext,
    seh_handler_packet::SehHandlerPacket,
    seh_transport::{SehCall, SehCommand, SehSecondChanceReason},
};

use super::PumpChannel;
use crate::driver_launch::{hosted_exception_stack as stack, hosted_seh_linkage};

fn linkage_for_channel(
    channel: &PumpChannel,
    reply: u64,
) -> Option<nt_unwind::seh_linkage_image::SehLinkageImage> {
    match channel.caps.kind {
        crate::spawn_hosts::ReqKind::Irp => hosted_seh_linkage(channel, reply),
        crate::spawn_hosts::ReqKind::Syscall => crate::win32k_seh_image::linkage(channel, reply),
        _ => None,
    }
}

static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

const STATUS_CANT_WAIT: u32 = 0xc000_00d8;

const RETAINED_SLOTS: usize = 128;

struct RetainedSlot {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    pump: Option<SehPump>,
}

static mut RETAINED: [Option<RetainedSlot>; RETAINED_SLOTS] = [const { None }; RETAINED_SLOTS];

pub(super) struct SehLease {
    slot: usize,
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    pub(super) pump: SehPump,
}

fn physical_key(channel: &PumpChannel, reply: u64) -> Option<(PeerRoute, LaneDispatchIdentity)> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let route = unsafe { runtime::channel_route(channel).ok()?? };
    if unsafe { runtime::current_reply(route).ok()? } != reply {
        return None;
    }
    Some((route, unsafe { runtime::dispatch(route).ok()? }))
}

impl SehLease {
    /// An active slot is reserved before sending the dispatch reply. Resumes may take only the
    /// exact retained route, dispatch generation and Reply; a fresh nested invocation on that
    /// same physical lane cannot silently replace an ancestor's exception state.
    pub(super) fn claim(channel: &PumpChannel, reply: u64, resume: bool) -> Option<Self> {
        let (route, dispatch) = physical_key(channel, reply)?;
        let slots = unsafe { &mut *core::ptr::addr_of_mut!(RETAINED) };
        if let Some((slot, record)) = slots.iter_mut().enumerate().find_map(|(slot, record)| {
            record.as_mut().filter(|record| record.route == route).map(|record| (slot, record))
        }) {
            if !resume || record.dispatch != dispatch || record.reply != reply {
                return None;
            }
            return Some(Self { slot, route, dispatch, pump: record.pump.take()? });
        }
        let slot = slots.iter().position(Option::is_none)?;
        slots[slot] = Some(RetainedSlot { route, dispatch, reply, pump: None });
        Some(Self { slot, route, dispatch, pump: SehPump::new() })
    }

    pub(super) fn finish(&mut self, channel: &PumpChannel, reply: u64, suspended: bool) -> bool {
        let slots = unsafe { &mut *core::ptr::addr_of_mut!(RETAINED) };
        let Some(record) = slots.get_mut(self.slot).and_then(Option::as_mut) else {
            return false;
        };
        if record.route != self.route || record.dispatch != self.dispatch || record.pump.is_some() {
            return false;
        }
        if self.pump.retained() {
            // On a wall the same owner is retained for quarantine, not dropped. No continuation
            // may take it unless a later exact physical resume is explicitly admitted.
            record.reply = reply;
            record.pump = Some(core::mem::replace(&mut self.pump, SehPump::new()));
            return !suspended || physical_key(channel, reply) == Some((self.route, self.dispatch));
        }
        slots[self.slot] = None;
        true
    }
}

enum Phase {
    Prepare(HandlerInvocation),
    Result {
        invocation: HandlerInvocation,
        expected: SehHandlerPacket,
        packet_va: u64,
    },
}

struct Active {
    token: u64,
    captured: RawContext,
    phase: Option<Phase>,
    packet_va: u64,
    restored_rsp: Option<u64>,
    win32k_receipt: Option<Win32kFaultReceipt>,
    handled_restore_code: Option<u32>,
}

/// Why a component thread's instruction faulted.
#[derive(Clone, Copy)]
pub(super) enum CpuFault {
    /// The access itself is an exception.
    Exception,
    /// The page is being read and the instruction can be repeated.
    PageAway,
    /// The page could not be read.
    PageFailed(u32),
}

enum PendingStep {
    Exception(nt_unwind::seh_linkage_image::SehRaiseFirstPass),
    /// Wait for the page, or raise `error` if the thread cannot wait.
    PageAway {
        captured: RawContext,
        error: nt_unwind::ExceptionRecord,
    },
}

struct PendingCpuFault {
    token: u64,
    source: stack::FaultSourceIdentity,
    first: PendingStep,
    entry_rsp: u64,
    win32k_receipt: Option<Win32kFaultReceipt>,
}

/// An observation of one admitted physical win32k fault, retained with its SEH token. Select
/// only the fixture's invalid-address fault inside the admitted ProbeForWrite frame.
#[derive(Clone, Copy)]
struct Win32kFaultReceipt {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    tcb: u64,
    reply: u64,
    badge: u64,
    rip: u64,
    address: u64,
}

impl Win32kFaultReceipt {
    fn select(
        source: stack::FaultSourceIdentity,
        linkage: nt_unwind::seh_linkage_image::SehLinkageImage,
        reply: u64,
        badge: u64,
        rip: u64,
        address: u64,
        code: u32,
    ) -> Option<Self> {
        if !cfg!(feature = "win32k-seh-probe-receipt") {
            return None;
        }
        let stack::FaultSourceIdentity::Win32k { route, dispatch, tcb } = source else {
            return None;
        };
        // SehUnwind immediately follows SehProbeForWrite in the verified source-built PE.
        // ProbeForRead is later, so using it as the bound would also admit unwind faults.
        if linkage.probe_for_write_va >= linkage.legacy_unwind_va
            || address != 0x8
            || code != 0xc000_0005
            || rip < linkage.probe_for_write_va
            || rip >= linkage.legacy_unwind_va
        {
            return None;
        }
        Some(Self { route, dispatch, tcb, reply, badge, rip, address })
    }

    fn exact(&self, channel: &PumpChannel, reply: u64, badge: u64) -> bool {
        channel.tcb == self.tcb
            && reply == self.reply
            && badge == self.badge
            && physical_key(channel, reply) == Some((self.route, self.dispatch))
    }

    fn trace(&self, phase: &[u8], token: u64, code: u32, context_va: Option<u64>) {
        let peer = self.route.identity();
        crate::print_str(b"[win32k-seh-probe] phase=");
        crate::print_str(phase);
        crate::print_str(b" token=");
        crate::print_u64(token);
        crate::print_str(b" domain/gen=");
        crate::print_u64(peer.domain);
        crate::print_str(b"/");
        crate::print_u64(peer.domain_generation);
        crate::print_str(b" lane/gen=");
        crate::print_u64(peer.lane.index as u64);
        crate::print_str(b"/");
        crate::print_u64(peer.lane.generation);
        crate::print_str(b" dispatch=");
        crate::print_u64(self.dispatch.epoch());
        crate::print_str(b" tcb=");
        crate::print_u64(self.tcb);
        crate::print_str(b" reply=");
        crate::print_u64(self.reply);
        crate::print_str(b" badge=");
        crate::print_u64(self.badge);
        crate::print_str(b" rip=");
        crate::print_hex_u64(self.rip);
        crate::print_str(b" address=");
        crate::print_hex_u64(self.address);
        crate::print_str(b" code=");
        crate::print_hex(code);
        if let Some(context_va) = context_va {
            crate::print_str(b" context=");
            crate::print_hex_u64(context_va);
        }
        crate::print_str(b"\n");
    }
}

fn first_step_code(step: &FirstRaiseStep) -> u32 {
    match step {
        FirstRaiseStep::Invoke(invocation) => invocation.exception.code,
        FirstRaiseStep::Complete(outcome) => match outcome {
            WalkOutcome::Handled { exception, .. }
            | WalkOutcome::Unhandled { exception, .. }
            | WalkOutcome::TargetReached { exception, .. }
            | WalkOutcome::SecondChance { exception, .. } => exception.code,
        },
    }
}

impl Active {
    fn restore(
        &mut self,
        channel: &PumpChannel,
        reply: u64,
        badge: u64,
        context: nt_unwind::Context,
    ) -> Option<(SehCommand, bool)> {
        let context_va = stack::publish_restore_context(
            channel,
            reply,
            badge,
            self.packet_va,
            &self.captured,
            context,
        )?
        .ok()?;
        self.restored_rsp = Some(context.rsp());
        Some((SehCommand::Restore { token: self.token, context_va }, false))
    }

    /// This receipt describes a checked restore command that is about to be returned; only the
    /// fixture's subsequent user-mode return proves that the native context restore executed.
    fn trace_handled_restore(
        &self,
        channel: &PumpChannel,
        reply: u64,
        badge: u64,
        command: &SehCommand,
    ) {
        let (Some(receipt), Some(code), SehCommand::Restore { token, context_va }) =
            (self.win32k_receipt, self.handled_restore_code, command)
        else {
            return;
        };
        if receipt.exact(channel, reply, badge) && *token == self.token {
            receipt.trace(b"handled-restore-intent", self.token, code, Some(*context_va));
        }
    }

    fn accept_step(
        &mut self,
        channel: &PumpChannel,
        reply: u64,
        badge: u64,
        step: FirstRaiseStep,
    ) -> Option<(SehCommand, bool)> {
        match step {
            FirstRaiseStep::Invoke(invocation) => {
                self.phase = Some(Phase::Prepare(invocation));
                Some((SehCommand::Prepare { token: self.token }, true))
            }
            FirstRaiseStep::Complete(WalkOutcome::Handled { exception, context }) => {
                let command = self.restore(channel, reply, badge, context)?;
                self.handled_restore_code = Some(exception.code);
                Some(command)
            }
            FirstRaiseStep::Complete(WalkOutcome::TargetReached { exception, context }) => {
                let command = self.restore(channel, reply, badge, context)?;
                self.handled_restore_code = Some(exception.code);
                Some(command)
            }
            FirstRaiseStep::Complete(WalkOutcome::Unhandled { exception, .. }) => Some((
                SehCommand::SecondChance {
                    token: self.token,
                    code: exception.code,
                    address: exception.address,
                    reason: SehSecondChanceReason::Unhandled,
                },
                false,
            )),
            FirstRaiseStep::Complete(WalkOutcome::SecondChance {
                exception, reason, ..
            }) => Some((
                SehCommand::SecondChance {
                    token: self.token,
                    code: exception.code,
                    address: exception.address,
                    reason: match reason {
                        SecondChanceReason::ExitUnwind => SehSecondChanceReason::ExitUnwind,
                        SecondChanceReason::TargetNotFound => SehSecondChanceReason::TargetNotFound,
                    },
                },
                false,
            )),
        }
    }
}

pub(super) struct SehPump {
    active: Vec<Active>,
    pending_cpu_fault: Option<PendingCpuFault>,
}

impl SehPump {
    pub(super) const fn new() -> Self {
        Self { active: Vec::new(), pending_cpu_fault: None }
    }

    pub(super) fn retained(&self) -> bool {
        !self.active.is_empty() || self.pending_cpu_fault.is_some()
    }

    /// The dispatches whose language handler is running, innermost last. An exception or unwind
    /// that starts in such a handler continues in the context its dispatch interrupted.
    fn suspended(&self) -> Option<Vec<SuspendedDispatch>> {
        let mut suspended = Vec::new();
        suspended.try_reserve_exact(self.active.len()).ok()?;
        suspended.extend(self.active.iter().filter_map(|active| match active.phase {
            Some(Phase::Result { packet_va, .. }) => Some(SuspendedDispatch {
                packet: packet_va,
                interrupted: active.captured.to_context(),
            }),
            _ => None,
        }));
        Some(suspended)
    }

    /// Preserve fault ownership before any TCB mutation. The original fault Reply remains bound
    /// until the caller installs this continuation and acknowledges it exactly once.
    pub(super) fn begin_cpu_fault(
        &mut self,
        channel: &PumpChannel,
        reply: u64,
        badge: u64,
        label: u64,
        words: [u64; 5],
        fault: CpuFault,
    ) -> bool {
        if self.pending_cpu_fault.is_some() || self.active.len() >= 64 {
            super::trace_win32k_root_probe_fault(
                channel, reply, badge, words[0], words[1], b"seh-busy", self.active.len() as u64,
            );
            return false;
        }
        let Some(suspended) = self.suspended() else {
            return false;
        };
        let Some(captured) = stack::capture_cpu_fault(channel, reply, badge, label, words) else {
            super::trace_win32k_root_probe_fault(
                channel, reply, badge, words[0], words[1], b"capture-refused", 0,
            );
            return false;
        };
        let step = match fault {
            CpuFault::PageAway => Some(PendingStep::PageAway {
                captured: captured.raw,
                error: hardware_fault::in_page_error(captured.exception, STATUS_CANT_WAIT),
            }),
            CpuFault::Exception | CpuFault::PageFailed(_) => {
                let exception = match fault {
                    CpuFault::PageFailed(status) => {
                        hardware_fault::in_page_error(captured.exception, status)
                    }
                    _ => captured.exception,
                };
                stack::walk_cpu_fault(channel, reply, badge, captured.raw, exception, suspended)
                    .map(PendingStep::Exception)
            }
        };
        let Some(first) = step else {
            super::trace_win32k_root_probe_fault(
                channel, reply, badge, words[0], words[1], b"walk-refused", 0,
            );
            return false;
        };
        let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        if token == 0 {
            return false;
        }
        let source = captured.source;
        let fault_code = match &first {
            PendingStep::Exception(first) => first_step_code(&first.step),
            PendingStep::PageAway { error, .. } => error.code,
        };
        let mut registers = captured.registers;
        registers[0] = captured.entry_va;
        registers[1] = captured.entry_rsp;
        registers[5] = token;
        let redirect = nt_thread_start::amd64_context::LegacyContextRestore {
            registers,
            register_mask: (1 << 0) | (1 << 1) | (1 << 5),
            floating_point: None,
            debug: None,
        };
        self.pending_cpu_fault = Some(PendingCpuFault {
            token,
            source,
            first,
            entry_rsp: captured.entry_rsp,
            win32k_receipt: None,
        });
        // A rejected syscall is not proof that no register was installed. Keep the pending fault
        // and let the pump wall/stop this exact physical dispatch; never issue the write again.
        let written = unsafe { crate::thread_context::write(channel.tcb, &redirect, false).is_ok() };
        if !written {
            super::trace_win32k_root_probe_fault(
                channel, reply, badge, words[0], words[1], b"register-write-refused", 0,
            );
        } else if let Some(receipt) = crate::win32k_seh_image::linkage(channel, reply)
            .and_then(|linkage| Win32kFaultReceipt::select(
                source, linkage, reply, badge, words[0], words[1], fault_code))
        {
            if let Some(pending) = self.pending_cpu_fault.as_mut() {
                pending.win32k_receipt = Some(receipt);
                receipt.trace(b"accepted-cpu-fault", token, fault_code, None);
            }
        }
        written
    }

    fn retire_abandoned(&mut self, restored_rsp: Option<u64>) -> Option<()> {
        let Some(rsp) = restored_rsp else { return Some(()) };
        let packet_len = core::mem::size_of::<SehHandlerPacket>() as u64;
        for ancestor in &self.active {
            let end = ancestor.packet_va.checked_add(packet_len)?;
            if ancestor.packet_va == 0 || (ancestor.packet_va <= rsp && rsp <= end) {
                return None;
            }
        }
        self.active.retain(|ancestor| {
            ancestor.packet_va.checked_add(packet_len).is_some_and(|end| rsp < end)
        });
        Some(())
    }

    #[inline(never)]
    pub(super) fn call(
        &mut self,
        channel: &PumpChannel,
        reply: u64,
        badge: u64,
        call: SehCall,
    ) -> Option<SehCommand> {
        if let SehCall::FaultBegin { token, packet_va, can_wait } = call {
            let pending = self.pending_cpu_fault.as_ref()?;
            if token != pending.token
                || stack::fault_source_identity(channel, reply, badge) != Some(pending.source)
                || packet_va.checked_add(core::mem::size_of::<SehHandlerPacket>() as u64)?
                    > pending.entry_rsp
            {
                return None;
            }
            self.active.try_reserve(1).ok()?;
            let linkage = linkage_for_channel(channel, reply)?;
            stack::initialize_restore_packet(
                channel, reply, badge, packet_va, token, linkage.resume_va,
            ).ok()?;
            // Move the pending fault into the retained active stack before a handler step may
            // perform any further native packet write. A failure then walls with its owner kept.
            let pending = self.pending_cpu_fault.take()?;
            let first = match pending.first {
                PendingStep::Exception(first) => first,
                // The thread waits and repeats the instruction by itself; nothing is retained.
                // While an earlier exception is retained this pump cannot let it wait.
                PendingStep::PageAway { captured, .. } if can_wait && self.active.is_empty() => {
                    let context_va = stack::publish_interrupted_context(
                        channel, reply, badge, packet_va, &captured,
                    )?;
                    return Some(SehCommand::PageIn { token, context_va });
                }
                PendingStep::PageAway { captured, error } => {
                    stack::walk_cpu_fault(channel, reply, badge, captured, error, self.suspended()?)?
                }
            };
            self.active.push(Active {
                token,
                captured: first.captured,
                phase: None,
                packet_va,
                restored_rsp: None,
                win32k_receipt: pending.win32k_receipt,
                handled_restore_code: None,
            });
            let (command, keep) = self.active.last_mut()?.accept_step(
                channel, reply, badge, first.step,
            )?;
            let active = self.active.pop()?;
            if self.retire_abandoned(active.restored_rsp).is_none() {
                self.active.push(active);
                return None;
            }
            active.trace_handled_restore(channel, reply, badge, &command);
            if keep {
                self.active.push(active);
            }
            return Some(command);
        }
        if let SehCall::BeginUnwind {
            request_va,
            packet_va,
        } = call
        {
            let first = match stack::capture_unwind_first_step(
                channel, reply, badge, request_va, packet_va, self.suspended()?,
            )? {
                Ok(first) => first,
                Err(error) => {
                    use nt_unwind::exception_walk::{ExceptionImageError, WalkError};
                    let (reason, walk_site): (&[u8], Option<(u64, usize)>) = match error {
                        stack::UnwindCaptureError::Packet => (b"packet" as &[u8], None),
                        stack::UnwindCaptureError::Sidecar => (b"sidecar", None),
                        stack::UnwindCaptureError::Caller => (b"caller", None),
                        stack::UnwindCaptureError::Target => (b"target", None),
                        stack::UnwindCaptureError::Record => (b"record", None),
                        stack::UnwindCaptureError::Context(_) => (b"context", None),
                        stack::UnwindCaptureError::Walk {
                            error, control_pc, catalog_images,
                        } => {
                            let reason: &[u8] = match error {
                                WalkError::BadStack => b"walk-bad-stack" as &[u8],
                                WalkError::UnwindData => b"walk-unwind-data",
                                WalkError::StackRead => b"walk-stack-read",
                                WalkError::BadFunctionTable => b"walk-function-table",
                                WalkError::ImageLookup(ExceptionImageError::UnknownImage) =>
                                    b"walk-unknown-image",
                                WalkError::ImageLookup(ExceptionImageError::UnreadableImage) =>
                                    b"walk-unreadable-image",
                                WalkError::ImageLookup(ExceptionImageError::CorruptFunctionTable) =>
                                    b"walk-corrupt-function-table",
                                WalkError::FrameLimit => b"walk-frame-limit",
                                _ => b"walk-other",
                            };
                            (reason, Some((control_pc, catalog_images)))
                        }
                    };
                    crate::print_str(b"[fsd-seh] unwind capture refused: ");
                    crate::print_str(reason);
                    if let Some((control_pc, catalog_images)) = walk_site {
                        crate::print_str(b" pc=");
                        crate::print_hex((control_pc >> 32) as u32);
                        crate::print_hex(control_pc as u32);
                        crate::print_str(b" tcb=");
                        crate::print_u64(channel.tcb);
                        crate::print_str(b" pml4=");
                        crate::print_hex((channel.pml4 >> 32) as u32);
                        crate::print_hex(channel.pml4 as u32);
                        crate::print_str(b" reply=");
                        crate::print_u64(reply);
                        crate::print_str(b" badge=");
                        crate::print_u64(badge);
                        crate::print_str(b" images=");
                        crate::print_u64(catalog_images as u64);
                        match channel.caps.kind {
                            crate::spawn_hosts::ReqKind::Syscall => {
                                if let Some(owner) =
                                    crate::win32k_seh_image::catalog_owner(channel, reply)
                                {
                                    crate::print_str(b" catalog=win32k domain/gen=");
                                    crate::print_u64(owner.domain);
                                    crate::print_str(b"/");
                                    crate::print_u64(owner.generation);
                                } else {
                                    crate::print_str(b" catalog=unavailable");
                                }
                            }
                            crate::spawn_hosts::ReqKind::Irp => {
                                if let Some((instance, domain)) =
                                    stack::driver_catalog_owner(channel, reply)
                                {
                                    crate::print_str(b" catalog=driver instance/domain/cookie=");
                                    crate::print_u64(instance as u64);
                                    crate::print_str(b"/");
                                    crate::print_u64(domain.domain_id.raw());
                                    crate::print_str(b"/");
                                    crate::print_u64(domain.cookie);
                                } else {
                                    crate::print_str(b" catalog=unavailable");
                                }
                            }
                        }
                    }
                    crate::print_str(b"\n");
                    return None;
                }
            };
            let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
            if token == 0 || self.active.len() >= 64 {
                return None;
            }
            let linkage = linkage_for_channel(channel, reply)?;
            stack::initialize_restore_packet(
                channel,
                reply,
                badge,
                packet_va,
                token,
                linkage.resume_va,
            )
            .ok()?;
            let mut active = Active {
                token,
                captured: first.captured,
                phase: None,
                packet_va,
                restored_rsp: None,
                win32k_receipt: None,
                handled_restore_code: None,
            };
            let (command, keep) = active.accept_step(channel, reply, badge, first.step)?;
            self.retire_abandoned(active.restored_rsp)?;
            active.trace_handled_restore(channel, reply, badge, &command);
            if keep {
                self.active.try_reserve(1).ok()?;
                self.active.push(active);
            }
            return Some(command);
        }
        if let SehCall::Raise { context_va, status } = call {
            let first = stack::capture_raise_first_step(
                channel,
                reply,
                badge,
                context_va,
                u64::from(status),
                self.suspended()?,
            )?
            .ok()?;
            let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
            if token == 0 || self.active.len() >= 64 {
                return None;
            }
            let mut active = Active {
                token,
                captured: first.captured,
                phase: None,
                packet_va: 0,
                restored_rsp: None,
                win32k_receipt: None,
                handled_restore_code: None,
            };
            let (command, keep) = active.accept_step(channel, reply, badge, first.step)?;
            self.retire_abandoned(active.restored_rsp)?;
            active.trace_handled_restore(channel, reply, badge, &command);
            if keep {
                self.active.try_reserve(1).ok()?;
                self.active.push(active);
            }
            return Some(command);
        }

        let mut active = self.active.pop()?;
        let command = match call {
            SehCall::Prepare { token, packet_va } => {
                if token != active.token {
                    return None;
                }
                let Phase::Prepare(invocation) = active.phase.take()? else {
                    return None;
                };
                let linkage = linkage_for_channel(channel, reply)?;
                let mut packet = match invocation.contexts {
                    HandlerContexts::Search { .. } => {
                        SehHandlerPacket::prepare_search(&active.captured, &invocation, packet_va)
                    }
                    HandlerContexts::Unwind { .. } => SehHandlerPacket::prepare_unwind(
                        &active.captured,
                        &invocation,
                        invocation.dispatcher_unwound(),
                        packet_va,
                    ),
                }
                .ok()?;
                packet
                    .set_wrappers(
                        linkage.filter_va,
                        linkage.finally_va,
                        linkage.search_va,
                        linkage.unwind_va,
                        linkage.resume_va,
                    )
                    .ok()?;
                packet.set_token(active.token).ok()?;
                stack::write_handler_packet(channel, reply, badge, packet_va, &packet).ok()?;
                active.packet_va = packet_va;
                active.phase = Some(Phase::Result {
                    invocation,
                    expected: packet,
                    packet_va,
                });
                (SehCommand::Invoke { token }, true)
            }
            SehCall::HandlerResult {
                token,
                packet_va,
                disposition,
            } => {
                if token != active.token {
                    return None;
                }
                let Phase::Result {
                    mut invocation,
                    expected,
                    packet_va: expected_va,
                } = active.phase.take()?
                else {
                    return None;
                };
                if packet_va != expected_va {
                    return None;
                }
                stack::apply_handler_return(
                    channel,
                    reply,
                    badge,
                    packet_va,
                    &expected,
                    &mut invocation,
                    disposition,
                )?
                .ok()?;
                let step = match invocation.returned(disposition).ok()? {
                    WalkStep::Continue(walk) => {
                        stack::advance_raise_walk(channel, reply, badge, walk)?.ok()?
                    }
                    WalkStep::Invoke(next) => FirstRaiseStep::Invoke(next),
                    WalkStep::Complete(outcome) => FirstRaiseStep::Complete(outcome),
                };
                active.accept_step(channel, reply, badge, step)?
            }
            SehCall::UnwindRequest {
                token,
                target_frame,
                target_ip,
                packet_va,
            } => {
                if token != active.token {
                    return None;
                }
                let Phase::Result {
                    mut invocation,
                    expected,
                    packet_va: expected_va,
                } = active.phase.take()?
                else {
                    return None;
                };
                if packet_va != expected_va || target_frame != invocation.establisher_frame {
                    return None;
                }
                stack::apply_handler_return(
                    channel,
                    reply,
                    badge,
                    packet_va,
                    &expected,
                    &mut invocation,
                    1,
                )?
                .ok()?;
                let HandlerContexts::Search {
                    exception: context, ..
                } = invocation.contexts
                else {
                    return None;
                };
                let step = stack::start_target_unwind(
                    channel,
                    reply,
                    badge,
                    invocation.exception,
                    context,
                    target_frame,
                    target_ip,
                    self.suspended()?,
                )?
                .ok()?;
                active.packet_va = packet_va;
                active.accept_step(channel, reply, badge, step)?
            }
            SehCall::Raise { .. } | SehCall::BeginUnwind { .. } | SehCall::FaultBegin { .. } => unreachable!(),
        };
        self.retire_abandoned(active.restored_rsp)?;
        active.trace_handled_restore(channel, reply, badge, &command.0);
        if command.1 {
            self.active.push(active);
        }
        Some(command.0)
    }
}
