//! Authenticated privileged instructions, mostly inline CR8 accesses, of a stopped hosted driver
//! lane.

use super::*;
use nt_kernel_exec::x86_lane_instruction::{interrupts_off, LaneInstruction};

pub(crate) enum Cr8FaultOutcome { Unrelated, Applied, Rejected }

static IRQ_CR8_DIAG: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Bounded native trace for the IRQ authentication boundary; remove after live validation.
pub(super) fn irq_cr8_diag(stage: u64, detail: u64) {
    if IRQ_CR8_DIAG.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 16 {
        print_str(b"[irq-cr8] stage=");
        print_u64(stage);
        print_str(b" detail=");
        print_hex64(detail);
        print_str(b"\n");
    }
}

/// The executive mirror of the component's IRQL byte is selected through the
/// admitted physical lane. A component-supplied address is never authority.
unsafe fn hosted_current_irql(address: u64) -> Option<u8> {
    let value = read_volatile(address as *const u8);
    (value <= 15).then_some(value)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StopKind {
    /// #GP at a privileged instruction.
    Privileged,
    /// The trap flag stopped a lane whose interrupts are off before its next instruction.
    Step,
}

/// Why and where a lane stopped, as the kernel's fault message states it.
#[derive(Clone, Copy)]
struct LaneStop {
    kind: StopKind,
    ip: u64,
    stack_and_flags: Option<(u64, u64)>,
}

impl LaneStop {
    fn classify(label: u64, words: [u64; 5]) -> Option<Self> {
        const USER_EXCEPTION: u64 = 3;
        const DEBUG_EXCEPTION: u64 = 4;
        const GENERAL_PROTECTION: u64 = 13;
        const SINGLE_STEP: u64 = 2;
        let (kind, stack_and_flags) = match label {
            USER_EXCEPTION if words[3] == GENERAL_PROTECTION =>
                (StopKind::Privileged, Some((words[1], words[2]))),
            DEBUG_EXCEPTION if words[1] == SINGLE_STEP => (StopKind::Step, None),
            _ => return None,
        };
        Some(Self { kind, ip: words[0], stack_and_flags })
    }

    /// The registers belong to this stop, and a step was asked for by an earlier `cli`.
    fn matches(&self, registers: &[u64; 20]) -> bool {
        registers[0] == self.ip
            && self.stack_and_flags.is_none_or(|stop| stop == (registers[1], registers[2]))
            && (self.kind != StopKind::Step || interrupts_off(registers))
    }
}

#[derive(PartialEq)]
struct DriverCode {
    image: nt_kernel_exec::hosted_process_exit_notify::HostedImageIdentity,
    bytes: [u8; 4],
}

/// The code at `ip` in the driver's own image. Per-IRP pumps deliberately set
/// code_va/image_frames to zero to disable demand-fault wall checks, so this resolves against
/// the exact image generation published before DriverEntry and the instance's root alias of its
/// immutable frames. Only call this after the physical source is authenticated.
unsafe fn driver_code_at(index: usize, inst: DriverInstance, ip: u64) -> Option<DriverCode> {
    let image = hosted_driver_process_notify::published_image_for_callback(index, inst, ip)?;
    if ip.checked_sub(image.run_base)?.checked_add(4)? > image.image_len { return None; }
    let offset = ip.checked_sub(FSD_CODE_VA)?;
    if offset.checked_add(4)? > inst.image_frames.checked_mul(4096)? { return None; }
    let alias = ExecVaWindow::try_for_instance(index)?.code_va.checked_add(offset)?;
    let mut bytes = [0u8; 4];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = read_volatile((alias + index as u64) as *const u8);
    }
    Some(DriverCode { image, bytes })
}

/// An IRQ callback executes on its own physical lane. Its IRQL lives in that lane's arena,
/// whereas the ordinary driver shared byte can belong to a parked primary dispatch.
unsafe fn service_irq_fault(
    channel: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    stop: LaneStop,
) -> Cr8FaultOutcome {
    let Some(lane) = hosted_irq_cr8_fault_lane(channel, reply_cap, badge) else {
        irq_cr8_diag(1, reply_cap);
        return Cr8FaultOutcome::Rejected;
    };
    let Some(inst) = instance(lane.instance) else { return Cr8FaultOutcome::Rejected; };
    let Some(code) = driver_code_at(lane.instance, inst, stop.ip) else {
        return Cr8FaultOutcome::Rejected;
    };
    let Some(instruction) = LaneInstruction::decode(&code.bytes) else {
        irq_cr8_diag(2, u32::from_le_bytes(code.bytes) as u64);
        return Cr8FaultOutcome::Unrelated;
    };
    let arena = &*(lane.arena_va as *const nt_hosted_runtime::HostedIrqArena);
    let Ok(irql) = arena.control.current_irql(lane.identity) else {
        return Cr8FaultOutcome::Rejected;
    };
    let Ok(snapshot) = crate::thread_context::LegacyThreadContext::read(channel.tcb) else {
        return Cr8FaultOutcome::Rejected;
    };
    if !stop.matches(&snapshot.registers) { return Cr8FaultOutcome::Rejected; }
    let mut registers = snapshot.registers;
    let Some(effect) = instruction.project(&mut registers, irql, |_| None) else {
        return Cr8FaultOutcome::Rejected;
    };
    // Root has no lease on an interrupt lane's stack, so it could not carry out `pushf` there.
    // Such a lane is not stepped: its `cli` and `sti` only move on.
    registers[2] = snapshot.registers[2];
    if hosted_irq_cr8_fault_lane(channel, reply_cap, badge) != Some(lane)
        || arena.control.current_irql(lane.identity) != Ok(irql)
        || driver_code_at(lane.instance, inst, stop.ip) != Some(code)
    { irq_cr8_diag(3, lane.transaction.transaction); return Cr8FaultOutcome::Rejected; }
    if let Some(next) = effect.irql {
        if arena.control.worker_write_cr8(lane.identity, lane.transaction, irql, next).is_err() {
            return Cr8FaultOutcome::Rejected;
        }
    }
    let restore = nt_thread_start::amd64_context::LegacyContextRestore {
        registers,
        register_mask: effect.register_mask,
        floating_point: None,
        debug: None,
    };
    if crate::thread_context::write(channel.tcb, &restore, false).is_err() {
        irq_cr8_diag(4, channel.tcb);
        return Cr8FaultOutcome::Rejected;
    }
    irq_cr8_diag(5, irql as u64);
    Cr8FaultOutcome::Applied
}

pub(crate) unsafe fn service(
    channel: &crate::spawn_hosts::PumpChannel,
    active_reply_cap: u64,
    badge: u64,
    label: u64,
    words: [u64; 5],
) -> Cr8FaultOutcome {
    use crate::spawn_hosts::ReqKind;
    if channel.caps.kind != ReqKind::Irp { return Cr8FaultOutcome::Unrelated; }
    let Some(stop) = LaneStop::classify(label, words) else { return Cr8FaultOutcome::Unrelated; };
    if channel.tcb == 0 || active_reply_cap == 0 { return Cr8FaultOutcome::Rejected; }
    if channel.dispatch_label == FSD_IRQ_LANE_COMPLETION_LABEL {
        if stop.kind != StopKind::Privileged { return Cr8FaultOutcome::Unrelated; }
        if words[4] != 0 { return Cr8FaultOutcome::Rejected; }
        return service_irq_fault(channel, active_reply_cap, badge, stop);
    }
    if stop.kind == StopKind::Privileged && words[4] != 0 { return Cr8FaultOutcome::Rejected; }
    let source = crate::driver_launch::hosted_exception_stack::fault_source_identity(
        channel, active_reply_cap, badge,
    );
    let Some(crate::driver_launch::hosted_exception_stack::FaultSourceIdentity::Driver(_)) = source
    else { return Cr8FaultOutcome::Rejected; };
    let Some((index, inst)) = instance_for_pump_channel(channel, active_reply_cap) else {
        return Cr8FaultOutcome::Rejected;
    };
    let Some(caller) = hosted_driver_caller(index, inst, badge) else {
        return Cr8FaultOutcome::Rejected;
    };
    let Some(irql_address) = hosted_lane_irql::address(index, inst, &caller, channel) else {
        return Cr8FaultOutcome::Rejected;
    };
    if channel.ingress_route != Some(caller.route)
    { return Cr8FaultOutcome::Rejected; }
    let code = driver_code_at(index, inst, stop.ip);
    let instruction = match (&code, stop.kind) {
        (Some(code), StopKind::Privileged) => match LaneInstruction::decode(&code.bytes) {
            Some(instruction) => instruction,
            None => return Cr8FaultOutcome::Unrelated,
        },
        (None, StopKind::Privileged) => return Cr8FaultOutcome::Rejected,
        // The lane is between `cli` and `sti`. Whatever it calls outside its own image, and any
        // instruction that does not touch the interrupt flag, runs as it is.
        (code, StopKind::Step) => match code.as_ref()
            .and_then(|code| LaneInstruction::decode_stepped(&code.bytes)) {
            Some(instruction) => instruction,
            None => return Cr8FaultOutcome::Applied,
        },
    };
    let Some(current_irql) = hosted_current_irql(irql_address) else {
        return Cr8FaultOutcome::Rejected;
    };
    let Ok(snapshot) = crate::thread_context::LegacyThreadContext::read(channel.tcb) else {
        return Cr8FaultOutcome::Rejected;
    };
    if !stop.matches(&snapshot.registers) { return Cr8FaultOutcome::Rejected; }
    let mut registers = snapshot.registers;
    let Some(effect) = instruction.project(&mut registers, current_irql, |address| {
        hosted_exception_stack::read_word(channel, active_reply_cap, badge, address)
    }) else { return Cr8FaultOutcome::Rejected; };
    if crate::driver_launch::hosted_exception_stack::fault_source_identity(
        channel, active_reply_cap, badge,
    ) != source || hosted_current_irql(irql_address) != Some(current_irql)
        || hosted_lane_irql::address(index, inst, &caller, channel) != Some(irql_address)
        || driver_code_at(index, inst, stop.ip) != code
    { return Cr8FaultOutcome::Rejected; }
    if let Some((address, value)) = effect.store {
        if !hosted_exception_stack::write_word(channel, active_reply_cap, badge, address, value) {
            return Cr8FaultOutcome::Rejected;
        }
    }
    let restore = nt_thread_start::amd64_context::LegacyContextRestore {
        registers,
        register_mask: effect.register_mask,
        floating_point: None,
        debug: None,
    };
    if crate::thread_context::write(channel.tcb, &restore, false).is_err() {
        // Uncertain context installation retains the original Reply in the pump.
        return Cr8FaultOutcome::Rejected;
    }
    if let Some(next) = effect.irql {
        write_volatile(irql_address as *mut u8, next);
    }
    // Root has now proved whose byte this is. From here on the kernel serves the lane's CR8
    // accesses on it; the lane comes back only with what the kernel leaves to root.
    if let Some(byte) = hosted_lane_irql::component_address(inst, &caller, channel) {
        hosted_task_priority::name_byte(channel.tcb, byte);
    }
    Cr8FaultOutcome::Applied
}
