//! Which byte holds the IRQL of the hosted lane behind a pump channel.
//!
//! The driver's exports raise and lower the calling lane's own byte (`hosted_lane_irql_byte`).
//! Root needs the same byte when it emulates an inline CR8 access, checks an interrupt lock or
//! carries a caller's IRQL into another driver.

use super::*;

/// The KPCR page of the system thread this channel names, in the driver's and in root's address
/// space. Dispatch, provider-export and completion workers bring their own bank and are not
/// system threads.
fn system_thread_kpcr(
    inst: DriverInstance,
    caller: &HostedDriverCaller,
    channel: &crate::spawn_hosts::PumpChannel,
) -> Option<(u64, u64)> {
    let runtime = caller.runtime.filter(|runtime| {
        runtime.shared_bank.is_none()
            && runtime.tcb == channel.tcb
            && channel.shared_va == inst.exec_shared_va
    })?;
    hosted_worker_kpcr(runtime)
}

/// The IRQL byte of the exact physical lane: the primary, a provider-export worker, an ordinary
/// dispatch worker, a source-completion worker (#427) or a thread the driver created (#1260).
/// None borrows another's, and a caller that is not the channel's own thread names no byte.
pub(super) unsafe fn address(
    index: usize,
    inst: DriverInstance,
    caller: &HostedDriverCaller,
    channel: &crate::spawn_hosts::PumpChannel,
) -> Option<u64> {
    if caller.runtime.map_or(inst.tcb, |runtime| runtime.tcb) != channel.tcb {
        return None;
    }
    let thread_kpcr = system_thread_kpcr(inst, caller, channel);
    let lane = nt_hosted_runtime::hosted_instance_lane(
        caller.runtime.is_none()
            && channel.shared_va == inst.exec_shared_va,
        hosted_provider_export_lane::matches_channel(index, inst, channel),
        hosted_class_irp_lane::matches_channel(index, inst, channel),
        hosted_source_completion_lane::matches_channel(index, inst, channel),
        thread_kpcr.is_some(),
    )?;
    nt_hosted_runtime::hosted_lane_irql_address(
        lane,
        inst.exec_shared_va,
        channel.shared_va,
        SH_HOSTED_CURRENT_IRQL,
        thread_kpcr.map(|(_, executive)| executive),
    )
}

/// Where the driver itself finds the byte that `address` returned for the same lane.
pub(super) unsafe fn component_address(
    inst: DriverInstance,
    caller: &HostedDriverCaller,
    channel: &crate::spawn_hosts::PumpChannel,
) -> Option<u64> {
    if let Some((component, _)) = system_thread_kpcr(inst, caller, channel) {
        return component.checked_add(nt_hosted_runtime::KPCR_IRQL);
    }
    let bank = match caller.runtime {
        None => FSD_SHARED_VADDR,
        Some(runtime) => runtime
            .shared_bank
            .filter(|bank| bank.executive == channel.shared_va)?
            .component,
    };
    bank.checked_add(SH_HOSTED_CURRENT_IRQL)
}

/// Whether a lane of the driver runs at DISPATCH_LEVEL or above. Interrupt lanes, whose DPCs ask
/// this, are not among them.
pub(super) unsafe fn at_dispatch_level(index: usize, inst: DriverInstance) -> bool {
    let raised = |byte: u64| read_volatile(byte as *const u8) >= DISPATCH_LEVEL;
    if inst.exec_shared_va != 0 && raised(inst.exec_shared_va + SH_HOSTED_CURRENT_IRQL) {
        return true;
    }
    let runtimes = &*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES);
    runtimes.iter().flatten().filter(|runtime| runtime.instance == index).any(|runtime| {
        match runtime.shared_bank {
            Some(bank) => raised(bank.executive + SH_HOSTED_CURRENT_IRQL),
            None => hosted_worker_kpcr(*runtime)
                .is_some_and(|(_, kpcr)| raised(kpcr + nt_hosted_runtime::KPCR_IRQL)),
        }
    })
}

/// The IRQL a provider's lane calls back at. Its channel's bank holds it, except for a system
/// thread, whose channel names the primary's bank.
pub(super) unsafe fn provider_callback_irql(
    index: usize,
    inst: DriverInstance,
    channel: &crate::spawn_hosts::PumpChannel,
) -> u8 {
    let kpcr = channel
        .ingress_route
        .and_then(|route| hosted_driver_caller(index, inst, route.badge()))
        .and_then(|caller| system_thread_kpcr(inst, &caller, channel));
    let address = match kpcr {
        Some((_, kpcr)) => kpcr + nt_hosted_runtime::KPCR_IRQL,
        None => channel.shared_va + SH_HOSTED_CURRENT_IRQL,
    };
    read_volatile(address as *const u8)
}
