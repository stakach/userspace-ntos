//! Whether a queued DPC may start now (#423, #1358).
//!
//! The drivers share one NT processor, and NT starts no DPC on a processor that runs at
//! DISPATCH_LEVEL. While the root runs, a lock that such code holds belongs to a thread stopped in
//! the middle, so a DPC that needs the lock could only wait for a thread that cannot go on before
//! the DPC has finished. A refused DPC stays queued for the next pass.
//!
//! Code may also rely on the level alone: ndis.sys raises before it calls a serialized card's
//! send handler and takes no lock, and the card's interrupt handler uses the same registers.
//!
//! The DPC does not stay in its own driver: i8042prt's runs mouclass's class service, ndis.sys's
//! runs a miniport's interrupt handler and tcpip's receive handler, and tcpip's sends through
//! ndis.sys. The locks of all of them count.

use super::*;

static HELD_LOCK_DEFERRALS: AtomicU64 = AtomicU64::new(0);
static RAISED_LANE_DEFERRALS: AtomicU64 = AtomicU64::new(0);

/// Whether driver code of `from` calls into `to`.
unsafe fn enters(from: HostedDomainIdentity, to: HostedDomainIdentity) -> bool {
    hosted_class_callback_thunk::class_domains_entered_by(from).any(|class| class == to)
        || hosted_provider_calls_back_into(from, to)
        || hosted_provider_domain_dependencies().is_some_and(|dependencies| {
            dependencies.iter().any(|dependency| dependency.present
                && dependency.dependent_domain == from && dependency.provider_domain == to)
        })
}

/// The hosted spin locks held by the lanes of this instance's domain.
unsafe fn spin_locks_held(inst: &DriverInstance) -> u64 {
    if inst.exec_shared_va == 0 {
        return 0;
    }
    read_volatile((inst.exec_shared_va + SH_HOSTED_SPIN_LOCKS_HELD) as *const u64)
}

/// Whether a DPC of `owner` may start on `processor`.
pub(super) unsafe fn may_start(owner: HostedDomainIdentity, processor: u8) -> bool {
    let Some(instances) = driver_instances() else { return true };
    let domains = instances.iter().filter(|inst| inst.used)
        .filter_map(|inst| instance_domain_identity(*inst));
    let Ok(reached) = nt_kernel_exec::hosted_spin_wait::dpc_reach(owner, domains,
        |from, to| unsafe { enters(from, to) })
    else {
        return false;
    };
    let mut drivers = instances.iter().filter(|inst| inst.used
        && instance_domain_identity(**inst).is_some_and(|domain| reached.contains(&domain)));
    let all = drivers.clone();
    // The pools come first: a pool holder that can run gets a turn, and may take another lock.
    if !drivers.clone().all(|inst| hosted_instance_pool_quiescent(inst.exec_pool_va)) {
        return false;
    }
    // The release of a device-reply lock wakes the root for the next pass (#420).
    if !drivers.clone().all(|inst| hosted_device_reply_dpc_may_start(inst.exec_pool_va)) {
        return false;
    }
    if let Some(holder) = drivers.find(|inst|
        !nt_kernel_exec::hosted_spin_wait::dpc_may_start(spin_locks_held(inst)))
    {
        trace_deferral(&HELD_LOCK_DEFERRALS, b"holds a spin lock", owner, holder);
        return false;
    }
    // Every driver thread runs on this processor.
    if processor != HOSTED_IRQ_LANE_PROCESSOR {
        return true;
    }
    let raised = instances.iter().enumerate()
        .find(|(index, inst)| all.clone().any(|driver| core::ptr::eq(driver, *inst))
            && hosted_lane_irql::at_dispatch_level(*index, **inst));
    let Some((_, holder)) = raised else {
        return true;
    };
    trace_deferral(&RAISED_LANE_DEFERRALS, b"is at DISPATCH_LEVEL", owner, holder);
    false
}

unsafe fn trace_deferral(
    count: &AtomicU64, why: &[u8], owner: HostedDomainIdentity, holder: &DriverInstance,
) {
    let sample = count.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 16 && !sample.is_power_of_two() {
        return;
    }
    let domain = instance_domain_identity(*holder).map_or(0, |domain| domain.domain_id.0);
    print_str(b"[hosted-dpc] deferred while a reachable domain ");
    print_str(why);
    print_str(b" sample/domain/holder-domain/held=");
    for value in [sample, owner.domain_id.0, domain, spin_locks_held(holder)] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b"\n");
}
