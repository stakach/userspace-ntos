//! What the root's exclusive AddDevice turn does when it cannot continue its parked parent
//! (#420).
//!
//! NT fails a devnode whose AddDevice failed and keeps enumerating every other devnode:
//! ReactOS `PiCallDriverAddDevice` sets `CM_PROB_FAILED_ADD` on that devnode and returns the
//! failure, and `PiDevNodeStateMachine` skips devnodes with a problem. Only a broken root
//! invariant may end the service loop.

/// `CM_PROB_FAILED_ADD` (cfgmgr32.h): the devnode's AddDevice failed.
pub const CM_PROB_FAILED_ADD: u32 = 0x1F;
/// `DN_HAS_PROBLEM` (cfg.h): the devnode carries a problem code.
pub const DN_HAS_PROBLEM: u32 = 0x0000_0400;
/// `STATUS_UNSUCCESSFUL`: the status ReactOS reports for an AddDevice whose result the PnP
/// manager cannot obtain from the driver, alongside `CM_PROB_FAILED_ADD`.
pub const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;

/// Native AddDevice facts sampled for one exact retained Ready-cursor parent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ParkedAddDeviceReadiness {
    pub blocked: bool,
    pub quarantined: bool,
    pub child_ready: bool,
    /// The selected child already returned a one-use receipt; resume that exact parent.
    pub child_recorded: bool,
    pub retry_parent: bool,
    pub awaiting_own_wake: bool,
    /// Root owes timer, IRQ and DPC service to the member's retained provider.
    pub awaits_root_scheduler_service: bool,
    pub awaiting_connect: bool,
    /// Every CONNECT row holding a pump is quarantined: none of them settles, ever (#382 S4f).
    pub connect_hung: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedAddDeviceDisposition {
    RunChild,
    RetryParent,
    AwaitOwnWake,
    AwaitRootSchedulerService,
    AwaitConnect,
    /// The parent waits on a CONNECT whose port pump is quarantined for good (#382 S4f).
    AwaitQuarantinedConnect,
    Uncertain,
}

/// Select one action for the exact retained AddDevice parent. A physical own-wake
/// remains a live owner even when no child is ready and no immediate retry is legal. A
/// parent whose CONNECT is quarantined for good is hung, not uncertain (#382 S4f): NT does
/// not fail a devnode whose AddDevice has not returned.
pub const fn parked_add_device_disposition(
    readiness: ParkedAddDeviceReadiness,
) -> ParkedAddDeviceDisposition {
    if readiness.blocked || readiness.quarantined {
        ParkedAddDeviceDisposition::Uncertain
    } else if readiness.connect_hung {
        // No wake or retry of the parent can outrun a CONNECT that never returns.
        ParkedAddDeviceDisposition::AwaitQuarantinedConnect
    } else if readiness.awaiting_connect {
        ParkedAddDeviceDisposition::AwaitConnect
    } else if readiness.awaits_root_scheduler_service {
        ParkedAddDeviceDisposition::AwaitRootSchedulerService
    } else if readiness.awaiting_own_wake {
        ParkedAddDeviceDisposition::AwaitOwnWake
    } else if readiness.retry_parent || readiness.child_recorded {
        // A deposited child needs its one permitted restore by this exact parent.
        ParkedAddDeviceDisposition::RetryParent
    } else if readiness.child_ready {
        ParkedAddDeviceDisposition::RunChild
    } else {
        ParkedAddDeviceDisposition::Uncertain
    }
}

/// What the root does with its parked AddDevice turn after a pass that ran no child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedAddDeviceTurnAction {
    /// Keep the turn parked: an input of the parent's decision can still change.
    Park,
    /// The parent's effect is uncertain: fail its devnode and release the turn (#420).
    FailDevnode,
    /// The parent is hung on a CONNECT that never settles: keep it and its devnode as they
    /// are, release the turn, and stop every PnP device action (#382 S4f).
    ReleaseHung,
}

/// The turn's action for the parked parent's decision; `None` is a parent the root can no
/// longer observe, which is as uncertain as a refused one.
pub const fn parked_add_device_turn_action(
    decision: Option<ParkedAddDeviceDisposition>,
) -> ParkedAddDeviceTurnAction {
    match decision {
        None | Some(ParkedAddDeviceDisposition::Uncertain) => {
            ParkedAddDeviceTurnAction::FailDevnode
        }
        Some(ParkedAddDeviceDisposition::AwaitQuarantinedConnect) => {
            ParkedAddDeviceTurnAction::ReleaseHung
        }
        Some(_) => ParkedAddDeviceTurnAction::Park,
    }
}

/// Why the parked AddDevice turn stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootAddDeviceStop {
    /// The parent's selected child was quarantined, or the parent was refused with nothing
    /// left to retry: its AddDevice effect is uncertain.
    ParentRetained,
    /// The turn is owned by another parent than the one settling it.
    Settle,
    /// The parked parent's own timer or IRQ notification could not be acknowledged.
    Notification,
}

/// What the root does about a stopped AddDevice turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootAddDeviceStopAction {
    /// Fail the devnode with [`CM_PROB_FAILED_ADD`]. The uncertain parent keeps its Reply,
    /// banks and its driver's rows; the turn is released and the service loop continues.
    FailDevnode,
    /// A root invariant broke; the service loop cannot continue.
    Terminal,
}

pub const fn root_add_device_stop_action(stop: RootAddDeviceStop) -> RootAddDeviceStopAction {
    match stop {
        // The devnode's own AddDevice is uncertain: fence it, as NT fails the devnode.
        RootAddDeviceStop::ParentRetained => RootAddDeviceStopAction::FailDevnode,
        // Two parents claim one turn, or the root's own timer could not be acknowledged:
        // neither is about the devnode, and failing it would not repair the root.
        RootAddDeviceStop::Settle | RootAddDeviceStop::Notification => {
            RootAddDeviceStopAction::Terminal
        }
    }
}

/// The devnode failure recorded for an AddDevice whose effect is uncertain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FailedAddDevice {
    pub status: u32,
    pub devnode_status: u32,
    pub problem: u32,
}

pub const UNCERTAIN_ADD_DEVICE: FailedAddDevice = FailedAddDevice {
    status: STATUS_UNSUCCESSFUL,
    devnode_status: DN_HAS_PROBLEM,
    problem: CM_PROB_FAILED_ADD,
};
