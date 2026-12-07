//! Why a provider pump stopped. Every Win32k path that runs a provider pump (the initial
//! dispatch and each resume) classifies the returned pump here, once, so no path can
//! silently reduce a legitimate pause to a failure status (#671).
//!
//! The pump leaves its loop at exactly one stop, so at most one stop is set for a real
//! pump. `classify` still checks them in the pump loop's own order, so the result does
//! not depend on a caller's order.

/// The pump's raw stop flags, copied from its result.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PumpStops {
    pub completed: bool,
    /// A labelled provider-wait Call whose physical identity or lane page was refused.
    pub capture_refused: bool,
    pub receive: bool,
    pub root_ingress: bool,
    pub service_wait: bool,
    pub root_maintenance: bool,
    pub nested_restore: bool,
    pub nested_child_ready: bool,
    pub nested_child_quarantined: bool,
    pub nested_restore_quarantined: bool,
    pub scheduler: bool,
    pub callback: bool,
    pub provider_wait_request: bool,
    /// A provider service suspended without a provider-wait request.
    pub service_deferred: bool,
    pub lpc_wait: bool,
    pub gui_copyout_reply: bool,
    pub gui_copyout_pending: bool,
}

/// The single stop a pump result represents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PumpPause {
    Completed,
    CaptureRefused,
    Receive,
    RootIngress,
    ServiceWait,
    RootMaintenance,
    NestedRestore,
    NestedChildReady,
    NestedChildQuarantined,
    NestedRestoreQuarantined,
    Scheduler,
    Callback,
    ProviderWait,
    ServiceDeferred,
    LpcWait,
    GuiCopyoutReply,
    GuiCopyoutPending,
    /// The pump hit a wall (an unserviced fault or refused message); nothing will resume it.
    Wall,
}

impl PumpPause {
    pub const ALL: [Self; 18] = [
        Self::Completed,
        Self::CaptureRefused,
        Self::Receive,
        Self::RootIngress,
        Self::ServiceWait,
        Self::RootMaintenance,
        Self::NestedRestore,
        Self::NestedChildReady,
        Self::NestedChildQuarantined,
        Self::NestedRestoreQuarantined,
        Self::Scheduler,
        Self::Callback,
        Self::ProviderWait,
        Self::ServiceDeferred,
        Self::LpcWait,
        Self::GuiCopyoutReply,
        Self::GuiCopyoutPending,
        Self::Wall,
    ];

    pub const fn classify(stops: PumpStops) -> Self {
        if stops.completed {
            Self::Completed
        } else if stops.capture_refused {
            Self::CaptureRefused
        } else if stops.receive {
            Self::Receive
        } else if stops.root_ingress {
            Self::RootIngress
        } else if stops.service_wait {
            Self::ServiceWait
        } else if stops.root_maintenance {
            Self::RootMaintenance
        } else if stops.nested_restore {
            Self::NestedRestore
        } else if stops.nested_child_ready {
            Self::NestedChildReady
        } else if stops.nested_child_quarantined {
            Self::NestedChildQuarantined
        } else if stops.nested_restore_quarantined {
            Self::NestedRestoreQuarantined
        } else if stops.scheduler {
            Self::Scheduler
        } else if stops.callback {
            Self::Callback
        } else if stops.provider_wait_request {
            Self::ProviderWait
        } else if stops.service_deferred {
            Self::ServiceDeferred
        } else if stops.lpc_wait {
            Self::LpcWait
        } else if stops.gui_copyout_reply {
            Self::GuiCopyoutReply
        } else if stops.gui_copyout_pending {
            Self::GuiCopyoutPending
        } else {
            Self::Wall
        }
    }

    /// The number of stops set. A real pump sets at most one.
    pub const fn stop_count(stops: PumpStops) -> u32 {
        let flags = [
            stops.completed,
            stops.capture_refused,
            stops.receive,
            stops.root_ingress,
            stops.service_wait,
            stops.root_maintenance,
            stops.nested_restore,
            stops.nested_child_ready,
            stops.nested_child_quarantined,
            stops.nested_restore_quarantined,
            stops.scheduler,
            stops.callback,
            stops.provider_wait_request,
            stops.service_deferred,
            stops.lpc_wait,
            stops.gui_copyout_reply,
            stops.gui_copyout_pending,
        ];
        let mut count = 0;
        let mut index = 0;
        while index < flags.len() {
            count += flags[index] as u32;
            index += 1;
        }
        count
    }

    /// A stable code for bounded traces.
    pub const fn code(self) -> u64 {
        self as u64
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::CaptureRefused => "capture-refused",
            Self::Receive => "receive",
            Self::RootIngress => "root-ingress",
            Self::ServiceWait => "service-wait",
            Self::RootMaintenance => "root-maintenance",
            Self::NestedRestore => "nested-restore",
            Self::NestedChildReady => "nested-child-ready",
            Self::NestedChildQuarantined => "nested-child-quarantined",
            Self::NestedRestoreQuarantined => "nested-restore-quarantined",
            Self::Scheduler => "scheduler",
            Self::Callback => "callback",
            Self::ProviderWait => "provider-wait",
            Self::ServiceDeferred => "service-deferred",
            Self::LpcWait => "lpc-wait",
            Self::GuiCopyoutReply => "gui-copyout-reply",
            Self::GuiCopyoutPending => "gui-copyout-pending",
            Self::Wall => "wall",
        }
    }
}

#[cfg(test)]
#[path = "pump_pause_tests.rs"]
mod tests;
