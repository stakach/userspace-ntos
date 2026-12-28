//! Component receive-boundary policy and cumulative dispatch-depth bookkeeping.
//! Demand snapshots select a scheduling boundary without owning a Reply, DPC, or endpoint.

use core::ops::ControlFlow;
use nt_component_suspension::{ComponentSuspensionLanes, LaneDispatchIdentity};

use crate::pump_pause::PumpPause;

/// Which typed receive boundary a resumed Win32k pump may yield through.
/// The nested callback origin is retained with the pending dispatch across reparks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResumeYieldCaps {
    pub hosted_receive: bool,
    pub nested_service_wait: bool,
}

pub const fn resume_yield_caps(
    nested_callback: bool,
    has_logical_caller: bool,
) -> ResumeYieldCaps {
    ResumeYieldCaps {
        hosted_receive: has_logical_caller && !nested_callback,
        nested_service_wait: has_logical_caller && nested_callback,
    }
}

/// How a provider parked in `KeUserModeCallback` is being entered again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallbackResumeOrigin {
    /// The client's NtCallbackReturn. `enclosing_callback` says the client is still inside an
    /// outer callback, so the resumed dispatch is itself nested in that callback.
    Return { enclosing_callback: bool },
    /// The client died in the callback, and its provider is unwound. The client will not run
    /// again, so no receive boundary can be left at the root for it. A service of the unwound
    /// call may still wait there, as at any depth.
    Unwind,
    /// The callback could not be delivered to its live client, and its provider is unwound.
    /// The client's own system call still waits for the outcome, so nothing else may keep it.
    Cancel,
}

/// The typed receive boundaries a callback resume may yield through. A returned callback is
/// an ordinary resumed provider and keeps the authority of its nesting; a cancelled one has none.
pub const fn callback_resume_yield_caps(
    origin: CallbackResumeOrigin,
    has_logical_caller: bool,
) -> ResumeYieldCaps {
    match origin {
        CallbackResumeOrigin::Return { enclosing_callback } => {
            resume_yield_caps(enclosing_callback, has_logical_caller)
        }
        CallbackResumeOrigin::Unwind => ResumeYieldCaps {
            hosted_receive: false,
            nested_service_wait: has_logical_caller,
        },
        CallbackResumeOrigin::Cancel => ResumeYieldCaps {
            hosted_receive: false,
            nested_service_wait: false,
        },
    }
}

/// Whether the provider flushes the client's GDI batch as it resumes from the callback.
///
/// NT's `KeUserModeCallback` calls `KeGdiFlushUserBatch` on the returning thread, inside the
/// continuation that issued the callback. The flush is therefore work of the resumed
/// dispatch on its own lane, and a wait it issues is an ordinary wait of that dispatch. A
/// separate flush dispatch issued by the root has no handoff of its own, so a suspension
/// there has no owner. An unwound callback has no client left to flush for.
pub const fn callback_resume_flushes_gdi_batch(origin: CallbackResumeOrigin) -> bool {
    matches!(origin, CallbackResumeOrigin::Return { .. })
}

/// The word the root publishes as it resumes a provider from a callback. The provider flushes
/// only when the word names the callback it issued, so a resume that is answered in place, or
/// a word left by a resume that never entered the provider, cannot start a flush.
pub const fn callback_resume_flush_word(
    origin: CallbackResumeOrigin,
    dispatch_id: u64,
    callback_id: u32,
) -> u64 {
    if !callback_resume_flushes_gdi_batch(origin) || callback_id == 0 {
        return 0;
    }
    ((callback_id as u64) << 32) | (dispatch_id & 0xFFFF_FFFF)
}

/// Whether a callback resume keeps the pump that came back with this pause for a later owner.
/// The caller transfers the callback's token to that owner. A completed call and a further
/// callback end the resume here, and every other pause is refused.
///
/// A lane lent to a nested provider can need its restore while the callback's call goes on, as
/// in any other resumed call (#1295). Its owner needs no Reply when the client is gone (#1297).
/// A cancelled callback has no owner for that pause.
pub const fn callback_resume_keeps_pause(origin: CallbackResumeOrigin, pause: PumpPause) -> bool {
    match pause {
        PumpPause::Receive | PumpPause::ServiceWait | PumpPause::ProviderWait
        | PumpPause::ServiceDeferred | PumpPause::LpcWait => true,
        PumpPause::NestedRestore | PumpPause::NestedRestoreQuarantined =>
            !matches!(origin, CallbackResumeOrigin::Cancel),
        PumpPause::Completed | PumpPause::Callback | PumpPause::CaptureRefused
        | PumpPause::RootMaintenance | PumpPause::NestedChildReady
        | PumpPause::NestedChildQuarantined | PumpPause::Scheduler
        | PumpPause::GuiCopyoutReply | PumpPause::GuiCopyoutPending | PumpPause::Wall => false,
    }
}

/// The yield a callback-return resume came back with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallbackReturnYield {
    Receive,
    ServiceWait,
}

/// Whether the callback-return consumer may transfer the completed callback into that yield.
/// A service wait is owned at any depth: only the completed callback's token is transferred
/// and every enclosing callback keeps its own. Receive ownership exists only for an outermost
/// dispatch, which is why a nested resume is never granted it.
pub const fn callback_return_yield_is_owned(
    yielded: CallbackReturnYield,
    enclosing_callback: bool,
) -> bool {
    match yielded {
        CallbackReturnYield::ServiceWait => true,
        CallbackReturnYield::Receive => !enclosing_callback,
    }
}

/// A refused root receive has either a certified pre-native owner conflict or an
/// uncertain native effect. Only the former may give the exact child another turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootReceiveRefusal {
    IdleExecutionBusyBeforeNativeReceive,
    NativeReceiveEffectUncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootReceiveDisposition {
    ResumeRetainedDispatch,
    RetainFailure,
}

/// Decide whether a yielded child still owns the precise running lane and Reply.
/// This is a read-only policy; the native owner retains the continuation and does
/// the next scheduler step. No Reply or receive is transferred here.
pub fn root_receive_disposition_after_yield<C, R, T>(
    lanes: &ComponentSuspensionLanes<C, R, T>,
    dispatch: LaneDispatchIdentity,
    physical_reply: u64,
    refusal: RootReceiveRefusal,
) -> RootReceiveDisposition {
    if refusal == RootReceiveRefusal::IdleExecutionBusyBeforeNativeReceive
        && lanes.running() == Some(dispatch.lane())
        && lanes.active_dispatch_identity(dispatch.lane()) == Ok(Some(dispatch))
        && lanes.binding(dispatch.lane()).ok().is_some_and(|binding|
            binding.reply_object == physical_reply)
    {
        RootReceiveDisposition::ResumeRetainedDispatch
    } else {
        RootReceiveDisposition::RetainFailure
    }
}

/// The verdict of the root's running-lane gate before an idle receive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunningLaneGate {
    /// No lane runs: the root may take its idle receive.
    Idle,
    /// A lane still runs and one owner pass ran no lane-owned receive. Nothing may wait.
    Undriven,
}

/// The root's idle receive is never reached while any lane runs. A running lane's next
/// message belongs to the pump continuation that resumed it, so whatever resume path handed
/// the root back control, the root first drives the retained owners. Each pass must run a
/// lane-owned receive (`lane_receives` advances) or retire the running lane; a pass that
/// does neither has no owner for that lane and is reported, never waited on. A pass that
/// proves a stop breaks with it at once, whatever the lane did: a stop is never discarded.
pub fn drive_running_lane_before_idle_receive<L, B>(
    mut running: impl FnMut() -> Option<L>,
    mut lane_receives: impl FnMut() -> u64,
    mut drive_owners: impl FnMut(&L) -> ControlFlow<B>,
) -> ControlFlow<B, RunningLaneGate> {
    while let Some(lane) = running() {
        let before = lane_receives();
        drive_owners(&lane)?;
        if running().is_some() && lane_receives() == before {
            return ControlFlow::Continue(RunningLaneGate::Undriven);
        }
    }
    ControlFlow::Continue(RunningLaneGate::Idle)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PumpDepthDisposition {
    None,
    Retained,
    Suspended,
    Released,
}

/// Scheduler demand observed after an authenticated service Reply has been sent.
/// This only selects the next receive boundary; Reply and DPC ownership stay with their
/// existing canonical owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PostReplyReceiveDemand {
    pub timer_checkpoint_ready: bool,
    pub queued_dpc: bool,
}

impl PostReplyReceiveDemand {
    pub const fn scheduler_yield(self) -> bool {
        self.timer_checkpoint_ready || self.queued_dpc
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AccountingPhase {
    Active { owns_depth: bool },
    Suspended { transferred_depth: bool },
    Finished,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ComponentPumpAccounting {
    faults: u64,
    demand: u64,
    assert_skips: u64,
    phase: AccountingPhase,
}

impl ComponentPumpAccounting {
    pub const fn new(owns_depth: bool) -> Self {
        Self {
            faults: 0,
            demand: 0,
            assert_skips: 0,
            phase: AccountingPhase::Active { owns_depth },
        }
    }

    pub const fn faults(self) -> u64 {
        self.faults
    }

    pub const fn demand(self) -> u64 {
        self.demand
    }

    pub const fn assert_skips(self) -> u64 {
        self.assert_skips
    }

    pub const fn owns_depth(self) -> bool {
        matches!(self.phase, AccountingPhase::Active { owns_depth: true })
    }

    /// Carry diagnostics into a genuine resumed suspension. The returned flag says whether
    /// its suspended-depth diagnostic must be consumed; an uncounted bootstrap wait returns
    /// Some(false). Snapshot metadata is not execution authority: the caller must own a unique
    /// resume claim before applying this transition or its diagnostic effect.
    pub fn resume_suspended(&mut self) -> Option<bool> {
        let AccountingPhase::Suspended { transferred_depth } = self.phase else {
            return None;
        };
        self.phase = AccountingPhase::Active {
            owns_depth: transferred_depth,
        };
        Some(transferred_depth)
    }

    pub fn record_fault(&mut self) {
        self.faults = self.faults.saturating_add(1);
    }

    pub fn record_demand(&mut self) {
        self.demand = self.demand.saturating_add(1);
    }

    pub fn record_assert_skip(&mut self) {
        self.assert_skips = self.assert_skips.saturating_add(1);
    }

    /// A scheduler yield is not dispatch completion or component suspension. Carry this exact
    /// snapshot to the next receive slice; only the active owner applies the returned effect.
    /// Final suspension transfers depth to its retained continuation; other final exits release it.
    pub fn after_slice(
        &mut self,
        scheduler_yielded: bool,
        component_suspended: bool,
    ) -> PumpDepthDisposition {
        let AccountingPhase::Active { owns_depth } = self.phase else {
            return PumpDepthDisposition::None;
        };
        if scheduler_yielded {
            return if owns_depth {
                PumpDepthDisposition::Retained
            } else {
                PumpDepthDisposition::None
            };
        }
        if component_suspended {
            self.phase = AccountingPhase::Suspended {
                transferred_depth: owns_depth,
            };
            if owns_depth {
                PumpDepthDisposition::Suspended
            } else {
                PumpDepthDisposition::None
            }
        } else {
            self.phase = AccountingPhase::Finished;
            if owns_depth {
                PumpDepthDisposition::Released
            } else {
                PumpDepthDisposition::None
            }
        }
    }
}

#[cfg(test)]
#[path = "component_pump_tests.rs"]
mod tests;
