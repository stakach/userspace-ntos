//! Native block work that only the outer root service owner may claim.
//!
//! A nested frame (a PnP start wait, a provider pump) never claims a physical command for
//! another owner. When such work is queued it yields to the outer owner instead, as it already
//! did for queued mounted sectors. Background snapshot owners (the lazy checkpoint and the
//! SYSTEM WAL fold) hold the snapshot reserve until their I/O completes, so their queued I/O
//! is outer work of the same kind. If it were not, a foreground registry write in the nested
//! frame would wait on the reserve forever while the reserve's owner waited on the outer loop.

/// One observation of the outer-only native work.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OuterNativeIo {
    /// A mounted create, overlay, read or directory sector is claimable.
    pub(crate) sector: bool,
    /// A background snapshot owner can enter its next command or advance a settled recheck.
    pub(crate) background_snapshot: bool,
}

/// One step a nested frame may take for a background snapshot owner holding the reserve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackgroundHolderStep {
    /// Nothing: no background work, or an unready foreground command has the slot.
    None,
    /// Settle the entered slot through the physical owner's terminal and strict ACK.
    Settle,
    /// Enter the background owner's next command in the vacant slot.
    Enter,
}

/// Foreground admission keeps priority over the one physical slot. The existing physical
/// owner may settle an entered background command or a foreground command with a terminal
/// readiness hint. A queued mounted sector is still left for the outer owner when the slot
/// is vacant (`nested_ready` requires a vacant slot).
pub(crate) const fn background_holder_step(
    slot_occupied: bool,
    occupant_settleable: bool,
    sector_queued: bool,
    background_enterable: bool,
) -> BackgroundHolderStep {
    if slot_occupied {
        if occupant_settleable { BackgroundHolderStep::Settle } else { BackgroundHolderStep::None }
    } else if !sector_queued && background_enterable {
        BackgroundHolderStep::Enter
    } else {
        BackgroundHolderStep::None
    }
}

/// The exact parked RetryParent root turn excludes the outer sector owner. Its
/// independent reserve holder can progress with the queued sector still retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackgroundHolderScope {
    YieldToOuter,
    ParkedRetryParent,
}

impl BackgroundHolderScope {
    pub(crate) const fn step(
        self,
        slot_occupied: bool,
        occupant_settleable: bool,
        sector: Option<bool>,
        background_enterable: bool,
    ) -> BackgroundHolderStep {
        let sector_blocks = match self {
            Self::YieldToOuter => matches!(sector, Some(true)),
            Self::ParkedRetryParent => sector.is_none(),
        };
        background_holder_step(slot_occupied, occupant_settleable, sector_blocks, background_enterable)
    }
}

impl OuterNativeIo {
    /// Work is queued for the outer owner.
    pub(crate) const fn queued(self) -> bool {
        self.sector || self.background_snapshot
    }
}
