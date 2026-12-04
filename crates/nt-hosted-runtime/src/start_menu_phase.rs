//! Bounded observation of a copied-back Start request through its first window position.
//!
//! The native caller authenticates message publication and its exact hosted caller before
//! constructing a request. These values only correlate timing; they never authorize a
//! window action, Reply, wake, or retry.

use crate::SpanOwner;

/// ReactOS Explorer's `TWM_OPENSTARTMENU` (`WM_USER + 260`).
pub const OPEN_START_MENU_MESSAGE: u32 = 0x504;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartMenuRequest {
    owner: SpanOwner,
    source_hwnd: u64,
    dispatch_id: u64,
    at_100ns: u64,
}

impl StartMenuRequest {
    /// `copied_back` must come from the settled, exact caller MSG output, not a queued
    /// input or a numeric HWND lookup. A pending or failed copy cannot arm a phase.
    pub const fn from_copied_back_message(
        owner: SpanOwner,
        source_hwnd: u64,
        message: u32,
        dispatch_id: u64,
        at_100ns: u64,
        copied_back: bool,
    ) -> Option<Self> {
        if !copied_back
            || message != OPEN_START_MENU_MESSAGE
            || source_hwnd == 0
            || dispatch_id == 0
            || owner.process_index == 0
            || owner.process_generation == 0
            || owner.thread_id == 0
            || owner.thread_generation == 0
        {
            return None;
        }
        Some(Self {
            owner,
            source_hwnd,
            dispatch_id,
            at_100ns,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartMenuPositionObservation {
    pub owner: SpanOwner,
    pub source_hwnd: u64,
    pub positioned_hwnd: u64,
    pub request_dispatch_id: u64,
    pub request_at_100ns: u64,
    pub position_at_100ns: u64,
    pub elapsed_100ns: u64,
}

/// At most `N` requests are admitted over this ledger's lifetime. Completing or retiring
/// one does not replenish the diagnostic budget. An active owner's first request wins.
pub struct StartMenuPhase<const N: usize> {
    active: [Option<StartMenuRequest>; N],
    admitted: usize,
}

impl<const N: usize> StartMenuPhase<N> {
    pub const fn new() -> Self {
        Self {
            active: [None; N],
            admitted: 0,
        }
    }

    pub fn arm(&mut self, request: StartMenuRequest) -> bool {
        if self.admitted >= N
            || self
                .active
                .iter()
                .flatten()
                .any(|active| active.owner == request.owner)
        {
            return false;
        }
        let Some(slot) = self.active.iter().position(Option::is_none) else {
            return false;
        };
        self.active[slot] = Some(request);
        self.admitted += 1;
        true
    }

    /// The native caller must authenticate the caller of the positioning syscall. The
    /// positioned HWND is evidence to reconcile with window ownership separately; a
    /// different process or thread generation cannot complete an older request.
    pub fn first_position(
        &mut self,
        owner: SpanOwner,
        positioned_hwnd: u64,
        position_at_100ns: u64,
    ) -> Option<StartMenuPositionObservation> {
        if positioned_hwnd == 0 {
            return None;
        }
        let slot = self
            .active
            .iter()
            .position(|row| row.is_some_and(|row| row.owner == owner))?;
        let request = self.active[slot]?;
        let elapsed_100ns = position_at_100ns.checked_sub(request.at_100ns)?;
        self.active[slot] = None;
        Some(StartMenuPositionObservation {
            owner,
            source_hwnd: request.source_hwnd,
            positioned_hwnd,
            request_dispatch_id: request.dispatch_id,
            request_at_100ns: request.at_100ns,
            position_at_100ns,
            elapsed_100ns,
        })
    }

    /// Retire only the exact owner. This does not allow another sample beyond the budget.
    pub fn retire(&mut self, owner: SpanOwner) -> bool {
        let Some(slot) = self
            .active
            .iter()
            .position(|row| row.is_some_and(|row| row.owner == owner))
        else {
            return false;
        };
        self.active[slot] = None;
        true
    }
}

impl<const N: usize> Default for StartMenuPhase<N> {
    fn default() -> Self {
        Self::new()
    }
}
