//! Value-only provider window evidence for the exact Start-menu dispatch.
//! A slot preserves a pending witness across nested provider calls. Neither a
//! numeric HWND nor a colliding dispatch authorizes a role observation.

use crate::{SpanOwner, StartMenuPhase, StartMenuPositionCompletion,
    StartMenuPositionEvent, StartMenuPositionObservation, StartMenuPositionWindow,
    StartMenuWindowRoles};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowWitnessKind { Creation, Position }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowWitness {
    pub kind: WindowWitnessKind,
    pub dispatch_id: u64,
    pub pi: u32,
    pub process_generation: u64,
    pub tid: u64,
    pub canonical_hwnd: u64,
    pub native_window: u64,
    pub canonical_tray_hwnd: u64,
    pub class_name: [u16; 32],
    pub class_len: u8,
    pub tray_class_name: [u16; 32],
    pub tray_class_len: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowWitnessKey {
    dispatch_id: u64,
    kind: WindowWitnessKind,
}

impl WindowWitnessKey {
    pub const fn new(dispatch_id: u64, kind: WindowWitnessKind) -> Self {
        Self { dispatch_id, kind }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WitnessPublish {
    Stored,
    Duplicate,
    Busy,
    Occupied { pending_dispatch_id: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WitnessTakeRefusal {
    Absent,
    Busy,
    DifferentDispatch { pending_dispatch_id: u64 },
    DifferentKind,
}

/// One independently locked native slot. The native wrapper owns the lock;
/// this value contract never evicts an unconsumed exact dispatch.
pub struct WindowWitnessCell { pending: Option<WindowWitness> }

impl WindowWitnessCell {
    pub const fn new() -> Self { Self { pending: None } }

    pub fn publish(&mut self, witness: WindowWitness) -> WitnessPublish {
        match self.pending {
            None => {
                self.pending = Some(witness);
                WitnessPublish::Stored
            }
            Some(pending) if pending.dispatch_id == witness.dispatch_id
                && pending.kind == witness.kind => WitnessPublish::Duplicate,
            Some(pending) => WitnessPublish::Occupied {
                pending_dispatch_id: pending.dispatch_id,
            },
        }
    }

    pub fn peek(&self, key: WindowWitnessKey) -> Result<WindowWitness, WitnessTakeRefusal> {
        let Some(pending) = self.pending else { return Err(WitnessTakeRefusal::Absent) };
        if pending.dispatch_id != key.dispatch_id {
            return Err(WitnessTakeRefusal::DifferentDispatch {
                pending_dispatch_id: pending.dispatch_id,
            });
        }
        if pending.kind != key.kind { return Err(WitnessTakeRefusal::DifferentKind); }
        Ok(pending)
    }

    pub fn take(&mut self, key: WindowWitnessKey) -> Result<WindowWitness, WitnessTakeRefusal> {
        let witness = self.peek(key)?;
        self.pending = None;
        Ok(witness)
    }
}

impl Default for WindowWitnessCell {
    fn default() -> Self { Self::new() }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RolePositionRefusal {
    WitnessAbsent,
    WitnessBusy,
    WitnessDifferentDispatch { pending_dispatch_id: u64 },
    WitnessDifferentKind,
    WitnessIdentityMismatch,
    RoleMismatch,
    PhaseRefused,
}

impl From<WitnessTakeRefusal> for RolePositionRefusal {
    fn from(refusal: WitnessTakeRefusal) -> Self {
        match refusal {
            WitnessTakeRefusal::Absent => Self::WitnessAbsent,
            WitnessTakeRefusal::Busy => Self::WitnessBusy,
            WitnessTakeRefusal::DifferentDispatch { pending_dispatch_id } =>
                Self::WitnessDifferentDispatch { pending_dispatch_id },
            WitnessTakeRefusal::DifferentKind => Self::WitnessDifferentKind,
        }
    }
}

/// Stage a provisional role candidate only after the provider's exact live
/// window witness matches the unique creation. A retained settlement then
/// authenticates the same witness again before completing the phase.
pub fn observe_role_position<const N: usize>(
    phase: &mut StartMenuPhase<N>,
    roles: &StartMenuWindowRoles<N>,
    witness: Result<WindowWitness, WitnessTakeRefusal>,
    event: StartMenuPositionEvent,
) -> Result<Option<StartMenuPositionObservation>, RolePositionRefusal> {
    let witness = witness.map_err(RolePositionRefusal::from)?;
    let owner: SpanOwner = event.owner;
    if witness.kind != WindowWitnessKind::Position
        || witness.dispatch_id != event.position_dispatch_id
        || usize::try_from(witness.pi).ok() != Some(owner.process_index)
        || witness.process_generation != owner.process_generation
        || witness.tid != owner.thread_id
        || witness.canonical_hwnd == 0
        || witness.canonical_hwnd & 0xffff != event.positioned_hwnd & 0xffff
    {
        return Err(RolePositionRefusal::WitnessIdentityMismatch);
    }
    let live = StartMenuPositionWindow {
        owner, canonical_hwnd: witness.canonical_hwnd,
        native_window: witness.native_window,
        canonical_tray_hwnd: witness.canonical_tray_hwnd,
    };
    if !roles.matches_position(live) { return Err(RolePositionRefusal::RoleMismatch); }
    let observed = phase.observe_position(event);
    if matches!(event.completion, StartMenuPositionCompletion::Provisional { .. }) {
        phase.provisional_staged(event).then_some(None)
            .ok_or(RolePositionRefusal::PhaseRefused)
    } else {
        observed.map(Some).ok_or(RolePositionRefusal::PhaseRefused)
    }
}
