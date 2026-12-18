//! Bounded observation of a copied-back Start request through its first window position.
//!
//! The native caller authenticates message publication and its exact hosted caller before
//! constructing a request. These values only correlate timing; they never authorize a
//! window action, Reply, wake, or retry.

use crate::SpanOwner;

/// A settled creation receipt for the pinned LiberNT main Start menu. The native
/// caller must validate the class and tray-owner names from captured data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartMenuWindowIdentity {
    pub owner: SpanOwner,
    pub canonical_hwnd: u64,
    pub native_window: u64,
    pub canonical_tray_hwnd: u64,
    pub create_dispatch_id: u64,
}

impl StartMenuWindowIdentity {
    pub fn from_settled_creation(
        owner: SpanOwner,
        canonical_hwnd: u64,
        native_window: u64,
        canonical_tray_hwnd: u64,
        create_dispatch_id: u64,
        class_name: &[u16],
        tray_class_name: &[u16],
    ) -> Option<Self> {
        if owner.process_index == 0 || owner.process_generation == 0
            || owner.thread_id == 0 || owner.thread_generation == 0
            || canonical_hwnd == 0 || native_window == 0
            || canonical_tray_hwnd == 0 || create_dispatch_id == 0
            || !ascii_class_equals(class_name, b"StartMenu2")
            || !ascii_class_equals(tray_class_name, b"Shell_TrayWnd")
        {
            return None;
        }
        Some(Self { owner, canonical_hwnd, native_window, canonical_tray_hwnd,
            create_dispatch_id })
    }
}

fn ascii_class_equals(units: &[u16], name: &[u8]) -> bool {
    units.len() == name.len()
        && units.iter().zip(name).all(|(&unit, &ascii)| {
            unit <= 0x7f && (unit as u8).eq_ignore_ascii_case(&ascii)
        })
}

/// Fresh, live USER handle-table identity at one position completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartMenuPositionWindow {
    pub owner: SpanOwner,
    pub canonical_hwnd: u64,
    pub native_window: u64,
    pub canonical_tray_hwnd: u64,
}

#[derive(Clone, Copy)]
enum MenuRoleSlot {
    Unique(StartMenuWindowIdentity),
    Ambiguous { process_index: usize, process_generation: u64 },
}

impl MenuRoleSlot {
    fn process(self) -> (usize, u64) {
        match self {
            Self::Unique(identity) =>
                (identity.owner.process_index, identity.owner.process_generation),
            Self::Ambiguous { process_index, process_generation } =>
                (process_index, process_generation),
        }
    }
}

/// Bounded main-menu creation evidence independent of the later Start request.
/// A distinct second main-menu creation in the same process makes role attribution
/// ambiguous for this diagnostic lifetime; no numeric HWND is authority to reset it.
pub struct StartMenuWindowRoles<const N: usize> {
    slots: [Option<MenuRoleSlot>; N],
}

impl<const N: usize> StartMenuWindowRoles<N> {
    pub const fn new() -> Self { Self { slots: [None; N] } }

    /// A successful Explorer window creation whose class could not be proved
    /// may have been another main menu. Never preserve a false unique claim.
    pub fn lose_coverage(&mut self, owner: SpanOwner) {
        let process = (owner.process_index, owner.process_generation);
        if let Some(slot) = self.slots.iter_mut().flatten().find(|slot| slot.process() == process) {
            *slot = MenuRoleSlot::Ambiguous {
                process_index: process.0, process_generation: process.1,
            };
        } else if let Some(empty) = self.slots.iter_mut().find(|slot| slot.is_none()) {
            *empty = Some(MenuRoleSlot::Ambiguous {
                process_index: process.0, process_generation: process.1,
            });
        }
    }

    pub fn observe_creation(&mut self, created: StartMenuWindowIdentity) -> bool {
        let process = (created.owner.process_index, created.owner.process_generation);
        if let Some(slot) = self.slots.iter_mut().flatten().find(|slot| slot.process() == process) {
            match slot {
                MenuRoleSlot::Unique(existing) if *existing == created => true,
                _ => {
                    *slot = MenuRoleSlot::Ambiguous {
                        process_index: process.0, process_generation: process.1,
                    };
                    false
                }
            }
        } else if let Some(empty) = self.slots.iter_mut().find(|slot| slot.is_none()) {
            *empty = Some(MenuRoleSlot::Unique(created));
            true
        } else {
            false
        }
    }

    pub fn matches_position(&self, live: StartMenuPositionWindow) -> bool {
        self.slots.iter().flatten().any(|slot| match slot {
            MenuRoleSlot::Unique(created) => {
                created.owner == live.owner
                    && created.canonical_hwnd == live.canonical_hwnd
                    && created.native_window == live.native_window
                    && created.canonical_tray_hwnd == live.canonical_tray_hwnd
            }
            MenuRoleSlot::Ambiguous { .. } => false,
        })
    }

    pub fn candidate_hwnd_for(&self, owner: SpanOwner) -> Option<u64> {
        self.slots.iter().flatten().find_map(|slot| match slot {
            MenuRoleSlot::Unique(created) if created.owner == owner =>
                Some(created.canonical_hwnd),
            _ => None,
        })
    }
}

impl<const N: usize> Default for StartMenuWindowRoles<N> {
    fn default() -> Self { Self::new() }
}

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
    pub position_dispatch_id: u64,
    pub request_at_100ns: u64,
    pub position_at_100ns: u64,
    pub elapsed_100ns: u64,
}

/// A provider result is not completion of its root-owned callback or Reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartMenuPositionCompletion {
    Provisional { value: u64 },
    SettledImmediate { value: u64 },
    SettledRetained { value: u64 },
    Uncertain,
}

/// Value-only evidence from one exact positioning dispatch. The native caller
/// authenticates its owner and result before constructing this observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartMenuPositionEvent {
    pub owner: SpanOwner,
    pub positioned_hwnd: u64,
    pub position_dispatch_id: u64,
    pub at_100ns: u64,
    pub completion: StartMenuPositionCompletion,
}

#[derive(Clone, Copy)]
struct PositionCandidate {
    dispatch_id: u64,
    hwnd: u64,
    at_100ns: u64,
}

#[derive(Clone, Copy)]
struct ActivePhase {
    request: StartMenuRequest,
    first_position: Option<PositionCandidate>,
}

/// At most `N` requests are admitted over this ledger's lifetime. Completing or retiring
/// one does not replenish the diagnostic budget. An active owner's first request wins.
pub struct StartMenuPhase<const N: usize> {
    active: [Option<ActivePhase>; N],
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
                .any(|active| active.request.owner == request.owner)
        {
            return false;
        }
        let Some(slot) = self.active.iter().position(Option::is_none) else {
            return false;
        };
        self.active[slot] = Some(ActivePhase {
            request,
            first_position: None,
        });
        self.admitted += 1;
        true
    }

    /// An explicit result boundary for immediate and retained observations.
    /// The first provisional candidate is retained until its exact dispatch
    /// settles. A later, unrelated position cannot claim that elapsed span.
    pub fn observe_position(
        &mut self,
        event: StartMenuPositionEvent,
    ) -> Option<StartMenuPositionObservation> {
        if event.position_dispatch_id == 0 || event.positioned_hwnd == 0 {
            return None;
        }
        let slot = self
            .active
            .iter()
            .position(|row| row.is_some_and(|row| row.request.owner == event.owner))?;
        let phase = self.active[slot]?;
        event.at_100ns.checked_sub(phase.request.at_100ns)?;
        match event.completion {
            StartMenuPositionCompletion::Provisional { value } if value != 0 => {
                if phase.first_position.is_none() {
                    self.active[slot].as_mut()?.first_position = Some(PositionCandidate {
                        dispatch_id: event.position_dispatch_id,
                        hwnd: event.positioned_hwnd,
                        at_100ns: event.at_100ns,
                    });
                }
                None
            }
            StartMenuPositionCompletion::SettledImmediate { value } if value != 0 => {
                if phase.first_position.is_some() {
                    return None;
                }
                self.finish_position(
                    slot,
                    event.positioned_hwnd,
                    event.position_dispatch_id,
                    event.at_100ns,
                )
            }
            StartMenuPositionCompletion::SettledRetained { value } if value != 0 => {
                let candidate = phase.first_position?;
                if candidate.dispatch_id != event.position_dispatch_id
                    || candidate.hwnd != event.positioned_hwnd
                    || event.at_100ns < candidate.at_100ns
                {
                    return None;
                }
                self.finish_position(
                    slot,
                    event.positioned_hwnd,
                    event.position_dispatch_id,
                    candidate.at_100ns,
                )
            }
            _ => None,
        }
    }

    fn finish_position(
        &mut self,
        slot: usize,
        positioned_hwnd: u64,
        position_dispatch_id: u64,
        position_at_100ns: u64,
    ) -> Option<StartMenuPositionObservation> {
        let request = self.active[slot]?.request;
        let elapsed_100ns = position_at_100ns.checked_sub(request.at_100ns)?;
        self.active[slot] = None;
        Some(StartMenuPositionObservation {
            owner: request.owner,
            source_hwnd: request.source_hwnd,
            positioned_hwnd,
            request_dispatch_id: request.dispatch_id,
            position_dispatch_id,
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
            .position(|row| row.is_some_and(|row| row.request.owner == owner))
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

/// One Start request's direct SetWindowPos diagnostic expires after three minutes.
pub const START_MENU_GEOMETRY_WINDOW_100NS: u64 = 180 * 10_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartMenuGeometry {
    pub x: i32, pub y: i32, pub cx: i32, pub cy: i32, pub flags: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartMenuGeometryCall {
    pub owner: SpanOwner,
    pub hwnd: u64,
    pub dispatch_id: u64,
    pub at_100ns: u64,
    pub geometry: StartMenuGeometry,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartMenuGeometryResult {
    pub owner: SpanOwner,
    pub hwnd: u64,
    pub dispatch_id: u64,
    pub at_100ns: u64,
    pub completion: StartMenuPositionCompletion,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartMenuGeometryReceipt {
    pub request_dispatch_id: u64,
    pub call: StartMenuGeometryCall,
    pub settled_at_100ns: u64,
    pub value: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartMenuGeometryRefusal {
    WrongOwner, StaleRequest, ClockRegression, Expired,
    DuplicateDispatch, Capacity, Unpaired, Unsettled,
}

#[derive(Clone, Copy)]
struct GeometryCallSlot {
    call: StartMenuGeometryCall,
    settled: bool,
}

#[derive(Clone, Copy)]
struct GeometryPhase<const CALLS: usize> {
    request: StartMenuRequest,
    calls: [Option<GeometryCallSlot>; CALLS],
    used: usize,
}

/// Fixed-budget observation only. Neither HWND nor geometry authorizes a window action.
/// A completed call keeps its slot so a duplicate dispatch cannot replenish capacity.
pub struct StartMenuGeometryTrace<const REQUESTS: usize, const CALLS: usize> {
    phases: [Option<GeometryPhase<CALLS>>; REQUESTS],
    used: usize,
}

impl<const REQUESTS: usize, const CALLS: usize> StartMenuGeometryTrace<REQUESTS, CALLS> {
    pub const fn new() -> Self { Self { phases: [None; REQUESTS], used: 0 } }

    pub fn tracks_owner_at(&self, owner: SpanOwner, at_100ns: u64) -> bool {
        self.phases.iter().flatten().any(|phase| phase.request.owner == owner
            && at_100ns.checked_sub(phase.request.at_100ns)
                .is_some_and(|elapsed| elapsed <= START_MENU_GEOMETRY_WINDOW_100NS))
    }

    pub fn arm(&mut self, request: StartMenuRequest) -> Result<(), StartMenuGeometryRefusal> {
        if self.phases.iter().flatten().any(|phase| {
            phase.request.owner == request.owner
                && (request.dispatch_id <= phase.request.dispatch_id
                    || request.at_100ns <= phase.request.at_100ns)
        }) {
            return Err(StartMenuGeometryRefusal::StaleRequest);
        }
        if self.used >= REQUESTS { return Err(StartMenuGeometryRefusal::Capacity); }
        self.phases[self.used] = Some(GeometryPhase {
            request, calls: [None; CALLS], used: 0,
        });
        self.used += 1;
        Ok(())
    }

    pub fn record_call(&mut self, call: StartMenuGeometryCall)
        -> Result<(), StartMenuGeometryRefusal> {
        let Some(phase) = self.phases.iter_mut().flatten().rev().find(|phase| {
            phase.request.owner == call.owner && call.at_100ns >= phase.request.at_100ns
        }) else {
            return Err(if self.phases.iter().flatten().any(|phase| phase.request.owner == call.owner) {
                StartMenuGeometryRefusal::ClockRegression
            } else { StartMenuGeometryRefusal::WrongOwner });
        };
        if call.dispatch_id <= phase.request.dispatch_id || call.hwnd == 0 {
            return Err(StartMenuGeometryRefusal::StaleRequest);
        }
        if call.at_100ns - phase.request.at_100ns > START_MENU_GEOMETRY_WINDOW_100NS {
            return Err(StartMenuGeometryRefusal::Expired);
        }
        if phase.calls.iter().flatten().any(|slot| slot.call.dispatch_id == call.dispatch_id) {
            return Err(StartMenuGeometryRefusal::DuplicateDispatch);
        }
        if phase.used >= CALLS { return Err(StartMenuGeometryRefusal::Capacity); }
        phase.calls[phase.used] = Some(GeometryCallSlot { call, settled: false });
        phase.used += 1;
        Ok(())
    }

    pub fn record_result(&mut self, result: StartMenuGeometryResult)
        -> Result<StartMenuGeometryReceipt, StartMenuGeometryRefusal> {
        let Some((request, slot)) = self.phases.iter_mut().flatten()
            .find_map(|phase| {
                let request = phase.request;
                phase.calls.iter_mut().flatten().find(|slot| slot.call.owner == result.owner
                    && slot.call.dispatch_id == result.dispatch_id && slot.call.hwnd == result.hwnd
                    && !slot.settled).map(|slot| (request, slot))
            })
        else { return Err(StartMenuGeometryRefusal::Unpaired); };
        if result.at_100ns < slot.call.at_100ns {
            return Err(StartMenuGeometryRefusal::ClockRegression);
        }
        if result.at_100ns - request.at_100ns > START_MENU_GEOMETRY_WINDOW_100NS {
            return Err(StartMenuGeometryRefusal::Expired);
        }
        let value = match result.completion {
            StartMenuPositionCompletion::SettledImmediate { value }
            | StartMenuPositionCompletion::SettledRetained { value } if value != 0 => value,
            _ => return Err(StartMenuGeometryRefusal::Unsettled),
        };
        slot.settled = true;
        Ok(StartMenuGeometryReceipt {
            request_dispatch_id: request.dispatch_id,
            call: slot.call,
            settled_at_100ns: result.at_100ns,
            value,
        })
    }
}

impl<const REQUESTS: usize, const CALLS: usize> Default for StartMenuGeometryTrace<REQUESTS, CALLS> {
    fn default() -> Self { Self::new() }
}
