//! Retained KPCR ownership for physical provider executors.

use alloc::vec::Vec;
use nt_process::{native_handle::{NativeHandleCaller, NativeThreadProcessReference},
    ProcessManager, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_HANDLE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadProjection {
    pub executor: u64,
    pub address_space: u64,
    pub component_kpcr: u64,
    pub executive_kpcr: u64,
    pub thread_body: u64,
}

/// What entering a dispatch does with its lane's KPCR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectionEntry {
    /// The lane already holds this dispatch's thread, or the bootstrap row it binds once.
    Bind,
    /// A newly admitted Call: the lane now runs in its caller's thread.
    Capture,
    /// A worker that is still starting runs in the system thread it was created with.
    KeepOwn,
    /// A primary is never entered without its bootstrap row or an admitted Call.
    Refuse,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase { Running, HoldReserved(u64), Held, ReleaseEntered }

/// Read-only refusal evidence. The numbers are stable in native serial receipts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProjectionEntryReason {
    Unclassified = 0,
    NoOwner = 1,
    DifferentDispatch = 2,
    DifferentCaller = 3,
    DifferentProjection = 4,
    OwnerNotRunning = 5,
    ReferenceInvalid = 6,
    CallerInvalid = 7,
    InvalidProjection = 8,
    RouteOccupied = 9,
    ExecutorOccupied = 10,
    ExecutiveKpcrOccupied = 11,
    ComponentKpcrOccupied = 12,
    ThreadBodyMismatch = 13,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProjectionEntryPhase {
    Missing = 0,
    Running = 1,
    HoldReserved = 2,
    Held = 3,
    ReleaseEntered = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProjectionEntryDiagnostic<D> {
    pub reason: ProjectionEntryReason,
    pub phase: ProjectionEntryPhase,
    pub owner_dispatch: Option<D>,
    pub caller_equal: bool,
    pub projection_equal: bool,
    pub route_rows: usize,
}

impl Phase {
    fn diagnostic(self) -> ProjectionEntryPhase {
        match self {
            Self::Running => ProjectionEntryPhase::Running,
            Self::HoldReserved(_) => ProjectionEntryPhase::HoldReserved,
            Self::Held => ProjectionEntryPhase::Held,
            Self::ReleaseEntered => ProjectionEntryPhase::ReleaseEntered,
        }
    }
}

/// Move-only claim that the exact projection row has storage before entering a native hold.
/// The owner must settle it through acknowledged hold or a certified no-effect refusal.
#[derive(Debug)]
#[must_use = "retain the projection reservation across the native hold result"]
pub struct ProjectionHoldReservation<R, D> {
    route: R,
    dispatch: D,
    index: usize,
    issuance: u64,
}

struct Entry<R, D> {
    route: R,
    dispatch: Option<D>,
    caller: NativeHandleCaller,
    reference: NativeThreadProcessReference,
    projection: ThreadProjection,
    phase: Phase,
}

/// Native callers authenticate routes and hold physical execution before changing projections.
/// No scope exit retires these entries: parked or uncertain work retains both body references.
pub struct ProjectionOwners<R, D> {
    entries: Vec<Entry<R, D>>,
    next_hold_issuance: u64,
}

impl<R: Copy + Eq, D: Copy + Eq> ProjectionOwners<R, D> {
    pub const fn new() -> Self { Self { entries: Vec::new(), next_hold_issuance: 0 } }

    pub fn contains(&self, route: R) -> bool {
        self.entries.iter().any(|entry| entry.route == route)
    }

    pub fn contains_dispatch(&self, route: R, dispatch: D) -> bool {
        self.entries.iter().any(|entry| entry.route == route && entry.dispatch == Some(dispatch))
    }

    pub fn has_bootstrap(&self, route: R) -> bool {
        self.entries.iter().any(|entry| entry.route == route && entry.dispatch.is_none())
    }

    /// Every lane that runs a caller's request presents that caller as the current thread,
    /// whichever lane admission chose (#1181).
    pub fn entry(&self, route: R, dispatch: D, primary: bool, admitted_call: bool)
        -> ProjectionEntry {
        if self.contains_dispatch(route, dispatch) || self.has_bootstrap(route) {
            ProjectionEntry::Bind
        } else if admitted_call {
            ProjectionEntry::Capture
        } else if primary {
            ProjectionEntry::Refuse
        } else {
            ProjectionEntry::KeepOwn
        }
    }

    /// A retained physical hold prevents this exact dispatch from receiving again until its
    /// owner has completed the restore. A different or missing dispatch is not a wait witness.
    pub fn exact_projection_blocked(&self, route: R, dispatch: D) -> bool {
        self.entries.iter().any(|entry| entry.route == route
            && entry.dispatch == Some(dispatch) && entry.phase != Phase::Running)
    }

    /// Snapshot the same row selection and checks as `bind`, without changing ownership.
    /// Intended only after an admission error, while the caller still holds the manager lock.
    pub fn diagnose_bind(&self, pm: &ProcessManager, route: R, dispatch: D,
        caller: NativeHandleCaller, projection: ThreadProjection) -> ProjectionEntryDiagnostic<D> {
        let exact = self.entries.iter().find(|entry| entry.route == route
            && entry.dispatch == Some(dispatch));
        let bootstrap = self.entries.iter().find(|entry| entry.route == route
            && entry.dispatch.is_none());
        let selected = exact.or(bootstrap);
        let shown = selected.or_else(|| self.entries.iter().find(|entry| entry.route == route));
        let mut diagnostic = self.diagnostic_for(shown, route, caller, projection);
        diagnostic.reason = match selected {
            None if shown.is_some() => ProjectionEntryReason::DifferentDispatch,
            None => ProjectionEntryReason::NoOwner,
            Some(entry) if entry.dispatch.is_some_and(|held| held != dispatch) =>
                ProjectionEntryReason::DifferentDispatch,
            Some(entry) if entry.caller != caller => ProjectionEntryReason::DifferentCaller,
            Some(entry) if entry.projection != projection =>
                ProjectionEntryReason::DifferentProjection,
            Some(entry) if entry.phase != Phase::Running =>
                ProjectionEntryReason::OwnerNotRunning,
            Some(entry) if entry.reference.validate(pm).is_err() =>
                ProjectionEntryReason::ReferenceInvalid,
            Some(_) if pm.validate_native_handle_caller(caller).is_err() =>
                ProjectionEntryReason::CallerInvalid,
            Some(_) => ProjectionEntryReason::Unclassified,
        };
        diagnostic
    }

    /// Identify a capture refusal, including which retained physical projection collided.
    pub fn diagnose_capture(&self, pm: &ProcessManager, route: R, dispatch: Option<D>,
        caller: NativeHandleCaller, projection: ThreadProjection) -> ProjectionEntryDiagnostic<D> {
        if projection.executor == 0 || projection.address_space == 0
            || projection.component_kpcr == 0 || projection.executive_kpcr == 0
            || projection.thread_body == 0 {
            let mut diagnostic = self.diagnostic_for(None, route, caller, projection);
            diagnostic.reason = ProjectionEntryReason::InvalidProjection;
            return diagnostic;
        }
        if let Some((entry, reason)) = self.capture_collision(route, dispatch, projection) {
            let mut diagnostic = self.diagnostic_for(Some(entry), route, caller, projection);
            diagnostic.reason = reason;
            return diagnostic;
        }
        let mut diagnostic = self.diagnostic_for(None, route, caller, projection);
        diagnostic.reason = if pm.thread_kernel_object(caller.original_thread().thread_id())
            != Some(projection.thread_body) { ProjectionEntryReason::ThreadBodyMismatch }
            else if pm.validate_native_handle_caller(caller).is_err() {
                ProjectionEntryReason::CallerInvalid
            } else { ProjectionEntryReason::Unclassified };
        diagnostic
    }

    fn capture_collision(&self, route: R, dispatch: Option<D>, projection: ThreadProjection)
        -> Option<(&Entry<R, D>, ProjectionEntryReason)> {
        self.entries.iter().find_map(|entry| {
            let same_executor = entry.projection.executor == projection.executor;
            let same_executive_kpcr =
                entry.projection.executive_kpcr == projection.executive_kpcr;
            let same_component_kpcr =
                entry.projection.address_space == projection.address_space
                    && entry.projection.component_kpcr == projection.component_kpcr;
            let nested_held = entry.route == route && entry.dispatch.is_some()
                && dispatch.is_some() && entry.dispatch != dispatch
                && entry.phase == Phase::Held && same_executor
                && same_executive_kpcr && same_component_kpcr;
            if nested_held { return None; }
            let reason = if entry.route == route { ProjectionEntryReason::RouteOccupied }
                else if same_executor { ProjectionEntryReason::ExecutorOccupied }
                else if same_executive_kpcr { ProjectionEntryReason::ExecutiveKpcrOccupied }
                else if same_component_kpcr { ProjectionEntryReason::ComponentKpcrOccupied }
                else { return None };
            Some((entry, reason))
        })
    }

    fn diagnostic_for(&self, entry: Option<&Entry<R, D>>, route: R,
        caller: NativeHandleCaller, projection: ThreadProjection) -> ProjectionEntryDiagnostic<D> {
        ProjectionEntryDiagnostic {
            reason: ProjectionEntryReason::Unclassified,
            phase: entry.map_or(ProjectionEntryPhase::Missing, |entry| entry.phase.diagnostic()),
            owner_dispatch: entry.and_then(|entry| entry.dispatch),
            caller_equal: entry.is_some_and(|entry| entry.caller == caller),
            projection_equal: entry.is_some_and(|entry| entry.projection == projection),
            route_rows: self.entries.iter().filter(|entry| entry.route == route).count(),
        }
    }

    pub fn capture(&mut self, pm: &mut ProcessManager, route: R, dispatch: Option<D>,
        caller: NativeHandleCaller, projection: ThreadProjection) -> Result<(), u32> {
        if projection.executor == 0 || projection.address_space == 0
            || projection.component_kpcr == 0 || projection.executive_kpcr == 0
            || projection.thread_body == 0
            || self.capture_collision(route, dispatch, projection).is_some()
            || pm.thread_kernel_object(caller.original_thread().thread_id())
                != Some(projection.thread_body)
        { return Err(STATUS_INVALID_HANDLE); }
        self.entries.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let reference = pm.reference_native_requestor(caller)?;
        self.entries.push(Entry { route, dispatch, caller, reference, projection, phase: Phase::Running });
        Ok(())
    }

    /// Bootstrap ownership is installed before Resume and binds once to the admitted epoch.
    pub fn bind(&mut self, pm: &ProcessManager, route: R, dispatch: D,
        caller: NativeHandleCaller, projection: ThreadProjection) -> Result<(), u32> {
        let index = self.entries.iter().position(|entry| {
            entry.route == route && entry.dispatch == Some(dispatch)
        }).or_else(|| self.entries.iter().position(|entry| {
            entry.route == route && entry.dispatch.is_none()
        }))
            .ok_or(STATUS_INVALID_HANDLE)?;
        let entry = &mut self.entries[index];
        if entry.dispatch.is_some_and(|held| held != dispatch) || entry.caller != caller
            || entry.projection != projection || entry.phase != Phase::Running
        { return Err(STATUS_INVALID_HANDLE); }
        entry.reference.validate(pm)?;
        pm.validate_native_handle_caller(caller)?;
        entry.dispatch = Some(dispatch);
        Ok(())
    }

    /// Claim the exact row before native execution hold. This transition allocates nothing and
    /// prevents completion, restore, and a second hold until the native result settles it.
    pub fn prepare_hold(&mut self, route: R, dispatch: D)
        -> Result<Option<ProjectionHoldReservation<R, D>>, u32> {
        let Some(index) = self.entries.iter().position(|entry| entry.route == route
            && entry.dispatch == Some(dispatch)) else {
            return if self.contains(route) { Err(STATUS_INVALID_HANDLE) } else { Ok(None) };
        };
        if self.entries[index].phase != Phase::Running { return Err(STATUS_INVALID_HANDLE); }
        let issuance = self.next_hold_issuance.checked_add(1)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        self.next_hold_issuance = issuance;
        self.entries[index].phase = Phase::HoldReserved(issuance);
        Ok(Some(ProjectionHoldReservation { route, dispatch, index, issuance }))
    }

    /// The physical hold has taken effect. The exact live reservation has an infallible,
    /// allocation-free publication path; an invalidated lease is returned to its owner.
    pub fn acknowledge_hold(&mut self, reservation: ProjectionHoldReservation<R, D>)
        -> Result<(), (u32, ProjectionHoldReservation<R, D>)> {
        let Some(entry) = self.entries.get_mut(reservation.index) else {
            return Err((STATUS_INVALID_HANDLE, reservation));
        };
        if entry.route != reservation.route || entry.dispatch != Some(reservation.dispatch)
            || entry.phase != Phase::HoldReserved(reservation.issuance) {
            return Err((STATUS_INVALID_HANDLE, reservation));
        }
        entry.phase = Phase::Held;
        Ok(())
    }

    /// Only a certified no-effect native result may return this row to Running.
    pub fn cancel_hold_no_effects(&mut self, reservation: ProjectionHoldReservation<R, D>)
        -> Result<(), (u32, ProjectionHoldReservation<R, D>)> {
        let Some(entry) = self.entries.get_mut(reservation.index) else {
            return Err((STATUS_INVALID_HANDLE, reservation));
        };
        if entry.route != reservation.route || entry.dispatch != Some(reservation.dispatch)
            || entry.phase != Phase::HoldReserved(reservation.issuance) {
            return Err((STATUS_INVALID_HANDLE, reservation));
        }
        entry.phase = Phase::Running;
        Ok(())
    }

    /// The physical hold is still owned. A failed release must not replay this transition.
    pub fn begin_restore(&mut self, pm: &ProcessManager, route: R, dispatch: D)
        -> Result<Option<ThreadProjection>, u32> {
        let Some(entry) = self.entries.iter_mut().find(|entry| entry.route == route
            && entry.dispatch == Some(dispatch)) else {
            return if self.contains(route) { Err(STATUS_INVALID_HANDLE) } else { Ok(None) };
        };
        if entry.dispatch != Some(dispatch) || entry.phase != Phase::Held { return Err(STATUS_INVALID_HANDLE); }
        entry.reference.validate(pm)?;
        pm.validate_native_handle_caller(entry.caller)?;
        entry.phase = Phase::ReleaseEntered;
        Ok(Some(entry.projection))
    }

    pub fn restored(&mut self, route: R, dispatch: D) -> Result<(), u32> {
        let Some(entry) = self.entries.iter_mut().find(|entry| entry.route == route
            && entry.dispatch == Some(dispatch)) else {
            return if self.contains(route) { Err(STATUS_INVALID_HANDLE) } else { Ok(()) };
        };
        if entry.dispatch != Some(dispatch) || entry.phase != Phase::ReleaseEntered { return Err(STATUS_INVALID_HANDLE); }
        entry.phase = Phase::Running;
        Ok(())
    }

    pub fn completing(&self, route: R, dispatch: D) -> Result<Option<ThreadProjection>, u32> {
        let Some(entry) = self.entries.iter().find(|entry| entry.route == route
            && entry.dispatch == Some(dispatch)) else {
            return if self.contains(route) { Err(STATUS_INVALID_HANDLE) } else { Ok(None) };
        };
        if entry.dispatch != Some(dispatch) || entry.phase != Phase::Running { return Err(STATUS_INVALID_HANDLE); }
        Ok(Some(entry.projection))
    }

    /// Called after authenticated completion, while the TCB remains blocked and CurrentThread
    /// has been cleared. Release failure keeps the entry and its exact physical exclusion.
    pub fn retire(&mut self, pm: &mut ProcessManager, route: R, dispatch: D) -> Result<(), u32> {
        self.completing(route, dispatch)?;
        if let Some(index) = self.entries.iter().position(|entry| entry.route == route
            && entry.dispatch == Some(dispatch)) {
            self.entries[index].reference.release(pm)?;
            self.entries.swap_remove(index);
        }
        Ok(())
    }

    /// Terminal adapter only: the exact executor has stopped and its ingress has drained.
    pub fn stopped_projection(&self, route: R, executor: u64, address_space: u64)
        -> Result<Option<ThreadProjection>, u32> {
        if self.entries.iter().filter(|entry| entry.route == route).any(|entry| {
            entry.projection.executor != executor
                || entry.projection.address_space != address_space
        }) {
            return Err(STATUS_INVALID_HANDLE);
        }
        Ok(self.entries.iter().find(|entry| entry.route == route)
            .map(|entry| entry.projection))
    }

    pub fn retire_stopped(&mut self, pm: &mut ProcessManager, route: R, executor: u64,
        address_space: u64) -> Result<(), u32> {
        self.stopped_projection(route, executor, address_space)?;
        while let Some(index) = self.entries.iter().position(|entry| entry.route == route) {
            self.entries[index].reference.release(pm)?;
            self.entries.swap_remove(index);
        }
        Ok(())
    }
}

impl<R: Copy + Eq, D: Copy + Eq> Default for ProjectionOwners<R, D> {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
#[path = "provider_thread_projection_tests.rs"]
mod tests;
