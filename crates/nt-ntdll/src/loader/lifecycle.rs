//! Host-testable module reference and callout metadata transitions.
//!
//! The lists grow on the process heap. The loader lock serializes them.

use super::try_push;
use alloc::vec::Vec;

pub const LOAD_COUNT_PINNED: u16 = u16::MAX;

pub const GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT: u32 = 0x0000_0001;
pub const GET_DLL_HANDLE_EX_PIN: u32 = 0x0000_0002;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GetDllHandleAction {
    Unchanged,
    AddReference,
    Pin,
}

/// Validate `LdrGetDllHandleEx` flags and select the module-lifetime transition. Pinning is the
/// only form that permits a null output handle; pin and unchanged-refcount are contradictory.
pub fn get_dll_handle_action(
    flags: u32,
    output_handle_present: bool,
) -> Option<GetDllHandleAction> {
    if flags & !(GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT | GET_DLL_HANDLE_EX_PIN) != 0
        || flags == GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT | GET_DLL_HANDLE_EX_PIN
        || (!output_handle_present && flags & GET_DLL_HANDLE_EX_PIN == 0)
    {
        return None;
    }
    Some(if flags & GET_DLL_HANDLE_EX_PIN != 0 {
        GetDllHandleAction::Pin
    } else if flags & GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT != 0 {
        GetDllHandleAction::Unchanged
    } else {
        GetDllHandleAction::AddReference
    })
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReferenceReleasePlan {
    Pinned,
    DecrementTo(u16),
    TeardownRequired,
    Invalid,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ReferenceRelease {
    pub base: u64,
    pub releases: u32,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReferenceReleaseLedger {
    entries: Vec<ReferenceRelease>,
}

impl ReferenceReleaseLedger {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn record(&mut self, base: u64) -> bool {
        self.record_many(base, 1)
    }

    /// Count `references` more for `base`. False without memory, or if the count overflows.
    pub fn record_many(&mut self, base: u64, references: u32) -> bool {
        if references == 0 {
            return false;
        }
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.base == base) {
            let Some(next) = entry.releases.checked_add(references) else {
                return false;
            };
            entry.releases = next;
            return true;
        }
        try_push(
            &mut self.entries,
            ReferenceRelease {
                base,
                releases: references,
            },
        )
    }

    pub fn as_slice(&self) -> &[ReferenceRelease] {
        &self.entries
    }

    /// A copy to plan changes on. `None` without memory.
    pub fn try_clone(&self) -> Option<Self> {
        let mut entries = Vec::new();
        entries.try_reserve_exact(self.entries.len()).ok()?;
        entries.extend_from_slice(&self.entries);
        Some(Self { entries })
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReferenceEdge {
    pub base: u64,
    pub increment_existing: bool,
}

/// Unique import edges a successfully snapped module will publish to loader load counts.
///
/// A dependency first mapped for the importing module consumes the new module's initial load count.
/// A dependency that was already present needs one additional count. Duplicate descriptors or
/// repeated references inside the same importing module still publish only one edge. Delay-load
/// descriptors are intentionally excluded; the runtime `LoadLibrary`/`LdrLoadDll` path owns their
/// references when the delayed function is actually called.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportReferenceLedger {
    entries: Vec<ImportReferenceEdge>,
}

impl ImportReferenceLedger {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn record(&mut self, base: u64, increment_existing: bool) -> bool {
        if base == 0 {
            return false;
        }
        self.entries.iter().any(|entry| entry.base == base)
            || try_push(
                &mut self.entries,
                ImportReferenceEdge {
                    base,
                    increment_existing,
                },
            )
    }

    pub fn as_slice(&self) -> &[ImportReferenceEdge] {
        &self.entries
    }
}

pub fn plan_reference_release(load_count: u16, releases: u32) -> ReferenceReleasePlan {
    if load_count == LOAD_COUNT_PINNED {
        return ReferenceReleasePlan::Pinned;
    }
    if releases == 0 || load_count == 0 || releases > u32::from(load_count) {
        return ReferenceReleasePlan::Invalid;
    }
    if releases == u32::from(load_count) {
        return ReferenceReleasePlan::TeardownRequired;
    }
    ReferenceReleasePlan::DecrementTo(load_count - releases as u16)
}

/// A module whose process attach succeeded, and its place in the order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Attached {
    pub base: u64,
    /// Greater than the place of every module that attached earlier.
    pub place: u64,
}

/// The modules in the order in which their process attach succeeded.
///
/// Thread attach, thread detach and process shutdown walk it while callouts load and free modules.
/// A walk therefore goes from place to place: it meets each module that is still there once.
#[derive(Debug, PartialEq, Eq)]
pub struct AttachLedger {
    entries: Vec<Attached>,
    end: u64,
}

impl AttachLedger {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            end: 1,
        }
    }

    pub fn record(&mut self, base: u64) -> bool {
        if self.entries.iter().any(|entry| entry.base == base) {
            return true;
        }
        let place = self.end;
        if !try_push(&mut self.entries, Attached { base, place }) {
            return false;
        }
        self.end += 1;
        true
    }

    pub fn remove(&mut self, base: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.base != base);
        self.entries.len() != before
    }

    /// The place behind every module that is in the order now.
    pub const fn end(&self) -> u64 {
        self.end
    }

    /// The first module behind `place`. Zero is before the first one.
    pub fn after(&self, place: u64) -> Option<Attached> {
        self.entries
            .iter()
            .find(|entry| entry.place > place)
            .copied()
    }

    /// The last module before `place`.
    pub fn before(&self, place: u64) -> Option<Attached> {
        self.entries
            .iter()
            .rev()
            .find(|entry| entry.place < place)
            .copied()
    }

    pub fn bases(&self) -> impl DoubleEndedIterator<Item = u64> + '_ {
        self.entries.iter().map(|entry| entry.base)
    }
}

impl Default for AttachLedger {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ThreadInitState {
    Reserved,
    Committed,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct ThreadInitEntry {
    teb: u64,
    /// A thread that was terminated has no detach, and another one can get its TEB.
    thread: u64,
    state: ThreadInitState,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ThreadInitError {
    InvalidTeb,
    NoMemory,
    NotReserved,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ThreadReserveOutcome {
    Created,
    AlreadyReserved,
    AlreadyCommitted,
}

/// The threads whose attach callouts ran, so that each gets its detach callouts once.
#[derive(Debug, Default)]
pub struct ThreadInitLedger {
    entries: Vec<ThreadInitEntry>,
}

impl ThreadInitLedger {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn reserve(&mut self, teb: u64, thread: u64) -> Result<ThreadReserveOutcome, ThreadInitError> {
        if teb == 0 {
            return Err(ThreadInitError::InvalidTeb);
        }
        self.entries
            .retain(|entry| entry.teb != teb || entry.thread == thread);
        if let Some(entry) = self.entries.iter().find(|entry| entry.teb == teb) {
            return Ok(match entry.state {
                ThreadInitState::Reserved => ThreadReserveOutcome::AlreadyReserved,
                ThreadInitState::Committed => ThreadReserveOutcome::AlreadyCommitted,
            });
        }
        let entry = ThreadInitEntry {
            teb,
            thread,
            state: ThreadInitState::Reserved,
        };
        if !try_push(&mut self.entries, entry) {
            return Err(ThreadInitError::NoMemory);
        }
        Ok(ThreadReserveOutcome::Created)
    }

    pub fn commit(&mut self, teb: u64) -> Result<(), ThreadInitError> {
        if teb == 0 {
            return Err(ThreadInitError::InvalidTeb);
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.teb == teb)
            .ok_or(ThreadInitError::NotReserved)?;
        entry.state = ThreadInitState::Committed;
        Ok(())
    }

    pub fn cancel(&mut self, teb: u64) -> bool {
        self.remove_if_state(teb, ThreadInitState::Reserved)
    }

    pub fn take_committed_for_shutdown(&mut self, teb: u64) -> bool {
        self.remove_if_state(teb, ThreadInitState::Committed)
    }

    fn remove_if_state(&mut self, teb: u64, state: ThreadInitState) -> bool {
        let found = self
            .entries
            .iter()
            .position(|entry| entry.teb == teb && entry.state == state);
        if let Some(index) = found {
            self.entries.swap_remove(index);
        }
        found.is_some()
    }
}

/// Apply `LdrAddRefDll` semantics to a loader entry's load count.
pub fn add_reference(load_count: u16, pin: bool) -> u16 {
    if load_count == LOAD_COUNT_PINNED || pin {
        LOAD_COUNT_PINNED
    } else {
        load_count.wrapping_add(1)
    }
}

/// Plan an add-reference update without mutating loader state. Keeping this pure lets the target
/// loader validate an entire import graph before publishing any count changes.
pub fn plan_reference_add(load_count: u16, pin: bool) -> u16 {
    add_reference(load_count, pin)
}

pub fn plan_reference_add_many(load_count: u16, pin: bool, adds: u32) -> u16 {
    if load_count == LOAD_COUNT_PINNED || pin {
        return LOAD_COUNT_PINNED;
    }
    let next = u32::from(load_count).saturating_add(adds);
    if next >= u32::from(LOAD_COUNT_PINNED) {
        LOAD_COUNT_PINNED
    } else {
        next as u16
    }
}

/// Thread callouts may only be disabled for a module without an allocated TLS slot.
pub fn can_disable_thread_callouts(tls_index: u16) -> bool {
    tls_index == 0
}

/// Report whether the current TEB owns the active top-level loader callout transaction.
pub fn is_thread_within_loader_callout(owner_teb: u64, current_teb: u64) -> bool {
    owner_teb != 0 && owner_teb == current_teb
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_references_increment_until_pinned() {
        assert_eq!(add_reference(1, false), 2);
        assert_eq!(add_reference(LOAD_COUNT_PINNED, false), LOAD_COUNT_PINNED);
    }

    #[test]
    fn pin_is_permanent() {
        assert_eq!(add_reference(1, true), LOAD_COUNT_PINNED);
        assert_eq!(add_reference(LOAD_COUNT_PINNED, true), LOAD_COUNT_PINNED);
    }

    #[test]
    fn reference_add_plans_are_side_effect_free_and_saturate_at_pinned() {
        assert_eq!(plan_reference_add(1, false), 2);
        assert_eq!(plan_reference_add(0xfffe, false), LOAD_COUNT_PINNED);
        assert_eq!(
            plan_reference_add(LOAD_COUNT_PINNED, false),
            LOAD_COUNT_PINNED
        );
        assert_eq!(plan_reference_add(1, true), LOAD_COUNT_PINNED);
    }

    #[test]
    fn reference_add_many_plans_bounded_increments() {
        assert_eq!(plan_reference_add_many(1, false, 0), 1);
        assert_eq!(plan_reference_add_many(1, false, 3), 4);
        assert_eq!(
            plan_reference_add_many(LOAD_COUNT_PINNED - 1, false, 1),
            LOAD_COUNT_PINNED
        );
        assert_eq!(
            plan_reference_add_many(LOAD_COUNT_PINNED - 2, false, 3),
            LOAD_COUNT_PINNED
        );
        assert_eq!(plan_reference_add_many(1, true, 0), LOAD_COUNT_PINNED);
    }

    #[test]
    fn recursive_existing_import_references_balance_recursive_release() {
        // A runtime module imports an already-loaded module B. B itself imports C. ReactOS updates
        // B and C when retaining B, and the unload path later releases B and C recursively. Updating
        // only B would let the later recursive release tear C down while B is still loaded.
        let original_b = 1;
        let original_c = 1;

        let retained_b = plan_reference_add(original_b, false);
        let retained_c = plan_reference_add(original_c, false);
        assert_eq!(retained_b, 2);
        assert_eq!(retained_c, 2);

        assert_eq!(
            plan_reference_release(retained_b, 1),
            ReferenceReleasePlan::DecrementTo(original_b)
        );
        assert_eq!(
            plan_reference_release(retained_c, 1),
            ReferenceReleasePlan::DecrementTo(original_c)
        );

        assert_eq!(
            plan_reference_release(original_c, 1),
            ReferenceReleasePlan::TeardownRequired
        );
    }

    #[test]
    fn get_dll_handle_ex_selects_reference_behavior() {
        assert_eq!(
            get_dll_handle_action(0, true),
            Some(GetDllHandleAction::AddReference)
        );
        assert_eq!(
            get_dll_handle_action(GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT, true),
            Some(GetDllHandleAction::Unchanged)
        );
        assert_eq!(
            get_dll_handle_action(GET_DLL_HANDLE_EX_PIN, true),
            Some(GetDllHandleAction::Pin)
        );
        assert_eq!(
            get_dll_handle_action(GET_DLL_HANDLE_EX_PIN, false),
            Some(GetDllHandleAction::Pin)
        );
    }

    #[test]
    fn get_dll_handle_ex_rejects_invalid_flags_and_missing_output() {
        assert_eq!(get_dll_handle_action(0, false), None);
        assert_eq!(
            get_dll_handle_action(GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT, false),
            None
        );
        assert_eq!(
            get_dll_handle_action(
                GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT | GET_DLL_HANDLE_EX_PIN,
                true
            ),
            None
        );
        assert_eq!(get_dll_handle_action(4, true), None);
        assert_eq!(get_dll_handle_action(u32::MAX, true), None);
    }

    #[test]
    fn tls_slot_prevents_disabling_thread_callouts() {
        assert!(can_disable_thread_callouts(0));
        assert!(!can_disable_thread_callouts(1));
    }

    #[test]
    fn loader_callout_state_is_teb_specific() {
        assert!(is_thread_within_loader_callout(0x1000, 0x1000));
        assert!(!is_thread_within_loader_callout(0x1000, 0x2000));
        assert!(!is_thread_within_loader_callout(0, 0));
    }

    #[test]
    fn thread_init_ledger_balances_committed_threads_once() {
        let mut ledger = ThreadInitLedger::new();
        assert_eq!(ledger.reserve(0x1000, 4), Ok(ThreadReserveOutcome::Created));
        assert_eq!(
            ledger.reserve(0x1000, 4),
            Ok(ThreadReserveOutcome::AlreadyReserved)
        );
        assert!(!ledger.take_committed_for_shutdown(0x1000));

        assert_eq!(ledger.commit(0x1000), Ok(()));
        assert_eq!(ledger.commit(0x1000), Ok(()));
        assert_eq!(
            ledger.reserve(0x1000, 4),
            Ok(ThreadReserveOutcome::AlreadyCommitted)
        );
        assert!(ledger.take_committed_for_shutdown(0x1000));
        assert!(!ledger.take_committed_for_shutdown(0x1000));
    }

    #[test]
    fn a_thread_takes_over_the_teb_of_a_terminated_one() {
        let mut ledger = ThreadInitLedger::new();
        ledger.reserve(0x1000, 4).unwrap();
        ledger.commit(0x1000).unwrap();
        assert_eq!(ledger.reserve(0x1000, 8), Ok(ThreadReserveOutcome::Created));
        assert!(!ledger.take_committed_for_shutdown(0x1000));
        ledger.commit(0x1000).unwrap();
        assert!(ledger.take_committed_for_shutdown(0x1000));
        assert!(!ledger.take_committed_for_shutdown(0x1000));
    }

    #[test]
    fn thread_init_ledger_handles_cancel_and_invalid_transitions() {
        let mut ledger = ThreadInitLedger::new();
        assert_eq!(ledger.reserve(0, 4), Err(ThreadInitError::InvalidTeb));
        assert_eq!(ledger.commit(0), Err(ThreadInitError::InvalidTeb));
        assert_eq!(ledger.commit(1), Err(ThreadInitError::NotReserved));
        assert_eq!(ledger.reserve(1, 4), Ok(ThreadReserveOutcome::Created));
        assert!(ledger.cancel(1));
        assert!(!ledger.cancel(1));
        assert_eq!(ledger.reserve(2, 4), Ok(ThreadReserveOutcome::Created));
        assert_eq!(ledger.commit(2), Ok(()));
        assert!(!ledger.cancel(2));
        assert!(ledger.take_committed_for_shutdown(2));
    }

    #[test]
    fn reference_release_plans_never_publish_a_zero_count() {
        assert_eq!(
            plan_reference_release(LOAD_COUNT_PINNED, 99),
            ReferenceReleasePlan::Pinned
        );
        assert_eq!(
            plan_reference_release(3, 1),
            ReferenceReleasePlan::DecrementTo(2)
        );
        assert_eq!(
            plan_reference_release(3, 2),
            ReferenceReleasePlan::DecrementTo(1)
        );
        assert_eq!(
            plan_reference_release(1, 1),
            ReferenceReleasePlan::TeardownRequired
        );
        assert_eq!(
            plan_reference_release(2, 2),
            ReferenceReleasePlan::TeardownRequired
        );
        assert_eq!(plan_reference_release(0, 1), ReferenceReleasePlan::Invalid);
        assert_eq!(plan_reference_release(1, 0), ReferenceReleasePlan::Invalid);
        assert_eq!(plan_reference_release(1, 2), ReferenceReleasePlan::Invalid);
    }

    #[test]
    fn release_ledger_preserves_import_edge_multiplicity() {
        let mut ledger = ReferenceReleaseLedger::new();
        assert!(ledger.record(10));
        assert!(ledger.record(20));
        assert!(ledger.record(10));
        assert_eq!(
            ledger.as_slice(),
            &[
                ReferenceRelease {
                    base: 10,
                    releases: 2
                },
                ReferenceRelease {
                    base: 20,
                    releases: 1
                }
            ]
        );
    }

    #[test]
    fn import_reference_ledger_records_unique_edges() {
        let mut ledger = ImportReferenceLedger::new();
        assert!(ledger.record(0x1000, false));
        assert!(ledger.record(0x2000, true));
        assert!(ledger.record(0x1000, true));
        assert_eq!(
            ledger.as_slice(),
            &[
                ImportReferenceEdge {
                    base: 0x1000,
                    increment_existing: false
                },
                ImportReferenceEdge {
                    base: 0x2000,
                    increment_existing: true
                }
            ]
        );
        assert!(!ledger.record(0, false));
    }

    fn attached(bases: &[u64]) -> AttachLedger {
        let mut ledger = AttachLedger::new();
        for &base in bases {
            assert!(ledger.record(base));
        }
        ledger
    }

    #[test]
    fn attach_ledger_preserves_success_order_and_deduplicates() {
        let mut ledger = attached(&[10, 20, 10]);
        assert!(ledger.bases().eq([10, 20]));
        assert!(ledger.remove(10));
        assert!(!ledger.remove(40));
        assert!(ledger.record(10));
        assert!(ledger.bases().eq([20, 10]));
    }

    #[test]
    fn a_detach_walk_meets_each_remaining_module_once() {
        let mut ledger = attached(&[10, 20, 30, 40, 50]);
        let mut met = Vec::new();
        let mut place = ledger.end();
        while let Some(module) = ledger.before(place) {
            place = module.place;
            met.push(module.base);
            if module.base == 40 {
                // Its callout frees an earlier module, a later one and itself, and loads one.
                for base in [20, 50, 40] {
                    ledger.remove(base);
                }
                ledger.record(60);
            }
        }
        assert_eq!(met, [50, 40, 30, 10]);
    }

    #[test]
    fn an_attach_walk_leaves_out_what_its_callouts_load() {
        let mut ledger = attached(&[10, 20, 30]);
        let end = ledger.end();
        let mut met = Vec::new();
        let mut place = 0;
        while let Some(module) = ledger.after(place).filter(|module| module.place < end) {
            place = module.place;
            met.push(module.base);
            if module.base == 10 {
                ledger.remove(20);
                ledger.record(40);
            }
        }
        assert_eq!(met, [10, 30]);
    }

    #[test]
    fn a_process_has_any_number_of_modules_and_threads() {
        let mut threads = ThreadInitLedger::new();
        let mut modules = AttachLedger::new();
        let mut references = ReferenceReleaseLedger::new();
        for number in 1..=2000 {
            assert_eq!(threads.reserve(number, number), Ok(ThreadReserveOutcome::Created));
            assert_eq!(threads.commit(number), Ok(()));
            assert!(modules.record(number));
            assert!(references.record(number));
        }
        assert!((1..=2000).all(|number| threads.take_committed_for_shutdown(number)));
        assert!(modules.bases().eq(1..=2000));
        assert_eq!(references.try_clone(), Some(references));
    }
}
