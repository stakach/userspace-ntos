//! Exact ownership of a Ps PROCESS_EXIT or THREAD_EXIT refused before provider entry.
//!
//! The Win32 job removal precedes PROCESS_EXIT and may already have completed when the
//! singleton win32k page refuses the latter. Keep that phase and the terminated caller's
//! complete lifetime here. A numeric Busy, an entered request, or an uncorrelated receipt
//! never grants another provider dispatch.

use alloc::vec::Vec;
use crate::provider_logical_caller::ProviderLogicalCaller;
use crate::win32k_dispatch_outcome::{
    Win32kDispatchOutcome, Win32kDispatchWithReceipt, Win32kPreEntryBusyReceipt,
};
use nt_user_callback::SharedPageProvisionalIdentity;

fn dispatch_names_caller(
    dispatch: SharedPageProvisionalIdentity, caller: ProviderLogicalCaller,
) -> bool {
    let crate::process_identity::ProcessGeneration::Hosted(generation) =
        caller.process().generation else { return false };
    dispatch.dispatch_id != 0
        && dispatch.request_ssn == 0
        && dispatch.client.pi as usize == caller.pi()
        && dispatch.client.pid == u64::from(caller.process().pid)
        && dispatch.client.generation == generation
        && dispatch.client.tid == u64::from(caller.thread().thread_id())
        && dispatch.client.badge == caller.badge()
        && dispatch.client.tcb == caller.tcb()
}

fn dispatch_names_executive(dispatch: SharedPageProvisionalIdentity) -> bool {
    dispatch.dispatch_id != 0
        && dispatch.client.pid == 0
        && dispatch.client.generation == 0
        && dispatch.client.tid == 0
        && dispatch.client.badge == 0
        && dispatch.client.tcb == 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PsExitPhase {
    MembershipPending,
    MembershipNoEffectBusy,
    MembershipUncertain,
    ProviderReady,
    ProviderNoEffectBusy,
    ProviderEntered,
    ProviderRefused(u32),
    ClearProcessState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PsExitError {
    Capacity,
    ForeignCaller,
    Missing,
    WrongPhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PsExitRetry {
    pub caller: ProviderLogicalCaller,
    pub expected_w32process: u64,
    pub phase: PsExitPhase,
    pub last_pre_entry_busy: Option<Win32kPreEntryBusyReceipt>,
    pub sequence: u64,
}

/// What one THREAD_EXIT dispatch did. No other effect precedes it, so unlike PROCESS_EXIT it
/// has no phase to resume: only a refusal that proves no entry is kept and sent again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PsThreadExitOutcome {
    Exited,
    NoEffectBusy,
    /// Entered or uncertain; the retained Ps callout owner holds any later return.
    Entered,
    Refused(u32),
}

#[derive(Clone, Copy)]
struct PsThreadExitRetry {
    caller: ProviderLogicalCaller,
    expected_w32thread: u64,
    refused: bool,
    sequence: u64,
}

/// One row per exact terminating process generation, and one per exact thread whose exit is
/// being sent. Insertion reserves before any effect.
pub struct PsExitRetries {
    rows: Vec<PsExitRetry>,
    threads: Vec<PsThreadExitRetry>,
    next_sequence: u64,
}

impl PsExitRetries {
    pub const fn new() -> Self {
        Self { rows: Vec::new(), threads: Vec::new(), next_sequence: 1 }
    }

    pub fn prepare(
        &mut self, caller: ProviderLogicalCaller, expected_w32process: u64,
    ) -> Result<PsExitPhase, PsExitError> {
        if expected_w32process == 0 { return Err(PsExitError::ForeignCaller); }
        if let Some(row) = self.rows.iter().find(|row| row.caller.process() == caller.process()) {
            return if row.caller == caller && row.expected_w32process == expected_w32process {
                Ok(row.phase)
            } else {
                Err(PsExitError::ForeignCaller)
            };
        }
        self.rows.try_reserve(1).map_err(|_| PsExitError::Capacity)?;
        let sequence = self.take_sequence();
        self.rows.push(PsExitRetry {
            caller, expected_w32process, phase: PsExitPhase::MembershipPending,
            last_pre_entry_busy: None, sequence,
        });
        Ok(PsExitPhase::MembershipPending)
    }

    fn take_sequence(&mut self) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence = sequence.saturating_add(1);
        sequence
    }

    fn thread_index(&self, caller: ProviderLogicalCaller, expected_w32thread: u64)
        -> Option<usize>
    {
        self.threads.iter().position(|row| row.caller == caller
            && row.expected_w32thread == expected_w32thread)
    }

    /// Reserve the row that keeps a refusal, before the THREAD_EXIT is sent.
    pub fn prepare_thread(
        &mut self, caller: ProviderLogicalCaller, expected_w32thread: u64,
    ) -> Result<(), PsExitError> {
        if expected_w32thread == 0 { return Err(PsExitError::ForeignCaller); }
        if self.thread_index(caller, expected_w32thread).is_some() { return Ok(()); }
        self.threads.try_reserve(1).map_err(|_| PsExitError::Capacity)?;
        let sequence = self.take_sequence();
        self.threads.push(PsThreadExitRetry {
            caller, expected_w32thread, refused: false, sequence,
        });
        Ok(())
    }

    /// Classify one THREAD_EXIT against its own provisional identity. Only a refusal before
    /// publication keeps the row, and with it the right to send the exit again.
    pub fn observe_thread_dispatch(
        &mut self, caller: ProviderLogicalCaller, expected_w32thread: u64,
        expected_dispatch: SharedPageProvisionalIdentity,
        observed: Win32kDispatchWithReceipt, provider_entered: bool,
        dispatch_context_present: bool,
    ) -> Result<PsThreadExitOutcome, PsExitError> {
        let index = self.thread_index(caller, expected_w32thread).ok_or(PsExitError::Missing)?;
        let no_effect = dispatch_names_caller(expected_dispatch, caller)
            && observed.no_effect_busy_for(
                expected_dispatch, provider_entered, dispatch_context_present,
            ).is_some();
        if no_effect {
            self.threads[index].refused = true;
            return Ok(PsThreadExitOutcome::NoEffectBusy);
        }
        self.threads.swap_remove(index);
        Ok(match observed.outcome {
            Win32kDispatchOutcome::Known { value: 0, completed: true } =>
                PsThreadExitOutcome::Exited,
            Win32kDispatchOutcome::Known { value, completed: true } =>
                PsThreadExitOutcome::Refused(value as u32),
            _ => PsThreadExitOutcome::Entered,
        })
    }

    pub fn nth_refused_thread(&self, index: usize) -> Option<(ProviderLogicalCaller, u64)> {
        self.threads.iter().filter(|row| row.refused).nth(index)
            .map(|row| (row.caller, row.expected_w32thread))
    }

    pub fn retire_thread(&mut self, caller: ProviderLogicalCaller, expected_w32thread: u64) {
        if let Some(index) = self.thread_index(caller, expected_w32thread) {
            self.threads.swap_remove(index);
        }
    }

    pub fn is_empty(&self) -> bool { self.rows.is_empty() && self.threads.is_empty() }

    pub fn exact(&self, caller: ProviderLogicalCaller, expected_w32process: u64)
        -> Option<PsExitRetry>
    {
        self.rows.iter().find(|row| row.caller == caller
            && row.expected_w32process == expected_w32process).copied()
    }

    pub fn len(&self) -> usize { self.rows.len() }

    pub fn nth(&self, index: usize) -> Option<PsExitRetry> {
        self.rows.get(index).copied()
    }

    fn exact_mut(&mut self, caller: ProviderLogicalCaller, expected_w32process: u64)
        -> Result<&mut PsExitRetry, PsExitError>
    {
        self.rows.iter_mut().find(|row| row.caller == caller
            && row.expected_w32process == expected_w32process).ok_or(PsExitError::Missing)
    }

    pub fn membership_result(
        &mut self, caller: ProviderLogicalCaller, expected_w32process: u64, completed: bool,
    ) -> Result<(), PsExitError> {
        let row = self.exact_mut(caller, expected_w32process)?;
        if !matches!(row.phase,
            PsExitPhase::MembershipPending | PsExitPhase::MembershipNoEffectBusy)
        { return Err(PsExitError::WrongPhase); }
        row.phase = if completed { PsExitPhase::ProviderReady }
            else { PsExitPhase::MembershipUncertain };
        Ok(())
    }

    pub fn observe_membership_dispatch(
        &mut self, caller: ProviderLogicalCaller, expected_w32process: u64,
        expected_dispatch: SharedPageProvisionalIdentity,
        observed: Win32kDispatchWithReceipt, provider_entered: bool,
        dispatch_context_present: bool,
    ) -> Result<PsExitPhase, PsExitError> {
        let row = self.exact_mut(caller, expected_w32process)?;
        if !matches!(row.phase,
            PsExitPhase::MembershipPending | PsExitPhase::MembershipNoEffectBusy)
        { return Err(PsExitError::WrongPhase); }
        let no_effect = dispatch_names_executive(expected_dispatch).then(||
            observed.no_effect_busy_for(
                expected_dispatch, provider_entered, dispatch_context_present,
            )
        ).flatten();
        row.phase = match observed.outcome {
            Win32kDispatchOutcome::Known { value: 0, completed: true } =>
                PsExitPhase::ProviderReady,
            _ if no_effect.is_some() => PsExitPhase::MembershipNoEffectBusy,
            _ => PsExitPhase::MembershipUncertain,
        };
        row.last_pre_entry_busy = no_effect.and(observed.pre_entry_busy);
        Ok(row.phase)
    }

    /// Classify one actual dispatch against its own provisional identity. Only the two
    /// pre-publication no-effect branches permit another call. A parked or uncertain entered
    /// result stays with the existing retained Ps callout owner.
    pub fn observe_dispatch(
        &mut self, caller: ProviderLogicalCaller, expected_w32process: u64,
        expected_dispatch: SharedPageProvisionalIdentity,
        observed: Win32kDispatchWithReceipt, provider_entered: bool,
        dispatch_context_present: bool,
    ) -> Result<PsExitPhase, PsExitError> {
        let row = self.exact_mut(caller, expected_w32process)?;
        if !matches!(row.phase, PsExitPhase::ProviderReady | PsExitPhase::ProviderNoEffectBusy) {
            return Err(PsExitError::WrongPhase);
        }
        let no_effect = dispatch_names_caller(expected_dispatch, caller).then(||
            observed.no_effect_busy_for(
                expected_dispatch, provider_entered, dispatch_context_present,
            )
        ).flatten();
        row.phase = match observed.outcome {
            Win32kDispatchOutcome::Known { value: 0, completed: true } =>
                PsExitPhase::ClearProcessState,
            Win32kDispatchOutcome::Known { value, completed: true } =>
                PsExitPhase::ProviderRefused(value as u32),
            _ if no_effect.is_some() => PsExitPhase::ProviderNoEffectBusy,
            _ => PsExitPhase::ProviderEntered,
        };
        row.last_pre_entry_busy = no_effect.and(observed.pre_entry_busy);
        Ok(row.phase)
    }

    pub fn returned_from_entered(
        &mut self, caller: ProviderLogicalCaller, expected_w32process: u64, status: u32,
    ) -> Result<PsExitPhase, PsExitError> {
        let row = self.exact_mut(caller, expected_w32process)?;
        if row.phase != PsExitPhase::ProviderEntered { return Err(PsExitError::WrongPhase); }
        row.phase = if status == 0 { PsExitPhase::ClearProcessState }
            else { PsExitPhase::ProviderRefused(status) };
        Ok(row.phase)
    }

    pub fn next_no_effect_retry(&self) -> Option<PsExitRetry> {
        self.rows.iter().find(|row| matches!(row.phase,
            PsExitPhase::MembershipNoEffectBusy | PsExitPhase::ProviderNoEffectBusy)).copied()
    }

    /// Stable across repeated refusals; a root receive polls once, then waits for a real
    /// page-owner transition. A new row has a new sequence.
    pub fn ready_identity(&self, shared_page_free: bool) -> Option<u64> {
        if !shared_page_free { return None; }
        let thread = self.threads.iter().find(|row| row.refused).map(|row| row.sequence);
        self.next_no_effect_retry().map(|row| row.sequence).or(thread)
    }

    pub fn retire(
        &mut self, caller: ProviderLogicalCaller, expected_w32process: u64,
    ) -> Result<(), PsExitError> {
        let index = self.rows.iter().position(|row| row.caller == caller
            && row.expected_w32process == expected_w32process).ok_or(PsExitError::Missing)?;
        self.rows.swap_remove(index);
        Ok(())
    }
}

impl Default for PsExitRetries {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
#[path = "provider_ps_exit_retry_tests.rs"]
mod tests;
