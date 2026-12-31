//! Root-owned kernel provider activations, independent of hosted callback headers.

use crate::provider_kernel_pump::{KernelProviderPumpAttempt, KernelProviderPumpProgress};
use crate::provider_kernel_pump::{KernelProviderPumpObservation, PumpProgressError};
use crate::provider_kernel_wait::{
    KernelProviderWaitContinuation, KernelProviderWaitRecipient, KernelProviderWaitResume,
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_component_suspension::{
    ComponentSuspensionLanes, LaneBinding, LaneDispatchIdentity, LaneError, LaneHandle, LanePhase,
    RetiredTerminal, SuspensionCaller, SuspensionKey, SuspensionOwner, SuspensionPhase,
    SuspensionResume, TerminalAttempt, TerminalIdentity, TerminalPhase, TerminalStage,
};
use nt_process::{
    native_handle::{NativeHandleCaller, NativeThreadProcessReference},
    ProcessManager, ThreadLifetime, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER,
};
use nt_provider_wait::{
    CatalogIdentity, ProviderDomainCatalog, ProviderDomainIdentity, ProviderWaitRequest,
};

static NEXT_ACTIVATION: AtomicU64 = AtomicU64::new(1);

#[path = "provider_kernel_wait_admission.rs"]
mod wait_admission;
pub use wait_admission::KernelProviderWaitAdmissionError;

#[path = "provider_kernel_wait_work.rs"]
mod wait_work;
pub use wait_work::{KernelProviderWaitWork, KernelProviderWaitWorkCursor};

#[path = "provider_kernel_shared_completion.rs"]
mod shared_completion;
pub use shared_completion::KernelProviderSharedCompletion;

fn next_activation(counter: &AtomicU64) -> Result<u64, u32> {
    counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            if value == 0 {
                None
            } else {
                value.checked_add(1)
            }
        })
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)
}

/// Copyable routing metadata only. Admission requires the matching retained table row, live
/// provider catalog, physical dispatch and canonical ProcessManager, not possession of this copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelProviderCaller {
    activation: u64,
    catalog: CatalogIdentity,
    provider: ProviderDomainIdentity,
    dispatch: LaneDispatchIdentity,
    executor_id: u64,
    receive_endpoint: u64,
    thread: ThreadLifetime,
}

impl KernelProviderCaller {
    /// Stable table identity for bounded maintenance selection; not execution authority.
    pub const fn activation_id(self) -> u64 {
        self.activation
    }

    pub const fn owner(self) -> SuspensionOwner {
        SuspensionOwner {
            provider_domain: self.provider.domain,
            provider_generation: self.provider.generation,
            dispatch_id: self.dispatch.epoch(),
            caller: SuspensionCaller::Kernel {
                lane: self.dispatch.lane(),
            },
        }
    }

    pub const fn executor_id(self) -> u64 {
        self.executor_id
    }

    pub const fn receive_endpoint(self) -> u64 {
        self.receive_endpoint
    }

    pub const fn dispatch(self) -> LaneDispatchIdentity {
        self.dispatch
    }

    /// Resolve transport only under the original physical execution identity. This is routing
    /// metadata, not activation admission; callers must still validate the retained row and Ps
    /// lifetime. Reply changes are valid only through canonical same-epoch ownership transitions.
    pub fn current_binding<C, R, T>(
        self,
        lanes: &ComponentSuspensionLanes<C, R, T>,
    ) -> Result<LaneBinding, u32> {
        let binding = lanes
            .binding(self.dispatch.lane())
            .map_err(|_| STATUS_INVALID_HANDLE)?;
        if lanes.active_dispatch_identity(self.dispatch.lane()) != Ok(Some(self.dispatch))
            || binding.executor_id != self.executor_id
            || binding.receive_endpoint != self.receive_endpoint
            || binding.reply_object == 0
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        Ok(binding)
    }

    pub const fn thread(self) -> ThreadLifetime {
        self.thread
    }
}

/// Validated request snapshot, not admission or execution authority. The canonical activation
/// retains the caller's Ps references; copying this metadata neither acquires nor releases them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelProviderWaitCapture {
    caller: KernelProviderCaller,
    request: ProviderWaitRequest,
    observation: KernelProviderPumpObservation,
}

/// Transport observations supplied by the native receiver, not values asserted by a provider.
/// This metadata is only useful alongside validation of the retained live activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelProviderServiceEnvelope {
    pub badge: u64,
    pub message_info: u64,
    pub reply_cap: u64,
}

impl KernelProviderWaitCapture {
    pub(crate) const fn observation(self) -> KernelProviderPumpObservation {
        self.observation
    }

    pub const fn caller(self) -> KernelProviderCaller {
        self.caller
    }

    pub const fn request(&self) -> &ProviderWaitRequest {
        &self.request
    }

    /// Bound to the exact observed pump stop; deferred admission must not resample this origin.
    pub const fn observed_at(self) -> nt_kernel_exec::TimeSnapshot {
        self.observation.observed_at()
    }

    pub const fn owner(self) -> SuspensionOwner {
        self.caller.owner()
    }

    pub const fn key(self) -> SuspensionKey {
        SuspensionKey::provider_wait(self.request.header.wait_id)
    }
}

struct Activation<D> {
    caller: KernelProviderCaller,
    native_caller: NativeHandleCaller,
    reference: NativeThreadProcessReference,
    completion: Option<Completion>,
    recipient: D,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Completion {
    SharedEntered {
        status: u32,
        route: nt_component_suspension::peer_registry::PeerRoute,
        reply: u64,
    },
    SharedIndeterminate {
        status: u32,
        route: nt_component_suspension::peer_registry::PeerRoute,
        reply: u64,
    },
    TerminalPending {
        status: u32,
        terminal: TerminalIdentity,
    },
    Ready(u32),
}

/// Exact metadata for a retained, observed kernel return. Copying this receipt does not transfer
/// ownership; only acknowledgment through the originating table can release the requestor pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelProviderCompletionReceipt {
    caller: KernelProviderCaller,
    status: u32,
}

/// Bounded selection metadata, not completion authority. A pass excludes later captures and
/// visits each ready row at most once, so failed acknowledgment cannot spin or starve a sibling.
pub struct KernelProviderCompletionCursor {
    after: u64,
    through: u64,
}

/// Keep authority refusal distinct from a busy or capacity-limited scheduler transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelProviderResumeError {
    Authority(u32),
    Lane(LaneError),
    Pump(PumpProgressError),
}

impl KernelProviderCompletionReceipt {
    pub const fn caller(self) -> KernelProviderCaller {
        self.caller
    }

    pub const fn status(self) -> u32 {
        self.status
    }
}

/// Holds both original requestor objects through dispatch, parking and uncertain completion.
/// Release is explicit and retryable; dropping this table is not reference retirement.
#[must_use = "retire all activations through their original ProcessManager"]
pub struct KernelProviderActivations<D = ()> {
    rows: Vec<Activation<D>>,
}

impl<D> KernelProviderActivations<D> {
    pub const fn new() -> Self {
        Self { rows: Vec::new() }
    }

    /// The adapter authenticates the kernel thread and provider-to-channel routing before entry.
    /// Capture only a running physical job issued by the shared lane machinery. Reserve storage
    /// before acquiring either Ps reference; no fallible publication follows the pair acquisition.
    /// The recipient is owned by this same row across parking and failed acknowledgment.
    /// Rejection returns it unchanged; successful publication cannot allocate after Ps capture.
    pub fn capture_with_recipient<C, R, T>(
        &mut self,
        pm: &mut ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        provider: ProviderDomainIdentity,
        lane: LaneHandle,
        native_caller: NativeHandleCaller,
        recipient: D,
    ) -> Result<KernelProviderCaller, (u32, D)> {
        let prepared = (|| {
            let catalog_identity = catalog.identity().ok_or(STATUS_INVALID_HANDLE)?;
            if !catalog.contains(provider) || lanes.phase(lane) != Ok(LanePhase::Running) {
                return Err(STATUS_INVALID_HANDLE);
            }
            let dispatch = lanes
                .active_dispatch_identity(lane)
                .map_err(|_| STATUS_INVALID_HANDLE)?
                .ok_or(STATUS_INVALID_HANDLE)?;
            // A physical dispatch cannot acquire a second logical caller, even in another domain.
            if self.rows.iter().any(|row| row.caller.dispatch == dispatch) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let binding = lanes.binding(lane).map_err(|_| STATUS_INVALID_HANDLE)?;
            self.rows
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            let activation = next_activation(&NEXT_ACTIVATION)?;
            let reference = pm.reference_native_requestor(native_caller)?;
            let caller = KernelProviderCaller {
                activation,
                catalog: catalog_identity,
                provider,
                dispatch,
                executor_id: binding.executor_id,
                receive_endpoint: binding.receive_endpoint,
                thread: reference.thread_lifetime(),
            };
            Ok((caller, reference))
        })();
        let (caller, reference) = match prepared {
            Ok(prepared) => prepared,
            Err(status) => return Err((status, recipient)),
        };
        self.rows.push(Activation {
            caller,
            native_caller,
            reference,
            completion: None,
            recipient,
        });
        Ok(caller)
    }

    /// Routing/destination metadata only; accessing it does not authorize execution or completion.
    pub fn recipient(&self, caller: KernelProviderCaller) -> Result<&D, u32> {
        self.rows
            .iter()
            .find(|row| row.caller == caller)
            .map(|row| &row.recipient)
            .ok_or(STATUS_INVALID_HANDLE)
    }

    /// Select one retained recipient for a maintenance pass without allocating or carrying a
    /// row borrow into its effects. Wrap at the end so an unready row cannot starve later rows.
    pub fn next_matching_recipient_after(
        &self,
        after: u64,
        matches: impl Fn(&D) -> bool,
    ) -> Option<KernelProviderCaller> {
        let mut later = None;
        let mut wrapped = None;
        for row in &self.rows {
            if row.completion.is_some() || !matches(&row.recipient) { continue; }
            let id = row.caller.activation;
            if id > after {
                if later.is_none_or(|selected: KernelProviderCaller| id < selected.activation) {
                    later = Some(row.caller);
                }
            } else if wrapped.is_none_or(|selected: KernelProviderCaller| id < selected.activation) {
                wrapped = Some(row.caller);
            }
        }
        later.or(wrapped)
    }

    /// Update local metadata of an unfinished activation only. Do not hold this borrow across
    /// native mechanisms, replace its destination, or treat metadata as dispatch authority.
    pub fn recipient_mut(&mut self, caller: KernelProviderCaller) -> Result<&mut D, u32> {
        self.rows
            .iter_mut()
            .find(|row| row.caller == caller && row.completion.is_none())
            .map(|row| &mut row.recipient)
            .ok_or(STATUS_INVALID_HANDLE)
    }

    /// Validate an owned, unfinished job in either its running or suspended phase. Caller exit
    /// does not discard its native stack or Ps references; this check never authorizes execution.
    pub fn validate_retained<C, R, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
    ) -> Result<(), u32> {
        self.validate_held(caller, pm, catalog, lanes, |phase| {
            matches!(phase, LanePhase::Running | LanePhase::Suspended)
        })
    }

    /// The receive half of a job stopped while its lane is lent to a nested provider. Only the
    /// restore of that lane may follow; [`Self::validate_yielded`] admits the receive after it.
    pub fn validate_restore_owed<C, R, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
    ) -> Result<(), u32> {
        self.validate_held(caller, pm, catalog, lanes, |phase| {
            matches!(phase, LanePhase::NestedExecution(_))
        })
    }

    fn validate_held<C, R, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        admitted: impl FnOnce(LanePhase) -> bool,
    ) -> Result<(), u32> {
        let row = self
            .rows
            .iter()
            .find(|row| row.caller == caller)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let lane = caller.dispatch.lane();
        row.reference.validate(pm)?;
        if row.completion.is_some()
            || catalog.identity() != Some(caller.catalog)
            || !catalog.contains(caller.provider)
            || !lanes.phase(lane).is_ok_and(admitted)
            || lanes.active_dispatch_identity(lane) != Ok(Some(caller.dispatch))
            || caller.current_binding(lanes).is_err()
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        Ok(())
    }

    /// Re-admit execution, not lifetime cleanup. A parked or completed lane cannot issue work;
    /// a resumed exact job can. Never recapture the current thread to authenticate an older job.
    pub fn validate<C, R, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
    ) -> Result<(), u32> {
        self.validate_yielded(caller, pm, catalog, lanes, None)
    }

    /// Re-admit the receive half of a job whose pump yielded for scheduler work. Its lane either
    /// still runs or is suspended on `own_service`, the (Reply, token) of the job's own parked
    /// service Call. Any other suspension belongs to another owner.
    pub fn validate_yielded<C, R, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        own_service: Option<(u64, u64)>,
    ) -> Result<(), u32> {
        self.validate_retained(caller, pm, catalog, lanes)?;
        let lane = caller.dispatch.lane();
        let admitted = match (lanes.phase(lane), own_service) {
            (Ok(LanePhase::Running), _) => true,
            (Ok(LanePhase::Suspended), Some((reply, token))) => {
                lanes.external_top(lane) == Ok(Some(token))
                    && caller.current_binding(lanes)?.reply_object == reply
            }
            _ => false,
        };
        if !admitted {
            return Err(STATUS_INVALID_HANDLE);
        }
        let row = self
            .rows
            .iter()
            .find(|row| row.caller == caller)
            .ok_or(STATUS_INVALID_HANDLE)?;
        pm.validate_native_handle_caller(row.native_caller)
    }

    /// Copy a stopped provider's request while its bank is still exclusively held. The adapter
    /// supplies progress from this activation's recipient after observing the exact pump attempt.
    /// This does not acquire dispatcher leases, mutate lanes, or authorize blocking at any IRQL.
    /// Those contracts must be satisfied separately before admitting the captured continuation.
    pub fn capture_provider_wait<C, R, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        bound_reply: u64,
        progress: &KernelProviderPumpProgress,
        request: ProviderWaitRequest,
    ) -> Result<KernelProviderWaitCapture, u32> {
        self.validate(caller, pm, catalog, lanes)?;
        if bound_reply != caller.current_binding(lanes)?.reply_object
            || !progress.observed_provider_wait(bound_reply)
            || request
                .validate()
                .map_err(|_| STATUS_INVALID_PARAMETER)?
                .owner
                != caller.owner()
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let observation = progress
            .provider_wait_observation(bound_reply)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        Ok(KernelProviderWaitCapture {
            caller,
            request,
            observation,
        })
    }

    /// Authenticate a scalar service request before acquiring any service-state borrow. The
    /// adapter separately checks channel routing and supplies its protocol's exact message tag.
    pub fn validate_service_call<C, R, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        envelope: KernelProviderServiceEnvelope,
        expected_message_info: u64,
    ) -> Result<(), u32> {
        self.validate(caller, pm, catalog, lanes)?;
        let expected_badge = lanes
            .peer_route(caller.dispatch.lane())
            .map_err(|_| STATUS_INVALID_HANDLE)?
            .map_or(0, |route| route.badge());
        if envelope.badge != expected_badge
            || envelope.reply_cap == 0
            || envelope.reply_cap != caller.current_binding(lanes)?.reply_object
            || envelope.message_info != expected_message_info
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(())
    }

    /// Authorize only a synchronous, non-alertable Event poll. This does not admit a parked
    /// continuation or validate object backing; the dispatcher must do that before consumption.
    pub fn validate_event_poll<C, R, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        envelope: KernelProviderServiceEnvelope,
        expected_message_info: u64,
        request: &ProviderWaitRequest,
    ) -> Result<(), u32> {
        self.validate_service_call(caller, pm, catalog, lanes, envelope, expected_message_info)?;
        let request = request.validate().map_err(|_| STATUS_INVALID_PARAMETER)?;
        if request.owner != caller.owner() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if !request.is_kernel_event_poll() {
            return Err(0xc000_00bb); // STATUS_NOT_SUPPORTED
        }
        Ok(())
    }

    /// Check eligibility before changing a selected wait to Running. Retained lifetime alone
    /// permits caller exit for cleanup, whereas both normal and cancellation resumes execute
    /// provider code and require the original live caller. This does not claim a pump or endpoint.
    pub fn validate_resume<C, R, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        key: SuspensionKey,
    ) -> Result<(), u32> {
        self.validate_retained(caller, pm, catalog, lanes)?;
        let lane = caller.dispatch.lane();
        if lanes.phase(lane) != Ok(LanePhase::Suspended) {
            return Err(STATUS_INVALID_HANDLE);
        }
        let frame = lanes
            .top(lane)
            .map_err(|_| STATUS_INVALID_HANDLE)?
            .ok_or(STATUS_INVALID_HANDLE)?;
        if frame.key != key
            || frame.owner != caller.owner()
            || !matches!(
                frame.phase,
                SuspensionPhase::Selected { .. } | SuspensionPhase::Cancelled { .. }
            )
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        let row = self
            .rows
            .iter()
            .find(|row| row.caller == caller)
            .ok_or(STATUS_INVALID_HANDLE)?;
        pm.validate_native_handle_caller(row.native_caller)
    }

    /// Atomically authorize and select the existing suspension for execution. All canonical
    /// caller checks precede the lane mutation; scheduler refusal preserves the selected frame.
    /// The native adapter must release these borrows before any resume mechanism is invoked.
    pub fn begin_resume<C, R: Clone, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &mut ComponentSuspensionLanes<C, R, T>,
        key: SuspensionKey,
    ) -> Result<SuspensionResume<R>, KernelProviderResumeError> {
        self.validate_resume(caller, pm, catalog, lanes, key)
            .map_err(KernelProviderResumeError::Authority)?;
        lanes
            .begin_resume(
                caller.dispatch.lane(),
                caller
                    .current_binding(lanes)
                    .map_err(KernelProviderResumeError::Authority)?
                    .reply_object,
                key,
            )
            .map_err(KernelProviderResumeError::Lane)
    }

    /// Authenticate the exact selected wait without reserving a nonce or changing lane/pump
    /// state. The recipient trait requires a mutable borrow, but eligibility is observational.
    /// A later claim must repeat these checks after any intervening scheduler or service work.
    pub fn validate_wait_resume<C, R, T>(
        &mut self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        capture: KernelProviderWaitCapture,
    ) -> Result<(), KernelProviderResumeError>
    where
        C: KernelProviderWaitContinuation,
        D: KernelProviderWaitRecipient,
    {
        if capture.caller() != caller {
            return Err(KernelProviderResumeError::Authority(STATUS_INVALID_HANDLE));
        }
        self.validate_resume(caller, pm, catalog, lanes, capture.key())
            .map_err(KernelProviderResumeError::Authority)?;
        if capture.observation.reply_cap()
            != caller
                .current_binding(lanes)
                .map_err(KernelProviderResumeError::Authority)?
                .reply_object
        {
            return Err(KernelProviderResumeError::Authority(STATUS_INVALID_HANDLE));
        }
        if lanes
            .top(caller.dispatch.lane())
            .map_err(KernelProviderResumeError::Lane)?
            .and_then(|frame| frame.continuation.kernel_wait_capture())
            != Some(capture)
        {
            return Err(KernelProviderResumeError::Authority(STATUS_INVALID_HANDLE));
        }
        self.recipient_mut(caller)
            .map_err(KernelProviderResumeError::Authority)?
            .kernel_wait_state()
            .validate_resume(capture)
            .map_err(KernelProviderResumeError::Pump)
    }

    /// Couple the exact selected wait with the recipient's stopped pump observation. Reserve
    /// the nonce before the fallible lane transition; no progress or capture is lost on refusal.
    /// No scheduler effect or IPC may occur until the returned ticket has left these borrows.
    pub fn begin_wait_resume<C, R: Clone, T>(
        &mut self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &mut ComponentSuspensionLanes<C, R, T>,
        capture: KernelProviderWaitCapture,
    ) -> Result<KernelProviderWaitResume<R>, KernelProviderResumeError>
    where
        C: KernelProviderWaitContinuation,
        D: KernelProviderWaitRecipient,
    {
        self.validate_wait_resume(caller, pm, catalog, lanes, capture)?;
        let state = self
            .recipient_mut(caller)
            .map_err(KernelProviderResumeError::Authority)?
            .kernel_wait_state();
        let attempt = state
            .prepare_resume(capture)
            .map_err(KernelProviderResumeError::Pump)?;
        let selection = lanes
            .begin_resume(
                caller.dispatch.lane(),
                caller
                    .current_binding(lanes)
                    .map_err(KernelProviderResumeError::Authority)?
                    .reply_object,
                capture.key(),
            )
            .map_err(KernelProviderResumeError::Lane)?;
        state.commit_resume(capture, &attempt);
        Ok(KernelProviderWaitResume {
            capture,
            attempt,
            selection,
        })
    }

    /// Revalidate a claimed wait entry after scheduler work, before touching the bank or Reply.
    /// A live Running activation alone is insufficient: the exact Resuming frame and the
    /// recipient's unique unobserved attempt must still belong to this capture.
    pub fn validate_wait_execution<C, R, T>(
        &mut self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        capture: KernelProviderWaitCapture,
        attempt: &KernelProviderPumpAttempt,
    ) -> Result<(), u32>
    where
        C: KernelProviderWaitContinuation,
        D: KernelProviderWaitRecipient,
    {
        self.validate_wait_yielded(caller, pm, catalog, lanes, capture, attempt, None)
    }

    /// As [`Self::validate_yielded`], for a job a selected wait resumed.
    pub fn validate_wait_yielded<C, R, T>(
        &mut self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        capture: KernelProviderWaitCapture,
        attempt: &KernelProviderPumpAttempt,
        own_service: Option<(u64, u64)>,
    ) -> Result<(), u32>
    where
        C: KernelProviderWaitContinuation,
        D: KernelProviderWaitRecipient,
    {
        self.validate_yielded(caller, pm, catalog, lanes, own_service)?;
        let frame = lanes
            .top(caller.dispatch.lane())
            .map_err(|_| STATUS_INVALID_HANDLE)?
            .ok_or(STATUS_INVALID_HANDLE)?;
        if capture.caller() != caller
            || frame.key != capture.key()
            || frame.owner != caller.owner()
            || frame.continuation.kernel_wait_capture() != Some(capture)
            || !matches!(frame.phase, SuspensionPhase::Resuming { .. })
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        let state = self.recipient_mut(caller)?.kernel_wait_state();
        if state.active_resume() != Some(capture) {
            return Err(STATUS_INVALID_HANDLE);
        }
        state
            .progress()
            .validate_attempt(attempt)
            .map_err(|_| STATUS_INVALID_HANDLE)
    }

    /// A selected wait remains the owner while its resumed provider call yields its own
    /// inline source terminal. The source has no hosted parent page to restore: only this
    /// exact Resuming frame and external service token may authorize its receive half.
    fn validate_resumed_source_frame<C, R, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        capture: KernelProviderWaitCapture,
        source_reply: u64,
        source_token: u64,
    ) -> Result<(), u32>
    where
        C: KernelProviderWaitContinuation,
    {
        self.validate_retained(caller, pm, catalog, lanes)?;
        let lane = caller.dispatch.lane();
        let frame = lanes
            .top(lane)
            .map_err(|_| STATUS_INVALID_HANDLE)?
            .ok_or(STATUS_INVALID_HANDLE)?;
        if source_token == 0
            || capture.caller() != caller
            || lanes.phase(lane) != Ok(LanePhase::Suspended)
            || lanes.suspension_count(lane) != Ok(1)
            || lanes.external_depth(lane) != Ok(1)
            || lanes.external_top(lane) != Ok(Some(source_token))
            || caller.current_binding(lanes)?.reply_object != source_reply
            || frame.key != capture.key()
            || frame.owner != caller.owner()
            || frame.continuation.kernel_wait_capture() != Some(capture)
            || !matches!(frame.phase, SuspensionPhase::Resuming { .. })
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        Ok(())
    }

    /// Preflight the observed source stop while its exact external service wait is parked.
    pub fn validate_resumed_source_work<C, R, T>(
        &mut self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        capture: KernelProviderWaitCapture,
        source_reply: u64,
        source_token: u64,
    ) -> Result<(), u32>
    where
        C: KernelProviderWaitContinuation,
        D: KernelProviderWaitRecipient,
    {
        use crate::provider_kernel_wait::KernelProviderStoppedOutcome;
        self.validate_resumed_source_frame(
            caller, pm, catalog, lanes, capture, source_reply, source_token,
        )?;
        let state = self.recipient_mut(caller)?.kernel_wait_state();
        if state.active_resume() != Some(capture)
            || state.stopped_outcome() != Ok(KernelProviderStoppedOutcome::SourceWorkYielded)
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        Ok(())
    }

    /// After claiming the unique receive attempt, the stop is no longer queryable. Verify
    /// the same selected frame and external token before entering the shared receive path,
    /// which alone will retire that service wait and make the lane Running again.
    pub fn validate_resumed_source_attempt<C, R, T>(
        &mut self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        capture: KernelProviderWaitCapture,
        source_reply: u64,
        source_token: u64,
        attempt: &KernelProviderPumpAttempt,
    ) -> Result<(), u32>
    where
        C: KernelProviderWaitContinuation,
        D: KernelProviderWaitRecipient,
    {
        self.validate_resumed_source_frame(
            caller, pm, catalog, lanes, capture, source_reply, source_token,
        )?;
        let state = self.recipient_mut(caller)?.kernel_wait_state();
        if state.active_resume() != Some(capture) {
            return Err(STATUS_INVALID_HANDLE);
        }
        state.progress().validate_attempt(attempt).map_err(|_| STATUS_INVALID_HANDLE)
    }

    /// Record only a genuine provider return observed by the authenticated native adapter.
    /// Readiness, timeout, cancellation and a stopped pump are not evidence of return. Finish
    /// the exact physical job before publishing its result; active frames prevent completion.
    pub fn record_completion<C, R, T>(
        &mut self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &mut ComponentSuspensionLanes<C, R, T>,
        status: u32,
    ) -> Result<KernelProviderCompletionReceipt, u32> {
        self.validate_retained(caller, pm, catalog, lanes)?;
        if lanes.phase(caller.dispatch.lane()) != Ok(LanePhase::Running)
            || lanes.peer_route(caller.dispatch.lane()) != Ok(None)
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        let row = self
            .rows
            .iter_mut()
            .find(|row| row.caller == caller)
            .ok_or(STATUS_INVALID_HANDLE)?;
        lanes
            .finish_dispatch(
                caller.dispatch.lane(),
                caller.current_binding(lanes)?.reply_object,
            )
            .map_err(|_| STATUS_INVALID_HANDLE)?;
        row.completion = Some(Completion::Ready(status));
        Ok(KernelProviderCompletionReceipt { caller, status })
    }

    /// Retain an observed return from the final resumed suspension and its terminal authority
    /// together. The adapter supplies the actual return status, not the wait selection result.
    /// Kernel recipients use one explicit local-delivery stage, not hosted context/Reply stages.
    /// No new frame or external token is manufactured; nested work must finish first. Rejection
    /// returns the owned payload, leaving both activation and source suspension unchanged.
    pub fn retain_terminal_completion<C, R, T>(
        &mut self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &mut ComponentSuspensionLanes<C, R, T>,
        key: SuspensionKey,
        payload: T,
        status: u32,
    ) -> Result<TerminalIdentity, (u32, T)> {
        if let Err(status) = self.validate_retained(caller, pm, catalog, lanes) {
            return Err((status, payload));
        }
        let lane = caller.dispatch.lane();
        if lanes.phase(lane) != Ok(LanePhase::Running)
            || lanes.suspension_count(lane) != Ok(1)
            || lanes.external_depth(lane) != Ok(0)
        {
            return Err((STATUS_INVALID_HANDLE, payload));
        }
        let row = self
            .rows
            .iter_mut()
            .find(|row| row.caller == caller)
            .expect("validated activation disappeared before terminal retention");
        let terminal = lanes
            .retain_local_terminal_running(
                lane,
                caller
                    .current_binding(lanes)
                    .expect("validated retained binding")
                    .reply_object,
                key,
                caller.owner(),
                payload,
            )
            .map_err(|(_, payload)| (STATUS_INVALID_HANDLE, payload))?;
        // All fallible validation precedes the lane transition; publication cannot allocate.
        row.completion = Some(Completion::TerminalPending { status, terminal });
        Ok(terminal)
    }

    /// Authenticate retained terminal ownership before local delivery bookkeeping. This does
    /// not authorize provider execution or receipt acknowledgment. Caller/provider exit does
    /// not invalidate cleanup, but the original Ps pair and exact physical terminal must remain.
    pub fn validate_terminal_completion<C, R, T>(
        &self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        terminal: TerminalIdentity,
    ) -> Result<(), u32> {
        let row = self
            .rows
            .iter()
            .find(|row| row.caller == caller)
            .ok_or(STATUS_INVALID_HANDLE)?;
        if !matches!(row.completion,
            Some(Completion::TerminalPending { terminal: retained, .. }) if retained == terminal)
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        row.reference.validate(pm)?;
        let lane = caller.dispatch.lane();
        if terminal.lane() != lane
            || terminal.owner() != caller.owner()
            || terminal.external_token().is_some()
            || lanes.active_dispatch_identity(lane) != Ok(Some(caller.dispatch))
            || caller.current_binding(lanes).is_err()
            || lanes.suspension_count(lane) != Ok(1)
            || lanes.external_depth(lane) != Ok(0)
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        lanes
            .terminal(terminal, caller.current_binding(lanes)?.reply_object)
            .map_err(|_| STATUS_INVALID_HANDLE)?;
        Ok(())
    }

    /// Access the original destination only under its exact entered local-delivery ticket.
    /// This closure is memory-local: do not perform IPC, scheduler work or replace the recipient.
    /// Returning an error from the closure does not itself classify or acknowledge its effects.
    pub fn with_terminal_recipient<C, R, T, O>(
        &mut self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        lanes: &mut ComponentSuspensionLanes<C, R, T>,
        terminal: TerminalIdentity,
        attempt: &TerminalAttempt,
        deliver: impl FnOnce(&mut D, &mut T, u32) -> O,
    ) -> Result<O, u32> {
        self.validate_terminal_completion(caller, pm, lanes, terminal)?;
        if attempt.identity() != terminal || attempt.stage() != TerminalStage::LocalDelivery {
            return Err(STATUS_INVALID_HANDLE);
        }
        let row = self
            .rows
            .iter_mut()
            .find(|row| row.caller == caller)
            .expect("validated terminal destination disappeared");
        let Some(Completion::TerminalPending { status, .. }) = row.completion else {
            unreachable!("validated terminal destination lost its result");
        };
        lanes
            .with_terminal_payload(
                attempt,
                caller.current_binding(lanes)?.reply_object,
                |payload| deliver(&mut row.recipient, payload, status),
            )
            .map_err(|_| STATUS_INVALID_HANDLE)
    }

    /// Publish a deliverable receipt only after exact terminal retirement. Before performing
    /// local bookkeeping, the adapter must validate_terminal_completion and observe the
    /// terminal's Acknowledged phase. External mechanisms belong to the ticketed terminal
    /// stages, outside borrowed coordinator state; local_retirement reports only local
    /// bookkeeping. Its failure retains the pending status for local retry, not mechanism replay.
    pub fn finish_terminal_completion<C, R: Clone, T>(
        &mut self,
        caller: KernelProviderCaller,
        pm: &ProcessManager,
        lanes: &mut ComponentSuspensionLanes<C, R, T>,
        terminal: TerminalIdentity,
        local_retirement: Result<(), u32>,
    ) -> Result<Option<(KernelProviderCompletionReceipt, RetiredTerminal<C, R, T>)>, u32> {
        self.validate_terminal_completion(caller, pm, lanes, terminal)?;
        if lanes.peer_route(caller.dispatch.lane()) != Ok(None) {
            return Err(STATUS_INVALID_HANDLE);
        }
        let row = self
            .rows
            .iter_mut()
            .find(|row| row.caller == caller)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let Some(Completion::TerminalPending { status, .. }) = row.completion else {
            unreachable!("validated pending terminal lost its completion");
        };
        if !matches!(
            lanes
                .terminal(terminal, caller.current_binding(lanes)?.reply_object)
                .map_err(|_| STATUS_INVALID_HANDLE)?
                .phase,
            TerminalPhase::Acknowledged { .. }
        ) {
            return Err(STATUS_INVALID_HANDLE);
        }
        let Some(retired) = lanes
            .finish_terminal(
                terminal,
                caller.current_binding(lanes)?.reply_object,
                local_retirement,
            )
            .map_err(|_| STATUS_INVALID_HANDLE)?
        else {
            return Ok(None);
        };
        // finish_terminal retires the last frame and makes the lane Idle. Do not call the
        // frame-free Running completion path here; the exact return is already retained.
        row.completion = Some(Completion::Ready(status));
        Ok(Some((
            KernelProviderCompletionReceipt { caller, status },
            retired,
        )))
    }

    pub fn completion(
        &self,
        caller: KernelProviderCaller,
    ) -> Result<KernelProviderCompletionReceipt, u32> {
        let status = self
            .rows
            .iter()
            .find(|row| row.caller == caller)
            .and_then(|row| match row.completion {
                Some(Completion::Ready(status)) => Some(status),
                _ => None,
            })
            .ok_or(STATUS_INVALID_HANDLE)?;
        Ok(KernelProviderCompletionReceipt { caller, status })
    }

    /// Scheduling demand only. Terminal-pending or uncertain delivery still belongs to the
    /// lane's terminal owner and cannot produce an acknowledgment receipt here.
    pub fn has_ready_completion(&self) -> bool {
        self.rows
            .iter()
            .any(|row| matches!(row.completion, Some(Completion::Ready(_))))
    }

    pub fn completion_cursor(&self) -> KernelProviderCompletionCursor {
        KernelProviderCompletionCursor {
            after: 0,
            through: self
                .rows
                .iter()
                .map(|row| row.caller.activation)
                .max()
                .unwrap_or(0),
        }
    }

    /// Advance selection before any delivery effects. Rows becoming ready behind the cursor
    /// wait for the next pass; unfinished and terminal-pending rows cannot produce receipts.
    pub fn next_ready_completion(
        &self,
        cursor: &mut KernelProviderCompletionCursor,
    ) -> Option<KernelProviderCompletionReceipt> {
        let selected = self
            .rows
            .iter()
            .filter_map(|row| {
                let Some(Completion::Ready(status)) = row.completion else {
                    return None;
                };
                (row.caller.activation > cursor.after && row.caller.activation <= cursor.through)
                    .then_some(KernelProviderCompletionReceipt {
                        caller: row.caller,
                        status,
                    })
            })
            .min_by_key(|receipt| receipt.caller.activation);
        cursor.after = selected.map_or(cursor.through, |receipt| receipt.caller.activation);
        selected
    }

    /// Acknowledge the exact retained result after delivery. No provider, dispatch or caller
    /// liveness is required; failure preserves both the result and the complete reference pair.
    /// Transfer its owned destination only after successful pair retirement. No fallible work
    /// follows release; failure leaves destination, result and references in the original row.
    pub fn acknowledge_completion_with_recipient(
        &mut self,
        receipt: KernelProviderCompletionReceipt,
        pm: &mut ProcessManager,
    ) -> Result<(u32, D), u32> {
        let index = self
            .rows
            .iter()
            .position(|row| {
                row.caller == receipt.caller
                    && row.completion == Some(Completion::Ready(receipt.status))
            })
            .ok_or(STATUS_INVALID_HANDLE)?;
        self.rows[index].reference.release(pm)?;
        let row = self.rows.remove(index);
        Ok((receipt.status, row.recipient))
    }

    /// Call only after native execution/reply ownership has ended or been safely cancelled. The
    /// exact record fences retries; caller exit and provider retirement do not invalidate cleanup.
    /// Failed reference release leaves the entire row available for a later retry.
    pub fn release_with_recipient(
        &mut self,
        caller: KernelProviderCaller,
        pm: &mut ProcessManager,
    ) -> Result<D, u32> {
        let index = self
            .rows
            .iter()
            .position(|row| row.caller == caller)
            .ok_or(STATUS_INVALID_HANDLE)?;
        if self.rows[index].completion.is_some() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.rows[index].reference.release(pm)?;
        Ok(self.rows.remove(index).recipient)
    }

    /// Includes terminal/failed-release rows, not merely jobs currently executing on a lane.
    pub fn retained_for_provider(
        &self,
        catalog: CatalogIdentity,
        provider: ProviderDomainIdentity,
    ) -> usize {
        self.rows
            .iter()
            .filter(|row| row.caller.catalog == catalog && row.caller.provider == provider)
            .count()
    }
}

impl KernelProviderActivations<()> {
    pub fn capture<C, R, T>(
        &mut self,
        pm: &mut ProcessManager,
        catalog: &ProviderDomainCatalog,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        provider: ProviderDomainIdentity,
        lane: LaneHandle,
        native_caller: NativeHandleCaller,
    ) -> Result<KernelProviderCaller, u32> {
        self.capture_with_recipient(pm, catalog, lanes, provider, lane, native_caller, ())
            .map_err(|(status, ())| status)
    }

    pub fn acknowledge_completion(
        &mut self,
        receipt: KernelProviderCompletionReceipt,
        pm: &mut ProcessManager,
    ) -> Result<u32, u32> {
        self.acknowledge_completion_with_recipient(receipt, pm)
            .map(|(status, ())| status)
    }

    pub fn release(
        &mut self,
        caller: KernelProviderCaller,
        pm: &mut ProcessManager,
    ) -> Result<(), u32> {
        self.release_with_recipient(caller, pm)
    }
}

impl<D> Default for KernelProviderActivations<D> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "provider_kernel_activation_tests.rs"]
mod tests;
