//! Generic ownership records for File-bound IRPs that complete after their native syscall returns
//! or parks.
//!
//! Driver completion remains owned by the canonical [`IrpId`](crate::IrpId). This table owns only
//! the executive delivery context needed to publish that terminal result exactly once to user
//! memory, APC/event/File/IOCP surfaces, and an optional synchronous syscall reply.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

static NEXT_TABLE_IDENTITY: AtomicU64 = AtomicU64::new(1);

pub use local_flush::{LocalFlushMode, PendingLocalFlush};
pub use route::{FileCompletionPacketRequest, LocalFileObject, PendingFileRoute};

#[path = "pending_io/route.rs"]
mod route;
#[path = "pending_io/create_output.rs"]
mod create_output;
pub use create_output::{CreateOutputSettlement, PendingCreateOutput, PendingCreateOutputAction,
    PendingCreateOutputObservation};
pub use busy::{
    FileIoBusyOwner, PendingFileBusy, PendingFileBusyError, PendingFileBusyPhase,
    PendingFileBusyReleaseAttempt, PendingFileBusyWakeAttempt,
};

#[path = "pending_io/busy.rs"]
mod busy;

#[path = "pending_io/apc.rs"]
mod apc;
pub use apc::{
    PendingFileApcAttempt, PendingFileApcDeliveryLease, PendingFileApcDisposition,
    PendingFileApcEffect, PendingFileApcError, PendingFileApcOutcome, PendingFileApcPhase,
    PendingFileApcReceipt, PendingFileApcView,
};

pub const IO_DELIVERY_BUFFER_PUBLISHED: u16 = 1 << 0;
pub const IO_DELIVERY_IOSB_PUBLISHED: u16 = 1 << 1;
pub const IO_DELIVERY_APC_PUBLISHED: u16 = 1 << 2;
pub const IO_DELIVERY_FILE_PUBLISHED: u16 = 1 << 3;
pub const IO_DELIVERY_IOCP_PUBLISHED: u16 = 1 << 4;
pub const IO_DELIVERY_EVENT_PUBLISHED: u16 = 1 << 5;
pub const IO_DELIVERY_REPLY_CLAIMED: u16 = 1 << 6;
pub const IO_DELIVERY_REPLY_PUBLISHED: u16 = 1 << 7;
pub const IO_DELIVERY_BACKEND_ACKED: u16 = 1 << 8;
pub const IO_DELIVERY_CREATE_COMMITTED: u16 = 1 << 9;
pub const IO_DELIVERY_HANDLE_PUBLISHED: u16 = 1 << 10;
pub const IO_DELIVERY_FILE_LOCK_RELEASED: u16 = 1 << 11;
pub const IO_DELIVERY_OWNED_REFERENCE_RELEASED: u16 = 1 << 12;
pub const IO_DELIVERY_USER_APC_STAGED: u16 = 1 << 13;
pub const IO_DELIVERY_IOSB_FAULTED: u16 = 1 << 14;
pub const IO_DELIVERY_OUTPUT_FAULTED: u16 = 1 << 15;

const IO_DELIVERY_PUBLIC_FLAGS: u16 = IO_DELIVERY_BUFFER_PUBLISHED
    | IO_DELIVERY_IOSB_PUBLISHED
    | IO_DELIVERY_APC_PUBLISHED
    | IO_DELIVERY_FILE_PUBLISHED
    | IO_DELIVERY_IOCP_PUBLISHED
    | IO_DELIVERY_EVENT_PUBLISHED;
const IO_DELIVERY_MARKABLE_FLAGS: u16 = IO_DELIVERY_PUBLIC_FLAGS;

/// State needed to turn one successful terminal CREATE into a process-visible handle. The provider
/// context is opaque to the generic owner; the executive interprets it only after resolving the
/// File's dynamically registered device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PendingFileCreate {
    pub output: PendingCreateOutput,
    pub handle_va: u64,
    pub desired_access: u32,
    pub provider_context: u64,
    /// Exact DriverPeer lifetime reservation made before CREATE dispatch; kernel backends have none.
    pub lifecycle_reserved: bool,
    pub reservation_pid: u32,
    pub reserved_handle: u32,
    pub reservation_generation: u64,
    /// Locally committed result after provider metadata and handle ownership are established.
    pub status: u32,
    pub information: u64,
    pub handle_value: u64,
}

/// Correlation for the internal target-parent CREATE that precedes a provider-backed rename/link
/// SET_INFORMATION. The outer File remains the source and owns Busy/completion publication; the
/// target File is never process-handle visible. `target_file_id` remains zero only while an
/// ambiguous source kind is awaiting its internal `FileBasicInformation` query.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PendingSetFileNameOperation {
    pub transaction_id: u64,
    pub target_file_id: u64,
}

/// An internal, process-handle-free File CREATE followed by QUERY_INFORMATION for a
/// name-based attribute syscall. The same File and caller own both exact IRPs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingFileAttributeQuery {
    pub information_class: u32,
    pub inline_terminal: Option<(u32, u64)>,
}

/// A File `ObjectNameInformation` query whose FileNameInformation IRP pended. The caller wants
/// an OBJECT_NAME_INFORMATION (device name, then the filesystem's name), so the delivery owner
/// formats the answer itself and then settles the row as [`PendingFileIoOperation::OwnedInline`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingObjectNameQuery {
    /// The caller's `ObjectInformation` buffer and its length.
    pub information_va: u64,
    pub length: u32,
    /// The caller's optional `ReturnLength`.
    pub return_length_va: u64,
}

/// `NtApphelpCacheControl` waits for the size and write time of an image that a driver serves.
/// The delivery owner answers it like an [`PendingObjectNameQuery`]; the image's name waits with
/// the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingShimCacheQuery {
    /// Whether the image is added, instead of looked up.
    pub update: bool,
}

/// A security request on a File whose driver pended the IRP. The driver's status is not the
/// caller's and there is no IO_STATUS_BLOCK, so the delivery owner forms the answer itself and
/// then settles the row as [`PendingFileIoOperation::OwnedInline`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingSecurityRequest {
    Query {
        security_information: u32,
        descriptor_va: u64,
        length: u32,
        return_length_va: u64,
    },
    Set,
}

impl PendingSecurityRequest {
    pub const fn major(self) -> u8 {
        match self {
            Self::Query { .. } => nt_io_abi::major::IRP_MJ_QUERY_SECURITY,
            Self::Set => nt_io_abi::major::IRP_MJ_SET_SECURITY,
        }
    }
}

/// Terminal state for one local-filesystem byte-range lock wait. Provider-backed locks retain a
/// canonical IRP and use [`PendingFileIoOperation::Transfer`]; this variant lets the same delivery
/// owner publish local FSD completions without pretending that an executive IRP exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PendingLocalByteLock {
    pub wait_id: u64,
    pub status: u32,
    /// The owning FILE_OBJECT was opened for synchronous alertable I/O.
    pub alertable: bool,
}

/// Terminal state for one local-filesystem directory notification. Provider-backed notifications
/// retain a canonical IRP and use [`PendingFileIoOperation::Transfer`]; local FSDs publish their
/// encoded `FILE_NOTIFY_INFORMATION` bytes before committing this owner terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PendingLocalDirectoryNotify {
    pub notify_id: u64,
    pub status: u32,
    pub information: u32,
    /// The owning FILE_OBJECT was opened for synchronous alertable I/O.
    pub alertable: bool,
}

/// An already-terminal executive operation whose output was handled inline. This owns completion
/// delivery and the retained FILE_OBJECT reference, not a provider IRP or a replayable transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PendingOwnedInline {
    pub status: u32,
    pub information: u64,
}

/// Captured executive mode work which still owns its File while physical preparation is busy.
/// This is neither a provider IRP nor a terminal delivery and cannot publish completion surfaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingOwnedModePrecommit {
    pub requested_mode: u32,
}

/// Original user input owned by a parked FileModeInformation call. A nonzero token identifies
/// the one routed page worker allowed to advance this row. Neither this phase nor page admission
/// publishes an IOSB or enters the mode mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingOwnedModeInputCapture {
    pub input_va: u64,
    pub length: usize,
    pub next_page: u64,
    pub pending_page: u64,
    pub pending_token: u64,
    pub signal_reset: bool,
}

#[path = "pending_io/basic_preflight.rs"]
mod basic_preflight;
pub use basic_preflight::{PendingBasicBaselineTicket, PendingOwnedBasicPreflight};

/// An already-terminal local read or directory query with immutable table-owned output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PendingLocalBuffered {
    pub status: u32,
    pub information: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PendingFileIoOperation {
    #[default]
    Transfer,
    Create(PendingFileCreate),
    SetFileName(PendingSetFileNameOperation),
    AttributeQuery(PendingFileAttributeQuery),
    ObjectNameQuery(PendingObjectNameQuery),
    ShimCacheQuery(PendingShimCacheQuery),
    Security(PendingSecurityRequest),
    LocalByteLock(PendingLocalByteLock),
    LocalDirectoryNotify(PendingLocalDirectoryNotify),
    OwnedInline(PendingOwnedInline),
    OwnedModeInputCapture(PendingOwnedModeInputCapture),
    OwnedModePrecommit(PendingOwnedModePrecommit),
    OwnedBasicPreflight(PendingOwnedBasicPreflight),
    LocalBuffered(PendingLocalBuffered),
    LocalFlush(PendingLocalFlush),
}

impl PendingFileIoOperation {
    pub const fn is_owned_work_uncommitted(self) -> bool {
        matches!(self, Self::OwnedModeInputCapture(_) | Self::OwnedModePrecommit(_)
            | Self::OwnedBasicPreflight(_))
    }
}

/// One pending File-bound operation and every completion surface owned by that exact IRP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PendingFileIo {
    /// Canonical File route used for lifetime, cancellation, and completion publication.
    pub route: PendingFileRoute,
    /// Canonical provider IRP identity, or an exact local operation correlation for local variants.
    /// Local correlations never authorize provider terminal copy, cancellation or acknowledgement.
    pub irp_id: u64,
    /// IRP major function used to reject a completion routed to the wrong syscall owner.
    pub major: u8,
    /// Device or filesystem control code for control IRPs; zero for other major functions.
    pub control_code: u32,
    pub operation: PendingFileIoOperation,
    /// Completion surfaces already published for this exact record generation.
    pub delivery_state: u16,
    /// Owning process index, thread id, and hosted fault badge.
    pub pi: u32,
    pub tid: u64,
    /// Exact File Busy ownership retained through release and the deferred FIFO wake pass.
    /// Absent for asynchronous Files and synchronous APIs using an independent completion owner.
    pub busy: Option<PendingFileBusy>,
    pub badge: u64,
    /// The initiating thread is gone, but the canonical IRP owner must remain until terminal
    /// completion so its synchronous File lock and retained reference are released in order.
    pub consumer_abandoned: bool,
    /// Optional caller output buffer and its byte capacity.
    pub output_va: u64,
    pub output_len: u32,
    /// The pages of a scattered read. `output_va` is then the caller's array, not its memory.
    pub output_segments: Option<crate::user_transfer_buffer::UserSegmentsId>,
    /// Bytes already copied from the retained completion output.
    pub output_offset: u32,
    /// Caller IO_STATUS_BLOCK.
    pub iosb_va: u64,
    /// Optional user APC and its caller-supplied context.
    pub apc_routine: u64,
    pub apc_context: u64,
    /// Whether the request's tagged event suppresses completion-port publication.
    pub completion_port_suppressed: bool,
    /// Whether terminal completion must signal the File object.
    pub signal_file: bool,
    /// Whether terminal completion owns an IOCP packet when no APC is supplied.
    pub publish_iocp: bool,
    /// Executive event-object index, or `u64::MAX` when no event was supplied.
    pub event_obj_idx: u64,
    /// Exact Event Operation lease transferred by request admission, not by handle lookup.
    /// Present whenever `event_obj_idx` names an Event.
    pub transfer_event: Option<crate::FileTransferEvent>,
    /// Stolen synchronous syscall reply cap. Async requests have no reply owner.
    pub reply_cap: u64,
    /// Whether this record owns a parked synchronous syscall reply.
    pub reply_required: bool,
    /// Whether the parked caller used native seL4-Call rather than a fault continuation. APC
    /// context preparation uses this captured transport; it cannot be inferred from zero resume IP.
    pub native_call_transport: bool,
    /// Native-syscall resume context restored before replying to a synchronous request.
    pub resume_ip: u64,
    pub resume_sp: u64,
    pub resume_flags: u64,
}

/// The Event a completed request signals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionEvent {
    None,
    /// The request holds an Operation lease on the Event, so the Event is still the one the
    /// caller supplied.
    Leased(crate::FileTransferEvent),
    /// The request names an Event index without a lease on it. The index may belong to a
    /// later object, so it must not be signalled.
    Unleased(u64),
}

impl PendingFileIo {
    /// Which Event terminal completion signals. Only a lease taken at admission keeps the
    /// caller's Event alive across the request; the bare index alone is not authority.
    pub fn completion_event(&self) -> CompletionEvent {
        if self.event_obj_idx == u64::MAX {
            return CompletionEvent::None;
        }
        match self.transfer_event {
            Some(event) if event.native_identity == self.event_obj_idx => {
                CompletionEvent::Leased(event)
            }
            _ => CompletionEvent::Unleased(self.event_obj_idx),
        }
    }

    /// A live consumer needs its process mirrors for user delivery. A detached IRP retains
    /// provider ownership only and must finish without entering the retired process VSpace.
    pub const fn needs_consumer_context(&self) -> bool {
        !self.consumer_abandoned
    }

    fn reply_claim_in_flight(&self) -> bool {
        self.delivery_state & (IO_DELIVERY_REPLY_CLAIMED | IO_DELIVERY_REPLY_PUBLISHED)
            == IO_DELIVERY_REPLY_CLAIMED
    }

    pub const fn is_local(&self) -> bool {
        self.route.local_file_object().is_some()
    }

    /// Whether a driver's completion is all this request can wait for. The others have a step or
    /// a result of their own, which a delivery pass must look at.
    pub const fn only_its_driver_completes_it(&self) -> bool {
        use PendingFileIoOperation as Operation;
        !self.is_local()
            && match self.operation {
                Operation::Transfer
                | Operation::Create(_)
                | Operation::ObjectNameQuery(_)
                | Operation::ShimCacheQuery(_)
                | Operation::Security(_) => true,
                Operation::AttributeQuery(query) => query.inline_terminal.is_none(),
                _ => false,
            }
    }

    /// Executive-owned terminal results remain authoritative throughout delivery and abandonment.
    /// A Hosted route does not turn an inline result into a driver completion receipt.
    pub fn owned_terminal_result(&self) -> Option<(u32, u64)> {
        let (status, information) = match self.operation {
            PendingFileIoOperation::LocalByteLock(operation) => (operation.status, 0),
            PendingFileIoOperation::LocalDirectoryNotify(operation) => {
                (operation.status, u64::from(operation.information))
            }
            PendingFileIoOperation::OwnedInline(operation) => {
                (operation.status, operation.information)
            }
            PendingFileIoOperation::LocalBuffered(operation) => {
                (operation.status, operation.information)
            }
            PendingFileIoOperation::LocalFlush(operation) => (operation.status(), 0),
            _ => return None,
        };
        (status != nt_status::NtStatus::PENDING.raw() as u32).then_some((status, information))
    }

    /// Syscall return status may differ from the backing result for a synchronous API's IOSB copy.
    pub fn owned_syscall_status(&self) -> Option<u32> {
        match self.operation {
            PendingFileIoOperation::Create(create) => create.output.action()
                .filter(|action| *action != PendingCreateOutputAction::Uncertain)
                .map(|_| create.output.syscall_fault().unwrap_or(create.status)),
            PendingFileIoOperation::LocalFlush(operation) => Some(operation.syscall_status()),
            _ => self.owned_terminal_result().map(|(status, _)| status),
        }
    }
}

const DEFAULT_INITIAL_RESERVE: usize = 16;
const LOCAL_OPERATION_ID_TAG: u64 = 0x8000_0000_0000_0000;
const LOCAL_OPERATION_ID_GENERATION_MASK: u64 = 0x0fff_ffff_ffff_ffff;

/// Table- and generation-exact claim on one slot, including its eventual Busy identity budget.
/// Dispatch reserves before creating an IRP; commit requires no further identity allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingFileIoReservation {
    table: u64,
    slot: usize,
    generation: u64,
}

/// Move-only primary File row for a local Basic SET. The raw reservation is hidden from the
/// native handler so a second publisher cannot copy, cancel, or reuse the same claim.
#[must_use = "publish the Basic row or cancel its unused claim"]
pub struct PendingBasicPrimaryReservation {
    reservation: PendingFileIoReservation,
}

impl PendingBasicPrimaryReservation {
    pub fn identity(&self) -> PendingFileIoIdentity { self.reservation.identity() }
}

/// The delivery owner's lifetime identity, independent of its current provider IRP correlation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingFileIoIdentity {
    table: u64,
    slot: usize,
    generation: u64,
}

impl PendingFileIoIdentity {
    pub const fn table(self) -> u64 {
        self.table
    }

    pub const fn slot(self) -> usize {
        self.slot
    }

    pub const fn generation(self) -> u64 {
        self.generation
    }
}

impl PendingFileIoReservation {
    /// The future published owner identity. It does not authorize access before publication.
    pub const fn identity(self) -> PendingFileIoIdentity {
        PendingFileIoIdentity {
            table: self.table,
            slot: self.slot,
            generation: self.generation,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingFileIoParkError {
    StaleReservation,
    OccupiedReservation,
    InvalidRecord,
    DuplicateIrp,
}

/// Reset-safe, growable table of generic pending File I/O delivery owners.
#[derive(Debug)]
pub struct PendingFileIoTable {
    slots: Vec<Option<PendingFileIo>>,
    reservations: Vec<u64>,
    owner_generations: Vec<u64>,
    apc_controls: Vec<Option<apc::Control>>,
    delivery_attempts: Vec<u64>,
    next_apc_attempt: u64,
    local_outputs: Vec<Option<Vec<u8>>>,
    owned_reference_releases: Vec<Option<nt_io_completion::FileReferenceRelease>>,
    next_reservation_generation: u64,
    initial_reserve: usize,
    identity: u64,
}

impl Default for PendingFileIoTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PendingFileIoTable {
    pub fn mark_mode_input_signal_reset_exact(
        &mut self, identity: PendingFileIoIdentity, irp_id: u64,
    ) -> Option<()> {
        if self.identity(identity.slot)? != identity { return None; }
        let row = self.slots.get_mut(identity.slot)?.as_mut()?;
        if row.irp_id != irp_id || row.delivery_state != 0 { return None; }
        let PendingFileIoOperation::OwnedModeInputCapture(mut input) = row.operation else { return None; };
        if input.signal_reset || input.pending_token != 0 { return None; }
        input.signal_reset = true;
        row.operation = PendingFileIoOperation::OwnedModeInputCapture(input);
        Some(())
    }

    pub fn fail_mode_input_exact(
        &mut self, identity: PendingFileIoIdentity, irp_id: u64, status: u32,
    ) -> Option<()> {
        if status == nt_status::NtStatus::PENDING.raw() as u32
            || self.identity(identity.slot)? != identity { return None; }
        let row = self.slots.get_mut(identity.slot)?.as_mut()?;
        if row.irp_id != irp_id || row.delivery_state != 0 { return None; }
        let PendingFileIoOperation::OwnedModeInputCapture(input) = row.operation else { return None; };
        if input.pending_token != 0 { return None; }
        row.iosb_va = 0;
        row.signal_file = false;
        row.operation = PendingFileIoOperation::OwnedInline(PendingOwnedInline { status, information: 0 });
        Some(())
    }

    /// Record a page admission or an exact routed worker completion before advancing input.
    /// A failed page terminates capture without mutating the File or publishing its IOSB.
    pub fn complete_mode_input_page_exact(
        &mut self, identity: PendingFileIoIdentity, irp_id: u64,
        page: u64, token: u64, status: u32,
    ) -> Option<()> {
        if status == nt_status::NtStatus::PENDING.raw() as u32 { return None; }
        let row = self.slots.get_mut(identity.slot)?.as_mut()?;
        if identity.table != self.identity
            || self.owner_generations.get(identity.slot).copied()? != identity.generation
            || row.irp_id != irp_id || row.delivery_state != 0
        { return None; }
        let PendingFileIoOperation::OwnedModeInputCapture(mut input) = row.operation else {
            return None;
        };
        if !input.signal_reset || input.next_page != page
            || input.pending_page != (if token == 0 { 0 } else { page })
            || input.pending_token != token
        { return None; }
        if status == 0 {
            input.next_page = page.checked_add(4096)?;
            input.pending_page = 0;
            input.pending_token = 0;
            row.operation = PendingFileIoOperation::OwnedModeInputCapture(input);
        } else {
            row.iosb_va = 0;
            row.signal_file = false;
            row.operation = PendingFileIoOperation::OwnedInline(PendingOwnedInline {
                status, information: 0,
            });
        }
        Some(())
    }

    /// Publish the token before submitting the routed worker. A definite pre-entry refusal may
    /// clear this token; an entered or uncertain worker must retain it until its exact callback.
    pub fn begin_mode_input_page_exact(
        &mut self, identity: PendingFileIoIdentity, irp_id: u64, page: u64, token: u64,
    ) -> Option<()> {
        if token == 0 || identity.table != self.identity
            || self.owner_generations.get(identity.slot).copied()? != identity.generation {
            return None;
        }
        let row = self.slots.get_mut(identity.slot)?.as_mut()?;
        if row.irp_id != irp_id || row.delivery_state != 0 || row.consumer_abandoned {
            return None;
        }
        let PendingFileIoOperation::OwnedModeInputCapture(mut input) = row.operation else {
            return None;
        };
        if !input.signal_reset || input.next_page != page || input.pending_token != 0 { return None; }
        input.pending_page = page;
        input.pending_token = token;
        row.operation = PendingFileIoOperation::OwnedModeInputCapture(input);
        Some(())
    }

    pub fn abort_unentered_mode_input_page_exact(
        &mut self, identity: PendingFileIoIdentity, irp_id: u64, page: u64, token: u64,
    ) -> Option<()> {
        if token == 0 || identity.table != self.identity
            || self.owner_generations.get(identity.slot).copied()? != identity.generation {
            return None;
        }
        let row = self.slots.get_mut(identity.slot)?.as_mut()?;
        if row.irp_id != irp_id { return None; }
        let PendingFileIoOperation::OwnedModeInputCapture(mut input) = row.operation else {
            return None;
        };
        if input.next_page != page || input.pending_page != page || input.pending_token != token {
            return None;
        }
        input.pending_page = 0;
        input.pending_token = 0;
        row.operation = PendingFileIoOperation::OwnedModeInputCapture(input);
        Some(())
    }

    /// The capture has no native mode effect; after this transition the existing precommit
    /// owner can enter its single mode mutation and the normal terminal delivery path.
    pub fn finish_mode_input_capture_exact(
        &mut self, identity: PendingFileIoIdentity, irp_id: u64,
        requested_mode: u32,
    ) -> Option<()> {
        if identity.table != self.identity
            || self.owner_generations.get(identity.slot).copied()? != identity.generation { return None; }
        let row = self.slots.get_mut(identity.slot)?.as_mut()?;
        if row.irp_id != irp_id || row.delivery_state != 0 || row.consumer_abandoned { return None; }
        let PendingFileIoOperation::OwnedModeInputCapture(input) = row.operation else { return None; };
        if !input.signal_reset || input.pending_token != 0
            || input.next_page < input.input_va.checked_add(input.length as u64)? {
            return None;
        }
        row.operation = PendingFileIoOperation::OwnedModePrecommit(PendingOwnedModePrecommit {
            requested_mode,
        });
        Some(())
    }

    pub fn commit_owned_mode_exact(
        &mut self,
        identity: PendingFileIoIdentity,
        irp_id: u64,
        status: u32,
    ) -> Option<()> {
        let pending = self.get_exact(identity)?;
        if pending.irp_id != irp_id
            || !matches!(pending.operation, PendingFileIoOperation::OwnedModePrecommit(_))
            || pending.delivery_state != 0
            || status == nt_status::NtStatus::PENDING.raw() as u32
            || self.apc_owned_slot(identity.slot)
            || self.delivery_attempts[identity.slot] != 0
        {
            return None;
        }
        self.settle_owned_set_terminal(identity.slot, status)
    }

    /// Only the move-only prepared Basic owner may call this after an exact physical terminal.
    /// Keep this private to the sidecar so a copied delivery row cannot manufacture completion.
    pub(crate) fn commit_owned_basic_terminal_exact(
        &mut self,
        identity: PendingFileIoIdentity,
        irp_id: u64,
        status: u32,
    ) -> Option<()> {
        let pending = self.get_exact(identity)?;
        if pending.irp_id != irp_id
            || !matches!(pending.operation, PendingFileIoOperation::OwnedBasicPreflight(_))
            || pending.delivery_state != 0
            || status == nt_status::NtStatus::PENDING.raw() as u32
            || self.apc_owned_slot(identity.slot)
            || self.delivery_attempts[identity.slot] != 0
        {
            return None;
        }
        self.settle_owned_set_terminal(identity.slot, status)
    }

    fn settle_owned_set_terminal(&mut self, slot: usize, status: u32) -> Option<()> {
        let policy = crate::SetInformationCompletionPolicy::immediate_driver();
        let row = self.slots[slot].as_mut()?;
        if !policy.publishes_iosb(status) {
            row.iosb_va = 0;
        }
        row.signal_file &= !row.consumer_abandoned && policy.signals_file(status);
        row.operation = PendingFileIoOperation::OwnedInline(PendingOwnedInline { status, information: 0 });
        Some(())
    }

    fn local_status_copies_output(status: u32) -> bool {
        status != 0x8000_0016 && status & 0xc000_0000 != 0xc000_0000
    }

    fn local_output_settled(pending: PendingFileIo) -> bool {
        !matches!(pending.operation, PendingFileIoOperation::LocalBuffered(_))
            || pending.consumer_abandoned
            || pending.delivery_state
                & (IO_DELIVERY_BUFFER_PUBLISHED | IO_DELIVERY_OUTPUT_FAULTED) != 0
    }

    pub const fn new() -> Self {
        Self::with_initial_reserve(DEFAULT_INITIAL_RESERVE)
    }

    pub const fn with_initial_reserve(initial_reserve: usize) -> Self {
        Self {
            slots: Vec::new(),
            reservations: Vec::new(),
            owner_generations: Vec::new(),
            apc_controls: Vec::new(),
            delivery_attempts: Vec::new(),
            next_apc_attempt: 1,
            local_outputs: Vec::new(),
            owned_reference_releases: Vec::new(),
            next_reservation_generation: 1,
            initial_reserve,
            identity: 0,
        }
    }

    fn grow_reservation(&mut self) -> bool {
        let reserve = if self.slots.capacity() == 0 {
            self.initial_reserve.max(1)
        } else {
            1
        };
        if self.slots.len() == self.slots.capacity() {
            if self.slots.try_reserve(reserve).is_err() {
                return false;
            }
        }
        if self.reservations.len() == self.reservations.capacity() {
            let reserve = if self.reservations.capacity() == 0 {
                self.initial_reserve.max(1)
            } else {
                1
            };
            if self.reservations.try_reserve(reserve).is_err() {
                return false;
            }
        }
        if self.local_outputs.len() == self.local_outputs.capacity() {
            let reserve = if self.local_outputs.capacity() == 0 {
                self.initial_reserve.max(1)
            } else {
                1
            };
            if self.local_outputs.try_reserve(reserve).is_err() {
                return false;
            }
        }
        if self.owner_generations.len() == self.owner_generations.capacity() {
            let reserve = if self.owner_generations.capacity() == 0 {
                self.initial_reserve.max(1)
            } else {
                1
            };
            if self.owner_generations.try_reserve(reserve).is_err() {
                return false;
            }
        }
        if self.apc_controls.len() == self.apc_controls.capacity()
            && self.apc_controls.try_reserve(reserve).is_err()
        {
            return false;
        }
        if self.delivery_attempts.len() == self.delivery_attempts.capacity()
            && self.delivery_attempts.try_reserve(reserve).is_err()
        {
            return false;
        }
        if self.owned_reference_releases.len() == self.owned_reference_releases.capacity()
            && self.owned_reference_releases.try_reserve(reserve).is_err()
        {
            return false;
        }
        true
    }

    /// Reserve bootstrap storage only when no live delivery or pre-dispatch reservation remains.
    pub fn reset(&mut self) -> bool {
        if !self.is_empty() {
            return false;
        }
        self.slots.clear();
        self.reservations.clear();
        self.owner_generations.clear();
        self.apc_controls.clear();
        self.delivery_attempts.clear();
        self.local_outputs.clear();
        self.owned_reference_releases.clear();
        if self.slots.capacity() < self.initial_reserve {
            let additional = self.initial_reserve - self.slots.capacity();
            if self.slots.try_reserve(additional).is_err() {
                return false;
            }
        }
        if self.reservations.capacity() < self.initial_reserve {
            let additional = self.initial_reserve - self.reservations.capacity();
            if self.reservations.try_reserve(additional).is_err() {
                return false;
            }
        }
        if self.local_outputs.capacity() < self.initial_reserve {
            let additional = self.initial_reserve - self.local_outputs.capacity();
            if self.local_outputs.try_reserve(additional).is_err() {
                return false;
            }
        }
        if self.owner_generations.capacity() < self.initial_reserve {
            let additional = self.initial_reserve - self.owner_generations.capacity();
            if self.owner_generations.try_reserve(additional).is_err() {
                return false;
            }
        }
        if self.apc_controls.capacity() < self.initial_reserve
            && self.apc_controls.try_reserve(self.initial_reserve).is_err()
        {
            return false;
        }
        if self.delivery_attempts.capacity() < self.initial_reserve
            && self.delivery_attempts.try_reserve(self.initial_reserve).is_err()
        {
            return false;
        }
        if self.owned_reference_releases.capacity() < self.initial_reserve
            && self.owned_reference_releases.try_reserve(self.initial_reserve).is_err()
        {
            return false;
        }
        true
    }

    fn pending_shape_is_valid(pending: PendingFileIo) -> bool {
        let create_valid = match pending.operation {
            PendingFileIoOperation::Transfer => {
                !crate::is_create_major(pending.major)
                    && (pending.major != nt_io_abi::major::IRP_MJ_WRITE
                        || (pending.output_va == 0 && pending.output_len == 0))
            }
            PendingFileIoOperation::Create(create) => {
                crate::is_create_major(pending.major)
                    && create.handle_va != 0
                    && create.reservation_pid != 0
                    && create.reserved_handle != 0
                    && create.reservation_generation != 0
                    && create.status == nt_status::NtStatus::PENDING.raw() as u32
                    && create.information == 0
                    && create.handle_value == 0
                    && create.output == PendingCreateOutput::default()
                    && pending.output_va == 0
                    && pending.output_len == 0
                    && pending.iosb_va != 0
                    && pending.apc_routine == 0
                    && !pending.signal_file
                    && !pending.publish_iocp
                    && pending.event_obj_idx == u64::MAX
            }
            PendingFileIoOperation::SetFileName(operation) => {
                operation.transaction_id != 0
                    && match pending.major {
                        nt_io_abi::major::IRP_MJ_QUERY_INFORMATION => operation.target_file_id == 0,
                        nt_io_abi::major::IRP_MJ_CREATE
                        | nt_io_abi::major::IRP_MJ_SET_INFORMATION => {
                            operation.target_file_id != 0
                                && pending.hosted_file_id() != Some(operation.target_file_id)
                        }
                        _ => false,
                    }
                    && matches!(
                        pending.major,
                        nt_io_abi::major::IRP_MJ_QUERY_INFORMATION
                            | nt_io_abi::major::IRP_MJ_CREATE
                            | nt_io_abi::major::IRP_MJ_SET_INFORMATION
                    )
                    && pending.output_va == 0
                    && pending.output_len == 0
                    && pending.iosb_va != 0
                    && pending.apc_routine == 0
                    && !pending.publish_iocp
                    && pending.event_obj_idx == u64::MAX
            }
            PendingFileIoOperation::AttributeQuery(operation) => {
                matches!(pending.major,
                    nt_io_abi::major::IRP_MJ_CREATE | nt_io_abi::major::IRP_MJ_QUERY_INFORMATION)
                    && matches!(operation.information_class,
                        nt_fs::FILE_BASIC_INFORMATION | nt_fs::FILE_NETWORK_OPEN_INFORMATION)
                    && pending.output_va != 0
                    && pending.output_len == if operation.information_class
                        == nt_fs::FILE_BASIC_INFORMATION { 40 } else { 56 }
                    && pending.iosb_va == 0
                    && pending.apc_routine == 0
                    && !pending.signal_file
                    && !pending.publish_iocp
                    && pending.event_obj_idx == u64::MAX
                    && pending.busy.is_none()
            }
            PendingFileIoOperation::LocalByteLock(operation) => {
                pending.major == nt_io_abi::major::IRP_MJ_LOCK_CONTROL
                    && operation.wait_id != 0
                    && operation.status == nt_status::NtStatus::PENDING.raw() as u32
                    && pending.output_va == 0
                    && pending.output_len == 0
                    && pending.iosb_va != 0
            }
            PendingFileIoOperation::LocalDirectoryNotify(operation) => {
                pending.major == nt_io_abi::major::IRP_MJ_DIRECTORY_CONTROL
                    && operation.notify_id != 0
                    && operation.status == nt_status::NtStatus::PENDING.raw() as u32
                    && operation.information == 0
                    && pending.iosb_va != 0
            }
            PendingFileIoOperation::ObjectNameQuery(_)
            | PendingFileIoOperation::ShimCacheQuery(_)
            | PendingFileIoOperation::Security(_) => {
                pending.major == match pending.operation {
                    PendingFileIoOperation::Security(request) => request.major(),
                    _ => nt_io_abi::major::IRP_MJ_QUERY_INFORMATION,
                }
                    && pending.output_va == 0
                    && pending.output_len == 0
                    && pending.iosb_va == 0
                    && pending.apc_routine == 0
                    && !pending.publish_iocp
                    && pending.event_obj_idx == u64::MAX
            }
            PendingFileIoOperation::OwnedInline(operation) => {
                !crate::is_create_major(pending.major)
                    && operation.status != nt_status::NtStatus::PENDING.raw() as u32
                    && pending.output_va == 0
                    && pending.output_len == 0
                    // Hosted inline completions never owe a port packet; local ones may.
                    && (pending.is_local() || !pending.publish_iocp)
            }
            PendingFileIoOperation::OwnedModeInputCapture(input) => {
                let end = input.input_va.checked_add(input.length as u64);
                pending.major == nt_io_abi::major::IRP_MJ_SET_INFORMATION
                    && input.input_va != 0 && input.length >= 4
                    && end.is_some_and(|end| input.next_page <= (end.saturating_add(4095) & !4095))
                    && input.next_page >= (input.input_va & !4095)
                    && (input.next_page & 4095) == 0
                    && (input.pending_token == 0) == (input.pending_page == 0)
                    && (input.pending_page == 0 || input.pending_page == input.next_page)
                    && (input.pending_token == 0 || input.signal_reset)
                    && pending.output_va == 0 && pending.output_len == 0
                    && pending.apc_routine == 0 && !pending.publish_iocp
                    && pending.completion_port_suppressed
                    && pending.event_obj_idx == u64::MAX
            }
            PendingFileIoOperation::OwnedModePrecommit(_) => {
                pending.major == nt_io_abi::major::IRP_MJ_SET_INFORMATION
                    && pending.output_va == 0 && pending.output_len == 0
                    && pending.apc_routine == 0 && !pending.publish_iocp
                    && pending.completion_port_suppressed
                    && pending.event_obj_idx == u64::MAX
            }
            PendingFileIoOperation::OwnedBasicPreflight(_) => {
                pending.major == nt_io_abi::major::IRP_MJ_SET_INFORMATION
                    && pending.output_va == 0 && pending.output_len == 0
                    && pending.iosb_va != 0
                    && pending.apc_routine == 0 && !pending.publish_iocp
                    && pending.completion_port_suppressed
                    && pending.event_obj_idx == u64::MAX
            }
            PendingFileIoOperation::LocalBuffered(operation) => {
                matches!(pending.major,
                    nt_io_abi::major::IRP_MJ_READ | nt_io_abi::major::IRP_MJ_DIRECTORY_CONTROL)
                    && operation.status != nt_status::NtStatus::PENDING.raw() as u32
                    && operation.information <= u64::from(pending.output_len)
                    && pending.busy.is_none()
                    && !pending.consumer_abandoned
            }
            PendingFileIoOperation::LocalFlush(operation) => {
                Self::local_flush_shape_is_valid(pending, operation)
            }
        };
        let control_valid = matches!(
            pending.major,
            nt_io_abi::major::IRP_MJ_DEVICE_CONTROL | nt_io_abi::major::IRP_MJ_FILE_SYSTEM_CONTROL
        ) || pending.control_code == 0;
        pending.route.is_valid()
            && pending.route_matches_operation()
            && pending.irp_id != 0
            && create_valid
            && control_valid
            && pending.delivery_state == 0
            && pending.output_offset == 0
            && pending.busy.is_none_or(|busy| busy.valid_unpublished_owner(pending))
            && (!pending.consumer_abandoned
                || !matches!(pending.operation, PendingFileIoOperation::Create(_)))
            && (pending.output_len == 0 || pending.output_va != 0)
            && (pending.apc_routine == 0 || !pending.publish_iocp)
            && pending.reply_required == (pending.reply_cap != 0)
    }

    fn contains_irp(&self, irp_id: u64) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.is_some_and(|record| record.irp_id == irp_id))
    }

    /// Claim one exact owner slot before dispatching an IRP.
    pub fn reserve(&mut self) -> Option<PendingFileIoReservation> {
        self.reserve_with_identity_source(&NEXT_TABLE_IDENTITY)
    }

    pub fn reserve_basic_primary(&mut self) -> Option<PendingBasicPrimaryReservation> {
        Some(PendingBasicPrimaryReservation { reservation: self.reserve()? })
    }

    pub fn basic_primary_local_operation_id(&self,
        primary: &PendingBasicPrimaryReservation) -> Option<u64> {
        self.local_operation_id(primary.reservation)
    }

    /// Validate the two possible Basic delivery shapes before the native File retain and signal
    /// reset. The same move-only claim is used at commit; neither row nor Reply is published here.
    pub fn preflight_basic_primary(&self, primary: &PendingBasicPrimaryReservation,
        row: PendingFileIo,
    ) -> Result<(), PendingFileIoParkError> {
        let reservation = primary.reservation;
        if reservation.table == 0 || reservation.table != self.identity
            || reservation.generation == 0
            || self.reservations.get(reservation.slot).copied() != Some(reservation.generation)
        { return Err(PendingFileIoParkError::StaleReservation); }
        if self.slots.get(reservation.slot).is_none_or(|slot| slot.is_some()) {
            return Err(PendingFileIoParkError::OccupiedReservation);
        }
        if !matches!(row.operation, PendingFileIoOperation::OwnedBasicPreflight(_)
            | PendingFileIoOperation::OwnedInline(_))
            || self.local_operation_id(reservation) != Some(row.irp_id)
            || !Self::pending_shape_is_valid(row)
            || self.local_outputs[reservation.slot].is_some()
        { return Err(PendingFileIoParkError::InvalidRecord); }
        if self.contains_irp(row.irp_id) {
            return Err(PendingFileIoParkError::DuplicateIrp);
        }
        Ok(())
    }

    pub fn cancel_basic_primary(&mut self, primary: PendingBasicPrimaryReservation) -> bool {
        self.cancel_reservation(primary.reservation)
    }

    pub fn try_park_basic_primary(&mut self, primary: PendingBasicPrimaryReservation,
        row: PendingFileIo,
    ) -> Result<PendingFileIoIdentity,
        (PendingFileIoParkError, PendingFileIo, PendingBasicPrimaryReservation)> {
        match self.park_reserved(primary.reservation, row) {
            Ok(_) => Ok(primary.identity()),
            Err(error) => Err((error, row, primary)),
        }
    }

    fn reserve_with_identity_source(
        &mut self,
        source: &AtomicU64,
    ) -> Option<PendingFileIoReservation> {
        let generation = self.next_reservation_generation;
        if generation == 0 {
            return None;
        }
        if self.identity == 0 {
            self.identity = source
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |identity| {
                    (identity != 0).then(|| identity.checked_add(1)).flatten()
                })
                .ok()?;
        }
        let slot = self
            .slots
            .iter()
            .zip(self.reservations.iter())
            .position(|(slot, reservation)| slot.is_none() && *reservation == 0)
            .or_else(|| {
                self.grow_reservation().then(|| {
                    self.slots.push(None);
                    self.reservations.push(0);
                    self.owner_generations.push(0);
                    self.apc_controls.push(None);
                    self.delivery_attempts.push(0);
                    self.local_outputs.push(None);
                    self.owned_reference_releases.push(None);
                    self.slots.len() - 1
                })
            })?;
        self.next_reservation_generation = generation.checked_add(1).unwrap_or(0);
        self.reservations[slot] = generation;
        Some(PendingFileIoReservation {
            table: self.identity,
            slot,
            generation,
        })
    }

    fn reservation_matches(&self, reservation: PendingFileIoReservation) -> bool {
        reservation.table != 0
            && reservation.table == self.identity
            && reservation.generation != 0
            && self.reservations.get(reservation.slot).copied() == Some(reservation.generation)
            && self
                .slots
                .get(reservation.slot)
                .is_some_and(Option::is_none)
    }

    /// Derive a local correlation from an exact, still-unoccupied owner reservation.
    /// Repeated observation is stable; cancelling or committing the claim invalidates it. Local
    /// IDs exhaust at 60 bits rather than truncate a generation and alias an earlier operation.
    pub fn local_operation_id(&self, reservation: PendingFileIoReservation) -> Option<u64> {
        if !self.reservation_matches(reservation)
            || reservation.generation > LOCAL_OPERATION_ID_GENERATION_MASK
        {
            return None;
        }
        Some(LOCAL_OPERATION_ID_TAG | reservation.generation)
    }

    pub fn cancel_reservation(&mut self, reservation: PendingFileIoReservation) -> bool {
        if !self.reservation_matches(reservation) {
            return false;
        }
        self.reservations[reservation.slot] = 0;
        self.local_outputs[reservation.slot] = None;
        true
    }

    /// Commit one owner into its exact pre-dispatch claim.
    pub fn park_reserved(
        &mut self,
        reservation: PendingFileIoReservation,
        mut pending: PendingFileIo,
    ) -> Result<usize, PendingFileIoParkError> {
        if reservation.table == 0
            || reservation.table != self.identity
            || reservation.generation == 0
            || self.reservations.get(reservation.slot).copied() != Some(reservation.generation)
        {
            return Err(PendingFileIoParkError::StaleReservation);
        }
        if self
            .slots
            .get(reservation.slot)
            .is_none_or(|slot| slot.is_some())
        {
            return Err(PendingFileIoParkError::OccupiedReservation);
        }
        if !Self::pending_shape_is_valid(pending) {
            return Err(PendingFileIoParkError::InvalidRecord);
        }
        if self.contains_irp(pending.irp_id) {
            return Err(PendingFileIoParkError::DuplicateIrp);
        }
        if matches!(pending.operation, PendingFileIoOperation::LocalFlush(_)
            | PendingFileIoOperation::OwnedBasicPreflight(_))
            && self.local_operation_id(reservation) != Some(pending.irp_id)
        {
            return Err(PendingFileIoParkError::InvalidRecord);
        }
        match pending.operation {
            PendingFileIoOperation::LocalBuffered(operation) => {
                if self.local_operation_id(reservation) != Some(pending.irp_id)
                    || !self.local_outputs[reservation.slot]
                        .as_ref()
                        .is_some_and(|output| output.len() == pending.output_len as usize)
                {
                    return Err(PendingFileIoParkError::InvalidRecord);
                }
                let initialized = if Self::local_status_copies_output(operation.status) {
                    operation.information as usize
                } else {
                    0
                };
                self.local_outputs[reservation.slot]
                    .as_mut()
                    .unwrap()
                    .truncate(initialized);
            }
            _ if self.local_outputs[reservation.slot].is_some() => {
                return Err(PendingFileIoParkError::InvalidRecord);
            }
            _ => {}
        }
        if let Some(busy) = pending.busy.as_mut() {
            busy.publish_reserved_identity(reservation);
        }
        self.slots[reservation.slot] = Some(pending);
        self.owner_generations[reservation.slot] = reservation.generation;
        self.reservations[reservation.slot] = 0;
        Ok(reservation.slot)
    }

    /// Insert one exact pending owner. A canonical IRP may have only one delivery owner.
    pub fn park(&mut self, pending: PendingFileIo) -> Option<usize> {
        if matches!(pending.operation,
            PendingFileIoOperation::LocalBuffered(_) | PendingFileIoOperation::LocalFlush(_))
            || !Self::pending_shape_is_valid(pending) || self.contains_irp(pending.irp_id)
        {
            return None;
        }
        let reservation = self.reserve()?;
        match self.park_reserved(reservation, pending) {
            Ok(slot) => Some(slot),
            Err(_) => {
                self.cancel_reservation(reservation);
                None
            }
        }
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.iter().all(Option::is_none)
            && self.reservations.iter().all(|generation| *generation == 0)
            && self.owner_generations.iter().all(|generation| *generation == 0)
            && self.apc_controls.iter().all(Option::is_none)
            && self.delivery_attempts.iter().all(|attempt| *attempt == 0)
            && self.local_outputs.iter().all(Option::is_none)
            && self.owned_reference_releases.iter().all(Option::is_none)
    }

    pub fn capacity(&self) -> usize {
        self.slots.capacity()
    }

    pub fn allocation_capacity(&self) -> (usize, usize) {
        (self.slots.capacity(), self.reservations.capacity())
    }

    pub fn local_output_allocation_capacity(&self) -> usize {
        self.local_outputs.capacity()
    }

    pub fn owner_generation_allocation_capacity(&self) -> usize {
        self.owner_generations.capacity()
    }

    pub fn apc_control_allocation_capacity(&self) -> usize {
        self.apc_controls.capacity()
    }

    pub fn delivery_lease_allocation_capacity(&self) -> usize {
        self.delivery_attempts.capacity()
    }

    pub fn has_capacity(&self) -> bool {
        self.slots
            .iter()
            .zip(self.reservations.iter())
            .any(|(slot, reservation)| slot.is_none() && *reservation == 0)
            || (self.slots.len() < self.slots.capacity()
                && self.reservations.len() < self.reservations.capacity()
                && self.owner_generations.len() < self.owner_generations.capacity()
                && self.apc_controls.len() < self.apc_controls.capacity()
                && self.delivery_attempts.len() < self.delivery_attempts.capacity()
                && self.local_outputs.len() < self.local_outputs.capacity()
                && self.owned_reference_releases.len() < self.owned_reference_releases.capacity())
    }

    pub fn has_thread(&self, tid: u64) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.is_some_and(|pending| pending.tid == tid))
    }

    /// A driver still owes a caller the end of a request it can end alone, from its own timer, DPC,
    /// work item or interrupt. Such a wait ends without any process running, so an idle check must
    /// not take it for a wait that nothing can end. The other requests may wait for what another
    /// process does: a pipe's reader for its writer, a listener for a client, a watch for a change.
    pub fn has_request_a_driver_ends(&self) -> bool {
        use nt_io_abi::major;
        self.drain_all().any(|(_, pending)| {
            !pending.consumer_abandoned
                && !matches!(
                    pending.major,
                    major::IRP_MJ_READ
                        | major::IRP_MJ_WRITE
                        | major::IRP_MJ_FILE_SYSTEM_CONTROL
                        | major::IRP_MJ_DIRECTORY_CONTROL
                        | major::IRP_MJ_LOCK_CONTROL
                )
        })
    }

    /// A committed File row whose mutation or result delivery is owned by the root,
    /// not an external completion. Keep `OwnedInline` until exact row retirement.
    /// Reservations and rows awaiting a provider are not this wake source.
    pub fn has_root_owned_delivery_work(&self) -> bool {
        self.slots.iter().any(|slot| slot.is_some_and(|pending|
            pending.operation.is_owned_work_uncommitted()
                || matches!(pending.operation, PendingFileIoOperation::OwnedInline(_))))
    }

    pub fn drain_all(&self) -> impl Iterator<Item = (usize, PendingFileIo)> + '_ {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| slot.map(|pending| (index, pending)))
    }

    pub fn get(&self, slot: usize) -> Option<PendingFileIo> {
        self.slots.get(slot).copied().flatten()
    }

    pub fn identity(&self, slot: usize) -> Option<PendingFileIoIdentity> {
        self.slots.get(slot)?.as_ref()?;
        let generation = *self.owner_generations.get(slot)?;
        (self.identity != 0 && generation != 0).then_some(PendingFileIoIdentity {
            table: self.identity,
            slot,
            generation,
        })
    }

    pub fn get_exact(&self, identity: PendingFileIoIdentity) -> Option<PendingFileIo> {
        self.row_exact(identity).copied()
    }

    /// The row itself. It is large, and most readers want one field of it.
    pub fn row_exact(&self, identity: PendingFileIoIdentity) -> Option<&PendingFileIo> {
        if self.identity(identity.slot) != Some(identity) {
            return None;
        }
        self.slots[identity.slot].as_ref()
    }

    /// Every row with its identity, in slot order.
    pub fn rows(&self) -> impl Iterator<Item = (PendingFileIoIdentity, &PendingFileIo)> + '_ {
        self.slots.iter().enumerate().filter_map(|(slot, row)| {
            row.as_ref().zip(self.identity(slot)).map(|(row, identity)| (identity, row))
        })
    }

    pub fn drain_exact(&self) -> impl Iterator<Item = (PendingFileIoIdentity, PendingFileIo)> + '_ {
        self.rows().map(|(identity, row)| (identity, *row))
    }

    /// Validate that a terminal manager projection belongs to this exact delivery owner.
    pub fn matches_completion_exact(
        &self,
        slot: usize,
        irp_id: u64,
        file_id: u64,
        requestor_tid: u64,
        major: u8,
    ) -> bool {
        self.get(slot).is_some_and(|pending| {
            let Some(source_file_id) = pending.hosted_file_id() else {
                return false;
            };
            let expected_file_id = match pending.operation {
                PendingFileIoOperation::SetFileName(operation)
                    if pending.major == nt_io_abi::major::IRP_MJ_CREATE =>
                {
                    operation.target_file_id
                }
                _ => source_file_id,
            };
            !pending.is_local()
                && !matches!(pending.operation, PendingFileIoOperation::OwnedInline(_))
                && !pending.operation.is_owned_work_uncommitted()
                && pending.irp_id == irp_id
                && expected_file_id == file_id
                && pending.tid == requestor_tid
                && pending.major == major
        })
    }

    /// Move a rename/link transaction from its acknowledged target CREATE to the retained source
    /// SET_INFORMATION IRP without changing its syscall delivery owner.
    pub fn retarget_set_file_name_irp_exact(
        &mut self,
        slot: usize,
        old_irp_id: u64,
        new_irp_id: u64,
    ) -> Option<()> {
        if self.apc_owned_slot(slot) {
            return None;
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != old_irp_id
            || new_irp_id == 0
            || pending.major != nt_io_abi::major::IRP_MJ_CREATE
            || !matches!(pending.operation, PendingFileIoOperation::SetFileName(_))
            || pending.delivery_state != 0
            || pending.busy.is_some_and(|busy| !busy.release_unstarted())
        {
            return None;
        }
        pending.irp_id = new_irp_id;
        pending.major = nt_io_abi::major::IRP_MJ_SET_INFORMATION;
        Some(())
    }

    /// Transfer a name-based attribute owner from an acknowledged CREATE to its query IRP.
    pub fn retarget_attribute_query_exact(
        &mut self,
        slot: usize,
        old_irp_id: u64,
        new_irp_id: u64,
    ) -> Option<()> {
        if self.apc_owned_slot(slot) { return None; }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != old_irp_id || new_irp_id == 0
            || pending.major != nt_io_abi::major::IRP_MJ_CREATE
            || !matches!(pending.operation,
                PendingFileIoOperation::AttributeQuery(PendingFileAttributeQuery { inline_terminal: None, .. }))
            || pending.delivery_state != 0
            || pending.busy.is_some_and(|busy| !busy.release_unstarted())
        { return None; }
        pending.irp_id = new_irp_id;
        pending.major = nt_io_abi::major::IRP_MJ_QUERY_INFORMATION;
        Some(())
    }

    /// The delivery owner formed the answer to a pended File name query or security request and
    /// acknowledged its IRP: the row keeps the reply and the File reference and now carries `status` itself.
    pub fn complete_formatted_answer_exact(
        &mut self, identity: PendingFileIoIdentity, irp_id: u64, status: u32,
    ) -> Option<()> {
        let pending = self.get_exact(identity)?;
        if pending.irp_id != irp_id
            || !matches!(pending.operation,
                PendingFileIoOperation::ObjectNameQuery(_)
                    | PendingFileIoOperation::ShimCacheQuery(_)
                    | PendingFileIoOperation::Security(_))
            || pending.delivery_state != 0
            || status == nt_status::NtStatus::PENDING.raw() as u32
            || self.apc_owned_slot(identity.slot)
        {
            return None;
        }
        let row = self.slots[identity.slot].as_mut()?;
        row.operation = PendingFileIoOperation::OwnedInline(PendingOwnedInline { status, information: 0 });
        Some(())
    }

    /// A successful CREATE may be followed by an inline QUERY. Its output has already been
    /// copied by the executive; the row still owns the original reply and File retirement.
    pub fn complete_attribute_query_inline_exact(
        &mut self, slot: usize, create_irp_id: u64, status: u32, information: u64,
    ) -> Option<()> {
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        let PendingFileIoOperation::AttributeQuery(mut operation) = pending.operation else { return None; };
        if pending.irp_id != create_irp_id
            || pending.major != nt_io_abi::major::IRP_MJ_CREATE
            || pending.delivery_state != 0
            || operation.inline_terminal.is_some()
            || status == nt_status::NtStatus::PENDING.raw() as u32
        { return None; }
        operation.inline_terminal = Some((status, information));
        pending.operation = PendingFileIoOperation::AttributeQuery(operation);
        pending.major = nt_io_abi::major::IRP_MJ_QUERY_INFORMATION;
        pending.delivery_state = IO_DELIVERY_BUFFER_PUBLISHED;
        Some(())
    }

    /// Move a rename/link transaction from its acknowledged source attribute query to either a
    /// retained target CREATE or a retained source SET after an inline CREATE.
    pub fn retarget_set_file_name_query_exact(
        &mut self,
        slot: usize,
        old_irp_id: u64,
        new_irp_id: u64,
        new_major: u8,
        target_file_id: u64,
    ) -> Option<()> {
        if self.apc_owned_slot(slot) {
            return None;
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        let PendingFileIoOperation::SetFileName(mut operation) = pending.operation else {
            return None;
        };
        if pending.irp_id != old_irp_id
            || new_irp_id == 0
            || pending.major != nt_io_abi::major::IRP_MJ_QUERY_INFORMATION
            || !matches!(
                new_major,
                nt_io_abi::major::IRP_MJ_CREATE | nt_io_abi::major::IRP_MJ_SET_INFORMATION
            )
            || operation.target_file_id != 0
            || target_file_id == 0
            || pending.hosted_file_id() == Some(target_file_id)
            || pending.delivery_state != 0
            || pending.busy.is_some_and(|busy| !busy.release_unstarted())
        {
            return None;
        }
        operation.target_file_id = target_file_id;
        pending.operation = PendingFileIoOperation::SetFileName(operation);
        pending.irp_id = new_irp_id;
        pending.major = new_major;
        Some(())
    }

    /// Publish the filesystem's terminal result into the exact generic completion owner.
    pub fn complete_local_byte_lock_exact(
        &mut self,
        irp_id: u64,
        wait_id: u64,
        status: u32,
    ) -> bool {
        if irp_id == 0 || wait_id == 0 || status == nt_status::NtStatus::PENDING.raw() as u32 {
            return false;
        }
        let Some(pending) = self.slots.iter_mut().flatten().find(|pending| {
            pending.irp_id == irp_id
                && matches!(
                    pending.operation,
                    PendingFileIoOperation::LocalByteLock(operation)
                        if operation.wait_id == wait_id
                )
        }) else {
            return false;
        };
        let PendingFileIoOperation::LocalByteLock(mut operation) = pending.operation else {
            unreachable!();
        };
        if operation.status != nt_status::NtStatus::PENDING.raw() as u32 {
            return operation.status == status;
        }
        operation.status = status;
        pending.operation = PendingFileIoOperation::LocalByteLock(operation);
        true
    }

    /// Commit one local FSD notification after its encoded output has reached the caller. The
    /// explicit publication bit prevents terminal redrive from trying to source local bytes from a
    /// provider-owned retained IRP.
    pub fn complete_local_directory_notify_exact(
        &mut self,
        irp_id: u64,
        notify_id: u64,
        status: u32,
        information: u32,
        output_published: bool,
    ) -> bool {
        if irp_id == 0 || notify_id == 0 || status == nt_status::NtStatus::PENDING.raw() as u32 {
            return false;
        }
        let Some(pending) = self.slots.iter_mut().flatten().find(|pending| {
            pending.irp_id == irp_id
                && matches!(
                    pending.operation,
                    PendingFileIoOperation::LocalDirectoryNotify(operation)
                        if operation.notify_id == notify_id
                )
        }) else {
            return false;
        };
        let PendingFileIoOperation::LocalDirectoryNotify(mut operation) = pending.operation else {
            unreachable!();
        };
        if operation.status != nt_status::NtStatus::PENDING.raw() as u32 {
            return operation.status == status && operation.information == information;
        }
        if (!pending.consumer_abandoned && information > pending.output_len)
            || (pending.output_va != 0 && pending.output_len != 0 && !output_published)
        {
            return false;
        }
        operation.status = status;
        operation.information = information;
        pending.operation = PendingFileIoOperation::LocalDirectoryNotify(operation);
        if pending.output_va != 0 && pending.output_len != 0 {
            pending.output_offset = information;
            pending.delivery_state |= IO_DELIVERY_BUFFER_PUBLISHED;
        }
        true
    }

    fn required_delivery_state(pending: PendingFileIo) -> u16 {
        let mut required = IO_DELIVERY_BACKEND_ACKED;
        if matches!(pending.operation, PendingFileIoOperation::Create(_)) {
            required |= IO_DELIVERY_CREATE_COMMITTED;
        }
        if matches!(pending.operation, PendingFileIoOperation::LocalBuffered(_))
            && !pending.consumer_abandoned
        {
            required |= if pending.delivery_state & IO_DELIVERY_OUTPUT_FAULTED != 0 {
                IO_DELIVERY_OUTPUT_FAULTED
            } else {
                IO_DELIVERY_BUFFER_PUBLISHED
            };
        } else if pending.output_va != 0 && pending.output_len != 0 {
            required |= IO_DELIVERY_BUFFER_PUBLISHED;
        }
        if pending.iosb_va != 0 && !matches!(pending.operation, PendingFileIoOperation::Create(_)) {
            required |= if pending.delivery_state & IO_DELIVERY_IOSB_FAULTED != 0 {
                IO_DELIVERY_IOSB_FAULTED
            } else {
                IO_DELIVERY_IOSB_PUBLISHED
            };
        }
        if pending.signal_file {
            required |= IO_DELIVERY_FILE_PUBLISHED;
        }
        if pending.event_obj_idx != u64::MAX {
            required |= IO_DELIVERY_EVENT_PUBLISHED;
        }
        if pending.apc_routine != 0 {
            required |= IO_DELIVERY_APC_PUBLISHED;
        } else if pending.publish_iocp {
            required |= IO_DELIVERY_IOCP_PUBLISHED;
        }
        if pending.reply_required {
            required |= IO_DELIVERY_REPLY_CLAIMED | IO_DELIVERY_REPLY_PUBLISHED;
        }
        if pending.busy.is_some() {
            required |= IO_DELIVERY_FILE_LOCK_RELEASED;
        }
        required
    }

    /// All remaining surfaces must be delivered or have their exact permitted fault disposition.
    /// A payload fault first applies the inline status policy; backend acknowledgement and local
    /// reference retirement always remain separate obligations.
    pub fn completion_surfaces_settled_exact(&self, slot: usize, irp_id: u64) -> bool {
        if self.apc_owned_slot(slot) {
            return false;
        }
        self.get(slot).is_some_and(|pending| {
            pending.irp_id == irp_id
                && !pending.operation.is_owned_work_uncommitted()
                && pending.busy_is_settled()
                && Self::create_output_is_settled(pending)
                && pending.delivery_state
                    & (Self::required_delivery_state(pending) & !IO_DELIVERY_BACKEND_ACKED)
                    == Self::required_delivery_state(pending) & !IO_DELIVERY_BACKEND_ACKED
        })
    }

    /// Commit the local CREATE publication result once. Retrying the user handle write can then
    /// reuse the exact same handle without allocating or duplicating process-visible ownership.
    pub fn commit_create_exact(
        &mut self,
        slot: usize,
        irp_id: u64,
        status: u32,
        information: u64,
        handle_value: u64,
    ) -> Option<u16> {
        if status == nt_status::NtStatus::PENDING.raw() as u32
            || ((status as i32) >= 0) != (handle_value != 0)
        {
            return None;
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != irp_id {
            return None;
        }
        let PendingFileIoOperation::Create(mut create) = pending.operation else {
            return None;
        };
        if handle_value != 0 && handle_value != create.reserved_handle as u64 {
            return None;
        }
        if pending.delivery_state & IO_DELIVERY_CREATE_COMMITTED != 0 {
            return (create.status == status
                && create.information == information
                && create.handle_value == handle_value)
                .then_some(pending.delivery_state);
        }
        create.status = status;
        create.information = information;
        create.handle_value = handle_value;
        create.output = PendingCreateOutput::new(status, pending.iosb_va != 0);
        pending.operation = PendingFileIoOperation::Create(create);
        pending.delivery_state |= IO_DELIVERY_CREATE_COMMITTED;
        Some(pending.delivery_state)
    }

    #[cfg(test)]
    fn settle_test_create(&mut self, slot: usize, irp_id: u64) {
        let identity = self.identity(slot).unwrap();
        for action in [PendingCreateOutputAction::CommitHandle, PendingCreateOutputAction::Handle,
            PendingCreateOutputAction::Information, PendingCreateOutputAction::Status] {
            if self.create_output_action_exact(identity, irp_id) == Some(action) {
                self.observe_create_output_exact(identity, irp_id, action,
                    PendingCreateOutputObservation::Succeeded).unwrap();
            }
        }
        assert_eq!(self.create_output_action_exact(identity, irp_id), Some(PendingCreateOutputAction::Complete));
    }

    /// Remove an exact owner only after all required surfaces are settled and backend ACK commits.
    /// Local and executive-inline operations retain ownership through final reference release.
    pub fn finish_exact(&mut self, slot: usize, irp_id: u64) -> Option<PendingFileIo> {
        if self.apc_owned_slot(slot) {
            return None;
        }
        let entry = self.slots.get_mut(slot)?;
        let finished = if entry.is_some_and(|pending| {
            pending.irp_id == irp_id
                && !pending.operation.is_owned_work_uncommitted()
                && pending.busy_is_settled()
                && Self::create_output_is_settled(pending)
                && pending.delivery_state & Self::required_delivery_state(pending)
                    == Self::required_delivery_state(pending)
                && (!(pending.is_local()
                    || matches!(pending.operation, PendingFileIoOperation::OwnedInline(_)))
                    || pending.delivery_state & IO_DELIVERY_OWNED_REFERENCE_RELEASED != 0)
        }) {
            entry.take()
        } else {
            None
        };
        if finished.is_some() {
            self.local_outputs[slot] = None;
            self.owned_reference_releases[slot] = None;
            self.owner_generations[slot] = 0;
            self.delivery_attempts[slot] = 0;
        }
        finished
    }

    pub fn mark_delivery_exact(&mut self, slot: usize, irp_id: u64, flag: u16) -> Option<u16> {
        if !self.apc_prefix_allows_mutation(slot) {
            return None;
        }
        if flag.count_ones() != 1
            || flag & IO_DELIVERY_MARKABLE_FLAGS == 0
            || flag & !IO_DELIVERY_MARKABLE_FLAGS != 0
        {
            return None;
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != irp_id
            || pending.operation.is_owned_work_uncommitted()
            || !Self::local_flush_delivery_flag_is_valid(*pending, flag)
            || (matches!(pending.operation, PendingFileIoOperation::LocalBuffered(_))
                && (flag == IO_DELIVERY_BUFFER_PUBLISHED || !Self::local_output_settled(*pending)))
            || (flag == IO_DELIVERY_IOSB_PUBLISHED
                && (pending.delivery_state & IO_DELIVERY_IOSB_FAULTED != 0
                    || matches!(pending.operation, PendingFileIoOperation::Create(_))))
        {
            return None;
        }
        pending.delivery_state |= flag;
        Some(pending.delivery_state)
    }

    /// Settle only the IOSB obligation after a definitive permanent user-memory fault. The caller
    /// classifies that failure; transient admission/resource errors must retain their retry path.
    /// Keep the original destination and terminal result, without claiming a successful write.
    pub fn mark_iosb_faulted_exact(
        &mut self,
        slot: usize,
        irp_id: u64,
        expected_iosb_va: u64,
    ) -> Option<u16> {
        if !self.apc_prefix_allows_mutation(slot) {
            return None;
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != irp_id
            || matches!(pending.operation, PendingFileIoOperation::LocalFlush(_)
                | PendingFileIoOperation::OwnedModeInputCapture(_)
                | PendingFileIoOperation::OwnedModePrecommit(_)
                | PendingFileIoOperation::OwnedBasicPreflight(_)
                | PendingFileIoOperation::Create(_))
            || expected_iosb_va == 0
            || pending.iosb_va != expected_iosb_va
            || pending.consumer_abandoned
            || !Self::local_output_settled(*pending)
            || pending.delivery_state
                & (IO_DELIVERY_IOSB_PUBLISHED
                    | IO_DELIVERY_IOSB_FAULTED
                    | IO_DELIVERY_BACKEND_ACKED
                    | IO_DELIVERY_OWNED_REFERENCE_RELEASED)
                != 0
        {
            return None;
        }
        pending.delivery_state |= IO_DELIVERY_IOSB_FAULTED;
        Some(pending.delivery_state)
    }

    /// Advance an idempotent retained-output copy. The buffer surface is published only when every
    /// terminal byte has reached the caller.
    pub fn advance_output_exact(
        &mut self,
        slot: usize,
        irp_id: u64,
        copied: u32,
        terminal_output_len: u32,
    ) -> Option<u32> {
        if !self.apc_prefix_allows_mutation(slot) {
            return None;
        }
        if let Some(pending) = self.get(slot) {
            if matches!(pending.operation, PendingFileIoOperation::LocalBuffered(_)) {
                if pending.irp_id != irp_id
                    || pending.consumer_abandoned
                    || Self::local_output_settled(pending)
                    || self.local_outputs.get(slot)?.as_ref()?.len() != terminal_output_len as usize
                {
                    return None;
                }
            }
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != irp_id
            || matches!(pending.operation,
                PendingFileIoOperation::OwnedInline(_) | PendingFileIoOperation::OwnedModeInputCapture(_)
                    | PendingFileIoOperation::OwnedModePrecommit(_)
                    | PendingFileIoOperation::OwnedBasicPreflight(_)
                    | PendingFileIoOperation::LocalFlush(_))
            || terminal_output_len > pending.output_len
            || pending.output_offset > terminal_output_len
        {
            return None;
        }
        let next = pending.output_offset.checked_add(copied)?;
        if next > terminal_output_len {
            return None;
        }
        pending.output_offset = next;
        if next == terminal_output_len {
            pending.delivery_state |= IO_DELIVERY_BUFFER_PUBLISHED;
        }
        Some(next)
    }

    /// Claim synchronous reply execution exactly once. The stored cap retains exact identity
    /// until publication; `Some(None)` means it was already claimed. Teardown skips active claims.
    pub fn claim_reply_cap_exact(&mut self, slot: usize, irp_id: u64) -> Option<Option<u64>> {
        if self.apc_owned_slot(slot) {
            return None;
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != irp_id
            || pending.operation.is_owned_work_uncommitted()
            || !pending.reply_required
            || !Self::local_output_settled(*pending)
            || !Self::local_flush_reply_ready(*pending)
            || !pending.busy_is_settled()
            || !Self::create_output_is_settled(*pending)
        {
            return None;
        }
        if pending.delivery_state & IO_DELIVERY_REPLY_CLAIMED != 0 {
            return Some(None);
        }
        let reply_cap = pending.reply_cap;
        if reply_cap == 0 {
            return None;
        }
        pending.delivery_state |= IO_DELIVERY_REPLY_CLAIMED;
        Some(Some(reply_cap))
    }

    /// Restore a claim only after a definitive rejected send. An uncertain send must remain
    /// claimed: this method is not permission to replay a possibly accepted reply.
    pub fn restore_reply_cap_exact(&mut self, slot: usize, irp_id: u64, cap: u64) -> Option<()> {
        if self.apc_owned_slot(slot) {
            return None;
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != irp_id
            || !pending.reply_required
            || cap == 0
            || pending.reply_cap != cap
            || !pending.reply_claim_in_flight()
        {
            return None;
        }
        pending.delivery_state &= !IO_DELIVERY_REPLY_CLAIMED;
        Some(())
    }

    pub fn mark_reply_published_exact(&mut self, slot: usize, irp_id: u64) -> Option<u16> {
        if self.apc_owned_slot(slot) {
            return None;
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != irp_id
            || !pending.reply_required
            || pending.delivery_state & IO_DELIVERY_REPLY_CLAIMED == 0
        {
            return None;
        }
        pending.delivery_state |= IO_DELIVERY_REPLY_PUBLISHED;
        pending.reply_cap = 0;
        Some(pending.delivery_state)
    }

    pub fn mark_backend_acked_exact(&mut self, slot: usize, irp_id: u64) -> Option<u16> {
        if self.apc_owned_slot(slot) {
            return None;
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != irp_id
            || pending.operation.is_owned_work_uncommitted()
            || !pending.busy_is_settled()
            || !Self::create_output_is_settled(*pending)
            || pending.delivery_state & IO_DELIVERY_BACKEND_ACKED != 0
            || pending.delivery_state
                & (Self::required_delivery_state(*pending) & !IO_DELIVERY_BACKEND_ACKED)
                != Self::required_delivery_state(*pending) & !IO_DELIVERY_BACKEND_ACKED
        {
            return None;
        }
        pending.delivery_state |= IO_DELIVERY_BACKEND_ACKED;
        Some(pending.delivery_state)
    }

    /// Retain the consumed Hosted-inline reference receipt before running any fallible followup.
    /// This never allocates or acknowledges a provider IRP. Failure cannot authorize a decrement.
    pub fn record_owned_reference_release_exact(
        &mut self,
        identity: PendingFileIoIdentity,
        irp_id: u64,
        release: nt_io_completion::FileReferenceRelease,
    ) -> Option<()> {
        let pending = self.get_exact(identity)?;
        if pending.irp_id != irp_id
            || pending.is_local()
            || !matches!(pending.operation, PendingFileIoOperation::OwnedInline(_))
            || !pending.busy_is_settled()
            || self.apc_owned_slot(identity.slot)
            || pending.delivery_state & Self::required_delivery_state(pending)
                != Self::required_delivery_state(pending)
            || pending.delivery_state & IO_DELIVERY_OWNED_REFERENCE_RELEASED != 0
            || self.owned_reference_releases[identity.slot].is_some()
        {
            return None;
        }
        self.owned_reference_releases[identity.slot] = Some(release);
        Some(())
    }

    pub fn owned_reference_release_exact(
        &self,
        identity: PendingFileIoIdentity,
        irp_id: u64,
    ) -> Option<nt_io_completion::FileReferenceRelease> {
        let pending = self.get_exact(identity)?;
        (pending.irp_id == irp_id).then(|| self.owned_reference_releases[identity.slot]).flatten()
    }

    /// Acknowledge final reference retirement only after terminal delivery and owned followup.
    /// Hosted-inline work must already retain its consumed reference receipt.
    pub fn mark_owned_reference_released_exact(&mut self, slot: usize, irp_id: u64) -> Option<u16> {
        if self.apc_owned_slot(slot) {
            return None;
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != irp_id
            || pending.owned_terminal_result().is_none()
            || pending.delivery_state & IO_DELIVERY_OWNED_REFERENCE_RELEASED != 0
            || (!pending.is_local() && self.owned_reference_releases[slot].is_none())
            || pending.delivery_state & Self::required_delivery_state(*pending)
                != Self::required_delivery_state(*pending)
        {
            return None;
        }
        pending.delivery_state |= IO_DELIVERY_OWNED_REFERENCE_RELEASED;
        Some(pending.delivery_state)
    }

    fn abandon_transfer(pending: &mut PendingFileIo) -> Option<PendingFileIo> {
        if pending.consumer_abandoned
            || pending.reply_claim_in_flight()
            || matches!(pending.operation, PendingFileIoOperation::Create(_))
        {
            return None;
        }
        let original = *pending;
        Self::detach_transfer_surfaces(pending);
        pending.reply_cap = 0;
        Some(original)
    }

    fn detach_transfer_surfaces(pending: &mut PendingFileIo) {
        pending.consumer_abandoned = true;
        pending.output_va = 0;
        pending.output_len = 0;
        pending.output_offset = 0;
        pending.iosb_va = 0;
        pending.apc_routine = 0;
        pending.apc_context = 0;
        pending.signal_file = false;
        pending.publish_iocp = false;
        pending.event_obj_idx = u64::MAX;
        pending.reply_required = false;
        pending.native_call_transport = false;
        pending.resume_ip = 0;
        pending.resume_sp = 0;
        pending.resume_flags = 0;
    }

    /// Detach only this accepted transfer's consumer. The returned snapshot transfers any held
    /// reply obligation to teardown; the row retains the IRP, Busy receipts, and File reference.
    pub fn abandon_transfer_exact(&mut self, slot: usize, irp_id: u64) -> Option<PendingFileIo> {
        if self.apc_owned_slot(slot) {
            return None;
        }
        let pending = self.slots.get_mut(slot)?.as_mut()?;
        if pending.irp_id != irp_id {
            return None;
        }
        Self::abandon_transfer(pending)
    }

    /// Detach the dead thread's user-visible surfaces without retiring the exact IRP owner. The
    /// caller releases any transferred reply cap and requests cancellation; terminal redrive still
    /// owns backend ACK, Busy release, and the retained File reference.
    /// An in-flight reply claim is retained untouched; teardown must retry after it is settled.
    pub fn abandon_thread_transfers_with<F>(&mut self, tid: u64, mut abandon: F) -> usize
    where
        F: FnMut(PendingFileIo),
    {
        let mut count = 0;
        for (slot, pending) in self.slots.iter_mut().enumerate() {
            if self.apc_controls[slot].is_some() {
                continue;
            }
            let Some(pending) = pending else { continue; };
            if pending.tid != tid {
                continue;
            }
            if let Some(original) = Self::abandon_transfer(pending) {
                abandon(original);
                count += 1;
            }
        }
        count
    }

    /// CREATE retains its reserved-handle rollback protocol and cannot use transfer abandonment.
    pub fn take_create_exact(&mut self, slot: usize, irp_id: u64) -> Option<PendingFileIo> {
        if self.apc_owned_slot(slot) {
            return None;
        }
        let pending = self.slots.get(slot)?.as_ref()?;
        if pending.irp_id != irp_id
            || pending.reply_claim_in_flight()
            || pending.busy.is_some()
            || !matches!(pending.operation, PendingFileIoOperation::Create(_))
            || matches!(pending.operation, PendingFileIoOperation::Create(create)
                if create.output.table_handle_committed()
                    || create.output.action() == Some(PendingCreateOutputAction::Uncertain))
        {
            return None;
        }
        self.local_outputs[slot] = None;
        self.owner_generations[slot] = 0;
        self.delivery_attempts[slot] = 0;
        self.slots[slot].take()
    }

    /// Yield complete owner identities so associated metadata can retire before CREATE cleanup.
    pub fn take_thread_creates_exact_with<F>(&mut self, tid: u64, mut take: F) -> usize
    where
        F: FnMut(PendingFileIoIdentity, PendingFileIo),
    {
        let mut count = 0;
        for index in 0..self.slots.len() {
            if let Some(pending) = self.slots[index].filter(|pending| pending.tid == tid) {
                let identity = self.identity(index).expect("live CREATE lost its owner generation");
                if let Some(pending) = self.take_create_exact(index, pending.irp_id) {
                    take(identity, pending);
                    count += 1;
                }
            }
        }
        count
    }

    /// Transfer requests without Busy ownership to teardown. The caller must release any reply
    /// cap, request cancellation/abandonment, and release the retained File reference.
    /// Busy owners remain in terminal redrive even after wake settles; active reply claims are
    /// also retained. Teardown must abandon those consumers instead of discarding their receipts.
    pub fn take_thread_with<F>(&mut self, tid: u64, mut take: F) -> usize
    where
        F: FnMut(PendingFileIo),
    {
        let mut count = 0;
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if self.apc_controls[index].is_some() {
                continue;
            }
            if slot.is_some_and(|pending| {
                pending.tid == tid && !pending.reply_claim_in_flight() && pending.busy.is_none()
                    && self.owned_reference_releases[index].is_none()
                    && !matches!(pending.operation, PendingFileIoOperation::Create(create)
                        if create.output.table_handle_committed()
                            || create.output.action() == Some(PendingCreateOutputAction::Uncertain))
            }) {
                let pending = slot.take().unwrap();
                self.local_outputs[index] = None;
                self.owner_generations[index] = 0;
                self.delivery_attempts[index] = 0;
                take(pending);
                count += 1;
            }
        }
        count
    }
}

#[path = "pending_io/local_output.rs"]
mod local_output;

#[path = "pending_io/process_cancel.rs"]
mod process_cancel;

#[path = "pending_io/identity.rs"]
mod identity;

#[path = "pending_io/local_flush.rs"]
mod local_flush;

#[cfg(test)]
#[path = "pending_io/local_delivery_tests.rs"]
mod local_delivery_tests;

#[cfg(test)]
#[path = "pending_io/local_inline_tests.rs"]
mod local_inline_tests;

#[cfg(test)]
#[path = "pending_io/local_completion_port_tests.rs"]
mod local_completion_port_tests;

#[cfg(test)]
#[path = "pending_io/basic_preflight_tests.rs"]
mod basic_preflight_tests;

#[cfg(test)]
#[path = "pending_io/local_operation_id_tests.rs"]
mod local_operation_id_tests;

#[cfg(test)]
#[path = "pending_io/iosb_fault_tests.rs"]
mod iosb_fault_tests;

#[cfg(test)]
#[path = "pending_io/reservation_tests.rs"]
mod reservation_tests;

#[cfg(test)]
#[path = "pending_io/abandonment_tests.rs"]
mod abandonment_tests;

#[cfg(test)]
#[path = "pending_io/security_request_tests.rs"]
mod security_request_tests;
#[cfg(test)]
#[path = "pending_io/object_name_query_tests.rs"]
mod object_name_query_tests;

#[cfg(test)]
fn test_busy(file_id: u64, tid: u64) -> PendingFileBusy {
    PendingFileBusy::new(FileIoBusyOwner {
        key: crate::FileIoWaitKey::Hosted(file_id),
        tid,
        mode: nt_io_completion::FileIoMode::SynchronousAlertable,
    })
}

#[cfg(test)]
fn settle_test_busy(table: &mut PendingFileIoTable, slot: usize, irp_id: u64) {
    let mut release = table.begin_busy_release_exact(slot, irp_id).unwrap();
    table.record_busy_release(&mut release, Ok(0)).unwrap();
    let mut wake = table.begin_busy_wake_exact(slot, irp_id).unwrap();
    table.record_busy_wake(&mut wake, Ok(())).unwrap();
}

#[cfg(test)]
fn test_apc_receipt(
    table: &mut PendingFileIoTable,
    identity: PendingFileIoIdentity,
    receipt: PendingFileApcReceipt,
) -> PendingFileApcPhase {
    let mut attempt = table.begin_apc_step(identity).unwrap();
    table
        .record_apc_step(&mut attempt, PendingFileApcOutcome::Completed(receipt))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn pending(file_id: u64, irp_id: u64, tid: u64) -> PendingFileIo {
        PendingFileIo {
            route: PendingFileRoute::Hosted(file_id),
            irp_id,
            major: nt_io_abi::major::IRP_MJ_DEVICE_CONTROL,
            control_code: 0,
            operation: PendingFileIoOperation::Transfer,
            pi: 3,
            tid,
            busy: None,
            badge: 9,
            consumer_abandoned: false,
            output_va: 0x1000,
            output_len: 64,
            output_offset: 0,
            output_segments: None,
            iosb_va: 0x2000,
            apc_routine: 0x3000,
            apc_context: 0x4000,
            completion_port_suppressed: false,
            signal_file: false,
            publish_iocp: false,
            event_obj_idx: 7,
            transfer_event: None,
            reply_cap: 0x50,
            reply_required: true,
            native_call_transport: false,
            resume_ip: 0x5000,
            resume_sp: 0x6000,
            resume_flags: 0x202,
            delivery_state: 0,
        }
    }

    #[test]
    fn pending_file_io_grows_without_a_policy_limit() {
        let mut table = PendingFileIoTable::with_initial_reserve(1);
        assert!(table.reset());
        let initial_capacity = table.capacity();
        for index in 0..initial_capacity + 3 {
            table
                .park(pending(0x100 + index as u64, 0x1_0000 + index as u64, 7))
                .unwrap();
        }
        assert_eq!(table.len(), initial_capacity + 3);
        assert!(table.capacity() >= table.len());
    }

    #[test]
    fn externally_pending_file_row_is_not_root_owned_work() {
        let mut table = PendingFileIoTable::new();
        table.park(pending(19, 23, 29)).unwrap();
        assert!(!table.has_root_owned_delivery_work());
    }

    #[test]
    fn parked_mode_input_remains_root_owned_through_mutation_and_delivery() {
        let mut table = PendingFileIoTable::new();
        let mut row = pending(19, 23, 76);
        row.major = nt_io_abi::major::IRP_MJ_SET_INFORMATION;
        row.operation = PendingFileIoOperation::OwnedModeInputCapture(
            PendingOwnedModeInputCapture {
                input_va: 0x1000,
                length: 4,
                next_page: 0x1000,
                pending_page: 0,
                pending_token: 0,
                signal_reset: false,
            },
        );
        row.output_va = 0;
        row.output_len = 0;
        row.apc_routine = 0;
        row.completion_port_suppressed = true;
        row.event_obj_idx = u64::MAX;
        let slot = table.park(row).expect("valid parked FileModeInformation owner");
        let identity = table.identity(slot).unwrap();
        assert!(table.has_root_owned_delivery_work());
        assert_eq!(table.mark_mode_input_signal_reset_exact(identity, 23), Some(()));
        assert_eq!(table.complete_mode_input_page_exact(identity, 23, 0x1000, 0, 0), Some(()));
        assert_eq!(table.finish_mode_input_capture_exact(identity, 23, 0x16), Some(()));
        assert!(table.has_root_owned_delivery_work());
        assert_eq!(table.commit_owned_mode_exact(identity, 23, 0), Some(()));
        assert!(table.has_root_owned_delivery_work(),
            "terminal mode mutation still owes exact delivery");
    }

    #[test]
    fn predispatch_reservation_cannot_be_stolen_and_is_generation_exact() {
        let mut table = PendingFileIoTable::with_initial_reserve(1);
        let reservation = table.reserve().unwrap();
        let competing_slot = table.park(pending(10, 100, 7)).unwrap();
        assert_ne!(competing_slot, reservation.slot);
        assert_eq!(
            table
                .park_reserved(reservation, pending(20, 200, 8))
                .unwrap(),
            reservation.slot
        );
        assert!(!table.cancel_reservation(reservation));

        let cancelled = table.reserve().unwrap();
        assert!(table.cancel_reservation(cancelled));
        assert!(!table.cancel_reservation(cancelled));
    }

    #[test]
    fn reserved_commit_reports_exact_ownership_rejection() {
        let mut table = PendingFileIoTable::with_initial_reserve(1);
        let stale = table.reserve().unwrap();
        assert!(table.cancel_reservation(stale));
        assert_eq!(
            table.park_reserved(stale, pending(10, 100, 7)),
            Err(PendingFileIoParkError::StaleReservation)
        );

        let live = table.reserve().unwrap();
        let mut invalid = pending(10, 100, 7);
        invalid.irp_id = 0;
        assert_eq!(
            table.park_reserved(live, invalid),
            Err(PendingFileIoParkError::InvalidRecord)
        );
        assert!(table.cancel_reservation(live));

        table.park(pending(10, 100, 7)).unwrap();
        let duplicate = table.reserve().unwrap();
        assert_eq!(
            table.park_reserved(duplicate, pending(20, 100, 8)),
            Err(PendingFileIoParkError::DuplicateIrp)
        );
    }

    #[test]
    fn pending_file_io_rejects_null_and_duplicate_canonical_ids() {
        let mut table = PendingFileIoTable::new();
        assert!(table.park(pending(0, 1, 7)).is_none());
        assert!(table.park(pending(1, 0, 7)).is_none());
        assert!(table.park(pending(1, 2, 7)).is_some());
        assert!(table.park(pending(3, 2, 8)).is_none());
    }

    #[test]
    fn pending_file_io_rejects_inconsistent_async_surfaces() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.output_va = 0;
        assert!(table.park(request).is_none());

        let mut request = pending(1, 3, 7);
        request.publish_iocp = true;
        assert!(table.park(request).is_none());

        let mut request = pending(1, 4, 7);
        request.reply_cap = 0;
        request.reply_required = false;
        request.apc_routine = 0;
        request.publish_iocp = true;
        assert!(table.park(request).is_some());
    }

    #[test]
    fn pending_write_has_no_output_surface_and_requires_terminal_notifications() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_WRITE;
        request.output_va = 0;
        request.output_len = 0;
        request.apc_routine = 0;
        request.publish_iocp = true;
        request.signal_file = true;
        request.event_obj_idx = u64::MAX;
        request.reply_cap = 0;
        request.reply_required = false;
        let slot = table.park(request).unwrap();

        assert_eq!(table.get(slot).unwrap().output_offset, 0);
        assert!(!table.completion_surfaces_settled_exact(slot, 2));
        for flag in [
            IO_DELIVERY_IOSB_PUBLISHED,
            IO_DELIVERY_FILE_PUBLISHED,
            IO_DELIVERY_IOCP_PUBLISHED,
        ] {
            table.mark_delivery_exact(slot, 2, flag).unwrap();
        }
        assert!(table.completion_surfaces_settled_exact(slot, 2));
        table.mark_backend_acked_exact(slot, 2).unwrap();
        let finished = table.finish_exact(slot, 2).unwrap();
        assert_eq!(finished.route, request.route);
        assert_eq!(finished.irp_id, request.irp_id);
        assert_eq!(finished.major, nt_io_abi::major::IRP_MJ_WRITE);
    }

    #[test]
    fn pending_write_rejects_an_output_copy_surface() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_WRITE;
        assert!(table.park(request).is_none());

        request.output_va = 0;
        request.output_len = 0;
        assert!(table.park(request).is_some());
    }

    #[test]
    fn distinct_pending_writes_can_share_one_file_object() {
        let mut table = PendingFileIoTable::new();
        let mut first = pending(1, 2, 7);
        first.major = nt_io_abi::major::IRP_MJ_WRITE;
        first.output_va = 0;
        first.output_len = 0;
        let mut second = first;
        second.irp_id = 3;
        second.tid = 8;

        assert!(table.park(first).is_some());
        assert!(table.park(second).is_some());
        assert_eq!(table.len(), 2);
        assert!(table.matches_completion_exact(0, 2, 1, 7, nt_io_abi::major::IRP_MJ_WRITE));
    }

    #[test]
    fn pending_read_with_event_requires_output_iosb_event_and_iocp() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_READ;
        request.apc_routine = 0;
        request.publish_iocp = true;
        request.reply_cap = 0;
        request.reply_required = false;
        request.signal_file = false;
        let slot = table.park(request).unwrap();

        table.advance_output_exact(slot, 2, 32, 32).unwrap();
        for flag in [
            IO_DELIVERY_IOSB_PUBLISHED,
            IO_DELIVERY_EVENT_PUBLISHED,
            IO_DELIVERY_IOCP_PUBLISHED,
        ] {
            table.mark_delivery_exact(slot, 2, flag).unwrap();
        }
        assert!(table.completion_surfaces_settled_exact(slot, 2));
        table.mark_backend_acked_exact(slot, 2).unwrap();
        assert_eq!(
            table.finish_exact(slot, 2).unwrap().major,
            nt_io_abi::major::IRP_MJ_READ
        );
    }

    #[test]
    fn distinct_pending_reads_can_share_one_file_and_signal_it_without_an_event() {
        let mut table = PendingFileIoTable::new();
        let mut first = pending(1, 2, 7);
        first.major = nt_io_abi::major::IRP_MJ_READ;
        first.apc_routine = 0;
        first.publish_iocp = true;
        first.reply_cap = 0;
        first.reply_required = false;
        first.event_obj_idx = u64::MAX;
        first.signal_file = true;
        let mut second = first;
        second.irp_id = 3;
        second.tid = 8;

        assert!(table.park(first).is_some());
        assert!(table.park(second).is_some());
        assert_eq!(table.len(), 2);
        assert!(table.matches_completion_exact(1, 3, 1, 8, nt_io_abi::major::IRP_MJ_READ));
    }

    #[test]
    fn synchronous_pending_read_requires_file_event_and_reply_publication() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_READ;
        request.apc_routine = 0;
        request.publish_iocp = true;
        request.signal_file = true;
        request.busy = Some(test_busy(request.hosted_file_id().unwrap(), request.tid));
        let slot = table.park(request).unwrap();

        table.advance_output_exact(slot, 2, 8, 8).unwrap();
        for flag in [
            IO_DELIVERY_IOSB_PUBLISHED,
            IO_DELIVERY_EVENT_PUBLISHED,
            IO_DELIVERY_FILE_PUBLISHED,
            IO_DELIVERY_IOCP_PUBLISHED,
        ] {
            table.mark_delivery_exact(slot, 2, flag).unwrap();
        }
        assert!(!table.completion_surfaces_settled_exact(slot, 2));
        assert!(table.claim_reply_cap_exact(slot, 2).is_none());
        settle_test_busy(&mut table, slot, 2);
        assert_eq!(table.claim_reply_cap_exact(slot, 2), Some(Some(0x50)));
        table.mark_reply_published_exact(slot, 2).unwrap();
        assert!(table.completion_surfaces_settled_exact(slot, 2));
    }

    #[test]
    fn user_apc_interruption_marks_only_one_exact_synchronous_transfer() {
        let mut table = PendingFileIoTable::new();
        let asynchronous_slot = table.park(pending(1, 2, 7)).unwrap();
        let mut synchronous = pending(3, 4, 7);
        synchronous.busy = Some(test_busy(synchronous.hosted_file_id().unwrap(), 7));
        let synchronous_slot = table.park(synchronous).unwrap();

        let (identity, candidate) = table.user_apc_interrupt_candidate(7).unwrap();
        let slot = identity.slot();
        assert_eq!(slot, synchronous_slot);
        assert_eq!(candidate.irp_id, 4);
        assert!(table
            .request_user_apc_interruption(identity, 5)
            .is_err());
        table
            .request_user_apc_interruption(identity, 4)
            .unwrap();
        assert!(table.user_apc_interrupt_candidate(7).is_none());
        assert!(table.apc(table.identity(asynchronous_slot).unwrap()).is_err());
        assert!(table.apc(identity).is_ok());
        test_apc_receipt(&mut table, identity, PendingFileApcReceipt::CancelNotSelected);
        test_apc_receipt(&mut table, identity, PendingFileApcReceipt::ApcClaimReleased);
        table.finish_apc(identity).unwrap();
        assert_eq!(table.user_apc_interrupt_candidate(7).unwrap().0, identity);

        table
            .mark_delivery_exact(slot, 4, IO_DELIVERY_IOSB_PUBLISHED)
            .unwrap();
        assert!(table.user_apc_interrupt_candidate(7).is_none());
    }

    #[test]
    fn pending_transceive_preserves_control_identity_and_async_event_surfaces() {
        const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_C017;
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_FILE_SYSTEM_CONTROL;
        request.control_code = FSCTL_PIPE_TRANSCEIVE;
        request.apc_routine = 0;
        request.publish_iocp = true;
        request.reply_cap = 0;
        request.reply_required = false;
        request.signal_file = false;
        let slot = table.park(request).unwrap();

        assert_eq!(table.get(slot).unwrap().control_code, FSCTL_PIPE_TRANSCEIVE);
        table.advance_output_exact(slot, 2, 24, 24).unwrap();
        for flag in [
            IO_DELIVERY_IOSB_PUBLISHED,
            IO_DELIVERY_EVENT_PUBLISHED,
            IO_DELIVERY_IOCP_PUBLISHED,
        ] {
            table.mark_delivery_exact(slot, 2, flag).unwrap();
        }
        assert!(table.completion_surfaces_settled_exact(slot, 2));
    }

    #[test]
    fn pending_transceive_accepts_zero_length_output_and_sync_reply() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_FILE_SYSTEM_CONTROL;
        request.control_code = 0x0011_C017;
        request.output_va = 0;
        request.output_len = 0;
        request.signal_file = true;
        let slot = table.park(request).unwrap();

        for flag in [
            IO_DELIVERY_IOSB_PUBLISHED,
            IO_DELIVERY_EVENT_PUBLISHED,
            IO_DELIVERY_FILE_PUBLISHED,
            IO_DELIVERY_APC_PUBLISHED,
        ] {
            table.mark_delivery_exact(slot, 2, flag).unwrap();
        }
        assert_eq!(table.claim_reply_cap_exact(slot, 2), Some(Some(0x50)));
        table.mark_reply_published_exact(slot, 2).unwrap();
        assert!(table.completion_surfaces_settled_exact(slot, 2));
    }

    #[test]
    fn a_device_control_is_a_driver_owed_completion_until_it_settles_or_is_abandoned() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_READ;
        request.control_code = 0;
        table.park(request).unwrap();
        assert!(!table.has_request_a_driver_ends());

        request.irp_id = 3;
        request.major = nt_io_abi::major::IRP_MJ_DEVICE_CONTROL;
        request.control_code = 0x0012_0000;
        let slot = table.park(request).unwrap();
        assert!(table.has_request_a_driver_ends());
        table.abandon_transfer_exact(slot, 3).unwrap();
        assert!(!table.has_request_a_driver_ends());
    }

    #[test]
    fn an_open_that_a_driver_has_not_answered_is_not_a_wait_for_another_process() {
        use nt_io_abi::major;
        for (request_major, ends) in [
            (major::IRP_MJ_CREATE, true),
            (major::IRP_MJ_QUERY_VOLUME_INFORMATION, true),
            (major::IRP_MJ_FLUSH_BUFFERS, true),
            (major::IRP_MJ_WRITE, false),
            (major::IRP_MJ_FILE_SYSTEM_CONTROL, false),
            (major::IRP_MJ_DIRECTORY_CONTROL, false),
            (major::IRP_MJ_LOCK_CONTROL, false),
        ] {
            let mut table = PendingFileIoTable::new();
            let mut request = pending(1, 2, 7);
            request.major = request_major;
            request.control_code = 0;
            table.slots.push(Some(request));
            assert_eq!(table.has_request_a_driver_ends(), ends, "major {request_major:#x}");
        }
    }

    #[test]
    fn async_pipe_listen_uses_generic_event_and_iocp_surfaces() {
        const FSCTL_PIPE_LISTEN: u32 = 0x0011_0008;
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_FILE_SYSTEM_CONTROL;
        request.control_code = FSCTL_PIPE_LISTEN;
        request.output_va = 0;
        request.output_len = 0;
        request.reply_cap = 0;
        request.reply_required = false;
        request.apc_routine = 0;
        request.publish_iocp = true;
        request.signal_file = false;
        let slot = table.park(request).unwrap();

        for flag in [
            IO_DELIVERY_IOSB_PUBLISHED,
            IO_DELIVERY_EVENT_PUBLISHED,
            IO_DELIVERY_IOCP_PUBLISHED,
        ] {
            table.mark_delivery_exact(slot, 2, flag).unwrap();
        }
        assert!(table.completion_surfaces_settled_exact(slot, 2));
        table.mark_backend_acked_exact(slot, 2).unwrap();
        let finished = table.finish_exact(slot, 2).unwrap();
        assert_eq!(finished.route, request.route);
        assert_eq!(finished.irp_id, request.irp_id);
        assert_eq!(finished.control_code, FSCTL_PIPE_LISTEN);
    }

    #[test]
    fn pipe_listen_apc_excludes_iocp_and_allows_rearm_generation() {
        const FSCTL_PIPE_LISTEN: u32 = 0x0011_0008;
        let mut table = PendingFileIoTable::new();
        let mut first = pending(1, 2, 7);
        first.major = nt_io_abi::major::IRP_MJ_FILE_SYSTEM_CONTROL;
        first.control_code = FSCTL_PIPE_LISTEN;
        first.output_va = 0;
        first.output_len = 0;
        first.reply_cap = 0;
        first.reply_required = false;
        first.publish_iocp = false;
        let first_slot = table.park(first).unwrap();

        let mut second = first;
        second.irp_id = 3;
        second.event_obj_idx = 8;
        let second_slot = table.park(second).unwrap();
        assert_ne!(first_slot, second_slot);
        assert_eq!(table.len(), 2);

        for flag in [
            IO_DELIVERY_IOSB_PUBLISHED,
            IO_DELIVERY_EVENT_PUBLISHED,
            IO_DELIVERY_APC_PUBLISHED,
        ] {
            table.mark_delivery_exact(first_slot, 2, flag).unwrap();
        }
        assert!(table.completion_surfaces_settled_exact(first_slot, 2));
        assert!(!table.completion_surfaces_settled_exact(second_slot, 3));
    }

    #[test]
    fn synchronous_pipe_listen_requires_file_lock_and_reply_before_ack() {
        const FSCTL_PIPE_LISTEN: u32 = 0x0011_0008;
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_FILE_SYSTEM_CONTROL;
        request.control_code = FSCTL_PIPE_LISTEN;
        request.output_va = 0;
        request.output_len = 0;
        request.apc_routine = 0;
        request.publish_iocp = true;
        request.signal_file = true;
        request.busy = Some(test_busy(request.hosted_file_id().unwrap(), request.tid));
        let slot = table.park(request).unwrap();

        for flag in [
            IO_DELIVERY_IOSB_PUBLISHED,
            IO_DELIVERY_EVENT_PUBLISHED,
            IO_DELIVERY_FILE_PUBLISHED,
            IO_DELIVERY_IOCP_PUBLISHED,
        ] {
            table.mark_delivery_exact(slot, 2, flag).unwrap();
        }
        assert!(table.claim_reply_cap_exact(slot, 2).is_none());
        settle_test_busy(&mut table, slot, 2);
        assert_eq!(table.claim_reply_cap_exact(slot, 2), Some(Some(0x50)));
        table.mark_reply_published_exact(slot, 2).unwrap();
        assert!(table.completion_surfaces_settled_exact(slot, 2));
    }

    #[test]
    fn non_control_pending_owner_rejects_control_code_metadata() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_READ;
        request.control_code = 0x1122_3344;
        assert!(table.park(request).is_none());
        request.control_code = 0;
        assert!(table.park(request).is_some());
    }

    #[test]
    fn pending_file_io_delivery_progress_is_generation_exact() {
        let mut table = PendingFileIoTable::new();
        let request = pending(1, 2, 7);
        let slot = table.park(request).unwrap();
        assert_eq!(
            table.mark_delivery_exact(slot, 3, IO_DELIVERY_IOSB_PUBLISHED),
            None
        );
        assert_eq!(
            table.mark_delivery_exact(slot, 2, IO_DELIVERY_IOSB_PUBLISHED),
            Some(IO_DELIVERY_IOSB_PUBLISHED)
        );
        assert_eq!(
            table.mark_delivery_exact(slot, 2, IO_DELIVERY_EVENT_PUBLISHED),
            Some(IO_DELIVERY_IOSB_PUBLISHED | IO_DELIVERY_EVENT_PUBLISHED)
        );
        assert!(table.finish_exact(slot, 3).is_none());
        assert!(table.finish_exact(slot, 2).is_none());
    }

    #[test]
    fn pending_file_io_reply_cap_transfers_once() {
        let mut table = PendingFileIoTable::new();
        let slot = table.park(pending(1, 2, 7)).unwrap();
        assert_eq!(table.claim_reply_cap_exact(slot, 2), Some(Some(0x50)));
        assert_eq!(table.claim_reply_cap_exact(slot, 2), Some(None));
        assert_eq!(table.get(slot).unwrap().reply_cap, 0x50);
    }

    #[test]
    fn thread_teardown_takes_untouched_and_partially_published_requests() {
        let mut table = PendingFileIoTable::new();
        let first = table.park(pending(1, 2, 7)).unwrap();
        table.park(pending(1, 3, 7)).unwrap();
        table.park(pending(1, 4, 8)).unwrap();
        table
            .mark_delivery_exact(first, 2, IO_DELIVERY_BUFFER_PUBLISHED)
            .unwrap();
        let mut taken = Vec::new();
        assert_eq!(
            table.take_thread_with(7, |pending| taken.push(pending.irp_id)),
            2
        );
        assert_eq!(taken, vec![2, 3]);
        assert_eq!(table.len(), 1);
        assert!(!table.has_thread(7));
        assert!(table.has_thread(8));
    }

    #[test]
    fn abandoned_synchronous_transfer_retains_terminal_lock_owner_only() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.busy = Some(test_busy(request.hosted_file_id().unwrap(), 7));
        request.reply_required = true;
        request.reply_cap = 0x50;
        request.resume_ip = 0x1000;
        request.resume_sp = 0x2000;
        request.resume_flags = 0x202;
        let slot = table.park(request).unwrap();
        let mut detached = None;
        assert_eq!(
            table.abandon_thread_transfers_with(7, |pending| detached = Some(pending)),
            1
        );
        assert_eq!(detached.unwrap().reply_cap, 0x50);
        let owner = table.get(slot).unwrap();
        assert!(owner.consumer_abandoned);
        assert_eq!(owner.reply_cap, 0);
        assert!(!owner.reply_required);
        assert!(!table.completion_surfaces_settled_exact(slot, 2));
        settle_test_busy(&mut table, slot, 2);
        assert!(table.completion_surfaces_settled_exact(slot, 2));
        table.mark_backend_acked_exact(slot, 2).unwrap();
        assert!(table.finish_exact(slot, 2).is_some());
    }

    #[test]
    fn kernel_create_never_acquires_peer_lifecycle_ownership() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_CREATE;
        request.operation = PendingFileIoOperation::Create(PendingFileCreate {
            handle_va: 0x7000,
            lifecycle_reserved: false,
            reservation_pid: 4,
            reserved_handle: 0x44,
            reservation_generation: 7,
            status: nt_status::NtStatus::PENDING.raw() as u32,
            ..PendingFileCreate::default()
        });
        request.output_va = 0;
        request.output_len = 0;
        request.apc_routine = 0;
        request.signal_file = false;
        request.event_obj_idx = u64::MAX;
        let slot = table.park(request).unwrap();
        table.commit_create_exact(slot, 2, 0, 1, 0x44).unwrap();
        let pending = table.get(slot).unwrap();
        assert!(matches!(
            pending.operation,
            PendingFileIoOperation::Create(PendingFileCreate {
                lifecycle_reserved: false,
                ..
            })
        ));
    }

    #[test]
    fn completion_identity_includes_file_thread_and_major() {
        let mut table = PendingFileIoTable::new();
        let request = pending(1, 2, 7);
        let slot = table.park(request).unwrap();
        assert!(table.matches_completion_exact(
            slot,
            2,
            1,
            7,
            nt_io_abi::major::IRP_MJ_DEVICE_CONTROL,
        ));
        assert!(!table.matches_completion_exact(
            slot,
            2,
            3,
            7,
            nt_io_abi::major::IRP_MJ_DEVICE_CONTROL,
        ));
        assert!(!table.matches_completion_exact(
            slot,
            2,
            1,
            8,
            nt_io_abi::major::IRP_MJ_DEVICE_CONTROL,
        ));
        assert!(!table.matches_completion_exact(
            slot,
            2,
            1,
            7,
            nt_io_abi::major::IRP_MJ_FLUSH_BUFFERS,
        ));
    }

    #[test]
    fn set_file_name_owner_moves_from_target_create_to_source_set_exactly_once() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(11, 21, 7);
        request.major = nt_io_abi::major::IRP_MJ_CREATE;
        request.operation = PendingFileIoOperation::SetFileName(PendingSetFileNameOperation {
            transaction_id: 31,
            target_file_id: 12,
        });
        request.output_va = 0;
        request.output_len = 0;
        request.apc_routine = 0;
        request.event_obj_idx = u64::MAX;
        request.signal_file = true;
        request.busy = Some(test_busy(request.hosted_file_id().unwrap(), 7));
        let slot = table.park(request).unwrap();

        assert!(table.matches_completion_exact(slot, 21, 12, 7, nt_io_abi::major::IRP_MJ_CREATE,));
        assert!(!table.matches_completion_exact(slot, 21, 11, 7, nt_io_abi::major::IRP_MJ_CREATE,));
        assert!(table
            .retarget_set_file_name_irp_exact(slot, 99, 22)
            .is_none());
        table
            .retarget_set_file_name_irp_exact(slot, 21, 22)
            .unwrap();
        assert!(table.matches_completion_exact(
            slot,
            22,
            11,
            7,
            nt_io_abi::major::IRP_MJ_SET_INFORMATION,
        ));
        assert!(table
            .retarget_set_file_name_irp_exact(slot, 22, 23)
            .is_none());
    }

    #[test]
    fn set_file_name_owner_moves_from_source_query_to_target_create() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(11, 20, 7);
        request.major = nt_io_abi::major::IRP_MJ_QUERY_INFORMATION;
        request.operation = PendingFileIoOperation::SetFileName(PendingSetFileNameOperation {
            transaction_id: 31,
            target_file_id: 0,
        });
        request.output_va = 0;
        request.output_len = 0;
        request.apc_routine = 0;
        request.event_obj_idx = u64::MAX;
        request.signal_file = true;
        request.busy = Some(test_busy(request.hosted_file_id().unwrap(), 7));
        let slot = table.park(request).unwrap();

        assert!(table.matches_completion_exact(
            slot,
            20,
            11,
            7,
            nt_io_abi::major::IRP_MJ_QUERY_INFORMATION,
        ));
        table
            .retarget_set_file_name_query_exact(slot, 20, 21, nt_io_abi::major::IRP_MJ_CREATE, 12)
            .unwrap();
        assert!(table.matches_completion_exact(slot, 21, 12, 7, nt_io_abi::major::IRP_MJ_CREATE,));
        assert!(table
            .retarget_set_file_name_query_exact(
                slot,
                21,
                22,
                nt_io_abi::major::IRP_MJ_SET_INFORMATION,
                12,
            )
            .is_none());

        let mut direct = pending(31, 40, 9);
        direct.major = nt_io_abi::major::IRP_MJ_QUERY_INFORMATION;
        direct.operation = PendingFileIoOperation::SetFileName(PendingSetFileNameOperation {
            transaction_id: 41,
            target_file_id: 0,
        });
        direct.output_va = 0;
        direct.output_len = 0;
        direct.apc_routine = 0;
        direct.event_obj_idx = u64::MAX;
        direct.signal_file = true;
        direct.busy = Some(test_busy(direct.hosted_file_id().unwrap(), 9));
        let direct_slot = table.park(direct).unwrap();
        table
            .retarget_set_file_name_query_exact(
                direct_slot,
                40,
                41,
                nt_io_abi::major::IRP_MJ_SET_INFORMATION,
                32,
            )
            .unwrap();
        assert!(table.matches_completion_exact(
            direct_slot,
            41,
            31,
            9,
            nt_io_abi::major::IRP_MJ_SET_INFORMATION,
        ));
    }

    #[test]
    fn delivery_flags_and_finish_are_strict() {
        let mut table = PendingFileIoTable::new();
        let slot = table.park(pending(1, 2, 7)).unwrap();
        assert!(table
            .mark_delivery_exact(
                slot,
                2,
                IO_DELIVERY_IOSB_PUBLISHED | IO_DELIVERY_EVENT_PUBLISHED,
            )
            .is_none());
        assert!(table
            .mark_delivery_exact(slot, 2, IO_DELIVERY_REPLY_CLAIMED)
            .is_none());
        assert!(table.finish_exact(slot, 2).is_none());

        assert_eq!(table.advance_output_exact(slot, 2, 32, 64), Some(32));
        assert_eq!(table.get(slot).unwrap().output_offset, 32);
        assert_eq!(table.advance_output_exact(slot, 2, 32, 64), Some(64));
        for flag in [
            IO_DELIVERY_IOSB_PUBLISHED,
            IO_DELIVERY_EVENT_PUBLISHED,
            IO_DELIVERY_APC_PUBLISHED,
        ] {
            table.mark_delivery_exact(slot, 2, flag).unwrap();
        }
        assert_eq!(table.claim_reply_cap_exact(slot, 2), Some(Some(0x50)));
        table.mark_reply_published_exact(slot, 2).unwrap();
        assert!(table.completion_surfaces_settled_exact(slot, 2));
        assert!(table.finish_exact(slot, 2).is_none());
        table.mark_backend_acked_exact(slot, 2).unwrap();
        assert!(table.finish_exact(slot, 2).is_some());
    }

    #[test]
    fn async_record_cannot_claim_a_reply() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.reply_cap = 0;
        request.reply_required = false;
        let slot = table.park(request).unwrap();
        assert_eq!(table.claim_reply_cap_exact(slot, 2), None);
        assert!(table.mark_reply_published_exact(slot, 2).is_none());
    }

    #[test]
    fn pending_create_commits_one_handle_and_requires_its_publication() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_CREATE;
        request.operation = PendingFileIoOperation::Create(PendingFileCreate {
            handle_va: 0x7000,
            desired_access: 0x12019F,
            provider_context: 0xAABB,
            lifecycle_reserved: true,
            reservation_pid: 4,
            reserved_handle: 0x44,
            reservation_generation: 7,
            status: nt_status::NtStatus::PENDING.raw() as u32,
            information: 0,
            handle_value: 0,
            output: PendingCreateOutput::default(),
        });
        request.output_va = 0;
        request.output_len = 0;
        request.iosb_va = 0x7100;
        request.apc_routine = 0;
        request.signal_file = false;
        request.publish_iocp = false;
        request.event_obj_idx = u64::MAX;
        let slot = table.park(request).unwrap();

        assert!(!table.completion_surfaces_settled_exact(slot, 2));
        assert!(table.commit_create_exact(slot, 2, 0, 1, 0x44).is_some());
        assert_eq!(
            table.commit_create_exact(slot, 2, 0, 1, 0x48),
            None,
            "a retry cannot substitute a second handle"
        );
        table.settle_test_create(slot, 2);
        assert_eq!(table.claim_reply_cap_exact(slot, 2), Some(Some(0x50)));
        table.mark_reply_published_exact(slot, 2).unwrap();
        assert!(table.completion_surfaces_settled_exact(slot, 2));
        table.mark_backend_acked_exact(slot, 2).unwrap();
        let finished = table.finish_exact(slot, 2).unwrap();
        assert!(matches!(
            finished.operation,
            PendingFileIoOperation::Create(PendingFileCreate {
                lifecycle_reserved: true,
                ..
            })
        ));
    }

    #[test]
    fn preparked_create_reply_keeps_exact_caller_until_verified_reply_and_backend_ack() {
        let mut table = PendingFileIoTable::new();
        let reservation = table.reserve().unwrap();
        let caller = reservation.identity();
        let mut request = pending(11, 0x294, 24);
        request.major = nt_io_abi::major::IRP_MJ_CREATE;
        request.operation = PendingFileIoOperation::Create(PendingFileCreate {
            handle_va: 0x7000,
            desired_access: 0x12019F,
            provider_context: 0,
            lifecycle_reserved: false,
            reservation_pid: 12,
            reserved_handle: 0x44,
            reservation_generation: 7,
            status: nt_status::NtStatus::PENDING.raw() as u32,
            information: 0,
            handle_value: 0,
            output: PendingCreateOutput::default(),
        });
        request.output_va = 0;
        request.output_len = 0;
        request.iosb_va = 0x7100;
        request.apc_routine = 0;
        request.signal_file = false;
        request.publish_iocp = false;
        request.event_obj_idx = u64::MAX;
        request.reply_cap = 0x50; // Already parked; never substitute the current main Reply.
        request.reply_required = true;
        request.native_call_transport = true;
        let slot = table.park_reserved(reservation, request).unwrap();
        assert_eq!(slot, caller.slot());
        assert_eq!(table.get_exact(caller).unwrap().reply_cap, 0x50);

        table.commit_create_exact(slot, 0x294, 0, 1, 0x44).unwrap();
        table.settle_test_create(slot, 0x294);
        assert_eq!(table.claim_reply_cap_exact(slot, 0x294), Some(Some(0x50)));
        // An uncertain send cannot be replayed or used to retire the File/Reply owner.
        assert_eq!(table.claim_reply_cap_exact(slot, 0x294), Some(None));
        assert!(table.mark_backend_acked_exact(slot, 0x294).is_none());
        assert!(table.finish_exact(slot, 0x294).is_none());
        assert_eq!(table.get_exact(caller).unwrap().reply_cap, 0x50);

        // Only a verified Reply receipt may advance delivery; backend ACK follows it.
        table.mark_reply_published_exact(slot, 0x294).unwrap();
        assert!(table.mark_backend_acked_exact(slot, 0x294).is_some());
        assert_eq!(table.finish_exact(slot, 0x294).unwrap().irp_id, 0x294);
        assert!(table.get_exact(caller).is_none());
        let next = table.reserve().unwrap().identity();
        assert_ne!(next, caller, "slot reuse must not reauthorize the old caller generation");
        assert!(table.get_exact(caller).is_none());
    }

    #[test]
    fn pending_create_failure_commits_a_null_handle() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(1, 2, 7);
        request.major = nt_io_abi::major::IRP_MJ_CREATE_NAMED_PIPE;
        request.operation = PendingFileIoOperation::Create(PendingFileCreate {
            handle_va: 0x7000,
            desired_access: 0,
            provider_context: 0xAABB,
            lifecycle_reserved: true,
            reservation_pid: 4,
            reserved_handle: 0x44,
            reservation_generation: 8,
            status: nt_status::NtStatus::PENDING.raw() as u32,
            information: 0,
            handle_value: 0,
            output: PendingCreateOutput::default(),
        });
        request.output_va = 0;
        request.output_len = 0;
        request.apc_routine = 0;
        request.signal_file = false;
        request.publish_iocp = false;
        request.event_obj_idx = u64::MAX;
        let slot = table.park(request).unwrap();

        assert!(table
            .commit_create_exact(slot, 2, 0xC000_0022, 0, 0)
            .is_some());
        assert!(table.commit_create_exact(slot, 2, 0, 1, 0).is_none());
        let identity = table.identity(slot).unwrap();
        assert!(table.observe_create_output_exact(identity, 2, PendingCreateOutputAction::Handle,
            PendingCreateOutputObservation::Succeeded).is_none());
        assert!(!table.completion_surfaces_settled_exact(slot, 2), "the synchronous Reply still belongs to this owner");
        assert_eq!(table.claim_reply_cap_exact(slot, 2), Some(Some(0x50)));
        table.mark_reply_published_exact(slot, 2).unwrap();
        assert!(table.completion_surfaces_settled_exact(slot, 2));
    }

    #[test]
    fn local_byte_lock_uses_the_generic_delivery_owner() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(0x8000_0000_0000_0001, 0x8000_0000_0000_0002, 7);
        request.major = nt_io_abi::major::IRP_MJ_LOCK_CONTROL;
        request.operation = PendingFileIoOperation::LocalByteLock(PendingLocalByteLock {
            wait_id: 9,
            status: nt_status::NtStatus::PENDING.raw() as u32,
            alertable: true,
        });
        request.route = PendingFileRoute::Local(LocalFileObject::Overlay(1));
        request.output_va = 0;
        request.output_len = 0;
        request.apc_routine = 0;
        request.signal_file = true;
        request.publish_iocp = false;
        request.event_obj_idx = u64::MAX;
        let slot = table.park(request).unwrap();

        assert_eq!(table.user_apc_interrupt_candidate(7).unwrap().0.slot(), slot);

        assert!(!table.complete_local_byte_lock_exact(request.irp_id, 8, 0));
        assert!(table.complete_local_byte_lock_exact(request.irp_id, 9, 0));
        assert!(table.complete_local_byte_lock_exact(request.irp_id, 9, 0));
        assert!(!table.complete_local_byte_lock_exact(
            request.irp_id,
            9,
            nt_status::NtStatus::PENDING.raw() as u32,
        ));
        assert!(matches!(
            table.get(slot).unwrap().operation,
            PendingFileIoOperation::LocalByteLock(PendingLocalByteLock { status: 0, .. })
        ));
        assert!(!table.completion_surfaces_settled_exact(slot, request.irp_id));
        table
            .mark_delivery_exact(slot, request.irp_id, IO_DELIVERY_IOSB_PUBLISHED)
            .unwrap();
        assert_eq!(
            table.claim_reply_cap_exact(slot, request.irp_id),
            Some(Some(request.reply_cap))
        );
        table
            .mark_reply_published_exact(slot, request.irp_id)
            .unwrap();
        assert!(!table.completion_surfaces_settled_exact(slot, request.irp_id));
        table
            .mark_delivery_exact(slot, request.irp_id, IO_DELIVERY_FILE_PUBLISHED)
            .unwrap();
        assert!(table.completion_surfaces_settled_exact(slot, request.irp_id));
    }

    #[test]
    fn local_directory_notify_requires_exact_output_publication() {
        let mut table = PendingFileIoTable::new();
        let mut request = pending(0x2000_0000_0000_0001, 0x9000_0000_0000_0002, 7);
        request.route = PendingFileRoute::Local(LocalFileObject::Overlay(1));
        request.major = nt_io_abi::major::IRP_MJ_DIRECTORY_CONTROL;
        request.operation =
            PendingFileIoOperation::LocalDirectoryNotify(PendingLocalDirectoryNotify {
                notify_id: 11,
                status: nt_status::NtStatus::PENDING.raw() as u32,
                information: 0,
                alertable: true,
            });
        request.output_len = 64;
        request.apc_routine = 0;
        request.publish_iocp = false;
        request.signal_file = true;
        request.event_obj_idx = u64::MAX;
        let slot = table.park(request).unwrap();

        assert_eq!(table.user_apc_interrupt_candidate(7).unwrap().0.slot(), slot);

        assert!(!table.complete_local_directory_notify_exact(request.irp_id, 12, 0, 24, true));
        assert!(!table.complete_local_directory_notify_exact(request.irp_id, 11, 0, 24, false));
        assert!(!table.complete_local_directory_notify_exact(request.irp_id, 11, 0, 65, true));
        assert!(table.complete_local_directory_notify_exact(request.irp_id, 11, 0, 24, true));
        let completed = table.get(slot).unwrap();
        assert_eq!(completed.output_offset, 24);
        assert_ne!(completed.delivery_state & IO_DELIVERY_BUFFER_PUBLISHED, 0);
        assert!(matches!(
            completed.operation,
            PendingFileIoOperation::LocalDirectoryNotify(PendingLocalDirectoryNotify {
                status: 0,
                information: 24,
                ..
            })
        ));
        assert!(!table.completion_surfaces_settled_exact(slot, request.irp_id));
        table
            .mark_delivery_exact(slot, request.irp_id, IO_DELIVERY_IOSB_PUBLISHED)
            .unwrap();
        assert_eq!(
            table.claim_reply_cap_exact(slot, request.irp_id),
            Some(Some(request.reply_cap))
        );
        table
            .mark_reply_published_exact(slot, request.irp_id)
            .unwrap();
        assert!(!table.completion_surfaces_settled_exact(slot, request.irp_id));
        table
            .mark_delivery_exact(slot, request.irp_id, IO_DELIVERY_FILE_PUBLISHED)
            .unwrap();
        assert!(table.completion_surfaces_settled_exact(slot, request.irp_id));
    }
}
