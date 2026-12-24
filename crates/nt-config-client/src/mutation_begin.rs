//! Retained ownership of SYSTEM mutation acquisition, including lost BEGIN and ACK replies.
//! The handoff still owns a live upload; APPEND/PREPARE and its cancellation are separate work.

use crate::{
    encode_hive_mutation_journal, Backend, ConfigClient, SystemHiveMount, SystemHiveMutation, WriteClock,
    STATUS_DEVICE_BUSY, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

const STATUS_INVALID_HANDLE: i32 = 0xC000_0008u32 as i32;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_config_abi::mutation_begin::{disposition, operation, Reply, Request, MAX_SLOTS};
use nt_config_abi::{
    hive_mount, opcode, CmHiveMutationRecord, CmReply, CM_ABI_VERSION,
    CM_HIVE_MUTATION_RECORD_HEADER_BYTES, CM_MAX_HIVE_PATH_UNITS,
};

static LAST_REQUESTER: AtomicU64 = AtomicU64::new(0);
const REQUEST_BYTES: usize = core::mem::size_of::<Request>();
const REPLY_BYTES: usize = core::mem::size_of::<Reply>();
const DEFAULT_SLOTS: usize = 64;

mod upload;
pub use upload::{
    CmMutationPreparationExchange, CmMutationPreparationOperation, CmMutationPreparationPhase,
    CmMutationPreparationResponse, SystemHiveMutationPreparation,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CmMutationBeginOperation {
    Query,
    Begin,
    Acknowledge,
}

struct Slot {
    sequence: u64,
    active: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    requester: u64,
    slot: u64,
    sequence: u64,
}

/// The write-time record a journal may begin with, and the rest.
fn split_write_time(journal: &[u8]) -> (&[u8], &[u8]) {
    const LEN: usize = CM_HIVE_MUTATION_RECORD_HEADER_BYTES + 8;
    match CmHiveMutationRecord::from_bytes(journal) {
        Some(header) if header.kind == nt_config_abi::hive_mutation_kind::WRITE_TIME => {
            journal.split_at_checked(LEN).unwrap_or((&[], journal))
        }
        _ => (&[], journal),
    }
}

/// `journal`, which must hold exactly one path-addressed record, addressed to `path` instead.
/// It is still the same write, so it keeps its time.
fn readdress_journal(journal: &[u8], path: &str) -> Result<Vec<u8>, i32> {
    let (write_time, record) = split_write_time(journal);
    let (header, payload) = record
        .split_at_checked(CM_HIVE_MUTATION_RECORD_HEADER_BYTES)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let mut header = CmHiveMutationRecord::from_bytes(header).ok_or(STATUS_INVALID_PARAMETER)?;
    let payload_len = u64::from(header.path_len_bytes)
        + u64::from(header.name_len_bytes)
        + u64::from(header.data_len_bytes);
    if header.path_len_bytes == 0 || payload.len() as u64 != payload_len {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let rest = &payload[header.path_len_bytes as usize..];
    let path = crate::checked_bounded_utf16(path, CM_MAX_HIVE_PATH_UNITS)?;
    header.path_len_bytes = u32::try_from(path.len()).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let mut readdressed = Vec::new();
    readdressed
        .try_reserve_exact(
            write_time.len() + CM_HIVE_MUTATION_RECORD_HEADER_BYTES + path.len() + rest.len(),
        )
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    readdressed.extend_from_slice(write_time);
    readdressed.extend_from_slice(header.as_bytes());
    readdressed.extend_from_slice(&path);
    readdressed.extend_from_slice(rest);
    Ok(readdressed)
}

/// One pregranted requester bank. Keep it for the lifetime of the CM connection: dropping it
/// does not unregister its server bank. Only an acknowledged outcome can release a used slot.
pub struct CmMutationBeginAttempts {
    requester: u64,
    server: Option<u64>,
    grant: usize,
    slots: Vec<Slot>,
    clock: WriteClock,
}

/// Owns the exact semantic bytes and complete caller while acquisition is unresolved. Errors
/// never release either. Dropping a detached exchange leaves this attempt in flight; losing a
/// ticket is not permission to submit another request, cancel the writer, or replace authority.
///
/// ```compile_fail
/// use nt_config_client::CmMutationBeginAttempt;
/// fn duplicate<C>(attempt: CmMutationBeginAttempt<C>) { let _ = attempt.clone(); }
/// ```
#[must_use]
pub struct CmMutationBeginAttempt<C> {
    identity: Identity,
    mount: SystemHiveMount,
    server: Option<u64>,
    expected_generation: u64,
    journal: Vec<u8>,
    continuation: Option<C>,
    epoch: u64,
    inflight: Option<CmMutationBeginOperation>,
    submitted: bool,
    acknowledged: bool,
    released: bool,
    outcome: Option<i32>,
    mutation_token: Option<u64>,
}

impl<C> CmMutationBeginAttempt<C> {
    pub fn mount(&self) -> SystemHiveMount {
        self.mount
    }
    pub fn expected_generation(&self) -> u64 {
        self.expected_generation
    }
    pub fn journal(&self) -> &[u8] {
        &self.journal
    }
    pub fn continuation(&self) -> Option<&C> {
        self.continuation.as_ref()
    }
    pub fn server_nonce(&self) -> Option<u64> {
        self.server
    }
    pub fn outcome_status(&self) -> Option<i32> {
        self.outcome
    }
    pub fn is_inflight(&self) -> bool {
        self.inflight.is_some()
    }
    pub fn was_submitted(&self) -> bool {
        self.submitted
    }
    pub fn is_acknowledged(&self) -> bool {
        self.acknowledged
    }
    pub fn is_released(&self) -> bool {
        self.released
    }
}

/// Exact detached request ticket; its identity and epoch must match the retained attempt.
///
/// ```compile_fail
/// use nt_config_client::CmMutationBeginExchange;
/// fn duplicate(exchange: CmMutationBeginExchange) { let _ = exchange.clone(); }
/// ```
#[must_use]
pub struct CmMutationBeginExchange {
    identity: Identity,
    epoch: u64,
    operation: CmMutationBeginOperation,
    live: bool,
    bytes: [u8; REQUEST_BYTES],
}

pub struct CmMutationBeginResponse {
    reply: CmReply,
    bytes: [u8; REPLY_BYTES],
}

impl CmMutationBeginResponse {
    pub fn transport_error(status: i32) -> Self {
        Self {
            reply: CmReply {
                status: if status == STATUS_SUCCESS {
                    STATUS_INVALID_PARAMETER
                } else {
                    status
                },
                information: 0,
                detail0: 0,
                detail1: 0,
            },
            bytes: [0; REPLY_BYTES],
        }
    }
}

/// Acknowledged BEGIN ownership, not a prepared mutation or a completed caller. The server still
/// owns the live upload. No raw token or mutable journal is exposed, and dropping this value does
/// not abort that upload. Consume it with `into_preparation` to retain APPEND/PREPARE progress.
///
/// ```compile_fail
/// use nt_config_client::SystemHiveMutationUpload;
/// fn duplicate<C>(upload: SystemHiveMutationUpload<C>) { let _ = upload.clone(); }
/// ```
#[must_use]
pub struct SystemHiveMutationUpload<C> {
    identity: Identity,
    mount: SystemHiveMount,
    server: u64,
    mutation_token: u64,
    expected_generation: u64,
    journal: Vec<u8>,
    continuation: C,
}

impl<C> SystemHiveMutationUpload<C> {
    pub fn mount(&self) -> SystemHiveMount {
        self.mount
    }
    pub fn expected_generation(&self) -> u64 {
        self.expected_generation
    }
    pub fn journal(&self) -> &[u8] {
        &self.journal
    }
    pub fn continuation(&self) -> &C {
        &self.continuation
    }
}

impl<B: Backend> ConfigClient<B> {
    pub fn exchange_system_hive_mutation_begin(
        &mut self,
        exchange: &CmMutationBeginExchange,
    ) -> CmMutationBeginResponse {
        if !exchange.live {
            return CmMutationBeginResponse::transport_error(STATUS_INVALID_PARAMETER);
        }
        let mut bytes = [0; REPLY_BYTES];
        let reply = self.backend.call(
            opcode::CM_OP_SYSTEM_HIVE_MUTATION_BEGIN,
            &exchange.bytes,
            &mut bytes,
        );
        CmMutationBeginResponse { reply, bytes }
    }
}

impl Default for CmMutationBeginAttempts {
    fn default() -> Self {
        Self::new()
    }
}

impl CmMutationBeginAttempts {
    pub const fn new() -> Self {
        Self {
            requester: 0,
            server: None,
            grant: DEFAULT_SLOTS,
            slots: Vec::new(),
            clock: crate::unknown_time,
        }
    }

    /// Stamp the mutations reserved here with the time `clock` reads when they are encoded.
    pub const fn with_clock(clock: WriteClock) -> Self {
        Self {
            requester: 0,
            server: None,
            grant: DEFAULT_SLOTS,
            slots: Vec::new(),
            clock,
        }
    }

    pub fn with_slot_limit(grant: usize) -> Result<Self, i32> {
        if grant == 0 || grant > MAX_SLOTS {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(Self {
            requester: 0,
            server: None,
            grant,
            slots: Vec::new(),
            clock: crate::unknown_time,
        })
    }

    /// Reserve and encode before any IPC. Failed admission returns the complete caller unchanged.
    pub fn reserve<C>(
        &mut self,
        mount: SystemHiveMount,
        expected_generation: u64,
        mutations: &[SystemHiveMutation<'_>],
        continuation: C,
    ) -> Result<CmMutationBeginAttempt<C>, (i32, C)> {
        let admission = (|| {
            if expected_generation == 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let journal = encode_hive_mutation_journal((self.clock)(), mutations)?;
            u32::try_from(journal.len()).map_err(|_| STATUS_INVALID_PARAMETER)?;
            let vacant = self
                .slots
                .iter()
                .position(|slot| !slot.active && slot.sequence != u64::MAX);
            if vacant.is_none() {
                if self.slots.len() >= self.grant {
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                self.slots
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            }
            let requester = if self.requester == 0 {
                LAST_REQUESTER
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                        last.checked_add(1)
                    })
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?
                    + 1
            } else {
                self.requester
            };
            let index = vacant.unwrap_or(self.slots.len());
            let sequence = vacant.map_or(1, |index| self.slots[index].sequence + 1);
            let slot = Slot {
                sequence,
                active: true,
            };
            self.requester = requester;
            if vacant.is_some() {
                self.slots[index] = slot;
            } else {
                self.slots.push(slot);
            }
            Ok((
                journal,
                Identity {
                    requester,
                    slot: index as u64,
                    sequence,
                },
            ))
        })();
        let (journal, identity) = match admission {
            Ok(value) => value,
            Err(status) => return Err((status, continuation)),
        };
        Ok(CmMutationBeginAttempt {
            identity,
            mount,
            server: self.server,
            expected_generation,
            journal,
            continuation: Some(continuation),
            epoch: 0,
            inflight: None,
            submitted: false,
            acknowledged: false,
            released: false,
            outcome: None,
            mutation_token: None,
        })
    }

    fn validate<C>(&self, attempt: &CmMutationBeginAttempt<C>) -> Result<(), i32> {
        if self.requester == 0
            || self.requester != attempt.identity.requester
            || attempt.released
            || !self
                .slots
                .get(attempt.identity.slot as usize)
                .is_some_and(|slot| slot.active && slot.sequence == attempt.identity.sequence)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(())
    }

    pub fn begin_exchange<C>(
        &self,
        attempt: &mut CmMutationBeginAttempt<C>,
        op: CmMutationBeginOperation,
    ) -> Result<CmMutationBeginExchange, i32> {
        self.validate(attempt)?;
        if attempt.inflight.is_some() || attempt.acknowledged {
            return Err(STATUS_INVALID_PARAMETER);
        }
        match op {
            CmMutationBeginOperation::Query if attempt.server.is_none() && !attempt.submitted => {}
            CmMutationBeginOperation::Begin
                if attempt.server.is_some() && attempt.outcome.is_none() => {}
            CmMutationBeginOperation::Acknowledge
                if attempt.server.is_some()
                    && attempt.submitted
                    && attempt.outcome.is_some()
                    && attempt.mutation_token.is_some() => {}
            _ => return Err(STATUS_INVALID_PARAMETER),
        }
        let epoch = attempt
            .epoch
            .checked_add(1)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let mut request = Request {
            abi_size: REQUEST_BYTES as u16,
            abi_version: CM_ABI_VERSION,
            mount: hive_mount::SYSTEM,
            requester_nonce: attempt.identity.requester,
            ..Request::default()
        };
        request.operation = match op {
            CmMutationBeginOperation::Query => operation::QUERY,
            CmMutationBeginOperation::Begin => operation::BEGIN,
            CmMutationBeginOperation::Acknowledge => operation::ACKNOWLEDGE,
        };
        if op == CmMutationBeginOperation::Query {
            request.slot_count = self.grant as u32;
        } else {
            request.server_nonce = attempt.server.ok_or(STATUS_INVALID_PARAMETER)?;
            request.request_slot = attempt.identity.slot;
            request.request_generation = attempt.identity.sequence;
        }
        if op == CmMutationBeginOperation::Begin {
            request.expected_mount = attempt.mount.wire_identity();
            request.expected_generation = attempt.expected_generation;
            request.semantic_journal_len = attempt.journal.len() as u32;
        } else if op == CmMutationBeginOperation::Acknowledge {
            request.mutation_token = attempt.mutation_token.ok_or(STATUS_INVALID_PARAMETER)?;
        }
        let mut bytes = [0; REQUEST_BYTES];
        bytes.copy_from_slice(request.as_bytes());
        attempt.epoch = epoch;
        attempt.inflight = Some(op);
        if op == CmMutationBeginOperation::Begin {
            attempt.submitted = true;
        }
        Ok(CmMutationBeginExchange {
            identity: attempt.identity,
            epoch,
            operation: op,
            live: true,
            bytes,
        })
    }

    /// Returned transport/protocol errors retain ownership and permit an exact retry. A lost
    /// ticket cannot call this method, so its in-flight epoch remains permanently reserved.
    pub fn complete_exchange<C>(
        &mut self,
        attempt: &mut CmMutationBeginAttempt<C>,
        exchange: &mut CmMutationBeginExchange,
        response: CmMutationBeginResponse,
    ) -> Result<(), i32> {
        self.validate(attempt)?;
        if !exchange.live
            || exchange.identity != attempt.identity
            || exchange.epoch != attempt.epoch
            || attempt.inflight != Some(exchange.operation)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        attempt.inflight = None;
        exchange.live = false;
        if response.reply.status != STATUS_SUCCESS {
            return Err(response.reply.status);
        }
        if response.reply.information as usize != REPLY_BYTES {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let body = Reply::from_bytes(&response.bytes).ok_or(STATUS_INVALID_PARAMETER)?;
        if body.abi_size as usize != REPLY_BYTES
            || body.abi_version != CM_ABI_VERSION
            || body.mount != hive_mount::SYSTEM
            || body.reserved != 0
            || body.server_nonce == 0
            || body.requester_nonce != attempt.identity.requester
            || response.reply.detail0 != body.server_nonce
            || response.reply.detail1 != body.request_generation
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if exchange.operation == CmMutationBeginOperation::Query {
            if body.disposition != disposition::AUTHORITY
                || body.slot_count as usize != self.grant
                || body.request_slot != 0
                || body.request_generation != 0
                || body.outcome_status != 0
                || body.expected_generation != 0
                || body.mutation_token != 0
                || body.semantic_journal_len != 0
                || body.expected_mount != 0
                || self
                    .server
                    .is_some_and(|server| server != body.server_nonce)
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
            self.server = Some(body.server_nonce);
            attempt.server = self.server;
            return Ok(());
        }
        if Some(body.server_nonce) != attempt.server
            || body.request_slot != attempt.identity.slot
            || body.request_generation != attempt.identity.sequence
            || body.slot_count != 0
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        match exchange.operation {
            CmMutationBeginOperation::Begin => {
                if body.disposition != disposition::OUTCOME
                    || body.outcome_status > STATUS_SUCCESS
                    || body.expected_generation != attempt.expected_generation
                    || body.expected_mount != attempt.mount.wire_identity()
                    || body.semantic_journal_len as usize != attempt.journal.len()
                    || (body.outcome_status == STATUS_SUCCESS) != (body.mutation_token != 0)
                {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                attempt.outcome = Some(body.outcome_status);
                attempt.mutation_token = Some(body.mutation_token);
                Ok(())
            }
            CmMutationBeginOperation::Acknowledge => {
                if !matches!(
                    body.disposition,
                    disposition::ACKNOWLEDGED | disposition::ALREADY_ACKNOWLEDGED
                ) || body.outcome_status != 0
                    || body.expected_generation != 0
                    || body.semantic_journal_len != 0
                    || body.mutation_token != 0
                    || body.expected_mount != 0
                {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                attempt.acknowledged = true;
                Ok(())
            }
            CmMutationBeginOperation::Query => unreachable!(),
        }
    }

    /// Release only the BEGIN receipt slot, moving the still-live writer and caller together.
    pub fn take_upload<C>(
        &mut self,
        attempt: &mut CmMutationBeginAttempt<C>,
    ) -> Result<SystemHiveMutationUpload<C>, i32> {
        self.validate(attempt)?;
        if attempt.inflight.is_some()
            || !attempt.acknowledged
            || attempt.outcome != Some(STATUS_SUCCESS)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let server = attempt.server.ok_or(STATUS_INVALID_PARAMETER)?;
        let mutation_token = attempt
            .mutation_token
            .filter(|token| *token != 0)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let continuation = attempt
            .continuation
            .take()
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let journal = core::mem::take(&mut attempt.journal);
        self.slots[attempt.identity.slot as usize].active = false;
        attempt.released = true;
        Ok(SystemHiveMutationUpload {
            identity: attempt.identity,
            mount: attempt.mount,
            server,
            mutation_token,
            expected_generation: attempt.expected_generation,
            journal,
            continuation,
        })
    }

    pub fn take_failure<C>(
        &mut self,
        attempt: &mut CmMutationBeginAttempt<C>,
    ) -> Result<(i32, C), i32> {
        self.validate(attempt)?;
        if attempt.inflight.is_some() || !attempt.acknowledged || attempt.mutation_token != Some(0)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let status = attempt
            .outcome
            .filter(|status| *status != STATUS_SUCCESS)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let continuation = attempt
            .continuation
            .take()
            .ok_or(STATUS_INVALID_PARAMETER)?;
        self.slots[attempt.identity.slot as usize].active = false;
        attempt.released = true;
        Ok((status, continuation))
    }

    pub fn retry_acknowledged_busy<C>(
        &mut self,
        attempt: &mut CmMutationBeginAttempt<C>,
    ) -> Result<(), i32> {
        self.validate(attempt)?;
        if attempt.inflight.is_some()
            || !attempt.acknowledged
            || attempt.outcome != Some(STATUS_DEVICE_BUSY)
            || attempt.mutation_token != Some(0)
            || attempt.continuation.is_none()
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let next = attempt.identity.sequence.checked_add(1)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let slot = &mut self.slots[attempt.identity.slot as usize];
        slot.sequence = next;
        attempt.identity.sequence = next;
        attempt.epoch = 0;
        attempt.submitted = false;
        attempt.acknowledged = false;
        attempt.outcome = None;
        attempt.mutation_token = None;
        Ok(())
    }

    /// Rebase an exact, acknowledged BEGIN that CM rejected before acquiring a writer.
    /// A revision mismatch has no mutation token and therefore cannot have entered upload,
    /// preparation, durable I/O, or publication. The caller must separately revalidate the
    /// retained Key or parent identity before passing a newer observation of the same mount.
    pub fn retry_acknowledged_revision<C>(
        &mut self,
        attempt: &mut CmMutationBeginAttempt<C>,
        mount: SystemHiveMount,
        current_generation: u64,
    ) -> Result<(), i32> {
        self.retry_acknowledged_revision_journal(attempt, mount, current_generation, None)
    }

    /// Retry only after the caller has reread every input that determines its mutation journal.
    /// The replacement is encoded before the attempt changes, so allocation or encoding failure
    /// leaves the exact acknowledged refusal and its continuation available for later retry.
    pub fn retry_acknowledged_revision_with_mutations<C>(
        &mut self,
        attempt: &mut CmMutationBeginAttempt<C>,
        mount: SystemHiveMount,
        current_generation: u64,
        mutations: &[SystemHiveMutation<'_>],
    ) -> Result<(), i32> {
        let journal = encode_hive_mutation_journal((self.clock)(), mutations)?;
        u32::try_from(journal.len()).map_err(|_| STATUS_INVALID_PARAMETER)?;
        self.retry_acknowledged_revision_journal(
            attempt, mount, current_generation, Some(journal),
        )
    }

    /// Retry the same mutation of the same key under the name the key has now. The caller must
    /// have read `path` through the exact lease of that key at `current_generation`.
    pub fn retry_acknowledged_revision_at_path<C>(
        &mut self,
        attempt: &mut CmMutationBeginAttempt<C>,
        mount: SystemHiveMount,
        current_generation: u64,
        path: &str,
    ) -> Result<(), i32> {
        let journal = readdress_journal(&attempt.journal, path)?;
        self.retry_acknowledged_revision_journal(attempt, mount, current_generation, Some(journal))
    }

    fn retry_acknowledged_revision_journal<C>(
        &mut self,
        attempt: &mut CmMutationBeginAttempt<C>,
        mount: SystemHiveMount,
        current_generation: u64,
        replacement_journal: Option<Vec<u8>>,
    ) -> Result<(), i32> {
        self.validate(attempt)?;
        if attempt.inflight.is_some()
            || !attempt.acknowledged
            || attempt.outcome != Some(0xC000_0059u32 as i32)
            || attempt.mutation_token != Some(0)
            || attempt.continuation.is_none()
            || current_generation <= attempt.expected_generation
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if mount != attempt.mount {
            return Err(STATUS_INVALID_HANDLE);
        }
        let next = attempt.identity.sequence.checked_add(1)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let slot = &mut self.slots[attempt.identity.slot as usize];
        slot.sequence = next;
        attempt.identity.sequence = next;
        if let Some(journal) = replacement_journal {
            attempt.journal = journal;
        }
        attempt.expected_generation = current_generation;
        attempt.epoch = 0;
        attempt.submitted = false;
        attempt.acknowledged = false;
        attempt.outcome = None;
        attempt.mutation_token = None;
        Ok(())
    }

    /// Release a caller before BEGIN has entered CM. A QUERY may have granted the persistent
    /// requester bank, but no writer outcome exists and no server slot needs acknowledgement.
    pub fn cancel_unsubmitted<C>(
        &mut self,
        attempt: &mut CmMutationBeginAttempt<C>,
    ) -> Result<C, i32> {
        self.validate(attempt)?;
        if attempt.inflight.is_some()
            || attempt.submitted
            || attempt.acknowledged
            || attempt.outcome.is_some()
            || attempt.mutation_token.is_some()
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let continuation = attempt.continuation.take().ok_or(STATUS_INVALID_PARAMETER)?;
        attempt.journal.clear();
        self.slots[attempt.identity.slot as usize].active = false;
        attempt.released = true;
        Ok(continuation)
    }
}

#[cfg(test)]
mod tests;
