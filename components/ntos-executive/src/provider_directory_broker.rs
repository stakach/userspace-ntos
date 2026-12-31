//! Inline win32k directory-object transport over the canonical executive namespace.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_component_suspension::{
    peer_registry::PeerRoute, LaneDispatchIdentity, NestedChildRedrive, NestedOwnedCompletion,
    NestedOwnedEffectPhase, NestedOwnedEffectRow, NestedOwnedPublicationPhase,
    NestedOwnedPublicationRow, NestedPublicationObservation, NestedRetainedReplyPhase,
};
use nt_object_manager::directory::{plan_directory_entries, DirectoryPackPlan};
use nt_process::native_handle::NativeHandleCaller;
use nt_process::native_handle::NativeThreadProcessReference;
use nt_types::UnicodeString;
use nt_user_host::provider_directory_name::{
    DirectoryNameMetadata, DirectoryNameUploads, DirectoryUploadError, DirectoryUploadOwner,
    DirectoryUploadPhase,
};
use nt_user_host::provider_directory_query::{
    DirectoryQueryError, DirectoryQueryOwner, DirectoryQuerySnapshots,
};
use nt_user_host::canonical_directory_backing::{BackingError, Publication};

use crate::exec_handler::directory_object::{
    CanonicalPublicationReceipt, DirectoryPublishProgress, ReservedProviderDirectoryObject,
};
use crate::answer_retry_gate::RetryGate;
use crate::ExecNtHandler;
use crate::spawn_hosts::shared_ingress::owner::runtime;

const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_OBJECT_NAME_INVALID: u32 = 0xC000_0033;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
const STATUS_CANCELLED: u32 = 0xC000_0120;
const MAX_NAME_UNITS: usize = 1024;
const RETRY_DELAY_100NS: u64 = 1_000_000;
const MAX_DEFINITE_CLOSE_RETRIES: u8 = 8;
/// More than any row's forward phases (publication: start, canonical, rollback, ready, entered,
/// settled; effect: start, canonical, ready, entered, settled).
const PHASES_PER_ROW: usize = 8;
static REDRIVE_ACTIVE: AtomicBool = AtomicBool::new(false);
static RETRY: RetryGate = RetryGate::new();
static NEXT_SCAN: AtomicU64 = AtomicU64::new(0);
static EFFECT_NEXT_SCAN: AtomicU64 = AtomicU64::new(0);
// Diagnostic snapshot only. Timer and nested callbacks can reenter while BROKER is mutably
// borrowed, so the probe publishes at a completed redrive boundary and reads only atomics.
static TOKEN_TWO_PROBE_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_ACTIVE: AtomicBool = AtomicBool::new(false);
static TOKEN_TWO_PROBE_ROUTE: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_ENDPOINT: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_LANE: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_GENERATION: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_EPOCH: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_REPLY: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_WAIT: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_PHASE: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_RETRY: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_CANONICAL_RETRY: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_NO_EFFECT: AtomicU64 = AtomicU64::new(0);
static TOKEN_TWO_PROBE_DEADLINE: AtomicU64 = AtomicU64::new(0);

fn trace_publish_status(token: u64, stage: &[u8], status: u32) {
    if token > 4 && status == 0 { return; }
    crate::print_str(b"[directory-publish] token=");
    crate::print_u64(token);
    crate::print_str(b" stage=");
    crate::print_str(stage);
    crate::print_str(b" status=");
    crate::print_hex_u64(status as u64);
    crate::print_str(b"\n");
}

pub(crate) enum SubmitResult {
    Ready((i32, u64, u64, u64)),
    Deferred,
}

type Owner = DirectoryUploadOwner<PeerRoute, (LaneDispatchIdentity, u64), NativeHandleCaller>;

struct Pending {
    owner: Owner,
    staged: ReservedProviderDirectoryObject,
    phase: PendingPhase,
    publish: Option<PublishWork>,
}

struct PublishWork {
    reply: u64,
    token: u64,
    reference: NativeThreadProcessReference,
    phase: PublishPhase,
    status: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EffectKind { Close, MakeTemporary }

#[derive(Clone, Copy, PartialEq, Eq)]
enum EffectPhase { CanonicalStart, CanonicalPending, ReadyReply, ReplyEntered, Indeterminate }

struct EffectWork {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    reference: NativeThreadProcessReference,
    kind: EffectKind,
    phase: EffectPhase,
    identity: u64,
    status: u32,
    definite_close_retries: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PublishPhase { Start, CanonicalPending, CanonicalRollback, ReadyReply, ReplyEntered }

struct QuerySnapshot {
    entries: Vec<(UnicodeString, UnicodeString)>,
    plan: DirectoryPackPlan,
    next_offset: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingPhase {
    Reserved,
    Publishing,
    Aborted,
    PublishedUnacknowledged,
    Acknowledged,
    EffectUncertain,
}

fn publish_retryable(entry: &Pending) -> bool {
    if entry.phase != PendingPhase::Publishing { return false; }
    let Some(work) = entry.publish.as_ref() else { return false; };
    !matches!(work.phase, PublishPhase::CanonicalPending | PublishPhase::CanonicalRollback)
        || entry.staged.canonical_retryable()
}

struct Broker {
    uploads: DirectoryNameUploads<PeerRoute, (LaneDispatchIdentity, u64), NativeHandleCaller>,
    kinds: Vec<(PeerRoute, LaneDispatchIdentity, u64, bool)>,
    pending: Vec<Pending>,
    effects: Vec<EffectWork>,
    queries:
        DirectoryQuerySnapshots<PeerRoute, LaneDispatchIdentity, NativeHandleCaller, QuerySnapshot>,
    failed_commits: Vec<Owner>,
    next_token: u64,
}

impl Broker {
    const fn new() -> Self {
        Self {
            uploads: DirectoryNameUploads::new(),
            kinds: Vec::new(),
            pending: Vec::new(),
            effects: Vec::new(),
            queries: DirectoryQuerySnapshots::new(),
            failed_commits: Vec::new(),
            next_token: 1,
        }
    }

    fn owner(
        route: PeerRoute,
        dispatch: LaneDispatchIdentity,
        caller: NativeHandleCaller,
        token: u64,
    ) -> Owner {
        DirectoryUploadOwner {
            route,
            dispatch: (dispatch, token),
            caller,
        }
    }

    fn next_token(&mut self) -> Result<u64, u32> {
        let token = self.next_token;
        self.next_token = token.checked_add(1).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(token)
    }

    /// Whether any row waits for the retry gate.
    fn has_timed_work(&self) -> bool {
        self.pending.iter().any(publish_retryable)
            || self.effects.iter().any(|effect| effect.phase != EffectPhase::Indeterminate)
    }

    unsafe fn submit_publish(
        &mut self,
        handler: &mut ExecNtHandler,
        route: PeerRoute,
        dispatch: LaneDispatchIdentity,
        caller: NativeHandleCaller,
        reply: u64,
        token: u64,
        value: u64,
        reserved: u64,
    ) -> SubmitResult {
        if reserved != 0 {
            return SubmitResult::Ready((STATUS_INVALID_PARAMETER as i32, 0, 0, 0));
        }
        let owner = Self::owner(route, dispatch, caller, token);
        let Some(index) = self.pending.iter().position(|entry| {
            entry.owner == owner && entry.staged.value() == value
                && entry.phase == PendingPhase::Reserved && entry.publish.is_none()
        }) else {
            return SubmitResult::Ready((STATUS_INVALID_HANDLE as i32, 0, 0, 0));
        };
        if !matches!(runtime::current_reply(route), Ok(current) if current == reply) {
            return SubmitResult::Ready((STATUS_INVALID_HANDLE as i32, 0, 0, 0));
        }
        let mut reference = match handler.pm.reference_native_requestor(caller) {
            Ok(reference) => reference,
            Err(status) => return SubmitResult::Ready((status as i32, 0, 0, 0)),
        };
        let wait_token = match runtime::next_service_wait_token() {
            Ok(token) => token,
            Err(_) => {
                reference.release(&mut handler.pm)
                    .expect("unsubmitted directory requestor reference");
                return SubmitResult::Ready((STATUS_INSUFFICIENT_RESOURCES as i32, 0, 0, 0));
            }
        };
        if runtime::park_retained_service(route, wait_token).is_err() {
            reference.release(&mut handler.pm)
                .expect("unsubmitted directory requestor reference");
            return SubmitResult::Ready((STATUS_INSUFFICIENT_RESOURCES as i32, 0, 0, 0));
        }
        let idle = !self.has_timed_work();
        self.pending[index].publish = Some(PublishWork {
            reply,
            token: wait_token,
            reference,
            phase: PublishPhase::Start,
            status: 0,
        });
        self.pending[index].phase = PendingPhase::Publishing;
        RETRY.request_added(crate::monotonic_time_100ns(), idle);
        SubmitResult::Deferred
    }

    unsafe fn submit_effect(
        &mut self,
        handler: &mut ExecNtHandler,
        route: PeerRoute,
        dispatch: LaneDispatchIdentity,
        caller: NativeHandleCaller,
        reply: u64,
        op: u64,
        handle: u64,
        m2: u64,
        m3: u64,
    ) -> SubmitResult {
        if m2 != 0 || m3 != 0 {
            return SubmitResult::Ready((STATUS_INVALID_PARAMETER as i32, 0, 0, 0));
        }
        if !matches!(runtime::current_reply(route), Ok(current) if current == reply) {
            return SubmitResult::Ready((STATUS_INVALID_HANDLE as i32, 0, 0, 0));
        }
        let kind = if op == 7 { EffectKind::Close } else { EffectKind::MakeTemporary };
        let access = if kind == EffectKind::MakeTemporary { 0x0001_0000 } else { 0 };
        let identity = match handler.provider_directory_effect_identity(caller, handle, access) {
            Ok(identity) => identity,
            Err(status) => return SubmitResult::Ready((status as i32, 0, 0, 0)),
        };
        if self.effects.iter().any(|work| work.identity == identity) {
            return SubmitResult::Ready((STATUS_INVALID_HANDLE as i32, 0, 0, 0));
        }
        if self.effects.try_reserve(1).is_err() {
            return SubmitResult::Ready((STATUS_INSUFFICIENT_RESOURCES as i32, 0, 0, 0));
        }
        let mut reference = match handler.pm.reference_native_requestor(caller) {
            Ok(reference) => reference,
            Err(status) => return SubmitResult::Ready((status as i32, 0, 0, 0)),
        };
        let token = match runtime::next_service_wait_token() {
            Ok(token) => token,
            Err(_) => {
                reference.release(&mut handler.pm)
                    .expect("unsubmitted directory effect requestor reference");
                return SubmitResult::Ready((STATUS_INSUFFICIENT_RESOURCES as i32, 0, 0, 0));
            }
        };
        if runtime::park_retained_service(route, token).is_err() {
            reference.release(&mut handler.pm)
                .expect("unsubmitted directory effect requestor reference");
            return SubmitResult::Ready((STATUS_INSUFFICIENT_RESOURCES as i32, 0, 0, 0));
        }
        let idle = !self.has_timed_work();
        self.effects.push(EffectWork { route, dispatch, reply, token, reference,
            kind, phase: EffectPhase::CanonicalStart, identity, status: 0,
            definite_close_retries: 0 });
        if kind == EffectKind::Close {
            // The row and Reply already own the detached identity. Consume the exact native
            // handle in this same serialized dispatch, before another thread can reuse its
            // numeric slot while the asynchronous canonical close waits.
            let work = self.effects.last_mut().expect("reserved directory close work");
            match handler.close_provider_directory_native_handle(caller, handle, identity) {
                Ok(()) => work.phase = EffectPhase::CanonicalStart,
                Err(status) => {
                    work.status = status;
                    work.phase = EffectPhase::ReadyReply;
                }
            }
        } else {
            // DELETE was admitted against this exact visible handle above. Begin the owned
            // canonical effect before another thread can close/reuse the numeric handle.
            let work = self.effects.last_mut().expect("reserved directory permanence work");
            match handler.make_temporary_provider_directory_canonical(identity) {
                Ok(Publication::Ready) => {
                    work.phase = if handler.finish_provider_directory_make_temporary(identity).is_ok() {
                        EffectPhase::ReadyReply
                    } else { EffectPhase::Indeterminate };
                }
                Ok(Publication::Pending) => work.phase = EffectPhase::CanonicalPending,
                Err(BackingError::NoEffect(status) | BackingError::Terminal(status)) => {
                    work.status = status;
                    work.phase = EffectPhase::ReadyReply;
                }
                Err(_) => work.phase = EffectPhase::Indeterminate,
            }
        }
        RETRY.request_added(crate::monotonic_time_100ns(), idle);
        SubmitResult::Deferred
    }

    fn query_owner(
        route: PeerRoute,
        dispatch: LaneDispatchIdentity,
        caller: NativeHandleCaller,
        token: u64,
    ) -> DirectoryQueryOwner<PeerRoute, LaneDispatchIdentity, NativeHandleCaller> {
        DirectoryQueryOwner {
            route,
            dispatch,
            caller,
            token,
        }
    }

    fn dispatch(
        &mut self,
        handler: &mut ExecNtHandler,
        route: PeerRoute,
        dispatch: LaneDispatchIdentity,
        caller: NativeHandleCaller,
        op: u64,
        m1: u64,
        m2: u64,
        m3: u64,
    ) -> Result<(u32, u64, u64, u64), u32> {
        match op {
            1 | 2 => {
                let total = usize::try_from(m3).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
                if total == 0 || total > MAX_NAME_UNITS {
                    return Err(STATUS_OBJECT_NAME_INVALID);
                }
                self.kinds
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                let token = self.next_token()?;
                self.uploads
                    .begin(
                        Self::owner(route, dispatch, caller, token),
                        DirectoryNameMetadata {
                            root_directory: m1,
                            attributes: (m2 >> 32) as u32,
                            desired_access: m2 as u32,
                            total_units: total,
                        },
                    )
                    .map_err(upload_status)?;
                // The operation kind is retained separately from the upload metadata.
                self.kinds.push((route, dispatch, token, op == 1));
                Ok((0, token, 0, 0))
            }
            3 => {
                let token = m1;
                let offset = (m2 >> 32) as usize;
                let count = m2 as u32 as usize;
                if count == 0 || count > 4 || token == 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let mut chunk = [0u16; 4];
                for (i, slot) in chunk.iter_mut().take(count).enumerate() {
                    *slot = (m3 >> (i * 16)) as u16;
                    if *slot == 0 || *slot > 0x7f {
                        return Err(STATUS_OBJECT_NAME_INVALID);
                    }
                }
                if count < 4 && m3 >> (count * 16) != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.uploads
                    .append(
                        Self::owner(route, dispatch, caller, token),
                        offset,
                        &chunk[..count],
                    )
                    .map_err(upload_status)?;
                Ok((0, 0, 0, 0))
            }
            16 => {
                // SECURITY_BEGIN(token, length): a self-relative creator descriptor follows.
                let length = usize::try_from(m2).map_err(|_| STATUS_INVALID_PARAMETER)?;
                if m1 == 0 || m3 != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.uploads
                    .begin_security(Self::owner(route, dispatch, caller, m1), length)
                    .map_err(upload_status)?;
                Ok((0, 0, 0, 0))
            }
            17 => {
                // SECURITY_APPEND(token, offset << 32 | count, up to eight packed bytes).
                let offset = (m2 >> 32) as usize;
                let count = m2 as u32 as usize;
                if m1 == 0 || count == 0 || count > 8 || (count < 8 && m3 >> (count * 8) != 0) {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.uploads
                    .append_security(
                        Self::owner(route, dispatch, caller, m1),
                        offset,
                        &m3.to_le_bytes()[..count],
                    )
                    .map_err(upload_status)?;
                Ok((0, 0, 0, 0))
            }
            4 => {
                let token = m1;
                if m2 != 0 || m3 != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let position = self
                    .kinds
                    .iter()
                    .position(|&(r, d, t, _)| r == route && d == dispatch && t == token)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                self.pending
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                self.failed_commits
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                let owner = Self::owner(route, dispatch, caller, token);
                let mut capture = self.uploads.commit(owner).map_err(upload_status)?;
                if token <= 4 {
                    crate::print_str(b"[directory-reserve] token=");
                    crate::print_u64(token);
                    crate::print_str(b" root=");
                    crate::print_hex_u64(capture.root_directory);
                    crate::print_str(b" attrs=");
                    crate::print_hex_u64(capture.attributes as u64);
                    crate::print_str(b" name=");
                    for &unit in &capture.name { crate::print_str(&[unit as u8]); }
                    crate::print_str(b"\n");
                }
                let create = self.kinds.swap_remove(position).3;
                let staged = handler.reserve_provider_directory_object(
                    capture.root_directory,
                    capture.attributes,
                    &capture.name,
                    caller,
                    capture.desired_access,
                    create,
                    capture.security_descriptor.take(),
                );
                let staged = match staged {
                    Ok(staged) => staged,
                    Err(status) => {
                        self.failed_commits.push(owner);
                        return Err(status);
                    }
                };
                let value = staged.value();
                self.pending.push(Pending {
                    owner,
                    staged,
                    phase: PendingPhase::Reserved,
                    publish: None,
                });
                Ok((0, value, 0, 0))
            }
            6 | 8 => {
                if m3 != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let owner = Self::owner(route, dispatch, caller, m1);
                if op == 6 && m2 == 0 && !self.pending.iter().any(|entry| entry.owner == owner) {
                    match self.uploads.phase(owner) {
                        Some(DirectoryUploadPhase::Uploading) => {
                            self.uploads.abort(owner).map_err(upload_status)?;
                            self.kinds
                                .retain(|&(r, d, t, _)| r != route || d != dispatch || t != m1);
                            return Ok((0, 0, 0, 0));
                        }
                        Some(DirectoryUploadPhase::Committed) => {
                            let index = self
                                .failed_commits
                                .iter()
                                .position(|&failed| failed == owner)
                                .ok_or(STATUS_INVALID_HANDLE)?;
                            self.failed_commits.swap_remove(index);
                            self.uploads.retire_definite(owner).map_err(upload_status)?;
                            return Ok((0, 0, 0, 0));
                        }
                        _ => return Err(STATUS_INVALID_HANDLE),
                    }
                }
                let position = self
                    .pending
                    .iter()
                    .position(|entry| entry.owner == owner && entry.staged.value() == m2)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                if op == 8 {
                    if self.pending[position].phase == PendingPhase::Publishing {
                        unsafe { settle_publish_reply(handler, &mut self.pending[position]); }
                    }
                    if self.pending[position].phase != PendingPhase::PublishedUnacknowledged {
                        return Err(STATUS_INVALID_HANDLE);
                    }
                    self.uploads
                        .retire_definite(owner)
                        .expect("acknowledged directory upload remains committed");
                    self.pending[position].phase = PendingPhase::Acknowledged;
                    Ok((0, 0, 0, 0))
                } else {
                    // A failed PUBLISH may resume the provider before background redrive
                    // settles its retained Reply. Only the exact acknowledged Reply can
                    // transition Publishing to Aborted; uncertain work remains owned.
                    if self.pending[position].phase == PendingPhase::Publishing {
                        unsafe { settle_publish_reply(handler, &mut self.pending[position]); }
                    }
                    if !matches!(
                        self.pending[position].phase,
                        PendingPhase::Reserved | PendingPhase::Aborted
                    ) {
                        return Err(STATUS_INVALID_HANDLE);
                    }
                    if self.pending[position].phase == PendingPhase::Reserved
                        && !handler.abort_reserved_provider_directory_object(
                            &mut self.pending[position].staged)
                    {
                        return Err(STATUS_INVALID_HANDLE);
                    }
                    let _entry = self.pending.swap_remove(position);
                    self.uploads
                        .retire_definite(owner)
                        .expect("aborted directory upload remains committed");
                    Ok((0, 0, 0, 0))
                }
            }
            9..=12 => {
                let length = m3 as u32 as usize;
                let context = (m3 >> 32) as u32;
                let restart = op == 10 || op == 12;
                let single = op == 11 || op == 12;
                let entries = handler.snapshot_provider_directory_entries(caller, m1)?;
                let plan = plan_directory_entries(&entries, context, restart, single, m2, length)
                    .map_err(|status| status.raw() as u32)?;
                let query = plan.query();
                let token = if query.written != 0 {
                    let token = self.next_token()?;
                    self.queries
                        .begin(
                            Self::query_owner(route, dispatch, caller, token),
                            QuerySnapshot {
                                entries,
                                plan,
                                next_offset: 0,
                            },
                        )
                        .map_err(query_status)?;
                    token
                } else {
                    0
                };
                let lengths = (u64::from(query.return_length) << 32) | u64::from(query.written);
                Ok((
                    query.status.raw() as u32,
                    token,
                    lengths,
                    u64::from(query.context),
                ))
            }
            13 => {
                let offset = usize::try_from(m2).map_err(|_| STATUS_INVALID_PARAMETER)?;
                let count = usize::try_from(m3).map_err(|_| STATUS_INVALID_PARAMETER)?;
                if m1 == 0 || !(1..=24).contains(&count) {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let owner = Self::query_owner(route, dispatch, caller, m1);
                let snapshot = self.queries.get_mut(owner).map_err(query_status)?;
                let end = offset.checked_add(count).ok_or(STATUS_INVALID_PARAMETER)?;
                if offset != snapshot.next_offset || end > snapshot.plan.query().written as usize {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let mut bytes = [0u8; 24];
                snapshot
                    .plan
                    .read_range(&snapshot.entries, offset, &mut bytes[..count])
                    .map_err(|status| status.raw() as u32)?;
                snapshot.next_offset = end;
                Ok((
                    0,
                    u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
                    u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
                    u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
                ))
            }
            14 => {
                if m1 == 0 || m2 != 0 || m3 != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let owner = Self::query_owner(route, dispatch, caller, m1);
                let snapshot = self.queries.get(owner).map_err(query_status)?;
                if snapshot.next_offset != snapshot.plan.query().written as usize {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.queries.ack(owner).map_err(query_status)?;
                Ok((0, 0, 0, 0))
            }
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }

    fn retire_completed(
        &mut self,
        handler: &mut ExecNtHandler,
        route: PeerRoute,
        dispatch: LaneDispatchIdentity,
    ) {
        for index in (0..self.pending.len()).rev() {
            if self.pending[index].owner.route == route
                && self.pending[index].owner.dispatch.0 == dispatch
            {
                match self.pending[index].phase {
                    PendingPhase::PublishedUnacknowledged => {
                        let owner = self.pending[index].owner;
                        self.uploads
                            .mark_effect_uncertain(owner)
                            .expect("unacknowledged directory publication retains its upload");
                        self.pending[index].phase = PendingPhase::EffectUncertain;
                    }
                    PendingPhase::Publishing | PendingPhase::EffectUncertain => {}
                    phase => {
                        if phase == PendingPhase::Reserved
                            && !handler.abort_reserved_provider_directory_object(
                                &mut self.pending[index].staged)
                        {
                            self.pending[index].phase = PendingPhase::EffectUncertain;
                            continue;
                        }
                        let _entry = self.pending.swap_remove(index);
                    }
                }
            }
        }
        self.kinds
            .retain(|&(r, d, _, _)| r != route || d != dispatch);
        self.failed_commits
            .retain(|owner| owner.route != route || owner.dispatch.0 != dispatch);
        self.queries
            .retire_matching(|owner| owner.route == route && owner.dispatch == dispatch);
        self.uploads.retire_matching(|owner| {
            owner.route == route && owner.dispatch.0 == dispatch
                && !self.pending.iter().any(|entry| entry.owner == owner
                    && matches!(entry.phase, PendingPhase::Publishing | PendingPhase::EffectUncertain))
        });
    }
}

/// Settle the physical publish Reply before accepting the provider's separate ACK or ABORT.
/// A same-owner op 8 or op 6 can arrive before background redrive gets another turn.
unsafe fn settle_publish_reply(handler: &mut ExecNtHandler, entry: &mut Pending) -> bool {
    let Some(work) = entry.publish.as_mut() else { return false; };
    if work.phase != PublishPhase::ReplyEntered { return false; }
    let owner = entry.owner;
    let reply_acknowledged = runtime::reconcile_retained_service_reply(owner.route,
        owner.dispatch.0, work.reply, work.token);
    if !matches!(reply_acknowledged, Ok(true)) {
        return false;
    }
    runtime::retire_stopped_acknowledged_retained_service(owner.route,
        owner.dispatch.0, work.reply, work.token)
        .expect("acknowledged directory service Reply retirement");
    work.reference.release(&mut handler.pm)
        .expect("acknowledged directory requestor reference");
    entry.phase = if work.status == 0 || work.status == 0x4000_0000 {
        PendingPhase::PublishedUnacknowledged
    } else {
        PendingPhase::Aborted
    };
    entry.publish = None;
    true
}

/// Poll one retained provider publication. The shared-ingress Reply is owned
/// by the exact service-wait token until transport ACK, independently of the
/// provider's later directory-upload ACK (op 8).
unsafe fn redrive_one(
    handler: &mut ExecNtHandler,
    observed: &mut Option<(EffectCompletionOwner, NestedPublicationObservation)>,
) -> bool {
    let broker = &mut *core::ptr::addr_of_mut!(BROKER);
    let len = broker.pending.len();
    if len == 0 { return false; }
    let start = (NEXT_SCAN.fetch_add(1, Ordering::Relaxed) as usize) % len;
    let Some(index) = (0..len).map(|offset| (start + offset) % len).find(|&index| {
        publish_retryable(&broker.pending[index])
    }) else { return false; };
    let entry = &mut broker.pending[index];
    let work = entry.publish.as_mut().expect("publishing directory owns Reply");
    let owner = entry.owner;
    if work.phase == PublishPhase::Start {
        if runtime::retained_service_cancelled(owner.route, owner.dispatch.0,
            work.reply, work.token)
        {
            if !handler.abort_reserved_provider_directory_object(&mut entry.staged) {
                return false;
            }
            runtime::acknowledge_retained_service_cancellation(owner.route,
                owner.dispatch.0, work.reply, work.token)
                .expect("cancelled pre-effect directory Reply retirement");
            work.reference.release(&mut handler.pm)
                .expect("cancelled directory requestor reference");
            entry.publish = None;
            entry.phase = PendingPhase::Aborted;
            return true;
        }
        if let Err(status) = work.reference.validate(&handler.pm) {
            if !handler.abort_reserved_provider_directory_object(&mut entry.staged) {
                return false;
            }
            work.status = status;
        } else {
            match handler.publish_provider_directory_object(&mut entry.staged, owner.caller) {
                DirectoryPublishProgress::Ready(status) | DirectoryPublishProgress::Failed(status) => {
                    trace_publish_status(owner.dispatch.1, b"initial", status);
                    work.status = status;
                }
                DirectoryPublishProgress::Pending => {
                    work.phase = PublishPhase::CanonicalPending;
                    return true;
                }
            }
        }
        work.phase = PublishPhase::ReadyReply;
        return true;
    }
    let cancelled = runtime::retained_service_cancelled(owner.route, owner.dispatch.0,
        work.reply, work.token);
    if work.phase == PublishPhase::CanonicalPending && cancelled {
        let result = if entry.staged.canonical_retry_without_effect() {
            if handler.abort_reserved_provider_directory_object(&mut entry.staged) {
                DirectoryPublishProgress::Failed(STATUS_CANCELLED)
            } else { DirectoryPublishProgress::Pending }
        } else {
            handler.canonical_poll_directory_object(&mut entry.staged)
        };
        match result {
            DirectoryPublishProgress::Ready(_) => {
                match handler.rollback_unpublished_directory_open(
                    &mut entry.staged, STATUS_CANCELLED) {
                    DirectoryPublishProgress::Failed(_) => {}
                    DirectoryPublishProgress::Pending => {
                        work.phase = PublishPhase::CanonicalRollback;
                        return true;
                    }
                    DirectoryPublishProgress::Ready(_) => return false,
                }
            }
            DirectoryPublishProgress::Failed(_) => {}
            DirectoryPublishProgress::Pending => return false,
        }
        runtime::acknowledge_retained_service_cancellation(owner.route,
            owner.dispatch.0, work.reply, work.token)
            .expect("cancelled directory Reply after canonical cleanup");
        work.reference.release(&mut handler.pm)
            .expect("cancelled directory requestor reference");
        entry.publish = None;
        entry.phase = PendingPhase::Aborted;
        return true;
    }
    if work.phase == PublishPhase::CanonicalRollback {
        if !cancelled { return false; }
        match handler.canonical_poll_directory_object(&mut entry.staged) {
            DirectoryPublishProgress::Failed(_) => {
                runtime::acknowledge_retained_service_cancellation(owner.route,
                    owner.dispatch.0, work.reply, work.token)
                    .expect("cancelled directory Reply after rollback");
                work.reference.release(&mut handler.pm)
                    .expect("cancelled directory requestor reference");
                entry.publish = None;
                entry.phase = PendingPhase::Aborted;
                return true;
            }
            DirectoryPublishProgress::Pending | DirectoryPublishProgress::Ready(_) => return false,
        }
    }
    if work.phase == PublishPhase::CanonicalPending {
        let before_receipt = handler.canonical_publication_receipt(&entry.staged);
        if entry.staged.canonical_retry_without_effect() {
            if let Err(status) = work.reference.validate(&handler.pm) {
                if !handler.abort_reserved_provider_directory_object(&mut entry.staged) {
                    return false;
                }
                work.status = status;
                work.phase = PublishPhase::ReadyReply;
                return true;
            }
        }
        match handler.poll_provider_directory_object(&mut entry.staged) {
            DirectoryPublishProgress::Ready(status) | DirectoryPublishProgress::Failed(status) => {
                trace_publish_status(owner.dispatch.1, b"poll", status);
                work.status = status;
                work.phase = PublishPhase::ReadyReply;
                return true;
            }
            DirectoryPublishProgress::Pending => {
                let after_receipt = handler.canonical_publication_receipt(&entry.staged);
                let owner = EffectCompletionOwner {
                    route: owner.route, dispatch: owner.dispatch.0,
                    reply: work.reply, token: work.token,
                };
                match (before_receipt, after_receipt) {
                    (Some(CanonicalPublicationReceipt::BusyNoEffect),
                     Some(CanonicalPublicationReceipt::PendingEffect(_))) => return true,
                    (Some(CanonicalPublicationReceipt::BusyNoEffect),
                     Some(CanonicalPublicationReceipt::BusyNoEffect)) => {
                        *observed = Some((owner, NestedPublicationObservation::CertifiedNoEffect));
                    }
                    (Some(CanonicalPublicationReceipt::PendingEffect(before)),
                     Some(CanonicalPublicationReceipt::PendingEffect(after))) if before == after => {
                        *observed = Some((owner, NestedPublicationObservation::PolledPendingEffect));
                    }
                    _ => {}
                }
                return false;
            }
        }
    }
    if cancelled {
        runtime::acknowledge_retained_service_cancellation(owner.route,
            owner.dispatch.0, work.reply, work.token)
            .expect("cancelled directory Reply retirement");
        work.reference.release(&mut handler.pm)
            .expect("cancelled directory requestor reference");
        if work.status == 0 || work.status == 0x4000_0000 {
            broker.uploads.mark_effect_uncertain(owner)
                .expect("published directory retains upload after cancelled Reply");
            entry.phase = PendingPhase::EffectUncertain;
        } else {
            entry.phase = PendingPhase::Aborted;
        }
        entry.publish = None;
        return true;
    }
    if work.phase == PublishPhase::ReadyReply {
        trace_publish_status(owner.dispatch.1, b"reply", work.status);
        if runtime::wake_directory_service(owner.route, owner.dispatch.0,
            work.reply, work.token, work.status as i32).is_err()
            && matches!(runtime::retained_service_reply_not_entered(owner.route,
                owner.dispatch.0, work.reply, work.token), Ok(true))
        {
            return false;
        }
        work.phase = PublishPhase::ReplyEntered;
        return true;
    }
    settle_publish_reply(handler, entry)
}

/// The native close is consumed at most once. Its detached directory identity remains in this
/// row while an Object Manager close is pending, so no name or lease is reused early.
fn retry_definite_close(work: &mut EffectWork) -> bool {
    if work.definite_close_retries >= MAX_DEFINITE_CLOSE_RETRIES {
        work.phase = EffectPhase::Indeterminate;
        return false;
    }
    work.definite_close_retries += 1;
    work.phase = EffectPhase::CanonicalStart;
    true
}

type EffectCompletionOwner = NestedOwnedCompletion<PeerRoute, LaneDispatchIdentity>;
type SelectedEffect = (EffectCompletionOwner, u64);
type EffectSnapshot = NestedOwnedEffectRow<PeerRoute, LaneDispatchIdentity, EffectKind>;
type PublicationReservation = (u64, Option<nt_object_client::PendingDirectoryCallIdentity>);
type PublicationSnapshot = NestedOwnedPublicationRow<
    PeerRoute, LaneDispatchIdentity, (bool, u64), PublicationReservation,
>;

fn effect_completion_owner(work: &EffectWork) -> EffectCompletionOwner {
    EffectCompletionOwner {
        route: work.route, dispatch: work.dispatch, reply: work.reply, token: work.token,
    }
}

/// A phase name is not proof that the native Reply entered: the wait becomes ReplyEntered
/// before the send. Only the exact stored acknowledgement can prove that transition.
unsafe fn effect_reply_phase(owner: EffectCompletionOwner) -> Option<NestedRetainedReplyPhase> {
    runtime::retained_service_reply_owned_phase(
        owner.route, owner.dispatch, owner.reply, owner.token,
    ).ok()
}

unsafe fn effect_snapshot(broker: &Broker) -> Option<Vec<EffectSnapshot>> {
    let mut rows = Vec::new();
    rows.try_reserve_exact(broker.effects.len()).ok()?;
    for work in &broker.effects {
        let owner = effect_completion_owner(work);
        rows.push(EffectSnapshot {
            owner,
            object_identity: work.identity,
            kind: work.kind,
            phase: match work.phase {
                EffectPhase::CanonicalStart => NestedOwnedEffectPhase::CanonicalStart,
                EffectPhase::CanonicalPending => NestedOwnedEffectPhase::CanonicalPending,
                EffectPhase::ReadyReply => NestedOwnedEffectPhase::ReadyReply,
                EffectPhase::ReplyEntered => NestedOwnedEffectPhase::ReplyEntered,
                EffectPhase::Indeterminate => NestedOwnedEffectPhase::Indeterminate,
            },
            reply_phase: effect_reply_phase(owner)?,
        });
    }
    Some(rows)
}

unsafe fn publication_snapshot(
    handler: &ExecNtHandler, broker: &Broker,
) -> Option<Vec<PublicationSnapshot>> {
    if broker.pending.iter().any(|entry| entry.phase == PendingPhase::EffectUncertain) {
        return None;
    }
    let mut rows = Vec::new();
    rows.try_reserve_exact(broker.pending.len()).ok()?;
    for entry in &broker.pending {
        if entry.phase != PendingPhase::Publishing { continue; }
        let work = entry.publish.as_ref()?;
        let owner = EffectCompletionOwner {
            route: entry.owner.route, dispatch: entry.owner.dispatch.0,
            reply: work.reply, token: work.token,
        };
        let receipt = if work.phase == PublishPhase::CanonicalPending {
            handler.canonical_publication_receipt(&entry.staged)
        } else { None };
        let phase = match work.phase {
            PublishPhase::Start => NestedOwnedPublicationPhase::Start,
            PublishPhase::CanonicalPending => match receipt {
                Some(CanonicalPublicationReceipt::BusyNoEffect) =>
                    NestedOwnedPublicationPhase::BusyNoEffect,
                Some(CanonicalPublicationReceipt::PendingEffect(_)) =>
                    NestedOwnedPublicationPhase::PendingEffect,
                None => NestedOwnedPublicationPhase::Indeterminate,
            },
            PublishPhase::CanonicalRollback => NestedOwnedPublicationPhase::Indeterminate,
            PublishPhase::ReadyReply => NestedOwnedPublicationPhase::ReadyReply,
            PublishPhase::ReplyEntered => NestedOwnedPublicationPhase::ReplyEntered,
        };
        let request = match receipt {
            Some(CanonicalPublicationReceipt::PendingEffect(request)) => Some(request),
            _ => None,
        };
        rows.push(PublicationSnapshot {
            owner,
            canonical_reservation: entry.staged.canonical_reservation_key(),
            reservation: (entry.staged.value(), request),
            phase,
            reply_phase: runtime::retained_service_reply_owned_phase(
                owner.route, owner.dispatch, owner.reply, owner.token,
            ).ok()?,
        });
    }
    Some(rows)
}

unsafe fn redrive_effect_one(
    handler: &mut ExecNtHandler,
    polled_pending: &mut Option<SelectedEffect>,
) -> bool {
    let broker = &mut *core::ptr::addr_of_mut!(BROKER);
    let len = broker.effects.len();
    if len == 0 { return false; }
    let start = (EFFECT_NEXT_SCAN.fetch_add(1, Ordering::Relaxed) as usize) % len;
    let Some(index) = (0..len).map(|offset| (start + offset) % len).find(|&index|
        broker.effects[index].phase != EffectPhase::Indeterminate) else { return false; };
    let work = &mut broker.effects[index];
    let cancelled = runtime::retained_service_cancelled(work.route, work.dispatch,
        work.reply, work.token);
    if work.phase == EffectPhase::CanonicalStart {
        if cancelled && work.kind == EffectKind::MakeTemporary {
            runtime::acknowledge_retained_service_cancellation(work.route, work.dispatch,
                work.reply, work.token).expect("cancelled pre-effect make-temporary Reply");
            let mut work = broker.effects.swap_remove(index);
            work.reference.release(&mut handler.pm)
                .expect("cancelled make-temporary requestor reference");
            return true;
        }
        let result = if work.kind == EffectKind::Close {
            handler.release_provider_directory_canonical(work.identity)
        } else {
            handler.make_temporary_provider_directory_canonical(work.identity)
        };
        match result {
            Ok(Publication::Ready) => {
                let local = if work.kind == EffectKind::Close {
                    handler.finish_provider_directory_close(work.identity)
                } else {
                    handler.finish_provider_directory_make_temporary(work.identity)
                };
                if local.is_err() {
                    work.phase = EffectPhase::Indeterminate;
                    return false;
                }
                work.phase = EffectPhase::ReadyReply;
                return true;
            }
            Ok(Publication::Pending) => {
                work.phase = EffectPhase::CanonicalPending;
                return true;
            }
            Err(BackingError::NoEffect(status)) => {
                if work.kind == EffectKind::Close {
                    work.status = status;
                    return retry_definite_close(work);
                }
                work.status = status;
                work.phase = EffectPhase::ReadyReply;
                return true;
            }
            Err(BackingError::Terminal(status)) => {
                if work.kind == EffectKind::Close {
                    work.status = status;
                    return retry_definite_close(work);
                }
                work.status = status;
                work.phase = EffectPhase::ReadyReply;
                return true;
            }
            Err(_) => {
                work.phase = EffectPhase::Indeterminate;
                return false;
            }
        }
    }
    if work.phase == EffectPhase::CanonicalPending {
        let result = if work.kind == EffectKind::Close {
            handler.poll_provider_directory_canonical_close(work.identity)
        } else {
            handler.poll_provider_directory_make_temporary(work.identity)
        };
        match result {
            Ok(Some(Publication::Ready)) => {
                let local = if work.kind == EffectKind::Close {
                    handler.finish_provider_directory_close(work.identity)
                } else {
                    handler.finish_provider_directory_make_temporary(work.identity)
                };
                if local.is_err() {
                    work.phase = EffectPhase::Indeterminate;
                    return false;
                }
                work.phase = EffectPhase::ReadyReply;
                return true;
            }
            Ok(None) | Ok(Some(Publication::Pending)) => {
                *polled_pending = Some((effect_completion_owner(work), work.identity));
                return false;
            }
            Err(BackingError::NoEffect(status)) => {
                if work.kind == EffectKind::Close {
                    work.status = status;
                    return retry_definite_close(work);
                } else {
                    work.status = status;
                    work.phase = EffectPhase::ReadyReply;
                }
                return true;
            }
            Err(BackingError::Terminal(status)) => {
                if work.kind == EffectKind::Close {
                    work.status = status;
                    return retry_definite_close(work);
                }
                work.status = status;
                work.phase = EffectPhase::ReadyReply;
                return true;
            }
            Err(_) => {
                work.phase = EffectPhase::Indeterminate;
                return false;
            }
        }
    }
    if cancelled {
        runtime::acknowledge_retained_service_cancellation(work.route, work.dispatch,
            work.reply, work.token).expect("cancelled terminal directory effect Reply");
        let mut work = broker.effects.swap_remove(index);
        work.reference.release(&mut handler.pm)
            .expect("cancelled terminal directory effect requestor reference");
        return true;
    }
    if work.phase == EffectPhase::ReadyReply {
        if runtime::wake_directory_service(work.route, work.dispatch, work.reply,
            work.token, work.status as i32).is_err()
            && matches!(runtime::retained_service_reply_not_entered(work.route,
                work.dispatch, work.reply, work.token), Ok(true))
        {
            return false;
        }
        work.phase = EffectPhase::ReplyEntered;
        return true;
    }
    if matches!(runtime::reconcile_retained_service_reply(work.route, work.dispatch,
        work.reply, work.token), Ok(true)) {
        runtime::retire_stopped_acknowledged_retained_service(work.route, work.dispatch,
            work.reply, work.token).expect("acknowledged directory effect Reply");
        let mut work = broker.effects.swap_remove(index);
        work.reference.release(&mut handler.pm)
            .expect("acknowledged directory effect requestor reference");
        return true;
    }
    false
}

/// An Object Manager request was answered; its owner need not wait for the retry.
pub(crate) fn object_answered(now: u64) {
    RETRY.wake(now);
}

pub(crate) unsafe fn redrive(handler: *mut ExecNtHandler) -> bool {
    // An empty broker has no row for either pass to advance and no retry deadline to
    // compare, so the clock is not read.
    let empty = {
        let broker = &*core::ptr::addr_of!(BROKER);
        broker.pending.is_empty() && broker.effects.is_empty()
    };
    if handler.is_null() || empty
        || !RETRY.due(crate::monotonic_time_100ns())
    {
        return false;
    }
    trace_redrive_entry(b"outer");
    redrive_nested_ready(handler)
}

pub(crate) unsafe fn redrive_nested_ready(handler: *mut ExecNtHandler) -> bool {
    redrive_nested_ready_outcome(handler) == NestedChildRedrive::Progressed
}

/// The nested parent needs to distinguish a known in-flight close from a no-effect refusal
/// and from an uncertain native effect. Only this broker can attest its exact retained row.
pub(crate) unsafe fn redrive_nested_ready_outcome(
    handler: *mut ExecNtHandler,
) -> NestedChildRedrive {
    if handler.is_null() || REDRIVE_ACTIVE.swap(true, Ordering::AcqRel) {
        return NestedChildRedrive::Uncertain;
    }
    TOKEN_TWO_PROBE_SEQUENCE.fetch_add(1, Ordering::AcqRel);
    TOKEN_TWO_PROBE_ACTIVE.store(false, Ordering::Relaxed);
    trace_redrive_entry(b"nested");
    // A row that becomes ready in this pass (a publication reaching its Reply) acts now. A
    // later pass is time-gated by RETRY, and a parked AddDevice turn whose provider waits
    // on this Reply sees no ready child meanwhile (boot 44975664572). Every row has finitely
    // many forward phases, so the bound is reached only if rows keep progressing; then the
    // rows stay due now for the next nested child step.
    let (bound, before, publications_before) = {
        let broker = &*core::ptr::addr_of!(BROKER);
        let before = effect_snapshot(broker);
        let publications = publication_snapshot(&*handler, broker);
        ((broker.pending.len() + broker.effects.len())
            .saturating_mul(PHASES_PER_ROW + MAX_DEFINITE_CLOSE_RETRIES as usize)
            .saturating_add(1), before, publications)
    };
    let mut polled_pending = None;
    let mut observed_publication = None;
    let pass = nt_hosted_runtime::drive_until_settled(bound,
        || redrive_one(&mut *handler, &mut observed_publication)
            | redrive_effect_one(&mut *handler, &mut polled_pending));
    trace_redrive_entry(b"nested-return");
    let delay = if pass == nt_hosted_runtime::RedrivePass::Exhausted { 0 } else { RETRY_DELAY_100NS };
    RETRY.after_pass(crate::monotonic_time_100ns(), false, delay);
    let (after, publications_after) = {
        let broker = &*core::ptr::addr_of!(BROKER);
        (effect_snapshot(broker), publication_snapshot(&*handler, broker))
    };
    let observed = polled_pending.and_then(|(owner, identity)| {
        before.as_ref()?.iter().any(|row| row.owner == owner
            && row.object_identity == identity
            && row.phase == NestedOwnedEffectPhase::CanonicalPending)
            .then_some(owner)
    });
    publish_token_two_probe();
    TOKEN_TWO_PROBE_SEQUENCE.fetch_add(1, Ordering::Release);
    REDRIVE_ACTIVE.store(false, Ordering::Release);
    trace_token_two_pending(b"redrive", None, u64::from(pass.progressed()), delay);
    crate::service_sec_image::rearm_registered_active_delay_timer_with_handler(&*handler);
    match (before.as_deref(), after.as_deref(),
           publications_before.as_deref(), publications_after.as_deref()) {
        (Some(before), Some(after), Some(publications_before), Some(publications_after)) => {
            if let Some(publication) = observed_publication {
                let outcome = nt_component_suspension::nested_child_redrive_for_owned_publication_rows(
                    pass.progressed(), publications_before, publications_after,
                    Some(publication), before, after,
                );
                if observed.is_none() || outcome == NestedChildRedrive::Uncertain {
                    return outcome;
                }
                let effect = nt_component_suspension::nested_child_redrive_for_owned_effect_rows(
                    pass.progressed(), false, before, after, observed, false,
                );
                return nt_component_suspension::fold_nested_child_redrive(Some(outcome), effect)
                    .unwrap_or(NestedChildRedrive::Uncertain);
            }
            nt_component_suspension::nested_child_redrive_for_owned_effect_rows(
                pass.progressed(), false, before, after, observed,
                !publications_before.is_empty() || !publications_after.is_empty(),
            )
        }
        _ => nt_component_suspension::nested_child_redrive(pass.progressed(), false),
    }
}

fn publish_token_two_probe() {
    let broker = unsafe { &*core::ptr::addr_of!(BROKER) };
    let Some((entry, work)) = broker.pending.iter().find_map(|entry| {
        let work = entry.publish.as_ref()?;
        (entry.owner.dispatch.1 == 2
            && matches!(work.phase, PublishPhase::CanonicalPending | PublishPhase::CanonicalRollback))
            .then_some((entry, work))
    }) else { return; };
    let owner = entry.owner;
    let lane = owner.dispatch.0.lane();
    TOKEN_TWO_PROBE_ROUTE.store(owner.route.badge(), Ordering::Relaxed);
    TOKEN_TWO_PROBE_ENDPOINT.store(owner.route.endpoint(), Ordering::Relaxed);
    TOKEN_TWO_PROBE_LANE.store(u64::from(lane.index), Ordering::Relaxed);
    TOKEN_TWO_PROBE_GENERATION.store(lane.generation, Ordering::Relaxed);
    TOKEN_TWO_PROBE_EPOCH.store(owner.dispatch.0.epoch(), Ordering::Relaxed);
    TOKEN_TWO_PROBE_REPLY.store(work.reply, Ordering::Relaxed);
    TOKEN_TWO_PROBE_WAIT.store(work.token, Ordering::Relaxed);
    TOKEN_TWO_PROBE_PHASE.store(
        u64::from(work.phase == PublishPhase::CanonicalRollback) + 1, Ordering::Relaxed);
    TOKEN_TWO_PROBE_RETRY.store(u64::from(publish_retryable(entry)), Ordering::Relaxed);
    TOKEN_TWO_PROBE_CANONICAL_RETRY.store(
        u64::from(entry.staged.canonical_retryable()), Ordering::Relaxed);
    TOKEN_TWO_PROBE_NO_EFFECT.store(
        u64::from(entry.staged.canonical_retry_without_effect()), Ordering::Relaxed);
    TOKEN_TWO_PROBE_DEADLINE.store(next_deadline().unwrap_or(0), Ordering::Relaxed);
    TOKEN_TWO_PROBE_ACTIVE.store(true, Ordering::Relaxed);
}

/// Bounded diagnostic for the exact pending Harddisk0 publication seen in KVM 46875768826.
/// The route and retained Reply identify the owner; a deadline alone is not authority to retry
/// an uncertain canonical effect. `detail` is caller-specific and never changes scheduling.
pub(crate) fn trace_token_two_pending(
    stage: &[u8], selected: Option<(u64, u64)>, detail0: u64, detail1: u64,
) {
    static REDRIVE_COUNT: AtomicU64 = AtomicU64::new(0);
    static REARM_COUNT: AtomicU64 = AtomicU64::new(0);
    static IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
    static CHILD_COUNT: AtomicU64 = AtomicU64::new(0);
    let sequence = TOKEN_TWO_PROBE_SEQUENCE.load(Ordering::Acquire);
    if sequence & 1 != 0 || !TOKEN_TWO_PROBE_ACTIVE.load(Ordering::Relaxed) { return; }
    let route = TOKEN_TWO_PROBE_ROUTE.load(Ordering::Relaxed);
    let endpoint = TOKEN_TWO_PROBE_ENDPOINT.load(Ordering::Relaxed);
    let lane = TOKEN_TWO_PROBE_LANE.load(Ordering::Relaxed);
    let generation = TOKEN_TWO_PROBE_GENERATION.load(Ordering::Relaxed);
    let epoch = TOKEN_TWO_PROBE_EPOCH.load(Ordering::Relaxed);
    let reply = TOKEN_TWO_PROBE_REPLY.load(Ordering::Relaxed);
    let wait = TOKEN_TWO_PROBE_WAIT.load(Ordering::Relaxed);
    let phase = TOKEN_TWO_PROBE_PHASE.load(Ordering::Relaxed);
    let retry = TOKEN_TWO_PROBE_RETRY.load(Ordering::Relaxed);
    let canonical_retry = TOKEN_TWO_PROBE_CANONICAL_RETRY.load(Ordering::Relaxed);
    let no_effect = TOKEN_TWO_PROBE_NO_EFFECT.load(Ordering::Relaxed);
    let deadline = TOKEN_TWO_PROBE_DEADLINE.load(Ordering::Relaxed);
    if TOKEN_TWO_PROBE_SEQUENCE.load(Ordering::Acquire) != sequence { return; }
    let count = if stage == b"redrive" { &REDRIVE_COUNT }
        else if stage == b"rearm" { &REARM_COUNT }
        else if stage == b"irq" { &IRQ_COUNT }
        else { &CHILD_COUNT };
    if count.fetch_add(1, Ordering::Relaxed) >= 8 { return; }
    let now = crate::monotonic_time_100ns();
    let (selected_deadline, selected_source) = selected.unwrap_or((0, 0));
    crate::print_str(b"[directory-token2-probe] stage="); crate::print_str(stage);
    crate::print_str(b" route/endpoint/lane/gen/epoch/reply/wait/phase/retry/canonical-retry/no-effect/next/now/due/selected/source/physical-source/physical-wake/detail0/detail1=");
    for value in [route, endpoint, lane, generation, epoch, reply, wait, phase, retry,
        canonical_retry, no_effect, deadline, now,
        u64::from(deadline != 0 && deadline <= now),
        selected_deadline, selected_source,
        crate::LAST_REARM_SOURCE.load(Ordering::Relaxed),
        crate::LAST_REARM_AUTHORITY.physical_wake_100ns(),
        detail0, detail1] {
        crate::print_str(b"/"); crate::print_u64(value);
    }
    crate::print_str(b"\n");
}

fn trace_redrive_entry(source: &[u8]) {
    static LAST_TOKEN: AtomicU64 = AtomicU64::new(0);
    static ENTRIES: AtomicU64 = AtomicU64::new(0);
    let broker = unsafe { &*core::ptr::addr_of!(BROKER) };
    let Some((token, phase)) = broker.pending.iter().find_map(|entry|
        entry.publish.as_ref().map(|work| (entry.owner.dispatch.1, work.phase))) else { return; };
    if LAST_TOKEN.swap(token, Ordering::Relaxed) != token {
        ENTRIES.store(0, Ordering::Relaxed);
    }
    let sequence = ENTRIES.fetch_add(1, Ordering::Relaxed) + 1;
    if sequence > 16 && !sequence.is_power_of_two() { return; }
    crate::print_str(b"[directory-redrive] #");
    crate::print_u64(sequence);
    crate::print_str(b" token=");
    crate::print_u64(token);
    crate::print_str(b" source=");
    crate::print_str(source);
    crate::print_str(b" pending=");
    crate::print_u64(broker.pending.len() as u64);
    crate::print_str(b" phase=");
    crate::print_str(match phase {
        PublishPhase::Start => b"start",
        PublishPhase::CanonicalPending => b"canonical-pending",
        PublishPhase::CanonicalRollback => b"canonical-rollback",
        PublishPhase::ReadyReply => b"ready-reply",
        PublishPhase::ReplyEntered => b"reply-entered",
    });
    crate::print_str(b"\n");
}

pub(crate) fn next_deadline() -> Option<u64> {
    unsafe { (&*core::ptr::addr_of!(BROKER)).has_timed_work() }.then(|| RETRY.deadline())
}

/// Includes quarantined owners that have no retry timer. A dormant timer is not proof that
/// a native Reply, requestor pin, or canonical directory lease has been retired.
pub(crate) fn has_outstanding() -> bool {
    unsafe {
        let broker = &*core::ptr::addr_of!(BROKER);
        broker.pending.iter().any(|entry| !matches!(entry.phase,
            PendingPhase::Aborted | PendingPhase::Acknowledged))
            || !broker.effects.is_empty()
    }
}

/// The timer pump already owns one current clock snapshot for all retry sources.
pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}

pub(crate) fn nested_work_ready() -> bool {
    nt_time::first_due([(next_deadline(), ())], crate::monotonic_time_100ns).is_some()
}

fn upload_status(error: DirectoryUploadError) -> u32 {
    match error {
        DirectoryUploadError::InvalidLength
        | DirectoryUploadError::InvalidChunk
        | DirectoryUploadError::WrongOffset
        | DirectoryUploadError::Overflow
        | DirectoryUploadError::Incomplete
        | DirectoryUploadError::InvalidPhase => STATUS_INVALID_PARAMETER,
        DirectoryUploadError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
        DirectoryUploadError::RouteOccupied | DirectoryUploadError::WrongOwner => {
            STATUS_INVALID_HANDLE
        }
    }
}

fn query_status(error: DirectoryQueryError) -> u32 {
    match error {
        DirectoryQueryError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
        DirectoryQueryError::RouteOccupied
        | DirectoryQueryError::WrongOwner
        | DirectoryQueryError::AlreadyAcknowledged => STATUS_INVALID_HANDLE,
    }
}

static mut BROKER: Broker = Broker::new();

pub(crate) unsafe fn dispatch(
    handler: &mut ExecNtHandler,
    route: PeerRoute,
    identity: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    reply_cap: u64,
    op: u64,
    m1: u64,
    m2: u64,
    m3: u64,
) -> SubmitResult {
    let _durable = crate::allocator::enter_durable();
    let result = {
        let broker = &mut *core::ptr::addr_of_mut!(BROKER);
        match op {
            5 => broker.submit_publish(handler, route, identity, caller,
                reply_cap, m1, m2, m3),
            7 | 15 => broker.submit_effect(handler, route, identity, caller,
                reply_cap, op, m1, m2, m3),
            _ => match broker.dispatch(handler, route, identity, caller, op, m1, m2, m3) {
                Ok((status, out1, out2, out3)) =>
                    SubmitResult::Ready((status as i32, out1, out2, out3)),
                Err(status) => SubmitResult::Ready((status as i32, 0, 0, 0)),
            },
        }
    };
    if matches!(result, SubmitResult::Deferred) {
        crate::service_sec_image::rearm_registered_active_delay_timer_with_handler(handler);
    }
    result
}

pub(crate) unsafe fn retire_completed(
    handler: &mut ExecNtHandler,
    route: PeerRoute,
    identity: LaneDispatchIdentity,
) {
    let _durable = crate::allocator::enter_durable();
    (&mut *core::ptr::addr_of_mut!(BROKER)).retire_completed(handler, route, identity);
}
