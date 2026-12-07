//! # `nt-object-client` — the Object Manager client stub
//!
//! An ergonomic Rust API over the Object Manager service ABI. It encodes each
//! call into an `nt-object-abi` request buffer, sends it through a [`Backend`],
//! and decodes the [`ObReply`]. The backend is pluggable: an in-process
//! `DirectBackend` (calling the server directly, for tests / library mode) or a
//! SURT backend (for a real isolated component). This crate itself depends on
//! neither the server nor SURT.

#![no_std]

extern crate alloc;

#[cfg(test)]
mod directory_tests;
#[cfg(test)]
mod file_target_tests;
#[cfg(test)]
mod owned_file_target_tests;
#[cfg(test)]
mod owned_directory_tests;

use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

use bytemuck::Pod;
use nt_object_abi::{
    opcode, ObCloseHandleRequest, ObCreateDirectoryRequest, ObCreateFileHandleRequest,
    ObCreateIoObjectRequest, ObCreateSymbolicLinkRequest, ObDeleteSymbolicLinkExactRequest,
    ObDereferenceObjectRequest, ObLookupPathRequest, ObOpenObjectRequest, ObQueryObjectInfo,
    ObReferenceFileHandleRequest,
    ObReferenceHandleRequest, ObReply, ObDirectoryHandleRequest, ObQueryDirectoryRequest,
    ObCreateSessionNamespaceRequest, ObRetireSessionNamespaceRequest,
};
use nt_status::NtStatus;
use nt_types::{AccessMask, HandleValue, ObjAttrFlags, ObjectId, ObjectTypeId, UnicodeString};

/// A transport that carries one request to the Object Manager and returns the
/// reply. `out_buf` receives any variable-length result payload.
pub trait Backend {
    fn call(&mut self, opcode: u16, in_buf: &[u8], out_buf: &mut [u8]) -> ObReply;
}

/// A submission-aware transport. Once admitted, an unanswered request is an
/// owned effect and must be polled by its exact request identity, never retried.
pub trait OwnedBackend: Backend {
    fn call_owned(&mut self, opcode: u16, in_buf: &[u8], out_buf: &mut [u8])
        -> OwnedCall;
    fn poll_owned(&mut self, request_id: u64, out_buf: &mut [u8]) -> Option<ObReply>;
}

pub enum OwnedCall {
    NoEffect(NtStatus),
    Completed(ObReply),
    Indeterminate(u64),
}

/// Owns the encoded request while a submitted directory create or open awaits its
/// exact terminal response. Dropping it does not authorize replay.
pub struct PendingDirectoryCall {
    client_id: u64,
    request_id: u64,
    create: bool,
    _request: Vec<u8>,
}

/// Exact transport identity of a retained directory create/open request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingDirectoryCallIdentity {
    client_id: u64,
    request_id: u64,
    create: bool,
}

impl PendingDirectoryCall {
    pub const fn identity(&self) -> PendingDirectoryCallIdentity {
        PendingDirectoryCallIdentity {
            client_id: self.client_id,
            request_id: self.request_id,
            create: self.create,
        }
    }
}

pub enum DirectoryOwnedOutcome {
    NoEffect(NtStatus),
    Completed(DirectoryOwnedTerminal),
    Indeterminate(PendingDirectoryCall),
}

pub enum DirectoryOwnedTerminal {
    Success(DirectoryHandleResult),
    Failure(NtStatus),
    /// Transport completed but the server's success packet was incoherent;
    /// the caller must retain ownership rather than assume rollback is safe.
    Incoherent(ObReply),
}

/// Owns the exact namespace request and reply buffer until its terminal completion.
pub struct PendingFileTargetCall {
    client_id: u64,
    request_id: u64,
    _request: Vec<u8>,
    output: RefCell<Vec<u8>>,
}

pub enum FileTargetOwnedOutcome {
    NoEffect(NtStatus),
    Completed(FileTargetOwnedTerminal),
    Indeterminate(PendingFileTargetCall),
}

pub enum FileTargetOwnedTerminal {
    Success(FilePathTarget),
    Failure(NtStatus),
    /// A successful transport reply with an invalid Device identity or suffix.
    Incoherent(ObReply),
}

/// Owns the exact cleanup request until the Object Manager replies. Dropping it
/// does not make an uncertain close or permanence change safe to repeat.
pub struct PendingHandleMutation {
    client_id: u64,
    request_id: u64,
    _request: Vec<u8>,
}

pub enum HandleMutationOutcome {
    NoEffect(NtStatus),
    Completed(HandleMutationTerminal),
    Indeterminate(PendingHandleMutation),
}

pub enum HandleMutationTerminal {
    Success,
    Failure(NtStatus),
    /// The reply claims success but lacks the server's exact empty success shape.
    /// Retain the owner's local resource and quarantine further publication.
    Incoherent(ObReply),
}

/// The Object Manager client.
pub struct ObjectClient<B> {
    backend: B,
    owned_client_id: u64,
    owned_request_state: OwnedRequestState,
}

enum OwnedRequestState { Idle, Pending(u64), Quarantined }

static NEXT_OWNED_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ObjectInfo {
    pub object_id: ObjectId,
    pub type_id: ObjectTypeId,
    pub owner_component: u64,
    pub owner_local_id: u64,
    pub related_object_id: ObjectId,
    pub route_kind: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilePathTarget {
    pub device_object: ObjectId,
    pub remaining_name: Vec<u16>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DirectoryHandleResult {
    pub status: NtStatus,
    pub handle: HandleValue,
    pub created: bool,
}

fn encode_directory_handle(root: Option<HandleValue>, name: &UnicodeString,
    access: AccessMask, attributes: ObjAttrFlags) -> Result<Vec<u8>, NtStatus>
{
    if root.is_some_and(|handle| handle.0 == 0) { return Err(NtStatus::INVALID_HANDLE); }
    let flags = u16::try_from(attributes.bits()).map_err(|_| NtStatus::INVALID_PARAMETER)?;
    let bytes = name.len().checked_mul(2).and_then(|n| u32::try_from(n).ok())
        .ok_or(NtStatus::INVALID_PARAMETER)?;
    if bytes > u16::MAX as u32 { return Err(NtStatus::OBJECT_NAME_INVALID); }
    let req = ObDirectoryHandleRequest { abi_size: size_of::<ObDirectoryHandleRequest>() as u16,
        obj_attributes: flags, desired_access: access.bits(), root_directory: root.map_or(0, |h| h.0),
        name_offset: size_of::<ObDirectoryHandleRequest>() as u32, name_len_bytes: bytes };
    let total = size_of::<ObDirectoryHandleRequest>() + bytes as usize;
    let mut buf = Vec::new();
    buf.try_reserve_exact(total).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    buf.extend_from_slice(bytemuck::bytes_of(&req));
    for unit in name.as_units() { buf.extend_from_slice(&unit.to_le_bytes()); }
    Ok(buf)
}

fn decode_directory_handle(reply: ObReply, create: bool)
    -> Result<DirectoryHandleResult, NtStatus>
{
    let status = NtStatus(reply.status);
    if !status.is_success() { return Err(status); }
    if reply.detail0 == 0 || reply.detail1 > 1 { return Err(NtStatus::INVALID_PARAMETER); }
    if (create && !((status == NtStatus::SUCCESS && reply.detail1 == 1)
        || (status == NtStatus(0x4000_0000) && reply.detail1 == 0)))
        || (!create && (status != NtStatus::SUCCESS || reply.detail1 != 0))
    { return Err(NtStatus::INVALID_PARAMETER); }
    Ok(DirectoryHandleResult { status, handle: HandleValue(reply.detail0), created: reply.detail1 != 0 })
}

fn decode_owned_directory_terminal(reply: ObReply, create: bool) -> DirectoryOwnedTerminal {
    if !NtStatus(reply.status).is_success() {
        return DirectoryOwnedTerminal::Failure(NtStatus(reply.status));
    }
    match decode_directory_handle(reply, create) {
        Ok(result) => DirectoryOwnedTerminal::Success(result),
        Err(_) => DirectoryOwnedTerminal::Incoherent(reply),
    }
}

fn encode_file_target_request(path: &[u16], case_insensitive: bool) -> Result<Vec<u8>, NtStatus> {
    let path_len_bytes = path.len().checked_mul(2)
        .and_then(|bytes| u32::try_from(bytes).ok())
        .ok_or(NtStatus::INVALID_PARAMETER)?;
    let req = ObLookupPathRequest {
        abi_size: size_of::<ObLookupPathRequest>() as u16,
        flags: case_flag(case_insensitive),
        path_offset: size_of::<ObLookupPathRequest>() as u32,
        path_len_bytes,
    };
    let mut request = Vec::new();
    let total = size_of::<ObLookupPathRequest>()
        .checked_add(path_len_bytes as usize).ok_or(NtStatus::INVALID_PARAMETER)?;
    request.try_reserve_exact(total)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    request.extend_from_slice(bytemuck::bytes_of(&req));
    for unit in path { request.extend_from_slice(&unit.to_le_bytes()); }
    Ok(request)
}

fn decode_file_target(reply: ObReply, output: &[u8]) -> Result<FilePathTarget, NtStatus> {
    NtStatus(reply.status).to_result()?;
    if reply.detail0 == 0 || reply.detail1 != 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let bytes = output.get(..reply.information as usize)
        .filter(|bytes| bytes.len() & 1 == 0)
        .ok_or(NtStatus::INVALID_PARAMETER)?;
    if !bytes.is_empty() && bytes[..2] != (b'\\' as u16).to_le_bytes() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let mut remaining_name = Vec::new();
    remaining_name.try_reserve_exact(bytes.len() / 2)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    remaining_name.extend(bytes.chunks_exact(2)
        .map(|word| u16::from_le_bytes([word[0], word[1]])));
    Ok(FilePathTarget { device_object: ObjectId(reply.detail0), remaining_name })
}

fn decode_owned_file_target_terminal(reply: ObReply, output: &[u8]) -> FileTargetOwnedTerminal {
    if !NtStatus(reply.status).is_success() {
        return FileTargetOwnedTerminal::Failure(NtStatus(reply.status));
    }
    if NtStatus(reply.status) != NtStatus::SUCCESS {
        return FileTargetOwnedTerminal::Incoherent(reply);
    }
    match decode_file_target(reply, output) {
        Ok(target) => FileTargetOwnedTerminal::Success(target),
        Err(NtStatus::INSUFFICIENT_RESOURCES) =>
            FileTargetOwnedTerminal::Failure(NtStatus::INSUFFICIENT_RESOURCES),
        Err(_) => FileTargetOwnedTerminal::Incoherent(reply),
    }
}

fn decode_handle_mutation_terminal(reply: ObReply) -> HandleMutationTerminal {
    let status = NtStatus(reply.status);
    if !status.is_success() {
        return HandleMutationTerminal::Failure(status);
    }
    if status == NtStatus::SUCCESS && reply.information == 0
        && reply.detail0 == 0 && reply.detail1 == 0 {
        HandleMutationTerminal::Success
    } else {
        HandleMutationTerminal::Incoherent(reply)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DirectoryQueryResult {
    pub status: NtStatus,
    pub context: u32,
    pub return_length: u32,
    pub written: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SessionNamespace {
    pub session: ObjectId,
    pub windows: ObjectId,
    pub base_named_objects: ObjectId,
}

impl<B: Backend> ObjectClient<B> {
    pub fn create_session_namespace(&mut self, session_id: u32) -> Result<SessionNamespace, NtStatus> {
        let req = ObCreateSessionNamespaceRequest {
            abi_size: size_of::<ObCreateSessionNamespaceRequest>() as u16,
            reserved: 0,
            session_id,
        };
        let mut bno = [0u8; 8];
        let reply = self.backend.call(opcode::OB_OP_CREATE_SESSION_NAMESPACE,
            bytemuck::bytes_of(&req), &mut bno);
        NtStatus(reply.status).to_result()?;
        let bno = u64::from_le_bytes(bno);
        if reply.detail0 == 0 || reply.detail1 == 0 || reply.information != 8 || bno == 0 {
            return Err(NtStatus::INVALID_HANDLE);
        }
        Ok(SessionNamespace { session: ObjectId(reply.detail0), windows: ObjectId(reply.detail1),
            base_named_objects: ObjectId(bno) })
    }

    pub fn retire_session_namespace_exact(
        &mut self,
        session_id: u32,
        owned: SessionNamespace,
    ) -> Result<(), NtStatus> {
        let req = ObRetireSessionNamespaceRequest {
            abi_size: size_of::<ObRetireSessionNamespaceRequest>() as u16,
            reserved: 0,
            session_id,
            session_object_id: owned.session.0,
            windows_object_id: owned.windows.0,
            base_named_objects_id: owned.base_named_objects.0,
        };
        let reply = self.backend.call(opcode::OB_OP_RETIRE_SESSION_NAMESPACE_EXACT,
            bytemuck::bytes_of(&req), &mut []);
        NtStatus(reply.status).to_result()
    }

    pub fn create_directory_handle(&mut self, root: Option<HandleValue>, name: &UnicodeString,
        access: AccessMask, attributes: ObjAttrFlags) -> Result<DirectoryHandleResult, NtStatus>
    {
        self.directory_handle(root, name, access, attributes, true)
    }

    pub fn open_directory_handle(&mut self, root: Option<HandleValue>, name: &UnicodeString,
        access: AccessMask, attributes: ObjAttrFlags) -> Result<HandleValue, NtStatus>
    {
        self.directory_handle(root, name, access, attributes, false).map(|result| result.handle)
    }

    fn directory_handle(&mut self, root: Option<HandleValue>, name: &UnicodeString,
        access: AccessMask, attributes: ObjAttrFlags, create: bool)
        -> Result<DirectoryHandleResult, NtStatus>
    {
        let buf = encode_directory_handle(root, name, access, attributes)?;
        let op = if create { opcode::OB_OP_CREATE_DIRECTORY_HANDLE } else { opcode::OB_OP_OPEN_DIRECTORY_HANDLE };
        let reply = self.backend.call(op, &buf, &mut []);
        decode_directory_handle(reply, create)
    }

    /// The returned context must be committed by the native adapter only after
    /// successful output delivery. No caller pointer is dereferenced here.
    pub fn query_directory(&mut self, handle: HandleValue, context: u32, restart: bool,
        single: bool, output_base: u64, output: &mut [u8]) -> Result<DirectoryQueryResult, NtStatus>
    {
        let length = u32::try_from(output.len()).map_err(|_| NtStatus::INVALID_PARAMETER)?;
        let req = ObQueryDirectoryRequest { abi_size: size_of::<ObQueryDirectoryRequest>() as u16,
            restart_scan: u8::from(restart), return_single_entry: u8::from(single), context,
            handle: handle.0, output_base, buffer_length: length, reserved: 0 };
        let reply = self.backend.call(opcode::OB_OP_QUERY_DIRECTORY, bytemuck::bytes_of(&req), output);
        let status = NtStatus(reply.status);
        // BUFFER_TOO_SMALL and NO_MORE_ENTRIES are complete enumeration results,
        // unlike malformed packets or a transport too short for the request.
        if status != NtStatus::SUCCESS && status != NtStatus(0x105)
            && status != NtStatus::BUFFER_TOO_SMALL
            && status != NtStatus(0x8000_001a_u32 as i32) { return Err(status); }
        let next = u32::try_from(reply.detail0).map_err(|_| NtStatus::INVALID_PARAMETER)?;
        let returned = u32::try_from(reply.detail1).map_err(|_| NtStatus::INVALID_PARAMETER)?;
        if reply.information > length || returned < 32 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let valid = if status.is_success() {
            let start = if restart { 0 } else { context };
            let count = next.checked_sub(start).ok_or(NtStatus::INVALID_PARAMETER)?;
            // Every entry needs a 32-byte record and two UTF-16 terminators,
            // in addition to the final zero record. Bound cursor claims even
            // when the transport returns malformed success metadata.
            let minimum = 32 + u64::from(count) * 36;
            u64::from(returned) >= minimum
                && if count == 0 {
                    status == NtStatus(0x105) && !single && returned == 32
                        && reply.information == if length >= 32 { 32 } else { 0 }
                } else {
                    returned == reply.information
                        && (!single || (status == NtStatus::SUCCESS && count == 1))
                }
        } else if status == NtStatus::BUFFER_TOO_SMALL {
            single && next == context && reply.information == 0
                && returned > length && returned >= 68
        } else {
            next == context && returned == 32
                && reply.information == if length >= 32 { 32 } else { 0 }
        };
        if !valid { return Err(NtStatus::INVALID_PARAMETER); }
        Ok(DirectoryQueryResult { status,
            context: next,
            return_length: returned,
            written: reply.information })
    }

    /// Wrap a transport backend.
    pub fn new(backend: B) -> Self {
        let owned_client_id = NEXT_OWNED_CLIENT_ID.try_update(
            Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1),
        ).expect("object client identity exhausted");
        Self { backend, owned_client_id, owned_request_state: OwnedRequestState::Idle }
    }

    /// Access the backend (e.g. to reach the server in `DirectBackend`).
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Liveness check.
    pub fn ping(&mut self) -> NtStatus {
        NtStatus(self.backend.call(opcode::OB_OP_PING, &[], &mut []).status)
    }

    /// Open an object by path, returning a handle.
    pub fn open(
        &mut self,
        path: &str,
        desired_access: AccessMask,
        expected_type: Option<ObjectTypeId>,
        case_insensitive: bool,
    ) -> Result<HandleValue, NtStatus> {
        let units = utf16(path);
        let req = ObOpenObjectRequest {
            abi_size: size_of::<ObOpenObjectRequest>() as u16,
            flags: case_flag(case_insensitive),
            desired_access: desired_access.bits(),
            expected_type: expected_type.map_or(0, |t| t.0 as u64),
            path_offset: size_of::<ObOpenObjectRequest>() as u32,
            path_len_bytes: byte_len(&units),
        };
        let buf = pack(&req, &units);
        let r = self.backend.call(opcode::OB_OP_OPEN_OBJECT, &buf, &mut []);
        NtStatus(r.status).to_result()?;
        Ok(HandleValue(r.detail0))
    }

    /// Close a handle.
    pub fn close_handle(&mut self, handle: HandleValue) -> Result<(), NtStatus> {
        let req = ObCloseHandleRequest {
            abi_size: size_of::<ObCloseHandleRequest>() as u16,
            _reserved: 0,
            _reserved2: 0,
            handle: handle.0,
        };
        let buf = bytemuck::bytes_of(&req).to_vec();
        let r = self.backend.call(opcode::OB_OP_CLOSE_HANDLE, &buf, &mut []);
        NtStatus(r.status).to_result()
    }

    /// Clear permanence through a DELETE-authorized handle. The object remains
    /// named until its final handle closes.
    pub fn make_temporary(&mut self, handle: HandleValue) -> Result<(), NtStatus> {
        self.mutate_directory_permanence(handle, opcode::OB_OP_MAKE_TEMPORARY)
    }

    /// Publish a directory name permanently through a DELETE-authorized handle.
    /// Native privilege checks remain with the executive's captured subject.
    pub fn make_permanent(&mut self, handle: HandleValue) -> Result<(), NtStatus> {
        self.mutate_directory_permanence(handle, opcode::OB_OP_MAKE_PERMANENT)
    }

    fn mutate_directory_permanence(&mut self, handle: HandleValue, op: u16)
        -> Result<(), NtStatus>
    {
        let req = ObCloseHandleRequest {
            abi_size: size_of::<ObCloseHandleRequest>() as u16,
            _reserved: 0,
            _reserved2: 0,
            handle: handle.0,
        };
        let reply = self.backend.call(op, bytemuck::bytes_of(&req), &mut []);
        NtStatus(reply.status).to_result()
    }

    /// Take a persistent, client-scoped object reference through `handle`.
    /// Returns the object id and an opaque token that must be released with
    /// [`dereference_object`](Self::dereference_object).
    pub fn reference_handle(
        &mut self,
        handle: HandleValue,
        expected_type: Option<ObjectTypeId>,
        desired_access: AccessMask,
    ) -> Result<(ObjectId, u64), NtStatus> {
        let req = ObReferenceHandleRequest {
            abi_size: size_of::<ObReferenceHandleRequest>() as u16,
            _reserved: 0,
            desired_access: desired_access.bits(),
            expected_type: expected_type.map_or(0, |ty| ty.0 as u64),
            handle: handle.0,
        };
        let r = self.backend.call(
            opcode::OB_OP_REFERENCE_HANDLE,
            bytemuck::bytes_of(&req),
            &mut [],
        );
        NtStatus(r.status).to_result()?;
        Ok((ObjectId(r.detail0), r.detail1))
    }

    /// Release a persistent object reference token owned by this client.
    pub fn dereference_object(&mut self, reference_id: u64) -> Result<(), NtStatus> {
        let req = ObDereferenceObjectRequest {
            abi_size: size_of::<ObDereferenceObjectRequest>() as u16,
            _reserved: 0,
            _reserved2: 0,
            reference_id,
        };
        let r = self.backend.call(
            opcode::OB_OP_DEREFERENCE_OBJECT,
            bytemuck::bytes_of(&req),
            &mut [],
        );
        NtStatus(r.status).to_result()
    }

    /// Resolve a path to an object id (no handle opened).
    pub fn lookup(&mut self, path: &str, case_insensitive: bool) -> Result<ObjectId, NtStatus> {
        let units = utf16(path);
        let req = ObLookupPathRequest {
            abi_size: size_of::<ObLookupPathRequest>() as u16,
            flags: case_flag(case_insensitive),
            path_offset: size_of::<ObLookupPathRequest>() as u32,
            path_len_bytes: byte_len(&units),
        };
        let buf = pack(&req, &units);
        let r = self.backend.call(opcode::OB_OP_LOOKUP_PATH, &buf, &mut []);
        NtStatus(r.status).to_result()?;
        Ok(ObjectId(r.detail0))
    }

    /// Resolve a Device identity and untouched filesystem suffix in one namespace traversal.
    pub fn resolve_file_target(
        &mut self,
        path: &[u16],
        case_insensitive: bool,
    ) -> Result<FilePathTarget, NtStatus> {
        let buf = encode_file_target_request(path, case_insensitive)?;
        let mut out = vec![0u8; 4096];
        let reply = self
            .backend
            .call(opcode::OB_OP_RESOLVE_FILE_TARGET, &buf, &mut out);
        decode_file_target(reply, &out)
    }

    /// Delete a named object from its parent directory. This unlinks the namespace route; outstanding
    /// references stay governed by the Object Manager store.
    pub fn delete_object(&mut self, path: &str, case_insensitive: bool) -> Result<(), NtStatus> {
        let units = utf16(path);
        let req = ObLookupPathRequest {
            abi_size: size_of::<ObLookupPathRequest>() as u16,
            flags: case_flag(case_insensitive),
            path_offset: size_of::<ObLookupPathRequest>() as u32,
            path_len_bytes: byte_len(&units),
        };
        let buf = pack(&req, &units);
        let r = self
            .backend
            .call(opcode::OB_OP_DELETE_OBJECT, &buf, &mut []);
        NtStatus(r.status).to_result()
    }

    /// Unlink a symbolic link only if the name still identifies the link this
    /// client created. A replacement at the same path is left intact.
    pub fn delete_symbolic_link_exact(
        &mut self,
        path: &str,
        expected: ObjectId,
        case_insensitive: bool,
    ) -> Result<(), NtStatus> {
        if expected.0 == 0 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let units = utf16(path);
        let req = ObDeleteSymbolicLinkExactRequest {
            abi_size: size_of::<ObDeleteSymbolicLinkExactRequest>() as u16,
            flags: case_flag(case_insensitive),
            _reserved: 0,
            expected_object_id: expected.0,
            path_offset: size_of::<ObDeleteSymbolicLinkExactRequest>() as u32,
            path_len_bytes: byte_len(&units),
        };
        let buf = pack(&req, &units);
        let reply = self.backend.call(opcode::OB_OP_DELETE_SYMBOLIC_LINK_EXACT, &buf, &mut []);
        NtStatus(reply.status).to_result()
    }

    /// Resolve a path and return its object/routing metadata.
    pub fn query_object(
        &mut self,
        path: &str,
        case_insensitive: bool,
    ) -> Result<ObjectInfo, NtStatus> {
        let units = utf16(path);
        let req = ObLookupPathRequest {
            abi_size: size_of::<ObLookupPathRequest>() as u16,
            flags: case_flag(case_insensitive),
            path_offset: size_of::<ObLookupPathRequest>() as u32,
            path_len_bytes: byte_len(&units),
        };
        let buf = pack(&req, &units);
        let mut out = vec![0u8; size_of::<ObQueryObjectInfo>()];
        let r = self
            .backend
            .call(opcode::OB_OP_QUERY_OBJECT, &buf, &mut out);
        NtStatus(r.status).to_result()?;
        if r.information as usize != size_of::<ObQueryObjectInfo>() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let info = bytemuck::try_pod_read_unaligned::<ObQueryObjectInfo>(&out)
            .map_err(|_| NtStatus::INVALID_PARAMETER)?;
        Ok(ObjectInfo {
            object_id: ObjectId(info.object_id),
            type_id: ObjectTypeId(info.type_id as u32),
            owner_component: info.owner_component,
            owner_local_id: info.owner_local_id,
            related_object_id: ObjectId(info.related_object_id),
            route_kind: info.route_kind,
        })
    }

    /// Create a directory at `path`, returning its object id.
    pub fn create_directory(&mut self, path: &str, permanent: bool) -> Result<ObjectId, NtStatus> {
        let units = utf16(path);
        let req = ObCreateDirectoryRequest {
            abi_size: size_of::<ObCreateDirectoryRequest>() as u16,
            obj_attributes: perm_flag(permanent),
            desired_access: 0,
            path_offset: size_of::<ObCreateDirectoryRequest>() as u32,
            path_len_bytes: byte_len(&units),
        };
        let buf = pack(&req, &units);
        let r = self
            .backend
            .call(opcode::OB_OP_CREATE_DIRECTORY, &buf, &mut []);
        NtStatus(r.status).to_result()?;
        Ok(ObjectId(r.detail0))
    }

    /// Create a typed driver object at `path`.
    pub fn create_driver(
        &mut self,
        path: &str,
        owner_component: u64,
        owner_local_id: u64,
        permanent: bool,
    ) -> Result<ObjectId, NtStatus> {
        self.create_io_object(
            opcode::OB_OP_CREATE_DRIVER,
            path,
            owner_component,
            owner_local_id,
            permanent,
        )
    }

    /// Create a typed device object at `path`.
    pub fn create_device(
        &mut self,
        path: &str,
        owner_component: u64,
        owner_local_id: u64,
        permanent: bool,
    ) -> Result<ObjectId, NtStatus> {
        self.create_io_object(
            opcode::OB_OP_CREATE_DEVICE,
            path,
            owner_component,
            owner_local_id,
            permanent,
        )
    }

    /// Create an unnamed routed File object for `device_object` and open a handle
    /// for this Object Manager client.
    pub fn create_file_handle(
        &mut self,
        owner_component: u64,
        owner_local_id: u64,
        device_object: ObjectId,
        desired_access: AccessMask,
    ) -> Result<(ObjectId, HandleValue), NtStatus> {
        let req = ObCreateFileHandleRequest {
            abi_size: size_of::<ObCreateFileHandleRequest>() as u16,
            _reserved: 0,
            desired_access: desired_access.bits(),
            owner_component,
            owner_local_id,
            device_object: device_object.0,
        };
        let buf = bytemuck::bytes_of(&req).to_vec();
        let r = self
            .backend
            .call(opcode::OB_OP_CREATE_FILE_HANDLE, &buf, &mut []);
        NtStatus(r.status).to_result()?;
        Ok((ObjectId(r.detail0), HandleValue(r.detail1)))
    }

    /// Reference a File object by handle in this Object Manager client's handle table.
    pub fn reference_file_handle(
        &mut self,
        handle: HandleValue,
        desired_access: AccessMask,
    ) -> Result<ObjectId, NtStatus> {
        let req = ObReferenceFileHandleRequest {
            abi_size: size_of::<ObReferenceFileHandleRequest>() as u16,
            _reserved: 0,
            desired_access: desired_access.bits(),
            handle: handle.0,
        };
        let buf = bytemuck::bytes_of(&req).to_vec();
        let r = self
            .backend
            .call(opcode::OB_OP_REFERENCE_FILE_HANDLE, &buf, &mut []);
        NtStatus(r.status).to_result()?;
        Ok(ObjectId(r.detail0))
    }

    /// Create a symbolic link `link` → `target`.
    pub fn create_symbolic_link(
        &mut self,
        link: &str,
        target: &str,
        permanent: bool,
    ) -> Result<ObjectId, NtStatus> {
        let l = utf16(link);
        let t = utf16(target);
        let hdr = size_of::<ObCreateSymbolicLinkRequest>();
        let req = ObCreateSymbolicLinkRequest {
            abi_size: hdr as u16,
            obj_attributes: perm_flag(permanent),
            desired_access: 0,
            link_offset: hdr as u32,
            link_len_bytes: byte_len(&l),
            target_offset: (hdr + l.len() * 2) as u32,
            target_len_bytes: byte_len(&t),
        };
        let mut buf = bytemuck::bytes_of(&req).to_vec();
        push_units(&mut buf, &l);
        push_units(&mut buf, &t);
        let r = self
            .backend
            .call(opcode::OB_OP_CREATE_SYMBOLIC_LINK, &buf, &mut []);
        NtStatus(r.status).to_result()?;
        Ok(ObjectId(r.detail0))
    }

    /// Atomically create a link or open the same canonical link under OBJ_OPENIF.
    /// The returned identity belongs to the link itself, rather than its target.
    pub fn create_or_open_symbolic_link(
        &mut self,
        link: &str,
        target: &str,
        permanent: bool,
        open_if: bool,
        case_insensitive: bool,
    ) -> Result<(ObjectId, bool), NtStatus> {
        let l = utf16(link);
        let t = utf16(target);
        let hdr = size_of::<ObCreateSymbolicLinkRequest>();
        let mut attributes = perm_flag(permanent);
        if open_if {
            attributes |= ObjAttrFlags::OPEN_IF.bits() as u16;
        }
        if case_insensitive {
            attributes |= ObjAttrFlags::CASE_INSENSITIVE.bits() as u16;
        }
        let req = ObCreateSymbolicLinkRequest {
            abi_size: hdr as u16,
            obj_attributes: attributes,
            desired_access: 0,
            link_offset: hdr as u32,
            link_len_bytes: byte_len(&l),
            target_offset: (hdr + l.len() * 2) as u32,
            target_len_bytes: byte_len(&t),
        };
        let mut buf = bytemuck::bytes_of(&req).to_vec();
        push_units(&mut buf, &l);
        push_units(&mut buf, &t);
        let response = self
            .backend
            .call(opcode::OB_OP_CREATE_SYMBOLIC_LINK, &buf, &mut []);
        let status = NtStatus(response.status);
        status.to_result()?;
        if response.detail0 == 0 || !matches!(status, NtStatus::SUCCESS | NtStatus::OBJECT_NAME_EXISTS) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok((ObjectId(response.detail0), status == NtStatus::OBJECT_NAME_EXISTS))
    }

    fn create_io_object(
        &mut self,
        opcode: u16,
        path: &str,
        owner_component: u64,
        owner_local_id: u64,
        permanent: bool,
    ) -> Result<ObjectId, NtStatus> {
        let units = utf16(path);
        let req = ObCreateIoObjectRequest {
            abi_size: size_of::<ObCreateIoObjectRequest>() as u16,
            obj_attributes: perm_flag(permanent),
            desired_access: 0,
            owner_component,
            owner_local_id,
            path_offset: size_of::<ObCreateIoObjectRequest>() as u32,
            path_len_bytes: byte_len(&units),
        };
        let buf = pack(&req, &units);
        let r = self.backend.call(opcode, &buf, &mut []);
        NtStatus(r.status).to_result()?;
        Ok(ObjectId(r.detail0))
    }

    /// Query a symbolic link's target (as UTF-16 code units).
    pub fn query_symbolic_link(
        &mut self,
        path: &str,
        case_insensitive: bool,
    ) -> Result<Vec<u16>, NtStatus> {
        let units = utf16(path);
        let req = ObLookupPathRequest {
            abi_size: size_of::<ObLookupPathRequest>() as u16,
            flags: case_flag(case_insensitive),
            path_offset: size_of::<ObLookupPathRequest>() as u32,
            path_len_bytes: byte_len(&units),
        };
        let buf = pack(&req, &units);
        let mut out = vec![0u8; 2048];
        let r = self
            .backend
            .call(opcode::OB_OP_QUERY_SYMBOLIC_LINK, &buf, &mut out);
        NtStatus(r.status).to_result()?;
        let n = r.information as usize;
        let bytes = out.get(..n).ok_or(NtStatus::INVALID_PARAMETER)?;
        Ok(bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect())
    }
}

impl<B: OwnedBackend> ObjectClient<B> {
    pub fn resolve_file_target_owned(&mut self, path: &[u16], case_insensitive: bool)
        -> FileTargetOwnedOutcome
    {
        if !matches!(self.owned_request_state, OwnedRequestState::Idle) {
            return FileTargetOwnedOutcome::NoEffect(NtStatus::DEVICE_BUSY);
        }
        let request = match encode_file_target_request(path, case_insensitive) {
            Ok(request) => request,
            Err(status) => return FileTargetOwnedOutcome::NoEffect(status),
        };
        let mut output = Vec::new();
        if output.try_reserve_exact(4096).is_err() {
            return FileTargetOwnedOutcome::NoEffect(NtStatus::INSUFFICIENT_RESOURCES);
        }
        output.resize(4096, 0);
        match self.backend.call_owned(opcode::OB_OP_RESOLVE_FILE_TARGET, &request, &mut output) {
            OwnedCall::NoEffect(status) => FileTargetOwnedOutcome::NoEffect(status),
            OwnedCall::Completed(reply) => {
                let terminal = decode_owned_file_target_terminal(reply, &output);
                if matches!(terminal, FileTargetOwnedTerminal::Incoherent(_)) {
                    self.owned_request_state = OwnedRequestState::Quarantined;
                }
                FileTargetOwnedOutcome::Completed(terminal)
            }
            OwnedCall::Indeterminate(request_id) => {
                self.owned_request_state = OwnedRequestState::Pending(request_id);
                FileTargetOwnedOutcome::Indeterminate(PendingFileTargetCall {
                    client_id: self.owned_client_id, request_id, _request: request,
                    output: RefCell::new(output),
                })
            }
        }
    }

    pub fn poll_file_target_owned(&mut self, pending: &PendingFileTargetCall)
        -> Option<FileTargetOwnedTerminal>
    {
        if pending.client_id != self.owned_client_id
            || !matches!(self.owned_request_state,
                OwnedRequestState::Pending(id) if id == pending.request_id) { return None; }
        let mut output = pending.output.borrow_mut();
        let reply = self.backend.poll_owned(pending.request_id, &mut output[..])?;
        let terminal = decode_owned_file_target_terminal(reply, &output[..]);
        self.owned_request_state = if matches!(terminal, FileTargetOwnedTerminal::Incoherent(_)) {
            OwnedRequestState::Quarantined
        } else {
            OwnedRequestState::Idle
        };
        Some(terminal)
    }

    pub fn create_directory_handle_owned(&mut self, root: Option<HandleValue>,
        name: &UnicodeString, access: AccessMask, attributes: ObjAttrFlags)
        -> DirectoryOwnedOutcome
    {
        self.directory_handle_owned(root, name, access, attributes, true)
    }

    pub fn open_directory_handle_owned(&mut self, root: Option<HandleValue>,
        name: &UnicodeString, access: AccessMask, attributes: ObjAttrFlags)
        -> DirectoryOwnedOutcome
    {
        self.directory_handle_owned(root, name, access, attributes, false)
    }

    fn directory_handle_owned(&mut self, root: Option<HandleValue>,
        name: &UnicodeString, access: AccessMask, attributes: ObjAttrFlags, create: bool)
        -> DirectoryOwnedOutcome
    {
        if !matches!(self.owned_request_state, OwnedRequestState::Idle) {
            return DirectoryOwnedOutcome::NoEffect(NtStatus::DEVICE_BUSY);
        }
        let request = match encode_directory_handle(root, name, access, attributes) {
            Ok(request) => request,
            Err(status) => return DirectoryOwnedOutcome::NoEffect(status),
        };
        let op = if create { opcode::OB_OP_CREATE_DIRECTORY_HANDLE }
            else { opcode::OB_OP_OPEN_DIRECTORY_HANDLE };
        match self.backend.call_owned(op, &request, &mut []) {
            OwnedCall::NoEffect(status) => DirectoryOwnedOutcome::NoEffect(status),
            OwnedCall::Completed(reply) => {
                let terminal = decode_owned_directory_terminal(reply, create);
                if matches!(terminal, DirectoryOwnedTerminal::Incoherent(_)) {
                    self.owned_request_state = OwnedRequestState::Quarantined;
                }
                DirectoryOwnedOutcome::Completed(terminal)
            }
            OwnedCall::Indeterminate(request_id) => {
                self.owned_request_state = OwnedRequestState::Pending(request_id);
                DirectoryOwnedOutcome::Indeterminate(PendingDirectoryCall {
                    client_id: self.owned_client_id,
                    request_id, create, _request: request,
                })
            }
        }
    }

    pub fn poll_directory_handle_owned(&mut self, pending: &PendingDirectoryCall)
        -> Option<DirectoryOwnedTerminal>
    {
        if pending.client_id != self.owned_client_id
            || !matches!(self.owned_request_state,
                OwnedRequestState::Pending(id) if id == pending.request_id) { return None; }
        let reply = self.backend.poll_owned(pending.request_id, &mut [])?;
        let terminal = decode_owned_directory_terminal(reply, pending.create);
        self.owned_request_state = if matches!(terminal, DirectoryOwnedTerminal::Incoherent(_)) {
            OwnedRequestState::Quarantined
        } else {
            OwnedRequestState::Idle
        };
        Some(terminal)
    }

    pub fn close_handle_owned(&mut self, handle: HandleValue) -> HandleMutationOutcome {
        self.handle_mutation_owned(handle, opcode::OB_OP_CLOSE_HANDLE)
    }

    pub fn make_temporary_owned(&mut self, handle: HandleValue) -> HandleMutationOutcome {
        self.handle_mutation_owned(handle, opcode::OB_OP_MAKE_TEMPORARY)
    }

    pub fn make_permanent_owned(&mut self, handle: HandleValue) -> HandleMutationOutcome {
        self.handle_mutation_owned(handle, opcode::OB_OP_MAKE_PERMANENT)
    }

    fn handle_mutation_owned(&mut self, handle: HandleValue, op: u16)
        -> HandleMutationOutcome
    {
        if !matches!(self.owned_request_state, OwnedRequestState::Idle) {
            return HandleMutationOutcome::NoEffect(NtStatus::DEVICE_BUSY);
        }
        let request = ObCloseHandleRequest {
            abi_size: size_of::<ObCloseHandleRequest>() as u16,
            _reserved: 0,
            _reserved2: 0,
            handle: handle.0,
        };
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(size_of::<ObCloseHandleRequest>()).is_err() {
            return HandleMutationOutcome::NoEffect(NtStatus::INSUFFICIENT_RESOURCES);
        }
        bytes.extend_from_slice(bytemuck::bytes_of(&request));
        match self.backend.call_owned(op, &bytes, &mut []) {
            OwnedCall::NoEffect(status) => HandleMutationOutcome::NoEffect(status),
            OwnedCall::Completed(reply) => {
                let terminal = decode_handle_mutation_terminal(reply);
                if matches!(terminal, HandleMutationTerminal::Incoherent(_)) {
                    self.owned_request_state = OwnedRequestState::Quarantined;
                }
                HandleMutationOutcome::Completed(terminal)
            }
            OwnedCall::Indeterminate(request_id) => {
                self.owned_request_state = OwnedRequestState::Pending(request_id);
                HandleMutationOutcome::Indeterminate(PendingHandleMutation {
                    client_id: self.owned_client_id,
                    request_id,
                    _request: bytes,
                })
            }
        }
    }

    pub fn poll_handle_mutation_owned(&mut self, pending: &PendingHandleMutation)
        -> Option<HandleMutationTerminal>
    {
        if pending.client_id != self.owned_client_id
            || !matches!(self.owned_request_state,
                OwnedRequestState::Pending(id) if id == pending.request_id) { return None; }
        let reply = self.backend.poll_owned(pending.request_id, &mut [])?;
        let terminal = decode_handle_mutation_terminal(reply);
        self.owned_request_state = if matches!(terminal, HandleMutationTerminal::Incoherent(_)) {
            OwnedRequestState::Quarantined
        } else {
            OwnedRequestState::Idle
        };
        Some(terminal)
    }
}

// --- encode helpers --------------------------------------------------------

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn byte_len(units: &[u16]) -> u32 {
    (units.len() * 2) as u32
}

fn case_flag(case_insensitive: bool) -> u16 {
    if case_insensitive {
        ObjAttrFlags::CASE_INSENSITIVE.bits() as u16
    } else {
        0
    }
}

fn perm_flag(permanent: bool) -> u16 {
    if permanent {
        ObjAttrFlags::PERMANENT.bits() as u16
    } else {
        0
    }
}

fn pack<T: Pod>(req: &T, units: &[u16]) -> Vec<u8> {
    let mut buf = bytemuck::bytes_of(req).to_vec();
    push_units(&mut buf, units);
    buf
}

fn push_units(buf: &mut Vec<u8>, units: &[u16]) {
    for &u in units {
        buf.extend_from_slice(&u.to_le_bytes());
    }
}
