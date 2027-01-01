//! Native x64 handle scope and counted Ps references over the existing process tables.
//!
//! The caller is structural authority, not an IPC credential or an access-check result. Native
//! adapters must authenticate their execution lane before capturing it. Attachment is deliberately
//! not exposed: the effective process is currently the exact thread's owning process.

use crate::{
    Handle, HandleFlags, HandleObject, InitialSystemIdentity, ProcessId, ProcessManager,
    ProcessState, ThreadLifetime, ThreadState, STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER,
};
use nt_types::AccessMode;

pub const KERNEL_HANDLE_TAG: u64 = 0xffff_ffff_8000_0000;
pub const OBJ_KERNEL_HANDLE: u32 = 0x200;
pub const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xc000_0024;
pub const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;
pub const INVALID_KERNEL_HANDLE_BUGCHECK: u32 = 0x93;
pub const OBJ_INHERIT: u32 = 2;
pub const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_PROTECT_CLOSE: u32 = 1;
const MAX_RAW_HANDLE: u64 = 0x7fff_fffc;

/// Anonymous PsCreateSystemThread has no name to compare. Preserve the table
/// selection and handle flag while consuming the lookup-only attribute.
pub fn system_thread_handle_attributes(attributes: u32) -> Result<u32, u32> {
    if attributes & !(OBJ_KERNEL_HANDLE | OBJ_INHERIT | OBJ_CASE_INSENSITIVE) != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(attributes & !OBJ_CASE_INSENSITIVE)
}

/// A prepared PsCreateSystemThread result with requested CLIENT_ID. The nonzero
/// high half distinguishes it from every zero-extended NTSTATUS and null success.
pub fn system_thread_client_id_word(pid: u32, tid: u32) -> Option<u64> {
    let valid = |id: u32| id != 0 && id.is_multiple_of(crate::CLIENT_ID_GRANULARITY);
    (pid != tid && valid(pid) && valid(tid)).then_some((u64::from(pid) << 32) | u64::from(tid))
}

/// Exact original thread plus a separately represented effective process. Neither is supplied
/// by an untrusted request; only ProcessManager can create this context.
#[derive(Clone, Copy, Debug)]
pub struct NativeHandleCaller {
    system: InitialSystemIdentity,
    original_thread: ThreadLifetime,
    effective_process: ProcessId,
    /// Creation sequence of an attached effective process (KeStackAttachProcess); `None` when
    /// the effective process is the original thread's own process.
    attached_sequence: Option<u64>,
    mode: AccessMode,
    /// The caller is inside a call that was admitted while its thread was alive.
    in_admitted_call: bool,
}

/// `in_admitted_call` says how long the caller is valid, not who it is.
impl PartialEq for NativeHandleCaller {
    fn eq(&self, other: &Self) -> bool {
        self.system == other.system
            && self.original_thread == other.original_thread
            && self.effective_process == other.effective_process
            && self.attached_sequence == other.attached_sequence
            && self.mode == other.mode
    }
}
impl Eq for NativeHandleCaller {}

impl NativeHandleCaller {
    pub const fn original_thread(self) -> ThreadLifetime {
        self.original_thread
    }
    pub const fn effective_process(self) -> ProcessId {
        self.effective_process
    }
    pub const fn mode(self) -> AccessMode {
        self.mode
    }
    /// The same caller acting for a request whose previous mode is `mode`. A user-mode caller
    /// never gains kernel mode.
    pub const fn restricted_to(mut self, mode: AccessMode) -> Self {
        if matches!(mode, AccessMode::UserMode) {
            self.mode = AccessMode::UserMode;
        }
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeHandleScope {
    CurrentProcess,
    CurrentThread,
    Table {
        owner: ProcessId,
        handle: Handle,
        kernel: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsHandleType {
    Process,
    Thread,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeHandleInformation {
    pub attributes: u32,
    /// None only for pseudo handles: canonical creation-time self grants are not yet stored.
    /// A native adapter requesting full OBJECT_HANDLE_INFORMATION must not substitute a mask.
    pub granted_access: Option<u32>,
}

/// A read-only lookup result, valid only within the current PM operation.
struct ResolvedPsHandle {
    object: HandleObject,
    thread: Option<ThreadLifetime>,
    body: u64,
    information: NativeHandleInformation,
}

/// A protected kernel-mode close is a kernel contract violation, not a successful close or a
/// recoverable STATUS_HANDLE_NOT_CLOSABLE. Native adapters must propagate this terminal action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeCloseError {
    Status(u32),
    BugCheck { code: u32, parameters: [u64; 4] },
}

/// Compatibility name for existing typed Process/Thread, Key, and Directory close callers.
pub type NativePsCloseError = NativeCloseError;

/// Completion of one removed Ps handle-table reference. This owns the close completion, not a
/// new pointer reference: the table reference has already been released. The native host must
/// reconsider the target process's deletion dependencies using its existing lifecycle owner.
/// No object body, thread, process, or backing resource is implicitly retired here.
#[must_use = "reconsider canonical Ps object deletion after releasing this handle"]
#[derive(Debug)]
pub struct ClosedNativePsHandle {
    table_owner: ProcessId,
    object: HandleObject,
    target_process: ProcessId,
    information: NativeHandleInformation,
}

/// A visible native table entry inspected before host-side close preflight. This is not a
/// reservation: the adapter must perform preflight and close in the same serialized dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeCloseTarget {
    table_owner: ProcessId,
    handle: Handle,
    object: HandleObject,
    information: NativeHandleInformation,
}

impl NativeCloseTarget {
    pub const fn table_owner(self) -> ProcessId {
        self.table_owner
    }
    pub const fn handle(self) -> Handle {
        self.handle
    }
    pub const fn object(self) -> HandleObject {
        self.object
    }
    pub const fn information(self) -> NativeHandleInformation {
        self.information
    }
}

/// One removed native table reference. The host remains responsible for object-specific close
/// completion; removing the handle never implicitly retires its backing resource.
#[must_use = "complete the removed handle's object-specific close in the native host"]
#[derive(Debug)]
pub struct ClosedNativeHandle {
    target: NativeCloseTarget,
}

/// A native directory close admitted before its Reply is parked. This preliminary
/// reservation retains the table owner and directory identity across that wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeDirectoryCloseReservation {
    caller: NativeHandleCaller,
    value: u64,
    target: NativeCloseTarget,
    generation: u64,
}

impl ClosedNativeHandle {
    pub const fn table_owner(&self) -> ProcessId {
        self.target.table_owner
    }
    pub const fn handle(&self) -> Handle {
        self.target.handle
    }
    pub const fn object(&self) -> HandleObject {
        self.target.object
    }
    pub const fn information(&self) -> NativeHandleInformation {
        self.target.information
    }
    pub fn into_object(self) -> HandleObject {
        self.target.object
    }
}

impl ClosedNativePsHandle {
    pub const fn table_owner(&self) -> ProcessId {
        self.table_owner
    }
    pub const fn object(&self) -> HandleObject {
        self.object
    }
    pub const fn target_process(&self) -> ProcessId {
        self.target_process
    }
    pub const fn information(&self) -> NativeHandleInformation {
        self.information
    }

    /// Hand the completed reference release to the host's existing Process/Thread close tail.
    pub fn into_object(self) -> HandleObject {
        self.object
    }
}

/// One acquired pointer reference, independent of the source handle and caller lifetime.
/// There is intentionally no Clone or implicit Drop: rollback needs the canonical manager, and
/// a failed rollback must leave this owner available for retry. Do not discard an unpublished
/// reference. After successful output publication, `into_body` transfers it to the Ob caller.
#[must_use = "release on failed publication, or transfer the reference to the Ob caller"]
#[derive(Debug)]
pub struct NativeObjectReference {
    system: InitialSystemIdentity,
    object: HandleObject,
    thread: Option<ThreadLifetime>,
    body: u64,
    information: NativeHandleInformation,
    held: bool,
}

/// The original requestor thread and its owning process, retained as one indivisible owner.
/// This does not select an attached effective process or allocate another Ps identity.
///
/// ```compile_fail
/// use nt_process::native_handle::NativeThreadProcessReference;
/// fn duplicate(owner: NativeThreadProcessReference) { let _ = owner.clone(); }
/// ```
#[must_use = "release both requestor references through their original ProcessManager"]
#[derive(Debug)]
pub struct NativeThreadProcessReference {
    process: NativeObjectReference,
    thread: NativeObjectReference,
}

impl NativeThreadProcessReference {
    pub const fn thread_lifetime(&self) -> ThreadLifetime {
        self.thread
            .thread
            .expect("requestor always retains a thread incarnation")
    }

    pub const fn is_held(&self) -> bool {
        self.process.is_held() && self.thread.is_held()
    }

    pub const fn process_body(&self) -> Option<u64> {
        if self.is_held() {
            Some(self.process.body())
        } else {
            None
        }
    }

    pub const fn thread_body(&self) -> Option<u64> {
        if self.is_held() {
            Some(self.thread.body())
        } else {
            None
        }
    }

    /// Validate retained ownership without authorizing execution or requiring caller liveness.
    /// Both identities and reference floors are checked without changing either count.
    pub fn validate(&self, pm: &ProcessManager) -> Result<(), u32> {
        self.process.validate(pm)?;
        self.thread.validate(pm)?;
        let lifetime = self.thread_lifetime();
        let pid = lifetime.process_id();
        let tid = lifetime.thread_id();
        if self.process.object != HandleObject::Process(pid)
            || self.thread.object != HandleObject::Thread(tid)
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        let process_count = pm
            .process(pid)
            .ok_or(STATUS_INVALID_HANDLE)?
            .kernel_pointer_references;
        let thread_count = pm
            .thread(tid)
            .ok_or(STATUS_INVALID_HANDLE)?
            .kernel_pointer_references;
        if process_count <= pm.initial_system_process_reference_floor(pid)
            || thread_count <= pm.initial_system_thread_reference_floor(tid)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(())
    }

    /// No caller/runtime liveness is required after capture. Both identities and release floors
    /// are checked before either count changes; a failed release retains the complete pair.
    pub fn release(&mut self, pm: &mut ProcessManager) -> Result<(), u32> {
        self.validate(pm)?;
        let lifetime = self.thread_lifetime();
        let pid = lifetime.process_id();
        let tid = lifetime.thread_id();
        pm.processes
            .get_mut(&pid)
            .unwrap()
            .kernel_pointer_references -= 1;
        pm.threads.get_mut(&tid).unwrap().kernel_pointer_references -= 1;
        self.process.held = false;
        self.thread.held = false;
        Ok(())
    }
}

/// An IRP's original ETHREAD and the process selected by its APC environment.
/// The original process is retained too, because OriginalApcEnvironment remains a valid
/// query while the IRP is outstanding. A foreign attachment owns one additional EPROCESS
/// reference; a same-process attachment shares the original process reference.
#[must_use = "release every IRP requestor reference through its original ProcessManager"]
#[derive(Debug)]
pub struct NativeIrpRequestorReference {
    original: NativeThreadProcessReference,
    attached: Option<(ProcessId, u64)>,
    effective: Option<NativeObjectReference>,
}

impl NativeIrpRequestorReference {
    pub const fn thread_body(&self) -> Option<u64> { self.original.thread_body() }
    pub const fn thread_lifetime(&self) -> ThreadLifetime { self.original.thread_lifetime() }
    pub const fn is_held(&self) -> bool { self.original.is_held() }
    pub const fn apc_environment(&self) -> u8 {
        if self.attached.is_some() { 1 } else { 0 }
    }

    /// Resolve the process body only after validating the retained physical identities and
    /// captured attachment generation against the canonical manager.
    pub fn checked_process_body_for_apc_environment(
        &self,
        pm: &ProcessManager,
        environment: u8,
    ) -> Result<Option<u64>, u32> {
        self.validate(pm)?;
        Ok(match environment {
            0 => self.original.process_body(),
            1 => match &self.effective {
                Some(process) => Some(process.body()),
                None => self.original.process_body(),
            },
            _ => None,
        })
    }

    /// Validate the captured attachment generation without requiring the original caller
    /// or attached process to remain runnable after the IRP was built.
    pub fn validate(&self, pm: &ProcessManager) -> Result<(), u32> {
        self.original.validate(pm)?;
        if let Some((pid, generation)) = self.attached {
            if pm.processes.get(&pid).map(|p| p.creation_sequence) != Some(generation) {
                return Err(STATUS_INVALID_HANDLE);
            }
        }
        if let Some(effective) = &self.effective {
            effective.validate(pm)?;
            let HandleObject::Process(pid) = effective.object else { return Err(STATUS_INVALID_HANDLE); };
            if self.attached.map(|(attached, _)| attached) != Some(pid)
                || pm.processes.get(&pid).ok_or(STATUS_INVALID_HANDLE)?.kernel_pointer_references
                    <= pm.initial_system_process_reference_floor(pid)
            { return Err(STATUS_INVALID_PARAMETER); }
        }
        Ok(())
    }

    /// All three reference floors and exact generations are checked before any decrement.
    /// On failure this move-only owner remains intact for a later explicit retry.
    pub fn release(&mut self, pm: &mut ProcessManager) -> Result<(), u32> {
        self.validate(pm)?;
        self.original.release(pm)?;
        if let Some(effective) = &mut self.effective {
            let HandleObject::Process(pid) = effective.object else { unreachable!() };
            pm.processes.get_mut(&pid).unwrap().kernel_pointer_references -= 1;
            effective.held = false;
        }
        Ok(())
    }
}

impl NativeObjectReference {
    pub const fn body(&self) -> u64 {
        self.body
    }
    pub const fn object(&self) -> HandleObject {
        self.object
    }
    pub const fn information(&self) -> NativeHandleInformation {
        self.information
    }
    pub const fn is_held(&self) -> bool {
        self.held
    }

    /// Observe a retained Thread's real termination signal through its exact counted
    /// object reference. Handle close/reuse or caller exit cannot select another thread.
    pub fn thread_wait_signaled(&self, pm: &ProcessManager) -> Result<bool, u32> {
        self.validate(pm)?;
        let HandleObject::Thread(tid) = self.object else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        Ok(pm.is_thread_signaled(tid))
    }

    /// Consume the owner only after its body has been delivered successfully. The receiver must
    /// eventually invoke the existing counted Ob/Ps dereference path exactly once.
    pub fn into_body(self) -> Result<u64, u32> {
        if self.held {
            Ok(self.body)
        } else {
            Err(STATUS_INVALID_HANDLE)
        }
    }

    /// Validate exact manager and target before changing a count. Caller exit or handle close
    /// does not invalidate a reference already acquired for publication.
    pub fn release(&mut self, pm: &mut ProcessManager) -> Result<(), u32> {
        self.validate(pm)?;
        pm.release_kernel_object_pointer(self.body)?;
        self.held = false;
        Ok(())
    }

    fn validate(&self, pm: &ProcessManager) -> Result<(), u32> {
        if !self.held || !pm.has_initial_system_designation(self.system) {
            return Err(STATUS_INVALID_HANDLE);
        }
        let exact = match self.object {
            HandleObject::Process(pid) => pm.process_kernel_object(pid) == Some(self.body),
            HandleObject::Thread(tid) => {
                pm.thread_kernel_object(tid) == Some(self.body)
                    && self
                        .thread
                        .is_some_and(|thread| pm.validate_thread_lifetime(thread))
            }
            _ => false,
        };
        if exact {
            Ok(())
        } else {
            Err(STATUS_INVALID_HANDLE)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativePsHandlePublicationPhase {
    Bound,
    Published,
    Aborted,
}

/// Owns one exact, invisible handle-table reference until output publication or rollback.
/// This does not own the pointer reference used to prepare it. Dropping that pointer reference,
/// closing unrelated handles, or terminating the target cannot remove this bound table entry.
/// No implicit Drop can contact the manager; retain a failed transaction for explicit retry.
#[must_use = "publish or abort the exact bound handle reservation"]
#[derive(Debug)]
pub struct NativePsHandlePublication {
    system: InitialSystemIdentity,
    reservation: crate::HandleReservation,
    object: HandleObject,
    body: u64,
    thread: Option<ThreadLifetime>,
    granted_access: u32,
    flags: HandleFlags,
    value: u64,
    phase: NativePsHandlePublicationPhase,
}

impl NativePsHandlePublication {
    /// Value to write into the caller's output before acknowledging publication. Lookup still
    /// rejects this value while the transaction is Bound.
    pub const fn value(&self) -> u64 {
        self.value
    }

    pub const fn phase(&self) -> NativePsHandlePublicationPhase {
        self.phase
    }

    fn validate(&self, pm: &ProcessManager) -> Result<(), u32> {
        if self.phase != NativePsHandlePublicationPhase::Bound
            || !pm.has_initial_system_designation(self.system)
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        let table = &pm
            .process(self.reservation.process_id)
            .ok_or(STATUS_INVALID_HANDLE)?
            .handles;
        let slot = crate::handle_to_slot(self.reservation.handle).ok_or(STATUS_INVALID_HANDLE)?;
        let exact = matches!(table.get(slot), Some(crate::HandleSlot::Bound { generation, entry })
            if *generation == self.reservation.generation
                && entry.object == self.object
                && entry.granted_access == self.granted_access
                && entry.flags == self.flags
                && self.value == (u64::from(self.reservation.handle)
                    | if entry.kernel_table { KERNEL_HANDLE_TAG } else { 0 }));
        let target = match self.object {
            HandleObject::Process(pid) => pm.process_kernel_object(pid) == Some(self.body),
            HandleObject::Thread(tid) => {
                pm.thread_kernel_object(tid) == Some(self.body)
                    && self
                        .thread
                        .is_some_and(|thread| pm.validate_thread_lifetime(thread))
            }
            _ => false,
        };
        if exact && target {
            Ok(())
        } else {
            Err(STATUS_INVALID_HANDLE)
        }
    }

    /// Acknowledges successful output delivery. Native adapters must authenticate the request
    /// before calling this method; it does not reconstruct a caller or validate an IPC channel.
    /// A terminated target remains referenceable, but a terminated table owner must be rolled
    /// back instead of receiving a new visible handle after its close-all pass.
    pub fn publish(&mut self, pm: &mut ProcessManager) -> Result<u64, u32> {
        self.validate(pm)?;
        let owner = pm
            .process(self.reservation.process_id)
            .ok_or(STATUS_INVALID_HANDLE)?;
        if owner.state != ProcessState::Running || owner.exit_status.is_some() {
            return Err(crate::STATUS_PROCESS_IS_TERMINATING);
        }
        pm.publish_reserved_handle(self.reservation)?;
        self.phase = NativePsHandlePublicationPhase::Published;
        Ok(self.value)
    }

    /// Roll back only the owned bound generation. Even an externally cancelled/reused slot is
    /// not an excuse to close another handle; failure leaves this transaction intact.
    pub fn abort(&mut self, pm: &mut ProcessManager) -> Result<(), u32> {
        self.validate(pm)?;
        let object = pm.cancel_bound_handle(self.reservation)?;
        debug_assert_eq!(object, self.object);
        self.phase = NativePsHandlePublicationPhase::Aborted;
        Ok(())
    }
}

/// Whether `value` is a kernel handle: an entry of System's table, whoever the caller is.
pub const fn names_kernel_table(value: u64) -> bool {
    value & KERNEL_HANDLE_TAG == KERNEL_HANDLE_TAG
}

/// The entry `value` names, and whether it is one of System's table.
fn decode_table_entry(mode: AccessMode, value: u64) -> Result<(Handle, bool), u32> {
    let kernel = names_kernel_table(value);
    if kernel && mode != AccessMode::KernelMode {
        return Err(STATUS_INVALID_HANDLE);
    }
    let raw_with_tags = if kernel { value & !KERNEL_HANDLE_TAG } else { value };
    if raw_with_tags > (MAX_RAW_HANDLE | 3) {
        return Err(STATUS_INVALID_HANDLE);
    }
    // EXHANDLE reserves its low two bits for application tags. Validate the full native
    // width before clearing them, so unrelated high bits never alias a valid table entry.
    let raw = raw_with_tags & !3;
    if raw == 0 {
        return Err(STATUS_INVALID_HANDLE);
    }
    Ok((raw as Handle, kernel))
}

impl ProcessManager {
    /// Validate a retained directory operation without consuming its handle. The
    /// host may then submit one canonical effect while retaining this owner.
    pub fn validate_reserved_native_directory(
        &self, reservation: &NativeDirectoryCloseReservation, required_access: u32,
    ) -> Result<u64, u32> {
        let current = self.inspect_native_close_target(reservation.caller, reservation.value)?;
        let slot = crate::handle_to_slot(current.handle).ok_or(STATUS_INVALID_HANDLE)?;
        let same_generation = matches!(self.process(current.table_owner)
            .and_then(|process| process.handles.get(slot)),
            Some(crate::HandleSlot::Occupied { generation, .. })
                if *generation == reservation.generation);
        if !same_generation { return Err(STATUS_INVALID_HANDLE); }
        if current != reservation.target { return Err(STATUS_INVALID_HANDLE); }
        let granted = current.information.granted_access.ok_or(STATUS_INVALID_HANDLE)?;
        if required_access & !granted != 0 { return Err(STATUS_ACCESS_DENIED); }
        let HandleObject::ObjectDirectory(identity) = current.object else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        Ok(identity)
    }

    pub fn reserve_native_directory_close(
        &self, caller: NativeHandleCaller, value: u64,
    ) -> Result<NativeDirectoryCloseReservation, u32> {
        let target = self.inspect_native_close_target(caller, value)?;
        if !matches!(target.object, HandleObject::ObjectDirectory(_)) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        let slot = crate::handle_to_slot(target.handle).ok_or(STATUS_INVALID_HANDLE)?;
        let Some(crate::HandleSlot::Occupied { generation, .. }) = self.process(target.table_owner)
            .and_then(|process| process.handles.get(slot)) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        Ok(NativeDirectoryCloseReservation { caller, value, target, generation: *generation })
    }

    pub fn close_reserved_native_directory(
        &mut self, reservation: NativeDirectoryCloseReservation,
    ) -> Result<ClosedNativeHandle, NativeCloseError> {
        let current = self.inspect_native_close_target(reservation.caller, reservation.value)
            .map_err(NativeCloseError::Status)?;
        let slot = crate::handle_to_slot(current.handle)
            .ok_or(NativeCloseError::Status(STATUS_INVALID_HANDLE))?;
        let same_generation = matches!(self.process(current.table_owner)
            .and_then(|process| process.handles.get(slot)),
            Some(crate::HandleSlot::Occupied { generation, .. })
                if *generation == reservation.generation);
        if !same_generation {
            return Err(NativeCloseError::Status(STATUS_INVALID_HANDLE));
        }
        if current != reservation.target {
            return Err(NativeCloseError::Status(STATUS_INVALID_HANDLE));
        }
        self.close_native_handle(reservation.caller, reservation.value)
    }

    /// Inspect one visible entry in the caller's canonical native table without changing it.
    /// The host may use this for resource preflight only within the same serialized dispatch as
    /// `close_native_handle`; it is not a retained reference across callbacks or IPC.
    pub fn inspect_native_close_target(
        &self,
        caller: NativeHandleCaller,
        value: u64,
    ) -> Result<NativeCloseTarget, u32> {
        let NativeHandleScope::Table { owner, handle, .. } =
            self.decode_native_handle(caller, value)?
        else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let slot = crate::handle_to_slot(handle).ok_or(STATUS_INVALID_HANDLE)?;
        let entry = self
            .process(owner)
            .and_then(|process| process.handles.get(slot))
            .and_then(crate::HandleSlot::entry)
            .ok_or(STATUS_INVALID_HANDLE)?;
        Ok(NativeCloseTarget {
            table_owner: owner,
            handle,
            object: entry.object,
            information: NativeHandleInformation {
                attributes: u32::from(entry.flags.inherit) * OBJ_INHERIT,
                granted_access: Some(entry.granted_access),
            },
        })
    }

    /// Inspect an Event handle through the authenticated native handle scope.
    /// A tagged kernel handle resolves in System's table; this is a preflight
    /// only and the host must retain the Event pointer in the same serialized
    /// dispatch before the handle can be closed.
    pub fn inspect_native_event_handle(
        &self,
        caller: NativeHandleCaller,
        value: u64,
        desired_access: u32,
    ) -> Result<NativeCloseTarget, u32> {
        let target = self.inspect_native_close_target(caller, value)?;
        if !matches!(target.object(), HandleObject::Event(_)) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        let granted = target.information().granted_access.ok_or(STATUS_INVALID_HANDLE)?;
        if desired_access & !granted != 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok(target)
    }

    /// An image-less System thread has no hosted process index. Its tagged Event handle
    /// is created in the canonical System table and owned by the current bootstrap root.
    pub fn authorize_initial_system_native_event_create(
        &self,
        caller: NativeHandleCaller,
        attributes: u32,
    ) -> Result<(ProcessId, u64), u32> {
        self.validate_native_handle_caller(caller)?;
        let system = self.initial_system_identity().ok_or(STATUS_INVALID_HANDLE)?;
        if caller.mode() != AccessMode::KernelMode
            || caller.effective_process() != system.process_id()
        { return Err(STATUS_INVALID_HANDLE); }
        if attributes != OBJ_KERNEL_HANDLE { return Err(STATUS_INVALID_PARAMETER); }
        Ok((system.process_id(), system.thread().generation()))
    }

    /// Remove exactly one visible reference from the decoded native table, irrespective of
    /// object type. Caller admission, kernel-handle scope, and protect-close are canonical here;
    /// all object-specific close effects remain owned by the native host.
    pub fn close_native_handle(
        &mut self,
        caller: NativeHandleCaller,
        value: u64,
    ) -> Result<ClosedNativeHandle, NativeCloseError> {
        let target = self
            .inspect_native_close_target(caller, value)
            .map_err(NativeCloseError::Status)?;
        let flags = self
            .handle_flags(target.table_owner, target.handle)
            .ok_or(NativeCloseError::Status(STATUS_INVALID_HANDLE))?;
        if flags.protect_from_close {
            return Err(if caller.mode == AccessMode::KernelMode {
                NativeCloseError::BugCheck {
                    code: INVALID_KERNEL_HANDLE_BUGCHECK,
                    parameters: [
                        if value & KERNEL_HANDLE_TAG == KERNEL_HANDLE_TAG {
                            value & !KERNEL_HANDLE_TAG
                        } else {
                            value
                        },
                        0,
                        0,
                        0,
                    ],
                }
            } else {
                NativeCloseError::Status(crate::STATUS_HANDLE_NOT_CLOSABLE)
            });
        }
        // No callback or IPC separates the validated target from this one removal.
        let removed = self
            .take_handle(target.table_owner, target.handle)
            .map_err(NativeCloseError::Status)?;
        debug_assert_eq!(removed, target.object);
        Ok(ClosedNativeHandle { target })
    }

    fn ps_close_process(&self, object: HandleObject) -> Result<ProcessId, u32> {
        match object {
            HandleObject::Process(pid) => self.process(pid).map(|_| pid),
            HandleObject::Thread(tid) => self
                .thread(tid)
                .and_then(|thread| self.process(thread.process_id).map(|_| thread.process_id)),
            _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        }
        .ok_or(STATUS_INVALID_HANDLE)
    }

    /// Before the live executive owns close effects, only a pinned, running System
    /// process can rule out process abandonment and deletion. A worker thread may
    /// already have exited, but its owning process must still satisfy that proof.
    pub fn close_bootstrap_ps_handle(
        &mut self,
        caller: NativeHandleCaller,
        value: u64,
    ) -> Result<ClosedNativeHandle, NativeCloseError> {
        const STATUS_DEVICE_NOT_READY: u32 = 0xc000_00a3;
        let target = self.inspect_native_close_target(caller, value)
            .map_err(NativeCloseError::Status)?;
        if !self.validate_initial_system_caller(caller.system) {
            return Err(NativeCloseError::Status(STATUS_INVALID_HANDLE));
        }
        let pid = self.ps_close_process(target.object).map_err(|status| {
            NativeCloseError::Status(if status == STATUS_OBJECT_TYPE_MISMATCH {
                STATUS_DEVICE_NOT_READY
            } else {
                status
            })
        })?;
        if caller.mode() != AccessMode::KernelMode || pid != caller.system.process_id() {
            return Err(NativeCloseError::Status(STATUS_DEVICE_NOT_READY));
        }
        self.close_native_handle(caller, value)
    }

    /// Before the live executive owns close effects: a kernel-mode caller's handle to an object
    /// that is not deleted with its last handle. The owner of the object's type vouches for that.
    pub fn close_bootstrap_permanent_handle(
        &mut self,
        caller: NativeHandleCaller,
        value: u64,
    ) -> Result<ClosedNativeHandle, NativeCloseError> {
        if caller.mode() != AccessMode::KernelMode
            || !self.validate_initial_system_caller(caller.system)
        {
            return Err(NativeCloseError::Status(STATUS_INVALID_HANDLE));
        }
        self.close_native_handle(caller, value)
    }

    /// Close only a Process/Thread handle in its single canonical native scope. Reserved and
    /// Bound entries are never visible to this operation; exact publication abort owns them.
    /// Caller admission is required even in KernelMode, so this is not a teardown bypass.
    ///
    /// This implements ObCloseHandle's status/terminal-action boundary. NtClose's optional user
    /// exception delivery and invalid-handle debugger diagnostics belong to the native adapter.
    /// Neither KernelMode nor an attached process grants permission to ignore protect-close.
    pub fn close_native_ps_handle(
        &mut self,
        caller: NativeHandleCaller,
        value: u64,
    ) -> Result<ClosedNativePsHandle, NativePsCloseError> {
        let target = self
            .inspect_native_close_target(caller, value)
            .map_err(NativePsCloseError::Status)?;
        let target_process = self.ps_close_process(target.object)
            .map_err(NativePsCloseError::Status)?;
        let completion = self.close_native_handle(caller, value)?;
        debug_assert_eq!(completion.object(), target.object);
        Ok(ClosedNativePsHandle {
            table_owner: completion.table_owner(),
            object: completion.into_object(),
            target_process,
            information: target.information,
        })
    }

    /// Capture an unattached caller after the native adapter has authenticated its live runtime.
    /// A caller from the initial System thread additionally requires its retained bootstrap root.
    pub fn capture_native_handle_caller(
        &self,
        thread: ThreadLifetime,
        mode: AccessMode,
    ) -> Result<NativeHandleCaller, u32> {
        self.capture_caller(thread, mode, false)
    }

    /// Capture the kernel-mode caller of a call that was admitted while its thread was alive
    /// and has not returned. A thread that is terminated in kernel code keeps its identity and
    /// its process's handles until that code is done: `PspExitThread` runs after it, and
    /// `ObKillProcess` later still. The native adapter proves that the call is still running.
    pub fn capture_admitted_call_caller(
        &self,
        thread: ThreadLifetime,
    ) -> Result<NativeHandleCaller, u32> {
        self.capture_caller(thread, AccessMode::KernelMode, true)
    }

    fn capture_caller(
        &self,
        thread: ThreadLifetime,
        mode: AccessMode,
        in_admitted_call: bool,
    ) -> Result<NativeHandleCaller, u32> {
        let system = self
            .initial_system_identity()
            .ok_or(STATUS_INVALID_HANDLE)?;
        let caller = NativeHandleCaller {
            system,
            original_thread: thread,
            effective_process: thread.process_id(),
            attached_sequence: None,
            mode,
            in_admitted_call,
        };
        self.validate_native_handle_caller(caller)?;
        Ok(caller)
    }

    /// The same kernel-mode caller attached to `process` (KeStackAttachProcess): untagged
    /// handles resolve in the attached process's table, as NT's current process. An exiting
    /// process remains attachable until its handle table is run down (ObKillProcess).
    pub fn attach_native_handle_caller(
        &self,
        caller: NativeHandleCaller,
        process: ProcessId,
    ) -> Result<NativeHandleCaller, u32> {
        self.validate_native_handle_caller(caller)?;
        if caller.mode != AccessMode::KernelMode || caller.attached_sequence.is_some() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let sequence = self
            .processes
            .get(&process)
            .map(|target| target.creation_sequence)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let attached = NativeHandleCaller {
            effective_process: process,
            attached_sequence: Some(sequence),
            ..caller
        };
        self.validate_native_handle_caller(attached)?;
        Ok(attached)
    }

    pub fn validate_native_handle_caller(&self, caller: NativeHandleCaller) -> Result<(), u32> {
        if self.initial_system_identity() != Some(caller.system)
            || !self.initial_system_references_held()
            || !self.validate_thread_lifetime(caller.original_thread)
            || caller.attached_sequence.is_none()
                && caller.effective_process != caller.original_thread.process_id()
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        if let Some(sequence) = caller.attached_sequence {
            let attached = self
                .processes
                .get(&caller.effective_process)
                .ok_or(STATUS_INVALID_HANDLE)?;
            if attached.creation_sequence != sequence
                || attached.handle_table_run_down
            {
                return Err(STATUS_INVALID_HANDLE);
            }
        }
        let process = self
            .process(caller.original_thread.process_id())
            .ok_or(STATUS_INVALID_HANDLE)?;
        let thread = self
            .thread(caller.original_thread.thread_id())
            .ok_or(STATUS_INVALID_HANDLE)?;
        let live = process.state == ProcessState::Running
            && process.exit_status.is_none()
            && thread.exit_status.is_none()
            && !matches!(
                thread.state,
                ThreadState::Initialized | ThreadState::Terminated
            );
        let finishing = caller.in_admitted_call
            && self.thread_has_exited(caller.original_thread)
            && !process.handle_table_run_down;
        if live || finishing { Ok(()) } else { Err(STATUS_INVALID_HANDLE) }
    }

    /// Whether this exact thread, or its whole process, has been terminated. It never returns
    /// to user mode.
    pub fn thread_has_exited(&self, thread: ThreadLifetime) -> bool {
        self.validate_thread_lifetime(thread)
            && (self.thread(thread.thread_id()).is_some_and(|thread| thread.exit_status.is_some())
                || self.process(thread.process_id())
                    .is_some_and(|process| process.state == ProcessState::Terminated))
    }

    /// Admit the anonymous PsCreateSystemThread handle scope before native construction.
    /// An implicitly scoped handle belongs to the effective process, which must be System;
    /// an explicitly tagged handle belongs to the designated System table in either context.
    pub fn validate_native_system_thread_handle_scope(
        &self,
        caller: NativeHandleCaller,
        attributes: u64,
    ) -> Result<u32, u32> {
        self.validate_native_handle_caller(caller)?;
        let attributes = u32::try_from(attributes).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let attributes = system_thread_handle_attributes(attributes)?;
        if caller.mode() != AccessMode::KernelMode
            || attributes & OBJ_KERNEL_HANDLE == 0 && caller.effective_process() != caller.system.process_id()
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(attributes)
    }

    /// Resolve scope without truncating native values. -1/-2 are pseudo handles, never entries
    /// in System's table. Untagged handles use the current effective process even in KernelMode.
    pub fn decode_native_handle(
        &self,
        caller: NativeHandleCaller,
        value: u64,
    ) -> Result<NativeHandleScope, u32> {
        self.validate_native_handle_caller(caller)?;
        match value {
            u64::MAX => return Ok(NativeHandleScope::CurrentProcess),
            value if value == u64::MAX - 1 => return Ok(NativeHandleScope::CurrentThread),
            _ => {}
        }
        let (handle, kernel) = decode_table_entry(caller.mode, value)?;
        Ok(NativeHandleScope::Table {
            owner: if kernel {
                caller.system.process_id()
            } else {
                caller.effective_process
            },
            handle,
            kernel,
        })
    }

    /// The table and the entry that `value` names for a caller whose thread is attached to
    /// `process`. The pseudo handles of the caller's own process and thread have no entry.
    pub fn native_handle_entry(
        &self,
        process: ProcessId,
        mode: AccessMode,
        value: u64,
    ) -> Result<(ProcessId, Handle), u32> {
        if value >= u64::MAX - 1 {
            return Err(STATUS_INVALID_HANDLE);
        }
        let (handle, kernel) = decode_table_entry(mode, value)?;
        let owner = if kernel {
            self.initial_system_identity().ok_or(STATUS_INVALID_HANDLE)?.process_id()
        } else {
            process
        };
        Ok((owner, handle))
    }

    /// `ObSetHandleAttributes`: update one entry in the authenticated caller's exact table.
    /// Tagged kernel handles belong to System's table; pseudo handles have no mutable entry.
    pub fn set_native_handle_flags(
        &mut self,
        caller: NativeHandleCaller,
        value: u64,
        flags: HandleFlags,
    ) -> Result<(), u32> {
        let NativeHandleScope::Table { owner, handle, .. } =
            self.decode_native_handle(caller, value)?
        else {
            return Err(STATUS_INVALID_HANDLE);
        };
        self.set_handle_flags(owner, handle, flags)
    }

    /// Retain an authenticated kernel caller's original thread and owning process together.
    /// Preflight both projections and checked increments before the first mutation. The pair
    /// does not use CurrentProcess: attachment must never substitute a different owning process.
    pub fn reference_native_requestor(
        &mut self,
        caller: NativeHandleCaller,
    ) -> Result<NativeThreadProcessReference, u32> {
        self.validate_native_handle_caller(caller)?;
        if caller.mode != AccessMode::KernelMode {
            return Err(STATUS_ACCESS_DENIED);
        }
        self.reference_original_native_requestor(caller)
    }

    /// Acquire an authenticated IRP caller's original thread/process plus its attached
    /// effective process, if distinct. This is identity retention for either previous mode,
    /// not kernel-handle access. Every fallible preflight precedes the first count change.
    pub fn reference_native_irp_requestor(
        &mut self,
        caller: NativeHandleCaller,
    ) -> Result<NativeIrpRequestorReference, u32> {
        self.validate_native_handle_caller(caller)?;
        let attached = caller.attached_sequence.map(|generation| (caller.effective_process, generation));
        let effective = if caller.effective_process != caller.original_thread.process_id() {
            let pid = caller.effective_process;
            let process = self.process(pid).ok_or(STATUS_INVALID_HANDLE)?;
            let body = process.kernel_process_object.filter(|body| *body != 0)
                .ok_or(STATUS_INVALID_HANDLE)?;
            process.kernel_pointer_references.checked_add(1)
                .ok_or(crate::STATUS_INSUFFICIENT_RESOURCES)?;
            Some((pid, body))
        } else { None };
        let original = self.reference_original_native_requestor(caller)?;
        let effective = effective.map(|(pid, body)| {
            self.processes.get_mut(&pid).unwrap().kernel_pointer_references += 1;
            NativeObjectReference {
                system: caller.system,
                object: HandleObject::Process(pid),
                thread: None,
                body,
                information: NativeHandleInformation { attributes: 0, granted_access: None },
                held: true,
            }
        });
        Ok(NativeIrpRequestorReference { original, attached, effective })
    }

    /// Give a forwarded IRP an independent owner of the exact requestor identities already
    /// retained by its source IRP. The source, not a DPC's current thread or a raw ETHREAD
    /// address, supplies authority. A held source remains valid after its thread exits.
    /// Preflight every count before changing any of them; the returned owner must be released
    /// separately through this manager.
    pub fn duplicate_native_irp_requestor(
        &mut self,
        source: &NativeIrpRequestorReference,
    ) -> Result<NativeIrpRequestorReference, u32> {
        source.validate(self)?;
        let lifetime = source.thread_lifetime();
        let pid = lifetime.process_id();
        let tid = lifetime.thread_id();
        let process_count = self.process(pid).ok_or(STATUS_INVALID_HANDLE)?
            .kernel_pointer_references.checked_add(1)
            .ok_or(crate::STATUS_INSUFFICIENT_RESOURCES)?;
        let thread_count = self.thread(tid).ok_or(STATUS_INVALID_HANDLE)?
            .kernel_pointer_references.checked_add(1)
            .ok_or(crate::STATUS_INSUFFICIENT_RESOURCES)?;
        let effective_count = match source.effective.as_ref() {
            Some(effective) => {
                let HandleObject::Process(effective_pid) = effective.object
                else { return Err(STATUS_INVALID_HANDLE); };
                if effective_pid == pid { return Err(STATUS_INVALID_HANDLE); }
                let count = self.process(effective_pid).ok_or(STATUS_INVALID_HANDLE)?
                    .kernel_pointer_references.checked_add(1)
                    .ok_or(crate::STATUS_INSUFFICIENT_RESOURCES)?;
                Some((effective_pid, count))
            }
            None => None,
        };

        let copy = |reference: &NativeObjectReference| NativeObjectReference {
            system: reference.system,
            object: reference.object,
            thread: reference.thread,
            body: reference.body,
            information: reference.information,
            held: true,
        };
        let duplicate = NativeIrpRequestorReference {
            original: NativeThreadProcessReference {
                process: copy(&source.original.process),
                thread: copy(&source.original.thread),
            },
            attached: source.attached,
            effective: source.effective.as_ref().map(copy),
        };
        self.processes.get_mut(&pid).unwrap().kernel_pointer_references = process_count;
        self.threads.get_mut(&tid).unwrap().kernel_pointer_references = thread_count;
        if let Some((effective_pid, count)) = effective_count {
            self.processes.get_mut(&effective_pid).unwrap().kernel_pointer_references = count;
        }
        Ok(duplicate)
    }

    fn reference_original_native_requestor(
        &mut self,
        caller: NativeHandleCaller,
    ) -> Result<NativeThreadProcessReference, u32> {
        self.validate_native_handle_caller(caller)?;
        let lifetime = caller.original_thread;
        let pid = lifetime.process_id();
        let tid = lifetime.thread_id();
        let process = self.process(pid).ok_or(STATUS_INVALID_HANDLE)?;
        let thread = self.thread(tid).ok_or(STATUS_INVALID_HANDLE)?;
        let process_body = process
            .kernel_process_object
            .filter(|body| *body != 0)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let thread_body = thread
            .kernel_thread_object
            .filter(|body| *body != 0)
            .ok_or(STATUS_INVALID_HANDLE)?;
        if process_body == thread_body || thread.process_id != pid {
            return Err(STATUS_INVALID_HANDLE);
        }
        let process_count = process
            .kernel_pointer_references
            .checked_add(1)
            .ok_or(crate::STATUS_INSUFFICIENT_RESOURCES)?;
        let thread_count = thread
            .kernel_pointer_references
            .checked_add(1)
            .ok_or(crate::STATUS_INSUFFICIENT_RESOURCES)?;
        let information = NativeHandleInformation {
            attributes: 0,
            granted_access: None,
        };
        let pair = NativeThreadProcessReference {
            process: NativeObjectReference {
                system: caller.system,
                object: HandleObject::Process(pid),
                thread: None,
                body: process_body,
                information,
                held: true,
            },
            thread: NativeObjectReference {
                system: caller.system,
                object: HandleObject::Thread(tid),
                thread: Some(lifetime),
                body: thread_body,
                information,
                held: true,
            },
        };
        self.processes
            .get_mut(&pid)
            .unwrap()
            .kernel_pointer_references = process_count;
        self.threads
            .get_mut(&tid)
            .unwrap()
            .kernel_pointer_references = thread_count;
        Ok(pair)
    }

    /// Retain the authenticated original thread and process for a native user syscall whose
    /// Reply must outlive this dispatch. The syscall adapter performs access admission itself.
    pub fn reference_native_syscall_requestor(
        &mut self,
        caller: NativeHandleCaller,
    ) -> Result<NativeThreadProcessReference, u32> {
        self.reference_original_native_requestor(caller)
    }

    /// Resolve table, object type, projection and access before acquiring any pointer count.
    fn resolve_native_ps_handle(
        &self,
        caller: NativeHandleCaller,
        value: u64,
        expected: Option<PsHandleType>,
        desired_access: u32,
    ) -> Result<ResolvedPsHandle, u32> {
        let (object, information) = match self.decode_native_handle(caller, value)? {
            NativeHandleScope::CurrentProcess => (
                HandleObject::Process(caller.effective_process),
                NativeHandleInformation {
                    attributes: 0,
                    granted_access: None,
                },
            ),
            NativeHandleScope::CurrentThread => (
                HandleObject::Thread(caller.original_thread.thread_id()),
                NativeHandleInformation {
                    attributes: 0,
                    granted_access: None,
                },
            ),
            NativeHandleScope::Table { owner, handle, .. } => {
                let object = self
                    .lookup_handle(owner, handle)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                let flags = self
                    .handle_flags(owner, handle)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                (
                    object,
                    NativeHandleInformation {
                        attributes: u32::from(flags.inherit) * OBJ_INHERIT
                            | u32::from(flags.protect_from_close) * OBJ_PROTECT_CLOSE,
                        granted_access: Some(
                            self.handle_access(owner, handle)
                                .ok_or(STATUS_INVALID_HANDLE)?,
                        ),
                    },
                )
            }
        };
        let (kind, body, thread) = match object {
            HandleObject::Process(pid) => (
                PsHandleType::Process,
                self.process_kernel_object(pid)
                    .ok_or(STATUS_INVALID_HANDLE)?,
                None,
            ),
            HandleObject::Thread(tid) => (
                PsHandleType::Thread,
                self.thread_kernel_object(tid)
                    .ok_or(STATUS_INVALID_HANDLE)?,
                Some(self.thread_lifetime(tid).ok_or(STATUS_INVALID_HANDLE)?),
            ),
            _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        };
        if expected.is_some_and(|expected| expected != kind) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        if caller.mode == AccessMode::UserMode && desired_access != 0 {
            // NT computes pseudo-handle self grants at object creation. Until that state is
            // published canonically, do not promote the legacy maximum-access assumption.
            let granted = information.granted_access.ok_or(STATUS_NOT_SUPPORTED)?;
            if desired_access & !granted != 0 {
                return Err(STATUS_ACCESS_DENIED);
            }
        }
        Ok(ResolvedPsHandle { object, thread, body, information })
    }

    /// Resolve PsCreateSystemThread's optional ProcessHandle before worker construction.
    /// The live bootstrap references pin this target. Revalidate the returned designation
    /// at actor creation instead of looking up a possibly closed or reused handle again.
    pub fn resolve_system_thread_target(
        &self,
        caller: NativeHandleCaller,
        value: u64,
    ) -> Result<InitialSystemIdentity, u32> {
        const PROCESS_CREATE_THREAD: u32 = 0x0002;
        let system = caller.system;
        if !self.validate_initial_system_caller(system) {
            return Err(STATUS_INVALID_HANDLE);
        }
        if caller.mode() != AccessMode::KernelMode {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if value == 0 {
            self.validate_native_handle_caller(caller)?;
        } else {
            let target = self.resolve_native_ps_handle(
                caller, value, Some(PsHandleType::Process), PROCESS_CREATE_THREAD,
            )?;
            if target.object != HandleObject::Process(system.process_id()) {
                return Err(STATUS_NOT_SUPPORTED);
            }
        }
        Ok(system)
    }

    /// Reference a Process/Thread handle, including native pseudo handles. All fallible admission,
    /// type, grant and projection checks precede the single counted reference acquisition.
    pub fn reference_native_ps_handle(
        &mut self,
        caller: NativeHandleCaller,
        value: u64,
        expected: Option<PsHandleType>,
        desired_access: u32,
    ) -> Result<NativeObjectReference, u32> {
        let ResolvedPsHandle { object, thread, body, information } =
            self.resolve_native_ps_handle(caller, value, expected, desired_access)?;
        self.retain_kernel_object_pointer(body)?;
        Ok(NativeObjectReference {
            system: caller.system,
            object,
            thread,
            body,
            information,
            held: true,
        })
    }

    /// `ObOpenObjectByPointer`'s Ps object admission for a KernelMode requestor. The adapter must
    /// first prove that the caller already owns a pointer reference to `body`; this acquires one
    /// additional counted reference for the duration of handle publication. No access check is
    /// performed, as NT skips it for KernelMode, so a UserMode requestor is refused here.
    pub fn reference_native_ps_body(
        &mut self,
        caller: NativeHandleCaller,
        body: u64,
        expected: Option<PsHandleType>,
    ) -> Result<NativeObjectReference, u32> {
        self.validate_native_handle_caller(caller)?;
        if caller.mode != AccessMode::KernelMode {
            return Err(STATUS_ACCESS_DENIED);
        }
        let (kind, object, thread) = if let Some(pid) = self.pid_for_kernel_process_object(body) {
            (PsHandleType::Process, HandleObject::Process(pid), None)
        } else if let Some(tid) = self.tid_for_kernel_thread_object(body) {
            let lifetime = self.thread_lifetime(tid).ok_or(STATUS_INVALID_HANDLE)?;
            (PsHandleType::Thread, HandleObject::Thread(tid), Some(lifetime))
        } else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if expected.is_some_and(|expected| expected != kind) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        self.retain_kernel_object_pointer(body)?;
        Ok(NativeObjectReference {
            system: caller.system,
            object,
            thread,
            body,
            information: NativeHandleInformation { attributes: 0, granted_access: None },
            held: true,
        })
    }

    /// Low-level publication of an ALREADY AUTHORIZED grant; this is not ObOpenObjectByPointer's
    /// security policy. A retained target supplies stable identity, and its pointer reference is
    /// independent of the new handle's table-owned reference. Only KernelMode can select System's
    /// table. The original reference remains owned by the caller on every outcome.
    pub fn prepare_authorized_native_ps_handle(
        &mut self,
        caller: NativeHandleCaller,
        reference: &NativeObjectReference,
        granted_access: u32,
        attributes: u32,
    ) -> Result<NativePsHandlePublication, u32> {
        self.validate_native_handle_caller(caller)?;
        reference.validate(self)?;
        if attributes & !(OBJ_KERNEL_HANDLE | OBJ_INHERIT) != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let kernel = attributes & OBJ_KERNEL_HANDLE != 0;
        if kernel && caller.mode != AccessMode::KernelMode {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let owner = if kernel {
            caller.system.process_id()
        } else {
            caller.effective_process
        };
        let table = &self.process(owner).ok_or(STATUS_INVALID_HANDLE)?.handles;
        let next_slot = table
            .iter()
            .position(crate::HandleSlot::is_free)
            .unwrap_or(table.len());
        if next_slot >= (MAX_RAW_HANDLE / 4) as usize {
            return Err(crate::STATUS_INSUFFICIENT_RESOURCES);
        }
        let reservation = self.try_reserve_handle_slot(owner)?;
        if let Err(status) =
            self.bind_reserved_handle(reservation, reference.object, granted_access)
        {
            self.cancel_reserved_handle(reservation)?;
            return Err(status);
        }
        let flags = HandleFlags {
            inherit: attributes & OBJ_INHERIT != 0,
            protect_from_close: false,
        };
        let slot = crate::handle_to_slot(reservation.handle).expect("reserved native handle");
        let crate::HandleSlot::Bound { generation, entry } = &mut self
            .processes
            .get_mut(&owner)
            .expect("reserved table owner")
            .handles[slot]
        else {
            unreachable!("new native Ps reservation remains bound");
        };
        assert_eq!(*generation, reservation.generation);
        entry.flags = flags;
        entry.kernel_table = kernel;
        Ok(NativePsHandlePublication {
            system: caller.system,
            reservation,
            object: reference.object,
            body: reference.body,
            thread: reference.thread,
            granted_access,
            flags,
            value: u64::from(reservation.handle) | if kernel { KERNEL_HANDLE_TAG } else { 0 },
            phase: NativePsHandlePublicationPhase::Bound,
        })
    }

    /// Prepare a Thread handle with an already authorized grant and attributes from a retained
    /// canonical thread/process reference. The reference remains owned by the caller, including
    /// on failure.
    pub fn prepare_authorized_native_thread_handle(
        &mut self,
        caller: NativeHandleCaller,
        reference: &NativeThreadProcessReference,
        granted_access: u32,
        attributes: u32,
    ) -> Result<NativePsHandlePublication, u32> {
        reference.validate(self)?;
        self.prepare_authorized_native_ps_handle(caller, &reference.thread, granted_access, attributes)
    }

    /// Synchronous convenience for already-authorized internal callers. Provider IPC output
    /// delivery must instead retain the prepare result until its explicit publish/abort decision.
    pub fn insert_authorized_native_ps_handle(
        &mut self,
        caller: NativeHandleCaller,
        reference: &NativeObjectReference,
        granted_access: u32,
        attributes: u32,
    ) -> Result<u64, u32> {
        let mut publication = self.prepare_authorized_native_ps_handle(
            caller,
            reference,
            granted_access,
            attributes,
        )?;
        match publication.publish(self) {
            Ok(handle) => Ok(handle),
            Err(status) => {
                publication
                    .abort(self)
                    .expect("uninterrupted native handle preparation remains owned");
                Err(status)
            }
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "native_handle/requestor_tests.rs"]
mod requestor_tests;
