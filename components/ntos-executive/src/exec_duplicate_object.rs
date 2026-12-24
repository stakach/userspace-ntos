//! NtDuplicateObject (ReactOS `ob/obhandle.c` `NtDuplicateObject` :3442 and
//! `ObDuplicateObject` :2230-2470). Both process handles need `PROCESS_DUP_HANDLE`. A request
//! for more access than the source handle has is decided by the source object's type before the
//! target handle exists.

use super::*;
use core::sync::atomic::AtomicU64;
use nt_process::HandleObject;
use nt_security::DuplicateSecurity;
use nt_user_host::ps_object_security::authorize_duplicate_object_widening;

const PROCESS_DUP_HANDLE: u32 = 0x0040;
const WIDENED_TRACE_CAP: u64 = 32;

/// Object types counted by the widened-duplicate census. KeyedEvent has a stored descriptor.
const WIDENED_TYPES: [&[u8]; 16] = [
    b"Process",
    b"Thread",
    b"Directory",
    b"Section",
    b"File",
    b"Key",
    b"Event",
    b"KeyedEvent",
    b"IoCompletion",
    b"Job",
    b"Token",
    b"DebugObject",
    b"UserObject",
    b"AlpcPort",
    b"DynamicObject",
    b"Opaque",
];
static WIDENED: [AtomicU64; WIDENED_TYPES.len()] = [const { AtomicU64::new(0) }; 16];
static WIDENED_DENIED: AtomicU64 = AtomicU64::new(0);

fn widened_type(object: HandleObject) -> usize {
    match object {
        HandleObject::Process(_) => 0,
        HandleObject::Thread(_) => 1,
        HandleObject::ObjectDirectory(_) => 2,
        HandleObject::Section(_) => 3,
        HandleObject::File(_)
        | HandleObject::RoutedFile { .. }
        | HandleObject::DiskFile { .. }
        | HandleObject::OverlayFile(_) => 4,
        HandleObject::RegistryKey(_) => 5,
        HandleObject::Event(_) => 6,
        HandleObject::KeyedEvent(_) => 15,
        HandleObject::IoCompletion(_) => 7,
        HandleObject::Job(_) => 8,
        HandleObject::Token(_) | HandleObject::TokenObject(_) => 9,
        HandleObject::DebugObject(_) => 10,
        HandleObject::UserObject(_) => 11,
        HandleObject::AlpcPort { .. } => 12,
        HandleObject::DynamicObject { .. } => 13,
        HandleObject::Opaque(_) => 14,
    }
}

/// One line per boot: widened duplicates by source type, and how many were refused.
pub(crate) fn print_duplicate_widened_census() {
    print_str(b"[census] duplicate-widened denied=");
    print_u64(WIDENED_DENIED.load(Ordering::Relaxed));
    for (name, count) in WIDENED_TYPES.iter().zip(&WIDENED) {
        print_str(b" ");
        print_str(name);
        print_str(b"=");
        print_u64(count.load(Ordering::Relaxed));
    }
    print_str(b"\n");
}

impl ExecNtHandler {
    /// NtDuplicateObject(SourceProcess, SourceHandle, TargetProcess, *TargetHandle,
    /// DesiredAccess, HandleAttributes, Options). Resolve both process handles in the caller's
    /// table and duplicate the typed object into the target EPROCESS table.
    pub(super) fn nt_duplicate_object(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
        const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
        const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
        const DUPLICATE_CLOSE_SOURCE: u32 = 0x1;
        const DUPLICATE_SAME_ACCESS: u32 = 0x2;

        let Some(caller) = self.pm_pid_for_pi(self.pi) else {
            return STATUS_INVALID_HANDLE;
        };
        // The optional TargetHandle is cleared before anything is referenced.
        if args[3] != 0 && !unsafe { self.xas_write_u64(args[3], 0) } {
            return STATUS_ACCESS_VIOLATION;
        }
        // ObReferenceObjectByHandle(.., PROCESS_DUP_HANDLE, PsProcessType, PreviousMode): a
        // kernel caller's reference is not access checked.
        let dup_access = match previous_mode {
            nt_syscall::ProcessorMode::KernelMode => 0,
            nt_syscall::ProcessorMode::UserMode => PROCESS_DUP_HANDLE,
        };
        let source_pid = match self.pm.resolve_process_handle(caller, args[0], dup_access) {
            Ok(pid) => pid,
            Err(status) => return status,
        };
        let source_handle = args[1] as nt_process::Handle;
        let options = nt_ulong_arg(args[6]);
        // A target process handle that is absent or cannot be referenced with PROCESS_DUP_HANDLE
        // means "no target"; its reference status is not returned.
        let target_pid = match args[2] {
            0 => None,
            handle => self
                .pm
                .resolve_process_handle(caller, handle, dup_access)
                .ok(),
        };
        let result = match target_pid {
            // ObDuplicateObject references the source handle before closing it.
            None if options & DUPLICATE_CLOSE_SOURCE != 0 => self
                .pm
                .lookup_handle(source_pid, source_handle)
                .map(|_| None)
                .ok_or(STATUS_INVALID_HANDLE),
            None => Err(STATUS_INVALID_PARAMETER),
            Some(target_pid) => {
                let desired_access =
                    (options & DUPLICATE_SAME_ACCESS == 0).then_some(nt_ulong_arg(args[4]));
                self.duplicate_process_handle_with_access(
                    source_pid,
                    source_handle,
                    target_pid,
                    desired_access,
                    previous_mode,
                )
                .map(|handle| Some(handle as u64))
            }
        };

        // ObDuplicateObject closes the source after the attempt, whether or not it succeeded.
        if options & DUPLICATE_CLOSE_SOURCE != 0 {
            let _ = self.close_process_handle(source_pid, args[1]);
        }
        if self.current_badge == 12 {
            print_str(b"[duplicate-object] source=0x");
            print_hex_u64(args[1]);
            print_str(b" target-out=0x");
            print_hex_u64(args[3]);
            print_str(b" options=0x");
            print_hex(options);
            match result {
                Ok(Some(handle)) => {
                    print_str(b" native=0x");
                    print_hex_u64(handle);
                    print_str(b"\n");
                }
                Ok(None) => print_str(b" close-only\n"),
                Err(status) => {
                    print_str(b" status=0x");
                    print_hex(status);
                    print_str(b"\n");
                }
            }
        }
        match result {
            // TargetHandle is optional: without it the new handle is not returned to the caller.
            Ok(Some(handle)) if args[3] != 0 => {
                if !unsafe { self.xas_write_u64(args[3], handle) } {
                    if let Some(target_pid) = target_pid {
                        let _ = self.close_process_handle(target_pid, handle);
                    }
                    return STATUS_ACCESS_VIOLATION;
                }
                0
            }
            Ok(_) => 0,
            Err(status) => status,
        }
    }

    pub(crate) fn duplicate_process_handle_with_access(
        &mut self,
        source_pid: nt_process::ProcessId,
        source_handle: nt_process::Handle,
        target_pid: nt_process::ProcessId,
        desired_access: Option<u32>,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<nt_process::Handle, u32> {
        let object = self
            .pm
            .lookup_handle(source_pid, source_handle)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let source_access = self
            .pm
            .handle_access(source_pid, source_handle)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let source_flags = self
            .pm
            .handle_flags(source_pid, source_handle)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let access = self.duplicate_target_access(
            object,
            source_access,
            desired_access,
            target_pid,
            previous_mode,
        )?;
        self.retain_external_handle_reference(object)?;
        let handle = match self.insert_process_handle(target_pid, object, access) {
            Ok(handle) => handle,
            Err(status) => {
                self.release_external_handle_reference(object);
                return Err(status);
            }
        };
        if let Err(status) = self.pm.set_handle_flags(target_pid, handle, source_flags) {
            if let Ok(object) = self.pm.take_handle(target_pid, handle) {
                self.release_handle_object(object);
            }
            return Err(status);
        }
        // ★ Record the logon token crossing into winlogon: `LsapLogonUser`'s closing
        // `NtDuplicateObject(NtCurrentProcess(), TokenHandle, ClientProcessHandle, &Reply.Token, …)`
        // (authpackage.c:1712). Only the token the `NtCreateToken` service minted counts.
        if let HandleObject::TokenObject(token) = object {
            if token.raw() as u64 == SE_CREATE_TOKEN_ID.load(Ordering::Relaxed)
                && SE_CREATE_TOKEN_ID.load(Ordering::Relaxed) != 0
                && self.pi_for_pid(target_pid) == Some(2)
            {
                WINLOGON_LOGON_TOKEN_HANDLE.store(handle as u64, Ordering::Relaxed);
                WINLOGON_LOGON_TOKEN_DUPLICATES.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(handle)
    }

    /// The new handle's access. A widened request runs `ObpIncrementHandleCount`'s
    /// `ObCheckObjectAccess` as the calling thread, or is refused for File and Key objects.
    fn duplicate_target_access(
        &mut self,
        object: HandleObject,
        source_access: u32,
        desired: Option<u32>,
        target_pid: nt_process::ProcessId,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<u32, u32> {
        let (access, widened) = {
            let security = self.duplicate_security(object);
            let access = nt_security::duplicate_access(&security, source_access, desired);
            let owned = |descriptor: Result<&[u8], u32>| descriptor.map(<[u8]>::to_vec);
            (access, access.widened.then(|| security.map(owned)))
        };
        let Some(security) = widened else {
            return Ok(access.target);
        };
        let result = self.authorize_widened_duplicate(security, access.target, previous_mode);
        let status = match &result {
            Ok(result) => result.status,
            Err(status) => *status,
        };
        self.trace_duplicate_widened(object, source_access, access.target, status, target_pid);
        let result = result?;
        if result.granted() {
            Ok(result.granted_access)
        } else {
            Err(result.status)
        }
    }

    fn authorize_widened_duplicate(
        &mut self,
        security: DuplicateSecurity<Result<Vec<u8>, u32>>,
        target: u32,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<nt_security::AccessCheckResult, u32> {
        // A widened request needs the descriptor; NT objects of these types always have one.
        let security = security.transpose()?;
        if let Some(result) = nt_security::duplicate_widening_without_subject(&security, target) {
            return Ok(result);
        }
        let caller = self.native_handle_caller(previous_mode)?;
        authorize_duplicate_object_widening(
            &self.pm,
            &mut self.token_store,
            caller,
            &security,
            target,
        )
    }

    /// The source object's type as `ObDuplicateObject` sees it, with its stored descriptor
    /// lookup. A failed lookup matters only to a widened request.
    fn duplicate_security(&self, object: HandleObject) -> DuplicateSecurity<Result<&[u8], u32>> {
        match object {
            HandleObject::Process(pid) => DuplicateSecurity::Process(
                self.pm
                    .process_security(pid)
                    .ok_or(nt_process::STATUS_INVALID_HANDLE),
            ),
            HandleObject::Thread(tid) => DuplicateSecurity::Thread(
                self.pm
                    .thread_security(tid)
                    .ok_or(nt_process::STATUS_INVALID_HANDLE),
            ),
            HandleObject::ObjectDirectory(directory) => DuplicateSecurity::Directory(
                self.directory_namespace_index_for_identity(directory)
                    .and_then(|index| self.directory_security_descriptor(index)),
            ),
            // Only named data Sections carry a stored descriptor; an unnamed Section has none.
            HandleObject::Section(section) => match self.named_data_section_descriptor(section) {
                Some(descriptor) => DuplicateSecurity::Section(Ok(descriptor)),
                None => DuplicateSecurity::Unassessed,
            },
            HandleObject::File(_)
            | HandleObject::RoutedFile { .. }
            | HandleObject::DiskFile { .. }
            | HandleObject::OverlayFile(_) => DuplicateSecurity::File,
            HandleObject::RegistryKey(_) => DuplicateSecurity::Key,
            HandleObject::Job(job) => DuplicateSecurity::Job(
                self.pm
                    .job_security(job)
                    .ok_or(nt_process::STATUS_INVALID_HANDLE),
            ),
            HandleObject::DebugObject(object) => DuplicateSecurity::DebugObject(
                self.pm
                    .debug_object_security(object)
                    .ok_or(nt_process::STATUS_INVALID_HANDLE),
            ),
            HandleObject::Event(id) => DuplicateSecurity::Event(self.event_duplicate_security(id)),
            HandleObject::KeyedEvent(identity) => DuplicateSecurity::KeyedEvent(
                self.keyed_event_security.iter()
                    .find(|(owned, _)| *owned == identity)
                    .map(|(_, descriptor)| descriptor.as_slice())
                    .ok_or(nt_process::STATUS_INVALID_HANDLE),
            ),
            HandleObject::TokenObject(token) => {
                DuplicateSecurity::Token(self.token_duplicate_security(Some(token)))
            }
            HandleObject::Token(pid) => DuplicateSecurity::Token(
                self.token_duplicate_security(self.pm.process_primary_token(pid)),
            ),
            _ => DuplicateSecurity::Unassessed,
        }
    }

    /// An Event's descriptor lookup: `None` for an unnamed Event, an error for an Event that no
    /// longer exists or a named one without its descriptor.
    fn event_duplicate_security(&self, id: nt_types::ObjectId) -> Option<Result<&[u8], u32>> {
        let index = self
            .event_objects
            .snapshot(nt_kernel_exec::EventObjectId(id))
            .ok()
            .and_then(|snapshot| usize::try_from(snapshot.native_identity).ok());
        match index {
            Some(index) => self.event_security_descriptor(index).transpose(),
            None => Some(Err(nt_process::STATUS_INVALID_HANDLE)),
        }
    }

    /// A token's descriptor lookup: `None` for a token that was never inserted, an error for a
    /// token that no longer exists.
    fn token_duplicate_security(
        &self,
        token: Option<nt_security::TokenId>,
    ) -> Option<Result<&[u8], u32>> {
        match token.filter(|token| self.token_store.get(*token).is_some()) {
            Some(token) => self.token_store.object_security(token).map(Ok),
            None => Some(Err(nt_process::STATUS_INVALID_HANDLE)),
        }
    }

    /// Capped receipt of a widened duplicate; every one is counted for the census.
    fn trace_duplicate_widened(
        &self,
        object: HandleObject,
        source: u32,
        target: u32,
        status: u32,
        target_pid: nt_process::ProcessId,
    ) {
        let kind = widened_type(object);
        let seen: u64 = WIDENED
            .iter()
            .map(|count| count.load(Ordering::Relaxed))
            .sum();
        WIDENED[kind].fetch_add(1, Ordering::Relaxed);
        if status != 0 {
            WIDENED_DENIED.fetch_add(1, Ordering::Relaxed);
        }
        if seen < WIDENED_TRACE_CAP {
            print_str(b"[duplicate-widened] type=");
            print_str(WIDENED_TYPES[kind]);
            print_str(b" source=0x");
            print_hex(source);
            print_str(b" target=0x");
            print_hex(target);
            print_str(b" status=0x");
            print_hex(status);
            print_str(b" pid=");
            print_u64(u64::from(self.pm_pid_for_pi(self.pi).unwrap_or(0)));
            print_str(b" target-pid=");
            print_u64(u64::from(target_pid));
            print_str(b"\n");
        }
    }
}
