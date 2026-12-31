//! The security-descriptor calls of a driver in its own domain: `SeAssignSecurity(Ex)`,
//! `SeDeassignSecurity`,
//! `SeAccessCheck`, `SeOpenObjectAuditAlarm`, `SeQuerySecurityDescriptorInfo`,
//! `SeSetSecurityDescriptorInfo`, `ObSetSecurityObjectByPointer` and the
//! `Ob…SecurityDescriptor` cache.
//!
//! Descriptors are data, so the driver's half captures, copies and edits them itself. Decisions
//! that need a token go to root, which resolves the subject from its own retained CREATE or token
//! projection; the subject context the driver names and what it holds are only keys into those.

use super::*;
use nt_kernel_abi::security_create_x64::{AccessState, SecuritySubjectContext};
use nt_security::driver_security_request::{
    used_privilege_set, DriverSecurityOperation, DriverSecurityRequest,
};
use nt_security::{
    GenericMapping, ProcessorMode, SecurityAssignmentInheritance, FILE_GENERIC_MAPPING,
};

pub(super) const LABEL: u64 = 0x7DF;

const STATUS_NO_SECURITY_ON_OBJECT: i32 = 0xC000_00D7u32 as i32;
const STATUS_INVALID_HANDLE_LOCAL: i32 = 0xC000_0008u32 as i32;

// ---- Driver side ----

static FILE_MAPPING: [u32; 4] = [
    FILE_GENERIC_MAPPING.generic_read,
    FILE_GENERIC_MAPPING.generic_write,
    FILE_GENERIC_MAPPING.generic_execute,
    FILE_GENERIC_MAPPING.generic_all,
];

/// `PGENERIC_MAPPING IoGetFileObjectGenericMapping()`.
pub(super) extern "win64" fn file_generic_mapping() -> u64 {
    FILE_MAPPING.as_ptr() as u64
}

unsafe fn read_mapping(address: u64) -> Option<GenericMapping> {
    if address == 0 {
        return None;
    }
    let [generic_read, generic_write, generic_execute, generic_all] =
        read_unaligned(address as *const [u32; 4]);
    Some(GenericMapping { generic_read, generic_write, generic_execute, generic_all })
}

unsafe fn capture(descriptor: u64) -> Result<Option<Vec<u8>>, i32> {
    if descriptor == 0 {
        return Ok(None);
    }
    nt_security::capture_security_descriptor_bytes(&HostedRegistryDescriptorMemory, descriptor)
        .map(Some)
        .map_err(|status| status as i32)
}

/// What the subject context at `address` holds. A driver may keep it anywhere, such as its stack.
unsafe fn read_subject(address: u64) -> [u8; 32] {
    if address == 0 {
        return [0; 32];
    }
    read_unaligned(address as *const [u8; 32])
}

/// A pool copy the driver owns and frees.
unsafe fn pool_copy(bytes: &[u8]) -> Result<u64, i32> {
    let address = pool_alloc(bytes.len() as u64);
    if address == 0 {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
    Ok(address)
}

struct Answer {
    status: i32,
    granted: u32,
    data: Vec<u8>,
}

/// Ask root about `subject_context`, or the device of a `SetDevice`. The argument page belongs to this call until it is copied.
unsafe fn ask(subject_context: u64, request: &DriverSecurityRequest<'_>) -> Result<Answer, i32> {
    let page = hosted_lane_window::component_arg();
    let _reply_guard = component_device_reply_lock();
    let output = core::slice::from_raw_parts_mut(page as *mut u8, FSD_ARG_BYTES as usize);
    let length = request.encode(output).ok_or(STATUS_INVALID_PARAMETER)?;
    let (words, status, granted, data_length, reserved) =
        call_on4_raw((LABEL << 12) | 2, subject_context, length as u64, 0, 0);
    if words != 4 || reserved != 0 || data_length > FSD_ARG_BYTES {
        crate::provider_bugcheck::report(0xc4, [LABEL, words, status, data_length]);
    }
    let mut data = Vec::new();
    data.try_reserve_exact(data_length as usize).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    data.extend_from_slice(core::slice::from_raw_parts(page as *const u8, data_length as usize));
    Ok(Answer { status: status as u32 as i32, granted: granted as u32, data })
}

/// `NTSTATUS SeAssignSecurity(ParentDescriptor, ExplicitDescriptor, PSECURITY_DESCRIPTOR
/// *NewDescriptor, BOOLEAN IsDirectoryObject, SubjectContext, GenericMapping, POOL_TYPE)`.
pub(super) extern "win64" fn se_assign_security(
    parent: u64,
    explicit: u64,
    new_descriptor: u64,
    is_directory: u8,
    subject_context: u64,
    mapping: u64,
    _pool_type: u32,
) -> i32 {
    let operation = DriverSecurityOperation::Assign {
        is_container: is_directory != 0,
        inheritance: SecurityAssignmentInheritance::Legacy,
        object_type: None,
    };
    unsafe { assign(parent, explicit, new_descriptor, operation, subject_context, mapping) }
}

/// `NTSTATUS SeAssignSecurityEx(ParentDescriptor, ExplicitDescriptor, PSECURITY_DESCRIPTOR
/// *NewDescriptor, GUID *ObjectType, BOOLEAN IsDirectoryObject, ULONG AutoInheritFlags,
/// SubjectContext, GenericMapping, POOL_TYPE)`.
pub(super) extern "win64" fn se_assign_security_ex(
    parent: u64,
    explicit: u64,
    new_descriptor: u64,
    object_type: u64,
    is_directory: u8,
    auto_inherit_flags: u32,
    subject_context: u64,
    mapping: u64,
    _pool_type: u32,
) -> i32 {
    let object_type =
        (object_type != 0).then(|| unsafe { read_unaligned(object_type as *const [u8; 16]) });
    let operation = DriverSecurityOperation::Assign {
        is_container: is_directory != 0,
        inheritance: SecurityAssignmentInheritance::Extended { flags: auto_inherit_flags },
        object_type,
    };
    unsafe { assign(parent, explicit, new_descriptor, operation, subject_context, mapping) }
}

/// `NTSTATUS SeDeassignSecurity(PSECURITY_DESCRIPTOR *)`: frees what an assignment returned.
pub(super) extern "win64" fn se_deassign_security(descriptor: u64) -> i32 {
    unsafe {
        let assigned = read_unaligned(descriptor as *const u64);
        write_unaligned(descriptor as *mut u64, 0);
        if assigned != 0 {
            pool_free(assigned);
        }
    }
    STATUS_SUCCESS
}

unsafe fn assign(
    parent: u64,
    explicit: u64,
    new_descriptor: u64,
    operation: DriverSecurityOperation,
    subject_context: u64,
    mapping: u64,
) -> i32 {
    unsafe {
        let Some(mapping) = read_mapping(mapping).filter(|_| new_descriptor != 0) else {
            return STATUS_INVALID_PARAMETER;
        };
        let assigned = (|| {
            let parent = capture(parent)?;
            let creator = capture(explicit)?;
            let mode = match hosted_io_create_file_adapter::previous_mode() {
                Ok(nt_types::AccessMode::KernelMode) => ProcessorMode::KernelMode,
                Ok(nt_types::AccessMode::UserMode) => ProcessorMode::UserMode,
                Err(status) => return Err(status as i32),
            };
            let answer = ask(
                subject_context,
                &DriverSecurityRequest {
                    operation,
                    mode,
                    desired_access: 0,
                    previously_granted: 0,
                    mapping,
                    subject: read_subject(subject_context),
                    object: parent.as_deref(),
                    creator: creator.as_deref(),
                },
            )?;
            if answer.status < 0 {
                return Err(answer.status);
            }
            pool_copy(&answer.data)
        })();
        match assigned {
            Ok(descriptor) => {
                write_unaligned(new_descriptor as *mut u64, descriptor);
                STATUS_SUCCESS
            }
            Err(status) => {
                write_unaligned(new_descriptor as *mut u64, 0);
                status
            }
        }
    }
}

/// `BOOLEAN SeAccessCheck(SecurityDescriptor, SubjectSecurityContext, SubjectContextLocked,
/// DesiredAccess, PreviouslyGrantedAccess, PPRIVILEGE_SET *Privileges, GenericMapping,
/// AccessMode, PACCESS_MASK GrantedAccess, PNTSTATUS AccessStatus)`.
pub(super) extern "win64" fn se_access_check(
    descriptor: u64,
    subject_context: u64,
    _subject_context_locked: u8,
    desired_access: u32,
    previously_granted: u32,
    privileges: u64,
    mapping: u64,
    access_mode: u8,
    granted_access: u64,
    access_status: u64,
) -> u8 {
    unsafe {
        let checked = (|| {
            let mapping = read_mapping(mapping).ok_or(STATUS_INVALID_PARAMETER)?;
            if access_mode == 0 {
                // The kernel is trusted before a descriptor or a token is looked at.
                let maximum = desired_access & nt_security::MAXIMUM_ALLOWED != 0;
                return Ok(Answer {
                    status: STATUS_SUCCESS,
                    granted: desired_access & !nt_security::MAXIMUM_ALLOWED
                        | previously_granted
                        | if maximum { mapping.generic_all } else { 0 },
                    data: Vec::new(),
                });
            }
            let object = capture(descriptor)?;
            ask(
                subject_context,
                &DriverSecurityRequest {
                    operation: DriverSecurityOperation::AccessCheck,
                    mode: ProcessorMode::UserMode,
                    desired_access,
                    previously_granted,
                    mapping,
                    subject: read_subject(subject_context),
                    object: object.as_deref(),
                    creator: None,
                },
            )
        })();
        // The driver frees a returned privilege set with SeFreePrivileges.
        let (status, granted, set) = match checked {
            Ok(answer) if answer.status < 0 => (answer.status, 0, 0),
            Ok(answer) if answer.data.is_empty() => (STATUS_SUCCESS, answer.granted, 0),
            Ok(answer) => match pool_copy(&answer.data) {
                Ok(set) => (STATUS_SUCCESS, answer.granted, set),
                Err(status) => (status, 0, 0),
            },
            Err(status) => (status, 0, 0),
        };
        if privileges != 0 {
            write_unaligned(privileges as *mut u64, set);
        } else if set != 0 {
            pool_free(set);
        }
        if granted_access != 0 {
            write_unaligned(granted_access as *mut u32, granted);
        }
        if access_status != 0 {
            write_unaligned(access_status as *mut i32, status);
        }
        u8::from(status >= 0)
    }
}

/// `VOID SeOpenObjectAuditAlarm(PUNICODE_STRING ObjectTypeName, PVOID Object, PUNICODE_STRING
/// AbsoluteObjectName, PSECURITY_DESCRIPTOR, PACCESS_STATE, BOOLEAN ObjectCreated, BOOLEAN
/// AccessGranted, KPROCESSOR_MODE, PBOOLEAN GenerateOnClose)`.
pub(super) extern "win64" fn se_open_object_audit_alarm(
    _object_type_name: u64,
    _object: u64,
    absolute_object_name: u64,
    security_descriptor: u64,
    access_state: u64,
    _object_created: u8,
    access_granted: u8,
    access_mode: u8,
    generate_on_close: u64,
) {
    unsafe {
        let audited = access_mode != 0
            && access_state != 0
            && matches!(capture(security_descriptor), Ok(Some(object)) if {
                nt_security::has_sacl(&object)
                    && audit_open(&object, absolute_object_name, access_state, access_granted != 0)
            });
        if generate_on_close != 0 {
            write_unaligned(generate_on_close as *mut u8, u8::from(audited));
        }
    }
}

/// Whether root audited this open. The call has no way to report a failure.
unsafe fn audit_open(object: &[u8], name: u64, access_state: u64, granted: bool) -> bool {
    let state = read_unaligned(access_state as *const AccessState);
    let name = if name == 0 {
        &[][..]
    } else {
        let name = read_unaligned(name as *const nt_kernel_abi::UnicodeString);
        if name.length == 0 || name.buffer.is_null() {
            &[]
        } else {
            core::slice::from_raw_parts(name.buffer.0 as *const u8, usize::from(name.length))
        }
    };
    let subject_context =
        access_state + core::mem::offset_of!(AccessState, subject_security_context) as u64;
    let answer = ask(
        subject_context,
        &DriverSecurityRequest {
            operation: DriverSecurityOperation::AuditOpen { granted },
            mode: ProcessorMode::UserMode,
            desired_access: if granted {
                state.previously_granted_access
            } else {
                state.original_desired_access
            },
            previously_granted: 0,
            mapping: FILE_GENERIC_MAPPING,
            subject: read_subject(subject_context),
            object: Some(object),
            creator: (!name.is_empty()).then_some(name),
        },
    );
    matches!(answer, Ok(answer) if answer.status >= 0 && answer.granted != 0)
}

/// `NTSTATUS SeAppendPrivileges(PACCESS_STATE, PPRIVILEGE_SET)`: record what an access check used.
/// The set is the one embedded in the access state, as NT starts out.
pub(super) extern "win64" fn se_append_privileges(access_state: u64, privileges: u64) -> i32 {
    if access_state == 0 || privileges == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        let mut state = read_unaligned(access_state as *const AccessState);
        let count = read_unaligned(privileges as *const u32) as usize;
        let held = state.privileges.privilege_count as usize;
        let Some(end) = held.checked_add(count).filter(|end| *end <= state.privileges.privileges.len())
        else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        for (index, slot) in state.privileges.privileges[held..end].iter_mut().enumerate() {
            *slot = read_unaligned((privileges + 8 + index as u64 * 12) as *const _);
        }
        state.privileges.privilege_count = end as u32;
        write_unaligned(access_state as *mut AccessState, state);
    }
    STATUS_SUCCESS
}

/// `VOID SeFreePrivileges(PPRIVILEGE_SET)`.
pub(super) extern "win64" fn se_free_privileges(privileges: u64) {
    if privileges != 0 {
        unsafe { pool_free(privileges) };
    }
}

/// `NTSTATUS SeQuerySecurityDescriptorInfo(PSECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PULONG
/// Length, PSECURITY_DESCRIPTOR *ObjectsSecurityDescriptor)`.
pub(super) extern "win64" fn se_query_security_descriptor_info(
    security_information: u64,
    output: u64,
    length: u64,
    objects_descriptor: u64,
) -> i32 {
    if security_information == 0 || length == 0 || objects_descriptor == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        let selected = (|| {
            let information = read_unaligned(security_information as *const u32);
            let object = capture(read_unaligned(objects_descriptor as *const u64))?;
            // An object without security answers with an empty descriptor.
            const EMPTY: [u8; 20] = {
                let mut bytes = [0; 20];
                bytes[0] = 1;
                bytes[3] = 0x80; // SE_SELF_RELATIVE
                bytes
            };
            nt_security::query_security_descriptor_bytes(
                object.as_deref().unwrap_or(&EMPTY),
                information,
            )
            .map_err(|status| status as i32)
        })();
        let selected = match selected {
            Ok(selected) => selected,
            Err(status) => return status,
        };
        let capacity = read_unaligned(length as *const u32) as usize;
        write_unaligned(length as *mut u32, selected.len() as u32);
        if capacity < selected.len() {
            return STATUS_BUFFER_TOO_SMALL;
        }
        core::ptr::copy_nonoverlapping(selected.as_ptr(), output as *mut u8, selected.len());
    }
    STATUS_SUCCESS
}

/// `NTSTATUS SeSetSecurityDescriptorInfo(Object, PSECURITY_INFORMATION, ModificationDescriptor,
/// PSECURITY_DESCRIPTOR *ObjectsSecurityDescriptor, POOL_TYPE, GenericMapping)`. The new
/// descriptor replaces the pointer; the caller still owns the old one.
pub(super) extern "win64" fn se_set_security_descriptor_info(
    _object: u64,
    security_information: u64,
    modification: u64,
    objects_descriptor: u64,
    _pool_type: u32,
    _generic_mapping: u64,
) -> i32 {
    if security_information == 0 || modification == 0 || objects_descriptor == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        let updated = (|| {
            let object = capture(read_unaligned(objects_descriptor as *const u64))?
                .ok_or(STATUS_NO_SECURITY_ON_OBJECT)?;
            let modification = capture(modification)?.ok_or(STATUS_INVALID_PARAMETER)?;
            let information = read_unaligned(security_information as *const u32);
            let bytes =
                nt_security::set_security_descriptor_bytes(&object, information, &modification)
                    .map_err(|status| status as i32)?;
            pool_copy(&bytes)
        })();
        match updated {
            Ok(descriptor) => {
                write_unaligned(objects_descriptor as *mut u64, descriptor);
                STATUS_SUCCESS
            }
            Err(status) => status,
        }
    }
}

/// `NTSTATUS ObSetSecurityObjectByPointer(PVOID Object, SECURITY_INFORMATION,
/// PSECURITY_DESCRIPTOR)`. Root keeps the security of devices only and refuses other objects.
pub(super) extern "win64" fn ob_set_security_object_by_pointer(
    object: u64,
    security_information: u32,
    descriptor: u64,
) -> i32 {
    let answer = unsafe {
        capture(descriptor).and_then(|descriptor| {
            let descriptor = descriptor.ok_or(STATUS_INVALID_SECURITY_DESCR)?;
            ask(
                object,
                &DriverSecurityRequest {
                    operation: DriverSecurityOperation::SetDevice,
                    mode: ProcessorMode::KernelMode,
                    desired_access: security_information,
                    previously_granted: 0,
                    mapping: FILE_GENERIC_MAPPING,
                    subject: [0; 32],
                    object: None,
                    creator: Some(&descriptor),
                },
            )
        })
    };
    answer.map_or_else(|status| status, |answer| answer.status)
}

/// A logged descriptor is a pool copy behind its reference count, freed with the last reference.
const LOGGED_HEADER: u64 = 16;

unsafe fn logged_references(descriptor: u64) -> &'static AtomicU64 {
    &*((descriptor - LOGGED_HEADER) as *const AtomicU64)
}

/// `NTSTATUS ObLogSecurityDescriptor(Input, PSECURITY_DESCRIPTOR *Output, ULONG RefBias)`.
pub(super) extern "win64" fn ob_log_security_descriptor(
    input: u64,
    output: u64,
    references: u32,
) -> i32 {
    if output == 0 || references == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        write_unaligned(output as *mut u64, 0);
        let bytes = match capture(input) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return STATUS_INVALID_PARAMETER,
            Err(status) => return status,
        };
        let base = pool_alloc(LOGGED_HEADER + bytes.len() as u64);
        if base == 0 {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let descriptor = base + LOGGED_HEADER;
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), descriptor as *mut u8, bytes.len());
        logged_references(descriptor).store(u64::from(references), Ordering::Release);
        write_unaligned(output as *mut u64, descriptor);
    }
    STATUS_SUCCESS
}

/// `VOID ObReferenceSecurityDescriptor(PSECURITY_DESCRIPTOR, ULONG Count)`.
pub(super) extern "win64" fn ob_reference_security_descriptor(descriptor: u64, count: u32) {
    if descriptor != 0 {
        unsafe { logged_references(descriptor) }.fetch_add(u64::from(count), Ordering::AcqRel);
    }
}

/// `VOID ObDereferenceSecurityDescriptor(PSECURITY_DESCRIPTOR, ULONG Count)`.
pub(super) extern "win64" fn ob_dereference_security_descriptor(descriptor: u64, count: u32) {
    if descriptor == 0 || count == 0 {
        return;
    }
    let count = u64::from(count);
    let held = unsafe { logged_references(descriptor) }.fetch_sub(count, Ordering::AcqRel);
    if held < count {
        // REFERENCE_BY_POINTER: the driver released more than it held.
        unsafe { crate::provider_bugcheck::report(0x18, [0, descriptor, held, count]) };
    }
    if held == count {
        unsafe { pool_free(descriptor - LOGGED_HEADER) };
    }
}

// ---- Root side ----

/// Decide the staged request for the retained subject behind `subject_context`, or change the
/// device it names. Returns the
/// status, the granted access and the length of the bytes left on the argument page.
pub(super) unsafe fn service(
    channel: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    caller_badge: u64,
    subject_context: u64,
    length: u64,
) -> (i32, u32, u64) {
    let answer = (|| {
        let (_, provider) = instance_for_pump_channel(channel, reply_cap)
            .ok_or(STATUS_INVALID_HANDLE_LOCAL)?;
        hosted_driver_pump_caller_tcb(channel, reply_cap, caller_badge)
            .ok_or(STATUS_INVALID_HANDLE_LOCAL)?;
        let page = hosted_lane_window::executive_arg(channel.shared_va, provider.exec_arg_va);
        if page == 0 || length > FSD_ARG_BYTES {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // One private copy: the driver can still write the page.
        let mut staged = Vec::new();
        staged.try_reserve_exact(length as usize).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        staged.extend_from_slice(core::slice::from_raw_parts(page as *const u8, length as usize));
        let request = DriverSecurityRequest::decode(&staged).ok_or(STATUS_INVALID_PARAMETER)?;
        let decision = match (request.operation, request.creator) {
            (DriverSecurityOperation::SetDevice, Some(descriptor)) => {
                instance_hosted_device(provider, subject_context)
                    .map_err(|status| status.raw())
                    .and_then(|device| {
                        set_device_security(device.raw(), request.desired_access, descriptor)
                            .map_err(|status| status as i32)
                    })
                    .map(|()| (0, Vec::new()))
            }
            _ => decide(provider, subject_context, &request),
        };
        let (granted, data) = decision
            .inspect_err(|status| trace_refusal(provider, &request, *status))?;
        if data.len() as u64 > FSD_ARG_BYTES {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        core::ptr::copy_nonoverlapping(data.as_ptr(), page as *mut u8, data.len());
        Ok((granted, data.len() as u64))
    })();
    match answer {
        Ok((granted, length)) => (STATUS_SUCCESS, granted, length),
        Err(status) => (status, 0, 0),
    }
}

/// One line for each of the first refusals: the driver knows the object's name, root does not.
fn trace_refusal(provider: DriverInstance, request: &DriverSecurityRequest<'_>, status: i32) {
    static REFUSALS: AtomicU64 = AtomicU64::new(0);
    if REFUSALS.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    print_str(match request.operation {
        DriverSecurityOperation::AccessCheck => b"[driver-access-denied] driver=".as_slice(),
        DriverSecurityOperation::Assign { .. } => b"[driver-assign-refused] driver=".as_slice(),
        DriverSecurityOperation::AuditOpen { .. } => b"[driver-audit-refused] driver=".as_slice(),
        DriverSecurityOperation::SetDevice => b"[driver-set-security-refused] driver=".as_slice(),
    });
    print_u64(provider.driver_id);
    print_str(b" desired=");
    print_hex(request.desired_access);
    print_str(b" status=");
    print_hex(status as u32);
    print_str(b"\n");
}

/// Due audits go to the kernel log, like those of `NtOpenObjectAuditAlarm`.
fn log_open_audit(provider: DriverInstance, request: &DriverSecurityRequest<'_>, granted: bool) {
    print_str(b"[security-audit] driver-open");
    print_str(if granted { b" success driver=" } else { b" failure driver=" });
    print_u64(provider.driver_id);
    print_str(b" access=");
    print_hex(request.desired_access);
    print_str(b" object=\"");
    for unit in request.creator.unwrap_or(&[]).chunks_exact(2) {
        let printable = unit[1] == 0 && (b' '..=b'~').contains(&unit[0]);
        print_str(&[if printable { unit[0] } else { b'?' }]);
    }
    print_str(b"\"\n");
}

unsafe fn decide(
    provider: DriverInstance,
    subject_context: u64,
    request: &DriverSecurityRequest<'_>,
) -> Result<(u32, Vec<u8>), i32> {
    // A driver may put another token into the context of its CREATE. Root's record of the subject
    // counts only while the context names no token.
    let projected =
        Some(read_unaligned(request.subject.as_ptr() as *const SecuritySubjectContext))
            .filter(SecuritySubjectContext::names_token);
    let source = match projected {
        Some(_) => None,
        None => Some(
            hosted_source_create_security::lookup_subject_context(provider, subject_context)
                .ok_or(STATUS_INVALID_HANDLE_LOCAL)?,
        ),
    };
    crate::with_provider_security_managers(|_, tokens| {
        let tokens = &*tokens;
        let subject = match (source, projected) {
            (Some(identity), _) => {
                hosted_source_create_security::resolve(provider, identity, tokens)?
            }
            (None, Some(context)) => projected_subject(provider, context, tokens)?,
            (None, None) => unreachable!("a subject is either retained or projected"),
        };
        match request.operation {
            DriverSecurityOperation::AccessCheck => {
                let descriptor = request
                    .object
                    .map(nt_security::security_descriptor_bytes_for_access)
                    .transpose()?;
                let result = subject.check_access_after(
                    descriptor.as_ref(),
                    request.desired_access,
                    request.previously_granted,
                    &request.mapping,
                    request.mode,
                );
                if !result.granted() {
                    return Err(result.status);
                }
                Ok((result.granted_access, used_privilege_set(&result)?.unwrap_or_default()))
            }
            DriverSecurityOperation::AuditOpen { granted } => {
                let object = request.object.ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
                let descriptor = nt_security::security_descriptor_bytes_for_access(object)?;
                let (client, _) = subject.effective_token();
                let due = crate::native_srm_command_work::audit_policy()
                    .audits(client, nt_security::AuditCategory::ObjectAccess, granted)
                    && nt_security::sacl_audits_access(
                        &descriptor, client, request.desired_access, granted,
                    );
                if due {
                    log_open_audit(provider, request, granted);
                }
                Ok((u32::from(due), Vec::new()))
            }
            DriverSecurityOperation::SetDevice => Err(nt_process::STATUS_INVALID_PARAMETER),
            DriverSecurityOperation::Assign { is_container, inheritance, object_type } => {
                let mut audit = nt_security::SecurityAssignmentAudit::default();
                let assigned = nt_security::assign_object_security_with_audit(
                    &nt_security::ObjectSecurityAssignment {
                        primary: subject.primary,
                        client: subject.client.as_ref().map(|client| {
                            nt_security::SecurityAssignmentClient {
                                token: client.token,
                                level: client.level,
                            }
                        }),
                        creator: request.creator,
                        parent: request.object,
                        mapping: &request.mapping,
                        is_container,
                        mode: request.mode,
                        object_type: object_type.as_ref(),
                        inheritance,
                    },
                    &mut audit,
                );
                crate::registry_security_audit::assignment(audit);
                assigned.map(|descriptor| (0, descriptor))
            }
        }
    })
    .map_err(|status| status as i32)
}

/// The subject of a context that names tokens: their addresses must be live projections in this exact
/// domain, and the level can only lower what the token itself allows.
unsafe fn projected_subject<'a>(
    provider: DriverInstance,
    context: SecuritySubjectContext,
    tokens: &'a nt_security::TokenStore,
) -> Result<nt_security::CapturedSubjectTokens<'a>, u32> {
    let token = |address| {
        driver_hosted_token_projection::token(provider, address, tokens)
            .map_err(|status| status as u32)
    };
    let client = if context.client_token.is_null() {
        None
    } else {
        let client = token(context.client_token.0)?;
        let named = nt_security::SecurityImpersonationLevel::try_from(context.impersonation_level)?;
        Some(nt_security::CapturedClientToken {
            token: client,
            level: named.min(client.impersonation_level),
        })
    };
    Ok(nt_security::CapturedSubjectTokens {
        primary: token(context.primary_token.0)?,
        client,
        process_audit_id: context.process_audit_id.0,
    })
}
