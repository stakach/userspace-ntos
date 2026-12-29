//! `RtlNewSecurityObject[Ex|WithMultipleInheritance]`, `RtlNewInstanceSecurityObject`,
//! `RtlConvertToAutoInheritSecurityObject`, `RtlSetSecurityObject[Ex]`, `RtlCreateAndSetSD` and
//! `RtlCreateUserSecurityObject`: descriptors a server keeps on its own heap for its objects.
//!
//! Policy is `nt_ntdll::rtl::private_object_security`; this file copies between the caller's
//! memory and owned bytes. As for the NT routines, every pointer a function documents as given
//! must be valid; a null one is refused.
#![allow(clippy::missing_safety_doc)] // the module comment is the contract of every function

use core::ffi::c_void;

use nt_ntdll::rtl::caller_token::CallerToken;
use nt_ntdll::rtl::private_object_security::{
    descriptor_from_aces, new_instance_security, new_object_security, place_descriptor,
    updated_object_security, AceData, NewObjectSecurity, ObjectSecurityUpdate,
};
use nt_security::{
    convert_to_auto_inherit, GenericMapping, ObjectTypeGuid, SecurityAssignmentInheritance,
};

use crate::exports::Vec;
use crate::security_exports::{rtl_valid_sid, self_relative_copy, NativeTokens};

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_NO_MEMORY: u32 = 0xC000_0017;
const STATUS_INVALID_SID: u32 = 0xC000_0078;
const STATUS_INVALID_SECURITY_DESCR: u32 = 0xC000_0079;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;

fn status_of(result: Result<(), u32>) -> u32 {
    result.err().unwrap_or(STATUS_SUCCESS)
}

unsafe fn captured(descriptor: *const c_void) -> Result<Option<Vec<u8>>, u32> {
    if descriptor.is_null() {
        return Ok(None);
    }
    // SAFETY: a given descriptor is readable.
    unsafe { self_relative_copy(descriptor) }.map(Some).ok_or(STATUS_INVALID_SECURITY_DESCR)
}

unsafe fn generic_mapping(mapping: *const c_void) -> Option<GenericMapping> {
    if mapping.is_null() {
        return None;
    }
    // SAFETY: a given GENERIC_MAPPING is four readable ULONGs.
    let [generic_read, generic_write, generic_execute, generic_all] =
        unsafe { mapping.cast::<[u32; 4]>().read_unaligned() };
    Some(GenericMapping { generic_read, generic_write, generic_execute, generic_all })
}

fn token_handle(token: *mut c_void) -> Option<u64> {
    (!token.is_null()).then_some(token as u64)
}

/// Move `bytes` to the process heap. `place` sees them with their final address.
fn to_heap(mut bytes: Vec<u8>, place: impl FnOnce(&mut [u8], u64)) -> Result<*mut c_void, u32> {
    // SAFETY: the process heap serializes its own access.
    let block = unsafe { crate::process_heap_alloc(bytes.len()) };
    if block.is_null() {
        return Err(STATUS_NO_MEMORY);
    }
    place(&mut bytes, block as u64);
    // SAFETY: the new block has room for exactly these bytes.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), block, bytes.len()) };
    Ok(block.cast())
}

unsafe fn publish(output: *mut *mut c_void, bytes: Vec<u8>) -> Result<(), u32> {
    let block = to_heap(bytes, |_, _| ())?;
    // SAFETY: the caller checked that the output is given.
    unsafe { output.write_unaligned(block) };
    Ok(())
}

/// A new object's inputs as the caller passes them.
struct Request {
    parent: *const c_void,
    creator: *const c_void,
    is_directory: u8,
    inheritance: SecurityAssignmentInheritance,
    mapping: *const c_void,
}

impl Request {
    /// Run `act` on owned copies of the inputs.
    unsafe fn with<R>(
        &self,
        object_types: &[ObjectTypeGuid],
        act: impl FnOnce(&NewObjectSecurity<'_>) -> Result<R, u32>,
    ) -> Result<R, u32> {
        // SAFETY: the pointers are the caller's, valid when given.
        let (parent, creator, mapping) = unsafe {
            (captured(self.parent)?, captured(self.creator)?, generic_mapping(self.mapping))
        };
        act(&NewObjectSecurity {
            parent: parent.as_deref(),
            creator: creator.as_deref(),
            is_container: self.is_directory != 0,
            object_types,
            inheritance: self.inheritance,
            mapping: &mapping.ok_or(STATUS_INVALID_PARAMETER)?,
        })
    }

    unsafe fn create(
        &self,
        object_types: &[ObjectTypeGuid],
        token: *mut c_void,
        output: *mut *mut c_void,
    ) -> u32 {
        if output.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: as above; the output was checked.
        status_of(unsafe {
            self.with(object_types, |request| {
                new_object_security(&mut NativeTokens, token_handle(token), request)
            })
            .and_then(|bytes| publish(output, bytes))
        })
    }
}

#[export_name = "RtlNewSecurityObject"]
pub unsafe extern "system" fn rtl_new_security_object(
    parent: *const c_void,
    creator: *const c_void,
    new_descriptor: *mut *mut c_void,
    is_directory: u8,
    token: *mut c_void,
    mapping: *const c_void,
) -> u32 {
    let inheritance = SecurityAssignmentInheritance::Legacy;
    // SAFETY: see the module comment.
    unsafe {
        Request { parent, creator, is_directory, inheritance, mapping }
            .create(&[], token, new_descriptor)
    }
}

#[export_name = "RtlNewSecurityObjectEx"]
pub unsafe extern "system" fn rtl_new_security_object_ex(
    parent: *const c_void,
    creator: *const c_void,
    new_descriptor: *mut *mut c_void,
    object_type: *const c_void,
    is_directory: u8,
    auto_inherit_flags: u32,
    token: *mut c_void,
    mapping: *const c_void,
) -> u32 {
    let inheritance = SecurityAssignmentInheritance::Extended { flags: auto_inherit_flags };
    // SAFETY: see the module comment.
    unsafe {
        let object_type = object_type_guid(object_type);
        Request { parent, creator, is_directory, inheritance, mapping }
            .create(object_type.as_slice(), token, new_descriptor)
    }
}

#[export_name = "RtlNewSecurityObjectWithMultipleInheritance"]
pub unsafe extern "system" fn rtl_new_security_object_with_multiple_inheritance(
    parent: *const c_void,
    creator: *const c_void,
    new_descriptor: *mut *mut c_void,
    object_types: *const *const c_void,
    guid_count: u32,
    is_directory: u8,
    auto_inherit_flags: u32,
    token: *mut c_void,
    mapping: *const c_void,
) -> u32 {
    let inheritance = SecurityAssignmentInheritance::Extended { flags: auto_inherit_flags };
    let mut types = Vec::new();
    if guid_count != 0 && object_types.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if types.try_reserve_exact(guid_count as usize).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    for index in 0..guid_count as usize {
        // SAFETY: the array holds `guid_count` pointers.
        match unsafe { object_type_guid(object_types.add(index).read_unaligned()) } {
            Some(guid) => types.push(guid),
            None => return STATUS_INVALID_PARAMETER,
        }
    }
    // SAFETY: see the module comment.
    unsafe {
        Request { parent, creator, is_directory, inheritance, mapping }
            .create(&types, token, new_descriptor)
    }
}

unsafe fn object_type_guid(guid: *const c_void) -> Option<ObjectTypeGuid> {
    // SAFETY: a given GUID is 16 readable bytes.
    (!guid.is_null()).then(|| unsafe { guid.cast::<ObjectTypeGuid>().read_unaligned() })
}

#[export_name = "RtlConvertToAutoInheritSecurityObject"]
pub unsafe extern "system" fn rtl_convert_to_auto_inherit_security_object(
    parent: *const c_void,
    current: *const c_void,
    new_descriptor: *mut *mut c_void,
    object_type: *const c_void,
    is_directory: u8,
    mapping: *const c_void,
) -> u32 {
    if new_descriptor.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let convert = || {
        // SAFETY: see the module comment.
        let (parent, current, object_type, mapping) = unsafe {
            (
                captured(parent)?,
                captured(current)?.ok_or(STATUS_INVALID_PARAMETER)?,
                object_type_guid(object_type),
                generic_mapping(mapping).ok_or(STATUS_INVALID_PARAMETER)?,
            )
        };
        let converted = convert_to_auto_inherit(
            parent.as_deref(), &current, object_type.as_ref(), is_directory != 0, &mapping,
        )?;
        // SAFETY: the output was checked.
        unsafe { publish(new_descriptor, converted) }
    };
    status_of(convert())
}

#[export_name = "RtlNewInstanceSecurityObject"]
pub unsafe extern "system" fn rtl_new_instance_security_object(
    parent_changed: u8,
    creator_changed: u8,
    old_modified_id: *const [u8; 8],
    new_modified_id: *mut [u8; 8],
    parent: *const c_void,
    creator: *const c_void,
    new_descriptor: *mut *mut c_void,
    is_directory: u8,
    token: *mut c_void,
    mapping: *const c_void,
) -> u32 {
    if old_modified_id.is_null() || new_modified_id.is_null() || new_descriptor.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let inheritance = SecurityAssignmentInheritance::Legacy;
    let changed = parent_changed != 0 || creator_changed != 0;
    // SAFETY: see the module comment; the outputs were checked.
    status_of(unsafe {
        Request { parent, creator, is_directory, inheritance, mapping }.with(&[], |request| {
            let (modified_id, result) = new_instance_security(
                &mut NativeTokens, token as u64, changed, &old_modified_id.read_unaligned(), request,
            );
            if let Some(modified_id) = modified_id {
                new_modified_id.write_unaligned(modified_id);
            }
            match result? {
                Some(bytes) => publish(new_descriptor, bytes),
                None => {
                    new_descriptor.write_unaligned(core::ptr::null_mut());
                    Ok(())
                }
            }
        })
    })
}

#[export_name = "RtlSetSecurityObject"]
pub unsafe extern "system" fn rtl_set_security_object(
    information: u32,
    modification: *const c_void,
    object_descriptor: *mut *mut c_void,
    mapping: *const c_void,
    token: *mut c_void,
) -> u32 {
    // SAFETY: the same contract.
    unsafe {
        rtl_set_security_object_ex(information, modification, object_descriptor, 0, mapping, token)
    }
}

/// Replaces `*object_descriptor`, a process-heap block, which is freed.
#[export_name = "RtlSetSecurityObjectEx"]
pub unsafe extern "system" fn rtl_set_security_object_ex(
    information: u32,
    modification: *const c_void,
    object_descriptor: *mut *mut c_void,
    auto_inherit_flags: u32,
    mapping: *const c_void,
    token: *mut c_void,
) -> u32 {
    if object_descriptor.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let set = || {
        // SAFETY: see the module comment.
        let (old, modification, mapping) = unsafe {
            let old = object_descriptor.read_unaligned();
            (old, captured(modification)?.ok_or(STATUS_INVALID_PARAMETER)?, generic_mapping(mapping))
        };
        // SAFETY: the slot holds a descriptor.
        let current = unsafe { captured(old)? }.ok_or(STATUS_INVALID_PARAMETER)?;
        let update = ObjectSecurityUpdate {
            information,
            modification: &modification,
            auto_inherit_flags,
            mapping: mapping.as_ref(),
        };
        let updated =
            updated_object_security(&mut NativeTokens, token_handle(token), &current, &update)?;
        // SAFETY: the slot was checked, and owned the block it no longer names.
        unsafe {
            publish(object_descriptor, updated)?;
            crate::process_heap_free(old.cast());
        }
        Ok(())
    };
    status_of(set())
}

/// `RTL_ACE_DATA`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtlAceData {
    kind: u8,
    inherit_flags: u8,
    ace_flags: u8,
    mask: u32,
    /// The address of a variable that holds the SID's address.
    sid: *const *const c_void,
}

unsafe fn sid_bytes<'a>(sid: *const c_void) -> Result<&'a [u8], u32> {
    // SAFETY: a given SID is readable, and as long as its second byte says.
    unsafe {
        if sid.is_null() || rtl_valid_sid(sid) == 0 {
            return Err(STATUS_INVALID_SID);
        }
        let count = usize::from(sid.cast::<u8>().add(1).read());
        Ok(core::slice::from_raw_parts(sid.cast(), 8 + 4 * count))
    }
}

/// Freed by the caller with one `RtlFreeHeap`.
#[export_name = "RtlCreateAndSetSD"]
pub unsafe extern "system" fn rtl_create_and_set_sd(
    aces: *const RtlAceData,
    ace_count: u32,
    owner: *const c_void,
    group: *const c_void,
    new_descriptor: *mut *mut c_void,
) -> u32 {
    if new_descriptor.is_null() || (aces.is_null() && ace_count != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let create = || {
        let mut data = Vec::new();
        data.try_reserve_exact(ace_count as usize).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        for index in 0..ace_count as usize {
            // SAFETY: the array holds `ace_count` entries, each with a valid SID.
            let (ace, sid) = unsafe {
                let ace = aces.add(index).read_unaligned();
                if ace.sid.is_null() {
                    return Err(STATUS_INVALID_SID);
                }
                (ace, sid_bytes(ace.sid.read_unaligned())?)
            };
            data.push(AceData {
                kind: ace.kind,
                inherit_flags: ace.inherit_flags,
                ace_flags: ace.ace_flags,
                mask: ace.mask,
                sid,
            });
        }
        // SAFETY: a given owner or group is a valid SID.
        let optional =
            |sid: *const c_void| (!sid.is_null()).then(|| unsafe { sid_bytes(sid) }).transpose();
        let block = descriptor_from_aces(&data, optional(owner)?, optional(group)?)?;
        let block = to_heap(block, place_descriptor)?;
        // SAFETY: the output was checked.
        unsafe { new_descriptor.write_unaligned(block) };
        Ok(())
    };
    status_of(create())
}

/// The security of an object the calling process creates for itself.
#[export_name = "RtlCreateUserSecurityObject"]
pub unsafe extern "system" fn rtl_create_user_security_object(
    aces: *const RtlAceData,
    ace_count: u32,
    owner: *const c_void,
    group: *const c_void,
    is_directory: u8,
    mapping: *const c_void,
    new_descriptor: *mut *mut c_void,
) -> u32 {
    let mut creator = core::ptr::null_mut();
    // SAFETY: the same contract; `creator` is ours and freed here.
    unsafe {
        let status = rtl_create_and_set_sd(aces, ace_count, owner, group, &mut creator);
        if status != STATUS_SUCCESS {
            return status;
        }
        let status = match NativeTokens.open_process_token() {
            Ok(token) => {
                let status = rtl_new_security_object(
                    core::ptr::null(),
                    creator,
                    new_descriptor,
                    is_directory,
                    token as *mut c_void,
                    mapping,
                );
                NativeTokens.close(token);
                status
            }
            Err(status) => status,
        };
        crate::process_heap_free(creator.cast());
        status
    }
}
