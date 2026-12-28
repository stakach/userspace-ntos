//! Reading a security descriptor where its owner keeps it: `RtlGet{Owner,Group,Sacl,Dacl}-
//! SecurityDescriptor` and `RtlLengthSecurityDescriptor`, for `ntdll` and for drivers.
//!
//! Like the NT routines these trust the descriptor: a caller passes one that is valid in the
//! form its control word names, and output pointers that are null or writable.
#![allow(clippy::missing_safety_doc)] // the module comment is the contract of every function

use crate::raw_rtl::{descriptor_acl, descriptor_header_length, DescriptorAcl};

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const SE_OWNER_DEFAULTED: u16 = 0x0001;
const SE_GROUP_DEFAULTED: u16 = 0x0002;
const SE_SELF_RELATIVE: u16 = 0x8000;
const RELATIVE_HEADER: u32 = 0x14;
const ABSOLUTE_HEADER: u32 = 0x28;

/// A component of a descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorPart {
    Owner,
    Group,
    Sacl,
    Dacl,
}

unsafe fn control(descriptor: *const u8) -> u16 {
    descriptor.add(2).cast::<u16>().read_unaligned()
}

/// Where a component is, or null when the descriptor has none.
pub unsafe fn part(descriptor: *const u8, part: DescriptorPart) -> *mut u8 {
    // The parts come in this order in both forms, after an 8-byte or a 4-byte first field.
    let index = part as usize;
    if control(descriptor) & SE_SELF_RELATIVE == 0 {
        return descriptor.add(8 + 8 * index).cast::<*mut u8>().read_unaligned();
    }
    match descriptor.add(4 + 4 * index).cast::<u32>().read_unaligned() {
        0 => core::ptr::null_mut(),
        offset => descriptor.add(offset as usize).cast_mut(),
    }
}

/// `RtlLengthSecurityDescriptor`: the header and the components, each rounded up to a ULONG.
pub unsafe fn length(descriptor: *const u8) -> u32 {
    let mut total = if control(descriptor) & SE_SELF_RELATIVE != 0 {
        RELATIVE_HEADER
    } else {
        ABSOLUTE_HEADER
    };
    for sid in [DescriptorPart::Owner, DescriptorPart::Group] {
        let sid = part(descriptor, sid);
        if !sid.is_null() {
            total += 8 + 4 * u32::from(sid.add(1).read());
        }
    }
    for acl in [DescriptorPart::Sacl, DescriptorPart::Dacl] {
        let acl = part(descriptor, acl);
        if !acl.is_null() {
            total += u32::from(acl.add(2).cast::<u16>().read_unaligned()).next_multiple_of(4);
        }
    }
    total
}

unsafe fn put<T>(output: *mut T, value: T) {
    if !output.is_null() {
        output.write_unaligned(value);
    }
}

unsafe fn header<'a>(descriptor: *const u8) -> Result<&'a [u8], u32> {
    if descriptor.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let length = descriptor_header_length(core::slice::from_raw_parts(descriptor, 4))?;
    Ok(core::slice::from_raw_parts(descriptor, length))
}

unsafe fn get_sid(
    descriptor: *const u8,
    which: DescriptorPart,
    defaulted_bit: u16,
    sid: *mut *mut u8,
    defaulted: *mut u8,
) -> u32 {
    if let Err(status) = header(descriptor) {
        return status;
    }
    put(sid, part(descriptor, which));
    put(defaulted, u8::from(control(descriptor) & defaulted_bit != 0));
    STATUS_SUCCESS
}

/// `RtlGetOwnerSecurityDescriptor(PSECURITY_DESCRIPTOR, PSID *Owner, PBOOLEAN OwnerDefaulted)`.
pub unsafe fn get_owner(descriptor: *const u8, owner: *mut *mut u8, defaulted: *mut u8) -> u32 {
    get_sid(descriptor, DescriptorPart::Owner, SE_OWNER_DEFAULTED, owner, defaulted)
}

/// `RtlGetGroupSecurityDescriptor(PSECURITY_DESCRIPTOR, PSID *Group, PBOOLEAN GroupDefaulted)`.
pub unsafe fn get_group(descriptor: *const u8, group: *mut *mut u8, defaulted: *mut u8) -> u32 {
    get_sid(descriptor, DescriptorPart::Group, SE_GROUP_DEFAULTED, group, defaulted)
}

/// `RtlGet{Dacl,Sacl}SecurityDescriptor(PSECURITY_DESCRIPTOR, PBOOLEAN Present, PACL *Acl,
/// PBOOLEAN Defaulted)`. `Acl` and `Defaulted` are written only when the list is present.
pub unsafe fn get_acl(
    descriptor: *const u8,
    which: DescriptorAcl,
    present: *mut u8,
    acl: *mut *mut u8,
    defaulted: *mut u8,
) -> u32 {
    let view = match header(descriptor)
        .and_then(|header| descriptor_acl(header, descriptor as u64, which))
    {
        Ok(view) => view,
        Err(status) => return status,
    };
    put(present, u8::from(view.present));
    if view.present {
        put(acl, view.address as *mut u8);
        put(defaulted, u8::from(view.defaulted));
    }
    STATUS_SUCCESS
}

#[cfg(test)]
#[path = "descriptor_memory_tests.rs"]
mod tests;
