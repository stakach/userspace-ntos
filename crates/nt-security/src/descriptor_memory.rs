//! Reading a security descriptor where its owner keeps it: `RtlGet{Owner,Group,Sacl,Dacl}-
//! SecurityDescriptor`, `RtlLengthSecurityDescriptor`, `RtlValidRelativeSecurityDescriptor`,
//! `RtlSelfRelativeToAbsoluteSD` and the SID and ACL checks, for `ntdll` and for drivers.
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
const SE_DACL_PRESENT: u16 = 0x0004;
const SE_SACL_PRESENT: u16 = 0x0010;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
const STATUS_BAD_DESCRIPTOR_FORMAT: u32 = 0xC000_00E7;
const OWNER_SECURITY_INFORMATION: u32 = 0x1;
const GROUP_SECURITY_INFORMATION: u32 = 0x2;
const ACL_HEADER: u32 = 8;
const ACE_HEADER: usize = 4;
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
            total += sid_length(sid);
        }
    }
    for acl in [DescriptorPart::Sacl, DescriptorPart::Dacl] {
        let acl = part(descriptor, acl);
        if !acl.is_null() {
            total += acl_length(acl).next_multiple_of(4);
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

unsafe fn sid_length(sid: *const u8) -> u32 {
    8 + 4 * u32::from(sid.add(1).read())
}

unsafe fn acl_length(acl: *const u8) -> u32 {
    u32::from(acl.add(2).cast::<u16>().read_unaligned())
}

/// `RtlEqualSid`. A null SID equals nothing.
pub unsafe fn equal_sid(first: *const u8, second: *const u8) -> bool {
    if first.is_null() || second.is_null() || first.add(1).read() != second.add(1).read() {
        return false;
    }
    let length = sid_length(first) as usize;
    core::slice::from_raw_parts(first, length) == core::slice::from_raw_parts(second, length)
}

/// `RtlValidSid`: the revision and the number of sub-authorities.
unsafe fn valid_sid(sid: *const u8) -> bool {
    sid.read() & 0xF == 1 && sid.add(1).read() <= 15
}

/// `RtlValidAcl`: the revision, an even length, and entries that lie inside the list.
pub unsafe fn valid_acl(acl: *const u8) -> bool {
    if acl.is_null() || !(2..=4).contains(&acl.read()) {
        return false;
    }
    let length = acl_length(acl) as usize;
    if length & 1 != 0 || length < ACL_HEADER as usize {
        return false;
    }
    let mut offset = ACL_HEADER as usize;
    for _ in 0..acl.add(4).cast::<u16>().read_unaligned() {
        if offset + ACE_HEADER > length {
            return false;
        }
        let entry = usize::from(acl.add(offset + 2).cast::<u16>().read_unaligned());
        if entry & 1 != 0 || entry < ACE_HEADER || offset + entry > length {
            return false;
        }
        offset += entry;
    }
    true
}

/// `RtlValidRelativeSecurityDescriptor`: self-relative, and every component that it has lies
/// inside its `length` bytes. An owner or a group that `required` names must be there.
pub unsafe fn valid_relative(descriptor: *const u8, length: u32, required: u32) -> bool {
    if descriptor.is_null()
        || length < RELATIVE_HEADER
        || descriptor.read() != 1
        || control(descriptor) & SE_SELF_RELATIVE == 0
    {
        return false;
    }
    // Where a component starts and how many bytes the descriptor has from there.
    let place = |which: DescriptorPart| {
        let offset = descriptor.add(4 + 4 * which as usize).cast::<u32>().read_unaligned();
        let inside = offset >= RELATIVE_HEADER
            && offset & 3 == 0
            && length.checked_sub(offset).is_some_and(|rest| rest >= 8);
        (offset, inside.then(|| (descriptor.add(offset as usize), length - offset)))
    };
    let sid = |which, flag| match place(which) {
        (0, _) => required & flag == 0,
        (_, Some((sid, rest))) => valid_sid(sid) && sid_length(sid) <= rest,
        _ => false,
    };
    let acl = |which, present| {
        control(descriptor) & present == 0
            || place(which).1.is_some_and(|(acl, rest)| {
                // The list's own length is checked first: its entries are read after that.
                acl_length(acl) <= rest && valid_acl(acl)
            })
    };
    sid(DescriptorPart::Owner, OWNER_SECURITY_INFORMATION)
        && sid(DescriptorPart::Group, GROUP_SECURITY_INFORMATION)
        && acl(DescriptorPart::Dacl, SE_DACL_PRESENT)
        && acl(DescriptorPart::Sacl, SE_SACL_PRESENT)
}

/// The caller's memory for a component, and where its size stands.
#[derive(Clone, Copy)]
pub struct PartBuffer {
    pub address: *mut u8,
    pub size: *mut u32,
}

/// `RtlSelfRelativeToAbsoluteSD`: copy the components into the caller's `parts` (in the order of
/// [`DescriptorPart`]) and make `absolute` point to them. When any memory is too small, nothing is
/// copied and every size is the one that is needed.
pub unsafe fn make_absolute(
    relative: *const u8,
    absolute: PartBuffer,
    parts: [PartBuffer; 4],
) -> u32 {
    if relative.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if control(relative) & SE_SELF_RELATIVE == 0 {
        return STATUS_BAD_DESCRIPTOR_FORMAT;
    }
    let sources = [
        DescriptorPart::Owner,
        DescriptorPart::Group,
        DescriptorPart::Sacl,
        DescriptorPart::Dacl,
    ]
    .map(|which| {
        let source = part(relative, which);
        let length = match which {
            _ if source.is_null() => 0,
            DescriptorPart::Owner | DescriptorPart::Group => sid_length(source),
            DescriptorPart::Sacl | DescriptorPart::Dacl => acl_length(source),
        };
        (source, length)
    });
    let too_small =
        |buffer: &PartBuffer, need: u32| !buffer.size.is_null() && need > buffer.size.read_unaligned();
    if absolute.address.is_null()
        || too_small(&absolute, ABSOLUTE_HEADER)
        || parts.iter().zip(&sources).any(|(buffer, source)| too_small(buffer, source.1))
    {
        put(absolute.size, ABSOLUTE_HEADER);
        for (buffer, source) in parts.iter().zip(&sources) {
            put(buffer.size, source.1);
        }
        return STATUS_BUFFER_TOO_SMALL;
    }
    absolute.address.write_bytes(0, ABSOLUTE_HEADER as usize);
    absolute.address.copy_from_nonoverlapping(relative, 2);
    absolute.address.add(2).cast::<u16>().write_unaligned(control(relative) & !SE_SELF_RELATIVE);
    for (index, (buffer, (source, length))) in parts.iter().zip(sources).enumerate() {
        if !source.is_null() && !buffer.address.is_null() {
            buffer.address.copy_from(source, length as usize);
            absolute.address.add(8 + 8 * index).cast::<*mut u8>().write_unaligned(buffer.address);
        }
    }
    STATUS_SUCCESS
}

#[cfg(test)]
#[path = "descriptor_memory_tests.rs"]
mod tests;
