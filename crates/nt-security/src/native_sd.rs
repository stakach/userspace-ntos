//! Native `SECURITY_DESCRIPTOR` capture for access checks.
//!
//! The executive reads user buffers through [`crate::ClientMemory`]; host tests plug in a byte-map.
//! This module captures both absolute x64 descriptors and self-relative descriptors, then converts
//! native ACL bytes into the semantic [`crate::Acl`] shape used by [`crate::access_check`].

use alloc::vec::Vec;

#[path = "native_sd_auto_inherit.rs"]
mod auto_inherit;
#[path = "native_sd_inherited_marks.rs"]
mod inherited_marks;
pub use inherited_marks::convert_to_auto_inherit;
pub use auto_inherit::set_security_descriptor_bytes_ex;

use crate::access::{
    validate_object_type_list, Ace, AceType, Acl, ObjectTypeEntry, SecurityDescriptor,
    ACCESS_MAX_LEVEL,
};
use crate::create_token::{
    capture_acl, capture_sid, ClientMemory, STATUS_ACCESS_VIOLATION, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_PARAMETER,
};
use crate::native_acl::{NativeAcl, STATUS_INVALID_ACL};
use crate::sid::Sid;

#[path = "device_parameters_security.rs"]
mod device_parameters_security;
pub use device_parameters_security::prepare_device_parameters_security;

#[path = "registry_root_security.rs"]
mod registry_root_security;
#[path = "object_directory_root_security.rs"]
mod object_directory_root_security;
#[path = "stored_object_security.rs"]
mod stored_object_security;
pub use stored_object_security::{query_object_security, set_object_security};
#[path = "public_default_security.rs"]
mod public_default_security;
pub use public_default_security::public_default_security_descriptor;
#[path = "device_object_security.rs"]
mod device_object_security;
pub use device_object_security::{
    assign_device_security, authorize_device_open, default_device_security_descriptor,
    kernel_file_access, SYSTEM_VOLUME_FOLDER_DESCRIPTOR,
    DeviceOpenTarget,
};
#[path = "device_sddl.rs"]
mod device_sddl;
pub use device_sddl::device_security_descriptor_from_sddl;
#[path = "bootstrap_directory_security.rs"]
mod bootstrap_directory_security;
pub use bootstrap_directory_security::{assign_security_directory_security, assign_dos_devices_directory_security, dos_devices_security_descriptor};
pub use object_directory_root_security::{assign_object_directory_root_security, public_default_unrestricted_security_descriptor};
#[path = "token_object_security.rs"]
mod token_object_security;
pub use token_object_security::{
    assign_token_security, assign_token_security_with_parent, authorize_token_open, impersonation_token_descriptor,
    TOKEN_GENERIC_MAPPING,
};
pub use registry_root_security::{
    assign_registry_root_security, mounted_hive_root_security, KEY_GENERIC_MAPPING,
};

#[cfg(test)]
#[path = "security_access_bytes_tests.rs"]
mod security_access_bytes_tests;

#[path = "security_assignment.rs"]
mod security_assignment;
pub use security_assignment::{
    assign_descriptor, descriptor_names_server, AssignmentChecks, AssignmentDefaults, DescriptorAssignment,
    assign_object_security, assign_object_security_with_audit, ObjectSecurityAssignment,
    SecurityAssignmentAudit, SecurityAssignmentClient, SecurityAssignmentInheritance,
    SecurityAssignmentPrivilegeOutcome, SEF_AVOID_OWNER_CHECK, SEF_AVOID_PRIVILEGE_CHECK,
    SEF_DACL_AUTO_INHERIT, SEF_DEFAULT_DESCRIPTOR_FOR_OBJECT, SEF_DEFAULT_GROUP_FROM_PARENT,
    SEF_DEFAULT_OWNER_FROM_PARENT, SEF_SACL_AUTO_INHERIT,
};

pub const STATUS_UNKNOWN_REVISION: u32 = 0xC000_0058;
pub const STATUS_INVALID_SECURITY_DESCR: u32 = 0xC000_0079;
pub const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
pub const MAX_CAPTURED_OBJECT_TYPES: u32 = 256;

const SECURITY_DESCRIPTOR_REVISION: u8 = 1;
const SECURITY_DESCRIPTOR_RELATIVE_SIZE: usize = 20;
const SECURITY_DESCRIPTOR_ABSOLUTE_X64_SIZE: usize = 40;
const OBJECT_TYPE_LIST_X64_SIZE: usize = 16;

const SE_DACL_PRESENT: u16 = 0x0004;
const SE_DACL_DEFAULTED: u16 = 0x0008;
const SE_SACL_PRESENT: u16 = 0x0010;
const SE_SACL_DEFAULTED: u16 = 0x0020;
const SE_DACL_AUTO_INHERIT_REQ: u16 = 0x0100;
const SE_SACL_AUTO_INHERIT_REQ: u16 = 0x0200;
const SE_DACL_AUTO_INHERITED: u16 = 0x0400;
const SE_SACL_AUTO_INHERITED: u16 = 0x0800;
const SE_DACL_PROTECTED: u16 = 0x1000;
const SE_SACL_PROTECTED: u16 = 0x2000;
const SE_SELF_RELATIVE: u16 = 0x8000;

pub const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
pub const GROUP_SECURITY_INFORMATION: u32 = 0x0000_0002;
pub const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
pub const SACL_SECURITY_INFORMATION: u32 = 0x0000_0008;
pub const LABEL_SECURITY_INFORMATION: u32 = 0x0000_0010;
pub const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
pub const PROTECTED_SACL_SECURITY_INFORMATION: u32 = 0x4000_0000;
pub const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;
pub const UNPROTECTED_SACL_SECURITY_INFORMATION: u32 = 0x1000_0000;

const QUERY_SECURITY_INFORMATION_MASK: u32 = OWNER_SECURITY_INFORMATION
    | GROUP_SECURITY_INFORMATION
    | DACL_SECURITY_INFORMATION
    | SACL_SECURITY_INFORMATION
    | LABEL_SECURITY_INFORMATION;
const SET_SECURITY_INFORMATION_MASK: u32 = QUERY_SECURITY_INFORMATION_MASK
    | PROTECTED_DACL_SECURITY_INFORMATION
    | PROTECTED_SACL_SECURITY_INFORMATION
    | UNPROTECTED_DACL_SECURITY_INFORMATION
    | UNPROTECTED_SACL_SECURITY_INFORMATION;

pub const DEFAULT_KEY_SECURITY_DESCRIPTOR: [u8; SECURITY_DESCRIPTOR_RELATIVE_SIZE] = [
    SECURITY_DESCRIPTOR_REVISION,
    0,
    0,
    0x80,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];

const ACL_HEADER_SIZE: usize = 8;
const ACE_HEADER_SIZE: usize = 4;
const SID_HEADER_SIZE: usize = 8;
const INHERIT_ONLY_ACE: u8 = 0x08;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x00;
const ACCESS_DENIED_ACE_TYPE: u8 = 0x01;
const SYSTEM_AUDIT_ACE_TYPE: u8 = 0x02;
const SUCCESSFUL_ACCESS_ACE_FLAG: u8 = 0x40;
const FAILED_ACCESS_ACE_FLAG: u8 = 0x80;
const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 0x05;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 0x06;
const SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 0x11;
const ACE_OBJECT_TYPE_PRESENT: u32 = 0x0000_0001;
const ACE_INHERITED_OBJECT_TYPE_PRESENT: u32 = 0x0000_0002;

/// Capture and validate the x64 native `OBJECT_TYPE_LIST` array and every pointed-to GUID.
pub fn capture_object_type_list(
    memory: &dyn ClientMemory,
    address: u64,
    count: u32,
) -> Result<Vec<ObjectTypeEntry>, u32> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > MAX_CAPTURED_OBJECT_TYPES || address == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if address & 3 != 0 {
        return Err(STATUS_DATATYPE_MISALIGNMENT);
    }

    let count = count as usize;
    let byte_len = count
        .checked_mul(OBJECT_TYPE_LIST_X64_SIZE)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let mut native = Vec::new();
    native
        .try_reserve_exact(byte_len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    native.resize(byte_len, 0);
    if !memory.read(address, &mut native) {
        return Err(STATUS_ACCESS_VIOLATION);
    }

    let mut captured: Vec<ObjectTypeEntry> = Vec::new();
    captured
        .try_reserve_exact(count)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for index in 0..count {
        let offset = index * OBJECT_TYPE_LIST_X64_SIZE;
        let level = u16::from_le_bytes([native[offset], native[offset + 1]]);
        if level > ACCESS_MAX_LEVEL
            || (index == 0 && level != 0)
            || (index != 0 && level == 0)
            || (index != 0 && level > captured[index - 1].level + 1)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let guid_address = u64::from_le_bytes(
            native[offset + 8..offset + 16]
                .try_into()
                .expect("native object-type pointer is in bounds"),
        );
        if guid_address == 0 {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        if guid_address & 3 != 0 {
            return Err(STATUS_DATATYPE_MISALIGNMENT);
        }
        let mut object_type = [0u8; 16];
        if !memory.read(guid_address, &mut object_type) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        captured.push(ObjectTypeEntry { level, object_type });
    }
    validate_object_type_list(&captured)?;
    Ok(captured)
}

/// Capture a descriptor for an authorization decision without silently discarding unknown ACEs.
/// Both ACLs must use semantics represented by the access evaluator. Unsupported ACE payloads
/// are rejected, not treated as absent; this does not itself perform an access check or audit.
pub fn capture_security_descriptor_for_access(
    memory: &dyn ClientMemory,
    va: u64,
) -> Result<SecurityDescriptor, u32> {
    capture_descriptor(memory, va, true)
}

/// Parse an already owned self-relative descriptor for authorization, without fabricating a
/// client-memory address. Validate both ACLs and reject unsupported ACE semantics just like strict
/// native capture. Descriptor absence must be handled separately by the caller, not replaced by
/// a default descriptor; a valid absent/null DACL remains distinct from missing object security.
pub fn security_descriptor_bytes_for_access(bytes: &[u8]) -> Result<SecurityDescriptor, u32> {
    let parsed = parse_self_relative_descriptor(bytes)?;
    Ok(SecurityDescriptor {
        owner: parsed.owner.map(Sid::from_native_bytes).transpose()?,
        group: parsed.group.map(Sid::from_native_bytes).transpose()?,
        dacl: parsed
            .dacl
            .map(|acl| convert_native_acl_bytes(acl, true))
            .transpose()?,
        sacl: parsed
            .sacl
            .map(|acl| convert_native_acl_bytes(acl, true))
            .transpose()?,
    })
}

/// The mandatory label is separate from the ordinary access ACL. Its mask is
/// integrity policy, not an object access mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MandatoryLabel {
    pub level: u32,
    pub policy: u32,
}

/// Project ordinary discretionary access and the mandatory label separately. A label is not an
/// access ACE; callers retain the original descriptor and apply the label to the object rights.
fn descriptor_and_label_for_access(bytes: &[u8]) -> Result<(SecurityDescriptor, Option<MandatoryLabel>), u32> {
    let parsed = parse_self_relative_descriptor(bytes)?;
    let mut label = None;
    if let Some(sacl) = parsed.sacl {
        let sacl = NativeAcl::validated_prefix(sacl).map_err(|error| error.status())?;
        let mut offset = 8usize;
        for _ in 0..read_u16(sacl, 4) {
            let size = read_u16(sacl, offset + 2) as usize;
            let ace = &sacl[offset..offset + size];
            match ace[0] {
                SYSTEM_MANDATORY_LABEL_ACE_TYPE => {
                    if label.is_some() || ace.len() != 20
                        || ace[1] & !(0x10 | INHERIT_ONLY_ACE) != 0
                        || ace[8..16] != [1, 1, 0, 0, 0, 0, 0, 16]
                    {
                        return Err(crate::STATUS_INVALID_ACL);
                    }
                    let policy = read_u32(ace, 4);
                    if policy & !7 != 0 {
                        return Err(crate::STATUS_INVALID_ACL);
                    }
                    // An inherit-only ACE does not label this object. The default object label
                    // is Medium with NO_WRITE_UP; its inherited copy can label a child.
                    label = Some(if ace[1] & INHERIT_ONLY_ACE != 0 {
                        MandatoryLabel { level: 0x2000, policy: 1 }
                    } else {
                        MandatoryLabel { level: read_u32(ace, 16), policy }
                    });
                }
                2 => {
                    // Audit ACEs do not grant access; audit delivery belongs to the owner.
                    crate::native_acl_inheritance::validate_known_native_ace(ace, sacl[0])?;
                }
                _ => return Err(0xc000_00bb), // STATUS_NOT_SUPPORTED
            }
            offset += size;
        }
    }
    let descriptor = SecurityDescriptor {
        owner: parsed.owner.map(Sid::from_native_bytes).transpose()?,
        group: parsed.group.map(Sid::from_native_bytes).transpose()?,
        dacl: parsed.dacl.map(|acl| convert_native_acl_bytes(acl, true)).transpose()?,
        sacl: None,
    };
    Ok((descriptor, label))
}

pub(crate) fn port_descriptor_for_access(
    bytes: &[u8],
) -> Result<(SecurityDescriptor, Option<MandatoryLabel>), u32> {
    descriptor_and_label_for_access(bytes)
}

pub(crate) fn directory_descriptor_for_access(
    bytes: &[u8],
) -> Result<(SecurityDescriptor, Option<MandatoryLabel>), u32> {
    descriptor_and_label_for_access(bytes)
}

fn capture_descriptor(
    memory: &dyn ClientMemory,
    va: u64,
    strict: bool,
) -> Result<SecurityDescriptor, u32> {
    if va == 0 {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }

    let mut relative_header = [0u8; SECURITY_DESCRIPTOR_RELATIVE_SIZE];
    if !memory.read(va, &mut relative_header) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if relative_header[0] != SECURITY_DESCRIPTOR_REVISION {
        return Err(STATUS_UNKNOWN_REVISION);
    }

    let control = read_u16(&relative_header, 2);
    let (owner_va, group_va, sacl_va, dacl_va) = if control & SE_SELF_RELATIVE != 0 {
        (
            relative_target(va, read_u32(&relative_header, 4))?,
            relative_target(va, read_u32(&relative_header, 8))?,
            relative_target(va, read_u32(&relative_header, 12))?,
            relative_target(va, read_u32(&relative_header, 16))?,
        )
    } else {
        let mut absolute = [0u8; SECURITY_DESCRIPTOR_ABSOLUTE_X64_SIZE];
        if !memory.read(va, &mut absolute) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        (
            non_null(read_u64(&absolute, 8)),
            non_null(read_u64(&absolute, 16)),
            non_null(read_u64(&absolute, 24)),
            non_null(read_u64(&absolute, 32)),
        )
    };

    let owner = match owner_va {
        Some(owner_va) => Some(capture_sid(memory, owner_va)?),
        None => None,
    };
    let group = match group_va {
        Some(group_va) => Some(capture_sid(memory, group_va)?),
        None => None,
    };
    let sacl = if control & SE_SACL_PRESENT != 0 {
        match sacl_va {
            Some(sacl_va) => Some(capture_access_acl(memory, sacl_va, strict)?),
            None => None,
        }
    } else {
        None
    };
    let dacl = if control & SE_DACL_PRESENT != 0 {
        match dacl_va {
            Some(dacl_va) => Some(capture_access_acl(memory, dacl_va, strict)?),
            None => None,
        }
    } else {
        None
    };

    Ok(SecurityDescriptor {
        owner,
        group,
        dacl,
        sacl,
    })
}

/// Capture a caller-supplied native `SECURITY_DESCRIPTOR` into a validated self-relative byte
/// descriptor. Absolute x64 descriptors are normalized by copying their owner/group/SACL/DACL
/// components into one packed self-relative descriptor.
pub fn capture_security_descriptor_bytes(
    memory: &dyn ClientMemory,
    va: u64,
) -> Result<Vec<u8>, u32> {
    // Structural preflight only: opaque ACEs must remain byte-for-byte in the owned native
    // descriptor. The temporary semantic value is discarded, never returned for authorization.
    capture_descriptor(memory, va, false)?;

    let mut relative_header = [0u8; SECURITY_DESCRIPTOR_RELATIVE_SIZE];
    if !memory.read(va, &mut relative_header) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if relative_header[0] != SECURITY_DESCRIPTOR_REVISION {
        return Err(STATUS_UNKNOWN_REVISION);
    }

    let control = read_u16(&relative_header, 2);
    if control & SE_SELF_RELATIVE != 0 {
        let mut total = SECURITY_DESCRIPTOR_RELATIVE_SIZE;
        for offset in [read_u32(&relative_header, 4), read_u32(&relative_header, 8)] {
            if offset != 0 {
                let component_va = va
                    .checked_add(offset as u64)
                    .ok_or(STATUS_ACCESS_VIOLATION)?;
                total = total.max(
                    (offset as usize)
                        .checked_add(memory_sid_len(memory, component_va)?)
                        .ok_or(STATUS_INVALID_SECURITY_DESCR)?,
                );
            }
        }
        for (present, offset) in [
            (
                control & SE_SACL_PRESENT != 0,
                read_u32(&relative_header, 12),
            ),
            (
                control & SE_DACL_PRESENT != 0,
                read_u32(&relative_header, 16),
            ),
        ] {
            if !present && offset != 0 {
                return Err(STATUS_INVALID_SECURITY_DESCR);
            }
            if present && offset != 0 {
                let component_va = va
                    .checked_add(offset as u64)
                    .ok_or(STATUS_ACCESS_VIOLATION)?;
                total = total.max(
                    (offset as usize)
                        .checked_add(memory_acl_len(memory, component_va)?)
                        .ok_or(STATUS_INVALID_SECURITY_DESCR)?,
                );
            }
        }
        let mut out = Vec::new();
        out.try_reserve_exact(total)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        out.resize(total, 0);
        if !memory.read(va, &mut out) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        parse_self_relative_descriptor(&out)?;
        return Ok(out);
    }

    let mut absolute = [0u8; SECURITY_DESCRIPTOR_ABSOLUTE_X64_SIZE];
    if !memory.read(va, &mut absolute) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let owner = read_optional_sid(memory, read_u64(&absolute, 8))?;
    let group = read_optional_sid(memory, read_u64(&absolute, 16))?;
    let sacl = if control & SE_SACL_PRESENT != 0 {
        Some(read_optional_acl(memory, read_u64(&absolute, 24))?)
    } else {
        None
    };
    let dacl = if control & SE_DACL_PRESENT != 0 {
        Some(read_optional_acl(memory, read_u64(&absolute, 32))?)
    } else {
        None
    };
    build_self_relative_descriptor(DescriptorBuild {
        owner: owner.as_deref(),
        group: group.as_deref(),
        sacl_present: control & SE_SACL_PRESENT != 0,
        sacl: sacl.as_ref().and_then(|s| s.as_deref()),
        dacl_present: control & SE_DACL_PRESENT != 0,
        dacl: dacl.as_ref().and_then(|d| d.as_deref()),
        control: control & !SE_SELF_RELATIVE,
    })
}

/// Build the self-relative descriptor visible to `NtQuerySecurityObject` for the requested
/// `SECURITY_INFORMATION` components.
pub fn query_security_descriptor_bytes(
    object_descriptor: &[u8],
    security_information: u32,
) -> Result<Vec<u8>, u32> {
    if security_information & !QUERY_SECURITY_INFORMATION_MASK != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let current = parse_self_relative_descriptor(object_descriptor)?;
    let label_sacl = if security_information & LABEL_SECURITY_INFORMATION != 0
        && security_information & SACL_SECURITY_INFORMATION == 0
        && current.sacl.is_some()
    {
        Some(merge_mandatory_label_sacl(None, current.sacl)?)
    } else {
        None
    };
    let query_sacl = security_information & SACL_SECURITY_INFORMATION != 0;
    let query_label = security_information & LABEL_SECURITY_INFORMATION != 0;
    build_self_relative_descriptor(DescriptorBuild {
        owner: (security_information & OWNER_SECURITY_INFORMATION != 0)
            .then_some(current.owner)
            .flatten(),
        group: (security_information & GROUP_SECURITY_INFORMATION != 0)
            .then_some(current.group)
            .flatten(),
        sacl_present: (query_sacl || query_label) && current.sacl_present,
        sacl: if query_sacl { current.sacl } else { label_sacl.as_deref() },
        dacl_present: security_information & DACL_SECURITY_INFORMATION != 0 && current.dacl_present,
        dacl: (security_information & DACL_SECURITY_INFORMATION != 0)
            .then_some(current.dacl)
            .flatten(),
        control: selected_query_control(security_information, current.control),
    })
}

/// Apply the selected `SECURITY_INFORMATION` components from `modification_descriptor` onto
/// `object_descriptor`, returning the updated self-relative descriptor bytes.
pub fn set_security_descriptor_bytes(
    object_descriptor: &[u8],
    security_information: u32,
    modification_descriptor: &[u8],
) -> Result<Vec<u8>, u32> {
    if security_information & !SET_SECURITY_INFORMATION_MASK != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if security_information & PROTECTED_DACL_SECURITY_INFORMATION != 0
        && security_information & UNPROTECTED_DACL_SECURITY_INFORMATION != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if security_information & PROTECTED_SACL_SECURITY_INFORMATION != 0
        && security_information & UNPROTECTED_SACL_SECURITY_INFORMATION != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let current = parse_self_relative_descriptor(object_descriptor)?;
    let modification = parse_self_relative_descriptor(modification_descriptor)?;
    let mut control =
        merge_control_bits(security_information, current.control, modification.control);

    let use_owner = security_information & OWNER_SECURITY_INFORMATION != 0;
    let use_group = security_information & GROUP_SECURITY_INFORMATION != 0;
    let use_sacl = security_information & SACL_SECURITY_INFORMATION != 0;
    let use_label = security_information & LABEL_SECURITY_INFORMATION != 0 && !use_sacl;
    let use_dacl = security_information & DACL_SECURITY_INFORMATION != 0;

    let merged_label_sacl = if use_label {
        Some(merge_mandatory_label_sacl(current.sacl, modification.sacl)?)
    } else {
        None
    };

    let sacl_present = if use_sacl {
        modification.sacl_present
    } else if use_label {
        current.sacl_present || modification.sacl_present
    } else {
        current.sacl_present
    };
    let dacl_present = if use_dacl {
        modification.dacl_present
    } else {
        current.dacl_present
    };
    if sacl_present {
        control |= SE_SACL_PRESENT;
    } else {
        control &= !(SE_SACL_PRESENT | SE_SACL_DEFAULTED);
    }
    if dacl_present {
        control |= SE_DACL_PRESENT;
    } else {
        control &= !(SE_DACL_PRESENT | SE_DACL_DEFAULTED);
    }

    build_self_relative_descriptor(DescriptorBuild {
        owner: if use_owner {
            modification.owner
        } else {
            current.owner
        },
        group: if use_group {
            modification.group
        } else {
            current.group
        },
        sacl_present,
        sacl: if use_sacl {
            modification.sacl
        } else if use_label {
            if sacl_present { merged_label_sacl.as_deref() } else { None }
        } else {
            current.sacl
        },
        dacl_present,
        dacl: if use_dacl {
            modification.dacl
        } else {
            current.dacl
        },
        control,
    })
}

/// `bytes` with the generic rights of its effective ACEs mapped to the object's own.
pub fn map_descriptor_generic_rights(
    bytes: &[u8],
    mapping: &crate::GenericMapping,
) -> Result<Vec<u8>, u32> {
    let descriptor = parse_self_relative_descriptor(bytes)?;
    let map = |acl: Option<&[u8]>| -> Result<Option<NativeAcl>, u32> {
        acl.map(|acl| {
            let acl = NativeAcl::validated_prefix(acl).map_err(|error| error.status())?;
            let mut copy = Vec::new();
            copy.try_reserve_exact(acl.len()).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            copy.extend_from_slice(acl);
            crate::native_acl_inheritance::map_native_acl(
                &NativeAcl::from_owned_bytes(copy).map_err(|error| error.status())?,
                mapping,
            )
        })
        .transpose()
    };
    let (sacl, dacl) = (map(descriptor.sacl)?, map(descriptor.dacl)?);
    build_self_relative_descriptor(DescriptorBuild {
        owner: descriptor.owner,
        group: descriptor.group,
        sacl_present: descriptor.sacl_present,
        sacl: sacl.as_ref().map(NativeAcl::as_bytes),
        dacl_present: descriptor.dacl_present,
        dacl: dacl.as_ref().map(NativeAcl::as_bytes),
        control: descriptor.control,
    })
}

/// Replace mandatory-label ACEs while retaining every other SACL ACE in its original order.
/// The modification descriptor's audit ACEs are deliberately outside LABEL selection.
fn merge_mandatory_label_sacl(
    current: Option<&[u8]>,
    modification: Option<&[u8]>,
) -> Result<Vec<u8>, u32> {
    let current = current.map(NativeAcl::validated_prefix).transpose().map_err(|error| error.status())?;
    let modification = modification.map(NativeAcl::validated_prefix).transpose().map_err(|error| error.status())?;
    let mut size = ACL_HEADER_SIZE;
    let mut count = 0u16;
    for (acl, include_label) in [(current, false), (modification, true)] {
        if let Some(acl) = acl {
            let mut labels = 0u8;
            for ace in native_acl_aces(acl) {
                if ace[0] == SYSTEM_MANDATORY_LABEL_ACE_TYPE {
                    crate::native_acl_inheritance::validate_known_native_ace(ace, acl[0])?;
                    if ace[1] & !0x1f != 0 {
                        return Err(STATUS_INVALID_ACL);
                    }
                    labels = labels.checked_add(1).ok_or(STATUS_INVALID_ACL)?;
                    if labels > 1 {
                        return Err(STATUS_INVALID_ACL);
                    }
                }
                if (ace[0] == SYSTEM_MANDATORY_LABEL_ACE_TYPE) != include_label {
                    continue;
                }
                size = size.checked_add(ace.len()).ok_or(STATUS_INVALID_ACL)?;
                count = count.checked_add(1).ok_or(STATUS_INVALID_ACL)?;
            }
        }
    }
    let size_u16 = u16::try_from(size).map_err(|_| STATUS_INVALID_ACL)?;
    let mut out = Vec::new();
    out.try_reserve_exact(size).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    out.resize(ACL_HEADER_SIZE, 0);
    out[0] = core::cmp::max(
        current.map(|acl| acl[0]).unwrap_or(2),
        modification.map(|acl| acl[0]).unwrap_or(2),
    );
    out[2..4].copy_from_slice(&size_u16.to_le_bytes());
    out[4..6].copy_from_slice(&count.to_le_bytes());
    for (acl, include_label) in [(current, false), (modification, true)] {
        if let Some(acl) = acl {
            for ace in native_acl_aces(acl) {
                if (ace[0] == SYSTEM_MANDATORY_LABEL_ACE_TYPE) == include_label {
                    out.extend_from_slice(ace);
                }
            }
        }
    }
    Ok(out)
}

fn native_acl_aces(acl: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut offset = ACL_HEADER_SIZE;
    (0..read_u16(acl, 4)).map(move |_| {
        let size = read_u16(acl, offset + 2) as usize;
        let ace = &acl[offset..offset + size];
        offset += size;
        ace
    })
}

/// Convert a validated native ACL into the semantic ACE list used by the access-check engine.
///
/// Access-allowed, access-denied, and audit ACEs are represented directly. Object allow/deny ACEs
/// preserve their optional object GUID for access-check-by-type while still acting like ordinary
/// ACEs when no type list is supplied. Unknown/callback ACEs are preserved by [`NativeAcl`] for
/// token queries but ignored by this semantic evaluator.
/// Convert only ACE semantics represented by the access evaluator: allow, deny, audit, and
/// object-specific allow/deny (types 0, 1, 2, 5, 6). Alarm, compound, object audit/alarm,
/// callback/conditional and unknown ACEs fail explicitly, including inherit-only ACEs.
pub fn native_acl_to_access_acl(native: &NativeAcl) -> Result<Acl, u32> {
    convert_native_acl(native, true)
}

fn convert_native_acl(native: &NativeAcl, strict: bool) -> Result<Acl, u32> {
    convert_native_acl_bytes(native.as_bytes(), strict)
}

fn convert_native_acl_bytes(bytes: &[u8], strict: bool) -> Result<Acl, u32> {
    let bytes = NativeAcl::validated_prefix(bytes).map_err(|error| error.status())?;
    let ace_count = read_u16(bytes, 4) as usize;
    let mut aces = Vec::new();
    if aces.try_reserve_exact(ace_count).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }

    let mut offset = ACL_HEADER_SIZE;
    for _ in 0..ace_count {
        let header_end = offset
            .checked_add(ACE_HEADER_SIZE)
            .ok_or(STATUS_INVALID_ACL)?;
        if header_end > bytes.len() {
            return Err(STATUS_INVALID_ACL);
        }
        let ace_type = bytes[offset];
        let ace_flags = bytes[offset + 1];
        let ace_size = read_u16(bytes, offset + 2) as usize;
        let ace_end = offset.checked_add(ace_size).ok_or(STATUS_INVALID_ACL)?;
        if ace_end > bytes.len() {
            return Err(STATUS_INVALID_ACL);
        }

        if strict {
            // A mandatory label has meaning only in a SACL. Preserve the
            // existing validation order for other known native ACEs so a
            // malformed compound/object ACE reports its malformed payload.
            if ace_type == 0x11 {
                return Err(0xc000_00bb); // STATUS_NOT_SUPPORTED
            }
            crate::native_acl_inheritance::validate_known_native_ace(
                &bytes[offset..ace_end], bytes[0],
            )?;
            if !matches!(ace_type, 0 | 1 | 2 | 5 | 6) {
                return Err(0xc000_00bb); // STATUS_NOT_SUPPORTED
            }
        }

        if let Some((semantic_type, sid_offset, object_type)) =
            semantic_ace(ace_type, bytes, offset, ace_end)?
        {
            let mask = read_u32(bytes, offset + 4);
            aces.push(Ace {
                ace_type: semantic_type,
                mask,
                sid: Sid::from_native_bytes(&bytes[sid_offset..ace_end])?,
                inherit_only: ace_flags & INHERIT_ONLY_ACE != 0,
                object_type,
            });
        }

        offset = ace_end;
    }

    Ok(Acl::new(aces))
}

fn capture_access_acl(memory: &dyn ClientMemory, va: u64, strict: bool) -> Result<Acl, u32> {
    let native = capture_acl(memory, va)?;
    convert_native_acl(&native, strict)
}

fn semantic_ace(
    ace_type: u8,
    bytes: &[u8],
    offset: usize,
    ace_end: usize,
) -> Result<Option<(AceType, usize, Option<crate::ObjectTypeGuid>)>, u32> {
    match ace_type {
        ACCESS_ALLOWED_ACE_TYPE => Ok(Some((AceType::AccessAllowed, offset + 8, None))),
        ACCESS_DENIED_ACE_TYPE => Ok(Some((AceType::AccessDenied, offset + 8, None))),
        SYSTEM_AUDIT_ACE_TYPE => {
            let flags = bytes[offset + 1];
            let audit = AceType::SystemAudit {
                successes: flags & SUCCESSFUL_ACCESS_ACE_FLAG != 0,
                failures: flags & FAILED_ACCESS_ACE_FLAG != 0,
            };
            Ok(Some((audit, offset + 8, None)))
        }
        ACCESS_ALLOWED_OBJECT_ACE_TYPE | ACCESS_DENIED_OBJECT_ACE_TYPE => {
            let flags = read_u32(bytes, offset + 8);
            let guid_bytes = usize::from(flags & ACE_OBJECT_TYPE_PRESENT != 0) * 16
                + usize::from(flags & ACE_INHERITED_OBJECT_TYPE_PRESENT != 0) * 16;
            let sid_offset = offset
                .checked_add(12)
                .and_then(|base| base.checked_add(guid_bytes))
                .ok_or(STATUS_INVALID_ACL)?;
            if sid_offset
                .checked_add(SID_HEADER_SIZE)
                .is_none_or(|end| end > ace_end)
            {
                return Err(STATUS_INVALID_ACL);
            }
            let semantic_type = if ace_type == ACCESS_ALLOWED_OBJECT_ACE_TYPE {
                AceType::AccessAllowed
            } else {
                AceType::AccessDenied
            };
            let object_type = if flags & ACE_OBJECT_TYPE_PRESENT != 0 {
                Some(
                    bytes[offset + 12..offset + 28]
                        .try_into()
                        .map_err(|_| STATUS_INVALID_ACL)?,
                )
            } else {
                None
            };
            Ok(Some((semantic_type, sid_offset, object_type)))
        }
        _ => Ok(None),
    }
}

fn relative_target(base: u64, offset: u32) -> Result<Option<u64>, u32> {
    if offset == 0 {
        return Ok(None);
    }
    base.checked_add(offset as u64)
        .map(Some)
        .ok_or(STATUS_ACCESS_VIOLATION)
}

fn non_null(pointer: u64) -> Option<u64> {
    if pointer == 0 {
        None
    } else {
        Some(pointer)
    }
}

struct ParsedDescriptor<'a> {
    control: u16,
    owner: Option<&'a [u8]>,
    group: Option<&'a [u8]>,
    sacl_present: bool,
    sacl: Option<&'a [u8]>,
    dacl_present: bool,
    dacl: Option<&'a [u8]>,
}

struct DescriptorBuild<'a> {
    owner: Option<&'a [u8]>,
    group: Option<&'a [u8]>,
    sacl_present: bool,
    sacl: Option<&'a [u8]>,
    dacl_present: bool,
    dacl: Option<&'a [u8]>,
    control: u16,
}

/// Validate the complete self-relative descriptor layout without interpreting access ACE policy.
/// Structurally valid opaque ACEs remain intact for their consuming authority.
pub fn validate_security_descriptor_bytes(bytes: &[u8]) -> Result<(), u32> {
    if bytes.len() < SECURITY_DESCRIPTOR_RELATIVE_SIZE {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }
    for field in [4, 8, 12, 16] {
        let offset = read_u32(bytes, field) as usize;
        if offset != 0 && (offset < SECURITY_DESCRIPTOR_RELATIVE_SIZE || offset & 3 != 0) {
            return Err(STATUS_INVALID_SECURITY_DESCR);
        }
    }
    let parsed = parse_self_relative_descriptor(bytes)?;
    for sid in [parsed.owner, parsed.group].into_iter().flatten() {
        Sid::validate_native_bytes(sid)?;
    }
    for acl in [parsed.sacl, parsed.dacl].into_iter().flatten() {
        NativeAcl::validated_prefix(acl).map_err(|error| error.status())?;
    }
    Ok(())
}

fn parse_self_relative_descriptor(bytes: &[u8]) -> Result<ParsedDescriptor<'_>, u32> {
    if bytes.len() < SECURITY_DESCRIPTOR_RELATIVE_SIZE {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }
    if bytes[0] != SECURITY_DESCRIPTOR_REVISION {
        return Err(STATUS_UNKNOWN_REVISION);
    }
    let control = read_u16(bytes, 2);
    if control & SE_SELF_RELATIVE == 0 {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }
    let owner = component_sid(bytes, read_u32(bytes, 4))?;
    let group = component_sid(bytes, read_u32(bytes, 8))?;
    let sacl_present = control & SE_SACL_PRESENT != 0;
    let dacl_present = control & SE_DACL_PRESENT != 0;
    let sacl_offset = read_u32(bytes, 12);
    let dacl_offset = read_u32(bytes, 16);
    if !sacl_present && sacl_offset != 0 {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }
    if !dacl_present && dacl_offset != 0 {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }
    let sacl = if sacl_present {
        component_acl(bytes, sacl_offset)?
    } else {
        None
    };
    let dacl = if dacl_present {
        component_acl(bytes, dacl_offset)?
    } else {
        None
    };
    Ok(ParsedDescriptor {
        control,
        owner,
        group,
        sacl_present,
        sacl,
        dacl_present,
        dacl,
    })
}

/// Where the last part of the self-relative descriptor at the start of `bytes` ends. `None` when
/// there is no such descriptor.
pub(crate) fn self_relative_extent(bytes: &[u8]) -> Option<usize> {
    let descriptor = parse_self_relative_descriptor(bytes).ok()?;
    let parts = [descriptor.owner, descriptor.group, descriptor.sacl, descriptor.dacl];
    Some(parts.into_iter().flatten().fold(SECURITY_DESCRIPTOR_RELATIVE_SIZE, |end, part| {
        end.max(part.as_ptr() as usize - bytes.as_ptr() as usize + part.len())
    }))
}

fn build_self_relative_descriptor(parts: DescriptorBuild<'_>) -> Result<Vec<u8>, u32> {
    validate_component_slices(parts.owner, parts.group, parts.sacl, parts.dacl)?;

    let mut total = SECURITY_DESCRIPTOR_RELATIVE_SIZE;
    for component in [parts.sacl, parts.dacl, parts.owner, parts.group]
        .into_iter()
        .flatten()
    {
        total = round_up4(total)
            .checked_add(component.len())
            .ok_or(STATUS_INVALID_SECURITY_DESCR)?;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    out.resize(total, 0);
    out[0] = SECURITY_DESCRIPTOR_REVISION;
    let mut control = (parts.control
        & (SE_DACL_PRESENT
            | SE_DACL_DEFAULTED
            | SE_SACL_PRESENT
            | SE_SACL_DEFAULTED
            | SE_DACL_AUTO_INHERIT_REQ
            | SE_SACL_AUTO_INHERIT_REQ
            | SE_DACL_AUTO_INHERITED
            | SE_SACL_AUTO_INHERITED
            | SE_DACL_PROTECTED
            | SE_SACL_PROTECTED))
        | SE_SELF_RELATIVE;
    if parts.sacl_present {
        control |= SE_SACL_PRESENT;
    } else {
        control &= !(SE_SACL_PRESENT | SE_SACL_DEFAULTED);
    }
    if parts.dacl_present {
        control |= SE_DACL_PRESENT;
    } else {
        control &= !(SE_DACL_PRESENT | SE_DACL_DEFAULTED);
    }
    out[2..4].copy_from_slice(&control.to_le_bytes());

    let mut cursor = SECURITY_DESCRIPTOR_RELATIVE_SIZE;
    write_component(&mut out, &mut cursor, 12, parts.sacl)?;
    write_component(&mut out, &mut cursor, 16, parts.dacl)?;
    write_component(&mut out, &mut cursor, 4, parts.owner)?;
    write_component(&mut out, &mut cursor, 8, parts.group)?;
    Ok(out)
}

fn selected_query_control(security_information: u32, control: u16) -> u16 {
    let mut out = 0;
    if security_information & DACL_SECURITY_INFORMATION != 0 {
        out |= control
            & (SE_DACL_PRESENT
                | SE_DACL_DEFAULTED
                | SE_DACL_AUTO_INHERIT_REQ
                | SE_DACL_AUTO_INHERITED
                | SE_DACL_PROTECTED);
    }
    if security_information & (SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION) != 0 {
        out |= control
            & (SE_SACL_PRESENT
                | SE_SACL_DEFAULTED
                | SE_SACL_AUTO_INHERIT_REQ
                | SE_SACL_AUTO_INHERITED
                | SE_SACL_PROTECTED);
    }
    out
}

fn merge_control_bits(security_information: u32, current: u16, modification: u16) -> u16 {
    let mut control = current;
    if security_information & DACL_SECURITY_INFORMATION != 0 {
        control &= !(SE_DACL_PRESENT
            | SE_DACL_DEFAULTED
            | SE_DACL_AUTO_INHERIT_REQ
            | SE_DACL_AUTO_INHERITED
            | SE_DACL_PROTECTED);
        control |= modification
            & (SE_DACL_PRESENT
                | SE_DACL_DEFAULTED
                | SE_DACL_AUTO_INHERIT_REQ
                | SE_DACL_AUTO_INHERITED
                | SE_DACL_PROTECTED);
    }
    if security_information & SACL_SECURITY_INFORMATION != 0 {
        control &= !(SE_SACL_PRESENT
            | SE_SACL_DEFAULTED
            | SE_SACL_AUTO_INHERIT_REQ
            | SE_SACL_AUTO_INHERITED
            | SE_SACL_PROTECTED);
        control |= modification
            & (SE_SACL_PRESENT
                | SE_SACL_DEFAULTED
                | SE_SACL_AUTO_INHERIT_REQ
                | SE_SACL_AUTO_INHERITED
                | SE_SACL_PROTECTED);
    }
    if security_information & PROTECTED_DACL_SECURITY_INFORMATION != 0 {
        control |= SE_DACL_PROTECTED;
    }
    if security_information & UNPROTECTED_DACL_SECURITY_INFORMATION != 0 {
        control &= !SE_DACL_PROTECTED;
    }
    if security_information & PROTECTED_SACL_SECURITY_INFORMATION != 0 {
        control |= SE_SACL_PROTECTED;
    }
    if security_information & UNPROTECTED_SACL_SECURITY_INFORMATION != 0 {
        control &= !SE_SACL_PROTECTED;
    }
    control
}

fn write_component(
    out: &mut [u8],
    cursor: &mut usize,
    offset_field: usize,
    component: Option<&[u8]>,
) -> Result<(), u32> {
    let Some(component) = component else {
        return Ok(());
    };
    *cursor = round_up4(*cursor);
    let end = (*cursor)
        .checked_add(component.len())
        .ok_or(STATUS_INVALID_SECURITY_DESCR)?;
    out[*cursor..end].copy_from_slice(component);
    out[offset_field..offset_field + 4].copy_from_slice(&(*cursor as u32).to_le_bytes());
    *cursor = end;
    Ok(())
}

fn validate_component_slices(
    owner: Option<&[u8]>,
    group: Option<&[u8]>,
    sacl: Option<&[u8]>,
    dacl: Option<&[u8]>,
) -> Result<(), u32> {
    for sid in [owner, group].into_iter().flatten() {
        sid_len(sid)?;
    }
    for acl in [sacl, dacl].into_iter().flatten() {
        acl_len(acl)?;
    }
    Ok(())
}

fn component_sid(bytes: &[u8], offset: u32) -> Result<Option<&[u8]>, u32> {
    if offset == 0 {
        return Ok(None);
    }
    let offset = offset as usize;
    let tail = bytes.get(offset..).ok_or(STATUS_INVALID_SECURITY_DESCR)?;
    let len = sid_len(tail)?;
    tail.get(..len)
        .map(Some)
        .ok_or(STATUS_INVALID_SECURITY_DESCR)
}

fn component_acl(bytes: &[u8], offset: u32) -> Result<Option<&[u8]>, u32> {
    if offset == 0 {
        return Ok(None);
    }
    let offset = offset as usize;
    let tail = bytes.get(offset..).ok_or(STATUS_INVALID_SECURITY_DESCR)?;
    let len = acl_len(tail)?;
    tail.get(..len)
        .map(Some)
        .ok_or(STATUS_INVALID_SECURITY_DESCR)
}

fn sid_len(bytes: &[u8]) -> Result<usize, u32> {
    let len = sid_len_from_header(bytes)?;
    if len > bytes.len() {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }
    Ok(len)
}

fn sid_len_from_header(bytes: &[u8]) -> Result<usize, u32> {
    if bytes.len() < SID_HEADER_SIZE {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }
    SID_HEADER_SIZE
        .checked_add(bytes[1] as usize * 4)
        .ok_or(STATUS_INVALID_SECURITY_DESCR)
}

fn acl_len(bytes: &[u8]) -> Result<usize, u32> {
    let len = acl_len_from_header(bytes)?;
    if len > bytes.len() {
        return Err(STATUS_INVALID_ACL);
    }
    Ok(len)
}

fn acl_len_from_header(bytes: &[u8]) -> Result<usize, u32> {
    if bytes.len() < ACL_HEADER_SIZE {
        return Err(STATUS_INVALID_ACL);
    }
    let len = read_u16(bytes, 2) as usize;
    if len < ACL_HEADER_SIZE {
        return Err(STATUS_INVALID_ACL);
    }
    Ok(len)
}

fn memory_sid_len(memory: &dyn ClientMemory, va: u64) -> Result<usize, u32> {
    let mut header = [0u8; SID_HEADER_SIZE];
    if !memory.read(va, &mut header) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    sid_len_from_header(&header)
}

fn memory_acl_len(memory: &dyn ClientMemory, va: u64) -> Result<usize, u32> {
    let mut header = [0u8; ACL_HEADER_SIZE];
    if !memory.read(va, &mut header) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    acl_len_from_header(&header)
}

fn read_optional_sid(memory: &dyn ClientMemory, va: u64) -> Result<Option<Vec<u8>>, u32> {
    if va == 0 {
        return Ok(None);
    }
    let len = memory_sid_len(memory, va)?;
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    out.resize(len, 0);
    if !memory.read(va, &mut out) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    Ok(Some(out))
}

fn read_optional_acl(memory: &dyn ClientMemory, va: u64) -> Result<Option<Vec<u8>>, u32> {
    if va == 0 {
        return Ok(None);
    }
    let len = memory_acl_len(memory, va)?;
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    out.resize(len, 0);
    if !memory.read(va, &mut out) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    Ok(Some(out))
}

fn round_up4(v: usize) -> usize {
    (v + 3) & !3
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(
        bytes[offset..offset + 2]
            .try_into()
            .expect("u16 field is in bounds"),
    )
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("u32 field is in bounds"),
    )
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("u64 field is in bounds"),
    )
}
