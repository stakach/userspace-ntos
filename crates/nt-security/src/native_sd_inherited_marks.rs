//! `RtlConvertToAutoInheritSecurityObject`: a descriptor from before automatic inheritance gets
//! its inherited ACEs marked, so that a later change to the parent can replace them.
//!
//! Only flags and control bits change; every ACE stays where it is, so the access the descriptor
//! grants is the same before and after.

use alloc::vec::Vec;

use super::{
    build_self_relative_descriptor, native_acl_aces, parse_self_relative_descriptor,
    DescriptorBuild, SE_DACL_AUTO_INHERITED, SE_DACL_AUTO_INHERIT_REQ, SE_DACL_PROTECTED,
    SE_SACL_AUTO_INHERITED, SE_SACL_AUTO_INHERIT_REQ, SE_SACL_PROTECTED,
};
use crate::{
    inherit_native_acl, GenericMapping, NativeAcl, NativeAclInheritance, ObjectTypeGuid, Sid,
    STATUS_INVALID_OWNER, STATUS_INVALID_PRIMARY_GROUP,
};

const INHERITED_ACE: u8 = 0x10;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;

fn copied(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(bytes.len()).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

fn same_ace(left: &[u8], right: &[u8]) -> bool {
    left[0] == right[0]
        && (left[1] ^ right[1]) & !INHERITED_ACE == 0
        && left[2..] == right[2..]
}

/// `acl` with every ACE of `inherited` marked, or `None` when one of them is not there: then the
/// object did not inherit from this parent.
fn marked(acl: &[u8], inherited: &NativeAcl) -> Result<Option<Vec<u8>>, u32> {
    let acl = NativeAcl::validated_prefix(acl).map_err(|error| error.status())?;
    let mut output = copied(acl)?;
    for wanted in native_acl_aces(inherited.as_bytes()) {
        let mut offset = 8;
        let found = native_acl_aces(acl).find_map(|ace| {
            let at = offset;
            offset += ace.len();
            // One marked for an earlier entry is not free for this one.
            (output[at + 1] & INHERITED_ACE == ace[1] & INHERITED_ACE && same_ace(ace, wanted))
                .then_some(at)
        });
        match found {
            Some(at) => output[at + 1] |= INHERITED_ACE,
            None => return Ok(None),
        }
    }
    Ok(Some(output))
}

/// `current` with auto-inheritance. An ACL that does not hold everything the parent passes on is
/// protected, so the parent's ACEs are not added to it later.
pub fn convert_to_auto_inherit(
    parent: Option<&[u8]>,
    current: &[u8],
    object_type: Option<&ObjectTypeGuid>,
    is_container: bool,
    mapping: &GenericMapping,
) -> Result<Vec<u8>, u32> {
    let parent = parent.map(parse_self_relative_descriptor).transpose()?;
    let current = parse_self_relative_descriptor(current)?;
    let owner = Sid::from_native_bytes(current.owner.ok_or(STATUS_INVALID_OWNER)?)?;
    let group = Sid::from_native_bytes(current.group.ok_or(STATUS_INVALID_PRIMARY_GROUP)?)?;
    let options = NativeAclInheritance {
        is_container,
        auto_inherit: true,
        owner: &owner,
        group: &group,
        server_owner: None,
        server_group: None,
        mapping,
        object_types: object_type.map_or(&[], core::slice::from_ref),
    };
    let mut control = current.control;
    let mut convert = |acl: Option<&[u8]>,
                       parent_acl: Option<&[u8]>,
                       auto_inherited: u16,
                       requested: u16,
                       protected: u16|
     -> Result<Option<Vec<u8>>, u32> {
        let unchanged = acl.map(copied).transpose()?;
        if control & auto_inherited != 0 {
            return Ok(unchanged);
        }
        control = (control & !requested) | auto_inherited;
        if control & protected != 0 {
            return Ok(unchanged);
        }
        let inherited = match parent_acl {
            Some(parent_acl) => {
                let parent_acl = NativeAcl::from_owned_bytes(copied(parent_acl)?)
                    .map_err(|error| error.status())?;
                inherit_native_acl(&parent_acl, &options)?
            }
            None => return Ok(unchanged),
        };
        if native_acl_aces(inherited.as_bytes()).next().is_none() {
            return Ok(unchanged);
        }
        let converted = acl.map(|acl| marked(acl, &inherited)).transpose()?.flatten();
        if converted.is_none() {
            control |= protected;
        }
        Ok(converted.or(unchanged))
    };
    let dacl = convert(
        current.dacl,
        parent.as_ref().and_then(|parent| parent.dacl),
        SE_DACL_AUTO_INHERITED,
        SE_DACL_AUTO_INHERIT_REQ,
        SE_DACL_PROTECTED,
    )?;
    let sacl = convert(
        current.sacl,
        parent.as_ref().and_then(|parent| parent.sacl),
        SE_SACL_AUTO_INHERITED,
        SE_SACL_AUTO_INHERIT_REQ,
        SE_SACL_PROTECTED,
    )?;
    build_self_relative_descriptor(DescriptorBuild {
        owner: current.owner,
        group: current.group,
        sacl_present: current.sacl_present,
        sacl: sacl.as_deref(),
        dacl_present: current.dacl_present,
        dacl: dacl.as_deref(),
        control,
    })
}

#[cfg(test)]
#[path = "native_sd_inherited_marks_tests.rs"]
mod tests;
