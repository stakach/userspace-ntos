//! The security descriptor of a new object, from its parent's, its creator's and the defaults of
//! the creating subject. `SeAssignSecurity[Ex]` and `RtlNewSecurityObject[Ex]` differ only in how
//! they identify that subject and decide its rights, which the caller supplies.

use super::{
    acl, SecurityAssignmentInheritance, SEF_AVOID_OWNER_CHECK, SEF_AVOID_PRIVILEGE_CHECK,
    SEF_DACL_AUTO_INHERIT, SEF_DEFAULT_DESCRIPTOR_FOR_OBJECT, SEF_DEFAULT_GROUP_FROM_PARENT,
    SEF_DEFAULT_OWNER_FROM_PARENT, SEF_SACL_AUTO_INHERIT,
};
use super::super::{
    build_self_relative_descriptor, native_acl_aces, parse_self_relative_descriptor, DescriptorBuild,
    ParsedDescriptor, SE_DACL_AUTO_INHERITED, SE_DACL_PRESENT, SE_DACL_PROTECTED,
    SE_SACL_AUTO_INHERITED, SE_SACL_PRESENT, SE_SACL_PROTECTED,
};
use crate::{
    GenericMapping, NativeAcl, NativeAclInheritance, ObjectTypeGuid, Sid, STATUS_INVALID_OWNER,
    STATUS_INVALID_PRIMARY_GROUP,
};
use alloc::vec::Vec;

const SUPPORTED_FLAGS: u32 = 0x7f;
const UNSUPPORTED_DESCRIPTOR_CONTROL: u16 = 0x0040 | 0x0080 | 0x4000;
const STATUS_NO_TOKEN: u32 = 0xc000_007c;
pub(super) const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;

/// What a subject's token contributes to an object it creates.
#[derive(Clone, Copy)]
pub struct AssignmentDefaults<'a> {
    pub owner: &'a Sid,
    pub group: &'a Sid,
    pub dacl: Option<&'a NativeAcl>,
    /// The server's own identities, for the "creator server" entries of compound ACEs.
    pub server_owner: &'a Sid,
    pub server_group: &'a Sid,
}

pub struct DescriptorAssignment<'a> {
    pub creator: Option<&'a [u8]>,
    pub parent: Option<&'a [u8]>,
    /// Absent when the caller named no token. Whatever would come from it is then refused.
    pub defaults: Option<AssignmentDefaults<'a>>,
    pub mapping: &'a GenericMapping,
    pub is_container: bool,
    pub object_types: &'a [ObjectTypeGuid],
    pub inheritance: SecurityAssignmentInheritance,
}

/// Rights the creator must have for what its own descriptor asks. In this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssignmentChecks<'a> {
    /// It sets auditing, so it needs `SeSecurityPrivilege`.
    pub sets_auditing: bool,
    /// It names this owner, which must be one the creator may assign.
    pub owner: Option<&'a Sid>,
}

fn descriptor(bytes: Option<&[u8]>) -> Result<Option<ParsedDescriptor<'_>>, u32> {
    let parsed = bytes.map(parse_self_relative_descriptor).transpose()?;
    if parsed
        .as_ref()
        .is_some_and(|sd| sd.control & UNSUPPORTED_DESCRIPTOR_CONTROL != 0)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(parsed)
}

/// LiberNT's `ObpSaclHasAuditAces` requests ACCESS_SYSTEM_SECURITY only when
/// the caller's explicit SACL contains an ACE other than a mandatory label.
/// Inspect the creator bytes, not the selected/inherited ACL: an audit ACE
/// remains privilege-requiring even if assignment would filter it later.
fn explicit_sacl_requires_security_privilege(
    creator: Option<&ParsedDescriptor<'_>>,
) -> Result<bool, u32> {
    let Some(sacl) = creator.and_then(|descriptor| descriptor.sacl) else {
        return Ok(false);
    };
    let sacl = NativeAcl::validated_prefix(sacl).map_err(|error| error.status())?;
    let audits = native_acl_aces(sacl).any(|ace| ace[0] != 0x11);
    Ok(audits)
}

pub(super) fn sid_bytes(sid: &Sid, invalid: u32) -> Result<Vec<u8>, u32> {
    let length = sid.native_len().ok_or(invalid)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    bytes.resize(length, 0);
    sid.write_native(&mut bytes).ok_or(invalid)?;
    Ok(bytes)
}

/// Whether an ACE of this descriptor stands for the server as well as the client, so that
/// inheriting it needs the server's own identities.
pub fn descriptor_names_server(bytes: &[u8]) -> Result<bool, u32> {
    const ACCESS_ALLOWED_COMPOUND_ACE: u8 = 4;
    let parsed = parse_self_relative_descriptor(bytes)?;
    for acl in [parsed.sacl, parsed.dacl].into_iter().flatten() {
        let acl = NativeAcl::validated_prefix(acl).map_err(|error| error.status())?;
        if native_acl_aces(acl).any(|ace| ace[0] == ACCESS_ALLOWED_COMPOUND_ACE) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The self-relative descriptor of the new object. `authorize` is asked about the creator's
/// descriptor once everything else about the request is known to be valid.
pub fn assign_descriptor(
    request: &DescriptorAssignment<'_>,
    authorize: impl FnOnce(AssignmentChecks<'_>) -> Result<(), u32>,
) -> Result<Vec<u8>, u32> {
    let creator = descriptor(request.creator)?;
    let parent = descriptor(request.parent)?;
    let flags = match request.inheritance {
        SecurityAssignmentInheritance::Extended { flags } => flags,
        SecurityAssignmentInheritance::Legacy => {
            let mut flags = 0;
            for (present, inherited, automatic) in [
                (
                    SE_DACL_PRESENT,
                    SE_DACL_AUTO_INHERITED,
                    SEF_DACL_AUTO_INHERIT,
                ),
                (
                    SE_SACL_PRESENT,
                    SE_SACL_AUTO_INHERITED,
                    SEF_SACL_AUTO_INHERIT,
                ),
            ] {
                if creator.as_ref().is_none_or(|sd| sd.control & present == 0)
                    && parent
                        .as_ref()
                        .is_some_and(|sd| sd.control & inherited != 0)
                {
                    flags |= automatic;
                }
            }
            flags
        }
    };
    if flags & !SUPPORTED_FLAGS != 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let mut owner_source = creator.as_ref().and_then(|sd| sd.owner);
    if owner_source.is_none() && flags & SEF_DEFAULT_OWNER_FROM_PARENT != 0 {
        owner_source = Some(
            parent
                .as_ref()
                .and_then(|sd| sd.owner)
                .ok_or(STATUS_INVALID_OWNER)?,
        );
    }
    let owner_value = owner_source.map(Sid::from_native_bytes).transpose()?;
    let owner = owner_value
        .as_ref()
        .or(request.defaults.map(|defaults| defaults.owner))
        .ok_or(STATUS_NO_TOKEN)?;
    let mut group_source = creator.as_ref().and_then(|sd| sd.group);
    if group_source.is_none() && flags & SEF_DEFAULT_GROUP_FROM_PARENT != 0 {
        group_source = Some(
            parent
                .as_ref()
                .and_then(|sd| sd.group)
                .ok_or(STATUS_INVALID_PRIMARY_GROUP)?,
        );
    }
    let group_value = group_source.map(Sid::from_native_bytes).transpose()?;
    let group = group_value
        .as_ref()
        .or(request.defaults.map(|defaults| defaults.group))
        .ok_or(STATUS_NO_TOKEN)?;
    let owner_bytes = sid_bytes(owner, STATUS_INVALID_OWNER)?;
    let group_bytes = sid_bytes(group, STATUS_INVALID_PRIMARY_GROUP)?;
    if let Some(defaults) = request.defaults {
        if defaults.server_owner.native_len().is_none() {
            return Err(STATUS_INVALID_OWNER);
        }
        if defaults.server_group.native_len().is_none() {
            return Err(STATUS_INVALID_PRIMARY_GROUP);
        }
    }
    let inheritance = NativeAclInheritance {
        is_container: request.is_container,
        auto_inherit: false,
        owner,
        group,
        server_owner: request.defaults.map(|defaults| defaults.server_owner),
        server_group: request.defaults.map(|defaults| defaults.server_group),
        mapping: request.mapping,
        object_types: request.object_types,
    };
    let sacl = acl::select(
        parent.as_ref(),
        creator.as_ref(),
        None,
        true,
        flags & SEF_SACL_AUTO_INHERIT != 0,
        flags & SEF_DEFAULT_DESCRIPTOR_FOR_OBJECT != 0,
        &inheritance,
    )?;
    let dacl = acl::select(
        parent.as_ref(),
        creator.as_ref(),
        request.defaults.and_then(|defaults| defaults.dacl),
        false,
        flags & SEF_DACL_AUTO_INHERIT != 0,
        flags & SEF_DEFAULT_DESCRIPTOR_FOR_OBJECT != 0,
        &inheritance,
    )?;
    if !dacl.present && request.defaults.is_none() {
        // An object without a DACL is open to everybody; only a token may leave it that way.
        return Err(STATUS_NO_TOKEN);
    }
    authorize(AssignmentChecks {
        sets_auditing: sacl.explicit
            && flags & SEF_AVOID_PRIVILEGE_CHECK == 0
            && explicit_sacl_requires_security_privilege(creator.as_ref())?,
        owner: owner_value
            .as_ref()
            .filter(|_| flags & SEF_AVOID_OWNER_CHECK == 0),
    })?;
    let mut control = 0;
    if sacl.protected {
        control |= SE_SACL_PROTECTED;
    }
    if dacl.protected {
        control |= SE_DACL_PROTECTED;
    }
    if flags & SEF_SACL_AUTO_INHERIT != 0 {
        control |= SE_SACL_AUTO_INHERITED;
    }
    if flags & SEF_DACL_AUTO_INHERIT != 0 {
        control |= SE_DACL_AUTO_INHERITED;
    }
    build_self_relative_descriptor(DescriptorBuild {
        owner: Some(&owner_bytes),
        group: Some(&group_bytes),
        sacl_present: sacl.present,
        sacl: sacl.acl.as_ref().map(|acl| acl.as_bytes()),
        dacl_present: dacl.present,
        dacl: dacl.acl.as_ref().map(|acl| acl.as_bytes()),
        control,
    })
}
