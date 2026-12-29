//! Security descriptors a server keeps for its own objects: `RtlNewSecurityObject[Ex]`,
//! `RtlNewInstanceSecurityObject`, `RtlSetSecurityObject[Ex]` and `RtlCreateAndSetSD`.
//!
//! The descriptor rules are `nt-security`'s, shared with the executive. This module finds out
//! about the client from its token handle. ReactOS leaves the new-object routines unimplemented;
//! the contract is the SDK's for `CreatePrivateObjectSecurityEx` and `SetPrivateObjectSecurityEx`.

use alloc::vec::Vec;

use nt_security::{
    assign_descriptor, descriptor_names_server, map_descriptor_generic_rights,
    set_security_descriptor_bytes_ex, AssignmentDefaults, DescriptorAssignment, GenericMapping,
    NativeAcl, ObjectTypeGuid, SecurityAssignmentInheritance, Sid, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION,
};

use super::security_grant::{TokenAccess, SE_SECURITY_PRIVILEGE};
use super::token_information::{TokenInformation, TokenQuery};

const TOKEN_USER: u32 = 1;
const TOKEN_GROUPS: u32 = 2;
const TOKEN_OWNER: u32 = 4;
const TOKEN_PRIMARY_GROUP: u32 = 5;
const TOKEN_DEFAULT_DACL: u32 = 6;
const TOKEN_STATISTICS: u32 = 10;

const SE_RESTORE_PRIVILEGE: u32 = 18;
const SE_GROUP_OWNER: u32 = 0x8;

const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_INVALID_OWNER: u32 = 0xc000_005a;
const STATUS_INVALID_PRIMARY_GROUP: u32 = 0xc000_005b;
const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xc000_0061;
const STATUS_NO_TOKEN: u32 = 0xc000_007c;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
const STATUS_BAD_IMPERSONATION_LEVEL: u32 = 0xc000_00a5;

/// Everything asked of a client's token.
pub trait ClientTokens: TokenQuery + TokenAccess {}
impl<T: TokenQuery + TokenAccess> ClientTokens for T {}

/// What `TOKEN_STATISTICS` says that matters here.
struct Statistics {
    /// The level of an impersonation token.
    level: Option<u32>,
    modified_id: [u8; 8],
}

fn statistics(tokens: &mut impl TokenQuery, token: u64) -> Result<Statistics, u32> {
    const IMPERSONATION: u32 = 2;
    let information = TokenInformation::query(tokens, token, TOKEN_STATISTICS)?;
    let mut modified_id = [0; 8];
    modified_id.copy_from_slice(information.bytes(48, 8)?);
    Ok(Statistics {
        level: (information.ulong(24)? == IMPERSONATION)
            .then(|| information.ulong(28))
            .transpose()?,
        modified_id,
    })
}

struct Identities {
    owner: Sid,
    group: Sid,
}

fn identities(tokens: &mut impl TokenQuery, token: u64) -> Result<Identities, u32> {
    let mut sid =
        |class| Sid::from_native_bytes(TokenInformation::query(tokens, token, class)?.sid_at(0)?);
    Ok(Identities { owner: sid(TOKEN_OWNER)?, group: sid(TOKEN_PRIMARY_GROUP)? })
}

fn default_dacl(tokens: &mut impl TokenQuery, token: u64) -> Result<Option<NativeAcl>, u32> {
    let information = TokenInformation::query(tokens, token, TOKEN_DEFAULT_DACL)?;
    information
        .acl_at(0)?
        .map(NativeAcl::from_bytes)
        .transpose()
        .map_err(|error| error.status())
}

/// The client may give an object to itself, to a group it may assign as owner, or with
/// `SeRestorePrivilege` to anybody.
fn check_owner(tokens: &mut impl ClientTokens, token: Option<u64>, owner: &Sid) -> Result<(), u32> {
    let token = token.ok_or(STATUS_NO_TOKEN)?;
    let mut native = [0; 8 + 4 * 15];
    let length = owner.native_len().ok_or(STATUS_INVALID_OWNER)?;
    owner.write_native(&mut native[..length]).ok_or(STATUS_INVALID_OWNER)?;
    let owner = &native[..length];
    let assignable = TokenInformation::query(tokens, token, TOKEN_USER)?.sid_at(0)? == owner
        || TokenInformation::query(tokens, token, TOKEN_GROUPS)?
            .has_group(owner, |attributes| attributes & SE_GROUP_OWNER != 0)?
        || tokens.holds_privilege(token, SE_RESTORE_PRIVILEGE)?;
    if assignable { Ok(()) } else { Err(STATUS_INVALID_OWNER) }
}

pub struct NewObjectSecurity<'a> {
    /// Self-relative.
    pub parent: Option<&'a [u8]>,
    /// Self-relative.
    pub creator: Option<&'a [u8]>,
    pub is_container: bool,
    pub object_types: &'a [ObjectTypeGuid],
    pub inheritance: SecurityAssignmentInheritance,
    pub mapping: &'a GenericMapping,
}

/// The self-relative descriptor of a new object. An impersonation token must be good for
/// identification. With no token, what would come from it is refused.
pub fn new_object_security(
    tokens: &mut impl ClientTokens,
    token: Option<u64>,
    request: &NewObjectSecurity<'_>,
) -> Result<Vec<u8>, u32> {
    const SECURITY_IDENTIFICATION: u32 = 1;
    let client = match token {
        Some(token) => {
            if statistics(tokens, token)?.level.is_some_and(|level| level < SECURITY_IDENTIFICATION) {
                return Err(STATUS_BAD_IMPERSONATION_LEVEL);
            }
            Some((identities(tokens, token)?, default_dacl(tokens, token)?))
        }
        None => None,
    };
    let mut names_server = false;
    for descriptor in [request.parent, request.creator].into_iter().flatten() {
        names_server |= descriptor_names_server(descriptor)?;
    }
    let server = if names_server {
        let process = tokens.open_process_token()?;
        let server = identities(tokens, process);
        tokens.close(process);
        Some(server?)
    } else {
        None
    };
    let request = DescriptorAssignment {
        creator: request.creator,
        parent: request.parent,
        defaults: client.as_ref().map(|(client, dacl)| {
            // Unless an entry names the server, its identities are not used.
            let server = server.as_ref().unwrap_or(client);
            AssignmentDefaults {
                owner: &client.owner,
                group: &client.group,
                dacl: dacl.as_ref(),
                server_owner: &server.owner,
                server_group: &server.group,
            }
        }),
        mapping: request.mapping,
        is_container: request.is_container,
        object_types: request.object_types,
        inheritance: request.inheritance,
    };
    assign_descriptor(&request, |checks| {
        if checks.sets_auditing
            && !tokens.holds_privilege(token.ok_or(STATUS_NO_TOKEN)?, SE_SECURITY_PRIVILEGE)?
        {
            return Err(STATUS_PRIVILEGE_NOT_HELD);
        }
        checks.owner.map_or(Ok(()), |owner| check_owner(tokens, token, owner))
    })
}

/// `RtlNewInstanceSecurityObject`: a new descriptor only if one of the inputs changed. Returns the
/// token's modification id, which the caller passes in the next time.
pub fn new_instance_security(
    tokens: &mut impl ClientTokens,
    token: u64,
    descriptors_changed: bool,
    old_modified_id: &[u8; 8],
    request: &NewObjectSecurity<'_>,
) -> (Option<[u8; 8]>, Result<Option<Vec<u8>>, u32>) {
    let modified_id = match statistics(tokens, token) {
        Ok(statistics) => statistics.modified_id,
        Err(status) => return (None, Err(status)),
    };
    let result = if descriptors_changed || modified_id != *old_modified_id {
        new_object_security(tokens, Some(token), request).map(Some)
    } else {
        Ok(None)
    };
    (Some(modified_id), result)
}

pub struct ObjectSecurityUpdate<'a> {
    pub information: u32,
    /// Self-relative.
    pub modification: &'a [u8],
    pub auto_inherit_flags: u32,
    /// Needed only to change an ACL.
    pub mapping: Option<&'a GenericMapping>,
}

/// `current` with the selected parts of the modification, both self-relative. The client needs a
/// right to the owner it names; the caller has already decided everything else.
pub fn updated_object_security(
    tokens: &mut impl ClientTokens,
    token: Option<u64>,
    current: &[u8],
    update: &ObjectSecurityUpdate<'_>,
) -> Result<Vec<u8>, u32> {
    const OWNER: usize = 4;
    const GROUP: usize = 8;
    let modification = if update.information
        & (DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION)
        != 0
    {
        let mapping = update.mapping.ok_or(STATUS_INVALID_PARAMETER)?;
        map_descriptor_generic_rights(update.modification, mapping)?
    } else {
        let mut copy = Vec::new();
        copy.try_reserve_exact(update.modification.len())
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        copy.extend_from_slice(update.modification);
        copy
    };
    let updated = set_security_descriptor_bytes_ex(
        current,
        update.information,
        &modification,
        update.auto_inherit_flags,
    )?;
    // An object always has both.
    let owner = sid_at(&updated, OWNER).ok_or(STATUS_INVALID_OWNER)?;
    sid_at(&updated, GROUP).ok_or(STATUS_INVALID_PRIMARY_GROUP)?;
    if update.information & OWNER_SECURITY_INFORMATION != 0 {
        check_owner(tokens, token, &Sid::from_native_bytes(owner)?)?;
    }
    Ok(updated)
}

/// The SID whose offset a self-relative descriptor holds at `field`.
fn sid_at(descriptor: &[u8], field: usize) -> Option<&[u8]> {
    let offset = u32::from_le_bytes(descriptor.get(field..field + 4)?.try_into().ok()?) as usize;
    let sid = descriptor.get(offset..).filter(|_| offset != 0)?;
    sid.get(..8 + 4 * usize::from(*sid.get(1)?))
}

/// `RTL_ACE_DATA`, with its SID read.
#[derive(Clone, Copy)]
pub struct AceData<'a> {
    pub kind: u8,
    pub inherit_flags: u8,
    pub ace_flags: u8,
    pub mask: u32,
    pub sid: &'a [u8],
}

/// Offsets of the owner, group, SACL and DACL pointers in an absolute descriptor.
const ABSOLUTE_POINTERS: [usize; 4] = [8, 16, 24, 32];
const ABSOLUTE_LENGTH: usize = 40;

/// `RtlCreateAndSetSD`: an absolute descriptor and what it points to, in one block. Its pointers
/// count from the block's start until [`place_descriptor`] moves them. Access entries go in the
/// DACL and audit entries in the SACL, in the order given; an ACL without entries is absent.
pub fn descriptor_from_aces(
    aces: &[AceData<'_>],
    owner: Option<&[u8]>,
    group: Option<&[u8]>,
) -> Result<Vec<u8>, u32> {
    const INHERIT_FLAGS: u8 = 0x1f;
    const AUDIT_FLAGS: u8 = 0xc0;
    const PRESENT: [u16; 2] = [0x10, 0x04];
    let mut acls: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
    let mut counts = [0u16; 2];
    for ace in aces {
        let (list, flags) = match ace.kind {
            0 | 1 => (1, 0),
            2 => (0, AUDIT_FLAGS),
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        if ace.inherit_flags & !INHERIT_FLAGS != 0 || ace.ace_flags & !flags != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let acl = &mut acls[list];
        let length = 8 + ace.sid.len();
        if acl.is_empty() {
            append(acl, &[2, 0, 0, 0, 0, 0, 0, 0])?;
        }
        let total = u16::try_from(acl.len() + length).map_err(|_| STATUS_INVALID_PARAMETER)?;
        append(acl, &[ace.kind, ace.inherit_flags | ace.ace_flags])?;
        append(acl, &(length as u16).to_le_bytes())?;
        append(acl, &ace.mask.to_le_bytes())?;
        append(acl, ace.sid)?;
        counts[list] += 1;
        acl[2..4].copy_from_slice(&total.to_le_bytes());
        acl[4..6].copy_from_slice(&counts[list].to_le_bytes());
    }
    let mut block = Vec::new();
    append(&mut block, &[0; ABSOLUTE_LENGTH])?;
    block[0] = 1;
    let mut control = 0;
    let [sacl, dacl] = &acls;
    for (list, acl) in [sacl, dacl].into_iter().enumerate() {
        control |= if acl.is_empty() { 0 } else { PRESENT[list] };
    }
    block[2..4].copy_from_slice(&control.to_le_bytes());
    let parts = [
        owner,
        group,
        Some(sacl.as_slice()).filter(|acl| !acl.is_empty()),
        Some(dacl.as_slice()).filter(|acl| !acl.is_empty()),
    ];
    for (pointer, part) in ABSOLUTE_POINTERS.into_iter().zip(parts) {
        // SIDs and ACLs are whole ULONGs, so each part starts aligned for the next.
        if let Some(part) = part {
            let offset = block.len() as u64;
            block[pointer..pointer + 8].copy_from_slice(&offset.to_le_bytes());
            append(&mut block, part)?;
        }
    }
    Ok(block)
}

fn append(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), u32> {
    output.try_reserve(bytes.len()).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    output.extend_from_slice(bytes);
    Ok(())
}

/// Make the pointers of a block from [`descriptor_from_aces`] count from `address`.
pub fn place_descriptor(block: &mut [u8], address: u64) {
    for pointer in ABSOLUTE_POINTERS {
        let field = &mut block[pointer..pointer + 8];
        let offset = u64::from_le_bytes([
            field[0], field[1], field[2], field[3], field[4], field[5], field[6], field[7],
        ]);
        if offset != 0 {
            field.copy_from_slice(&(address + offset).to_le_bytes());
        }
    }
}

#[cfg(test)]
#[path = "private_object_security_tests.rs"]
mod tests;
