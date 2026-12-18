//! Token object descriptors. Token is a `SecurityRequired` type (ReactOS `se/token.c:1662`):
//! `ObInsertObject` assigns a descriptor from the inserting subject or an explicit creator
//! descriptor. A token that is never inserted, such as the boot SYSTEM token or a client copy,
//! has none.

use super::bootstrap_directory_security::{directory_template, ADMIN, RESTRICTED, SYSTEM};
use crate::Sid;
use crate::{
    AccessCheckResult, AccessToken, CapturedSubjectTokens, GenericMapping, ProcessorMode,
    SecurityAssignmentAudit, TOKEN_ALL_ACCESS, TOKEN_EXECUTE, TOKEN_READ, TOKEN_WRITE,
};
use alloc::vec::Vec;

const GENERIC_ALL: u32 = 0x1000_0000;

/// ReactOS `SepTokenMapping`.
pub const TOKEN_GENERIC_MAPPING: GenericMapping = GenericMapping {
    generic_read: TOKEN_READ,
    generic_write: TOKEN_WRITE,
    generic_execute: TOKEN_EXECUTE,
    generic_all: TOKEN_ALL_ACCESS,
};

/// `ObInsertObject`'s `SeAssignSecurity` for a token: the explicit creator descriptor, else the
/// subject's default owner, primary group and default DACL.
pub fn assign_token_security(
    subject: &CapturedSubjectTokens<'_>,
    creator: Option<&[u8]>,
    mode: ProcessorMode,
    audit: &mut SecurityAssignmentAudit,
) -> Result<Vec<u8>, u32> {
    assign_token_security_with_parent(subject, creator, None, mode, audit)
}

/// Named Token insertion includes the exact parent Directory descriptor in `SeAssignSecurity`.
/// Anonymous callers use [`assign_token_security`] and retain its no-parent policy.
pub fn assign_token_security_with_parent(
    subject: &CapturedSubjectTokens<'_>,
    creator: Option<&[u8]>,
    parent: Option<&[u8]>,
    mode: ProcessorMode,
    audit: &mut SecurityAssignmentAudit,
) -> Result<Vec<u8>, u32> {
    crate::object_security::assign(
        subject,
        creator,
        parent,
        mode,
        &TOKEN_GENERIC_MAPPING,
        false,
        audit,
    )
}

/// `ObOpenObjectByPointer`'s `ObCheckObjectAccess` of a token (NtOpenProcessToken, a direct
/// NtOpenThreadToken). A token that was never inserted has no descriptor and is granted the
/// mapped request (`ob/obsecure.c:468-473`).
pub fn authorize_token_open(
    subject: &CapturedSubjectTokens<'_>,
    descriptor: Option<&[u8]>,
    desired_access: u32,
    mode: ProcessorMode,
) -> Result<AccessCheckResult, u32> {
    let Some(descriptor) = descriptor else {
        return Ok(AccessCheckResult {
            status: crate::STATUS_SUCCESS,
            granted_access: crate::map_token_access(desired_access),
            privileges_used: Vec::new(),
        });
    };
    crate::object_security::authorize(
        subject,
        descriptor,
        desired_access,
        mode,
        &TOKEN_GENERIC_MAPPING,
    )
}

/// The explicit creator descriptor `SepOpenThreadToken` gives a copied impersonation token: a
/// DACL from `SepCreateImpersonationTokenDacl` (`se/acl.c:277`).
pub fn impersonation_token_descriptor(
    token: &AccessToken,
    primary: &AccessToken,
) -> Result<Vec<u8>, u32> {
    let restricted = token.is_restricted() || primary.is_restricted();
    let mut trustees: Vec<Vec<u8>> = [&token.user, &primary.user]
        .into_iter()
        .map(native_sid)
        .collect::<Result<_, _>>()?;
    trustees.extend([ADMIN.to_vec(), SYSTEM.to_vec()]);
    if restricted {
        trustees.push(RESTRICTED.to_vec());
    }
    let aces: Vec<(&[u8], u32, u8)> = trustees
        .iter()
        .map(|sid| (sid.as_slice(), GENERIC_ALL, 0))
        .collect();
    directory_template(&aces)
}

fn native_sid(sid: &Sid) -> Result<Vec<u8>, u32> {
    let mut bytes = alloc::vec![0; sid.native_len().ok_or(crate::STATUS_INVALID_SID)?];
    sid.write_native(&mut bytes)
        .ok_or(crate::STATUS_INVALID_SID)?;
    Ok(bytes)
}

#[cfg(test)]
#[path = "token_object_security_tests.rs"]
mod tests;
