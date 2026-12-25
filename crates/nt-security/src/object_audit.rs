//! Whether an access or a privilege use is audited (NT `SepExamineSacl` and the audit policy).

use crate::{AccessMask, AccessToken, AceType, SecurityDescriptor, TOKEN_AUDIT_CATEGORY_COUNT};

pub const AUDIT_CATEGORY_COUNT: usize = TOKEN_AUDIT_CATEGORY_COUNT;

const POLICY_AUDIT_EVENT_SUCCESS: u32 = 1;
const POLICY_AUDIT_EVENT_FAILURE: u32 = 2;

const TOKEN_AUDIT_SUCCESS_INCLUDE: u8 = 1;
const TOKEN_AUDIT_SUCCESS_EXCLUDE: u8 = 2;
const TOKEN_AUDIT_FAILURE_INCLUDE: u8 = 4;
const TOKEN_AUDIT_FAILURE_EXCLUDE: u8 = 8;

/// The `POLICY_AUDIT_EVENT_TYPE` values that the object services use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditCategory {
    ObjectAccess = 2,
    PrivilegeUse = 3,
    DirectoryServiceAccess = 7,
}

/// What the local security policy audits. Nothing is audited until LSASS turns auditing on.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SystemAuditPolicy {
    enabled: bool,
    events: [u32; AUDIT_CATEGORY_COUNT],
}

impl SystemAuditPolicy {
    pub const DISABLED: Self = Self { enabled: false, events: [0; AUDIT_CATEGORY_COUNT] };

    pub const fn new(enabled: bool, events: [u32; AUDIT_CATEGORY_COUNT]) -> Self {
        Self { enabled, events }
    }

    /// Whether an event of `category` by `token` is audited. The token's own policy can add
    /// events to the system's and take them away.
    pub fn audits(&self, token: &AccessToken, category: AuditCategory, success: bool) -> bool {
        let (event, include, exclude) = if success {
            (POLICY_AUDIT_EVENT_SUCCESS, TOKEN_AUDIT_SUCCESS_INCLUDE, TOKEN_AUDIT_SUCCESS_EXCLUDE)
        } else {
            (POLICY_AUDIT_EVENT_FAILURE, TOKEN_AUDIT_FAILURE_INCLUDE, TOKEN_AUDIT_FAILURE_EXCLUDE)
        };
        let user = token.audit_policy.category(category as usize).unwrap_or(0);
        self.enabled
            && user & exclude == 0
            && (self.events[category as usize] & event != 0 || user & include != 0)
    }
}

/// Whether a self-relative descriptor carries a SACL, without which no access is ever audited.
pub fn has_sacl(descriptor: &[u8]) -> bool {
    const SE_SACL_PRESENT: u8 = 0x10;
    descriptor.get(2).is_some_and(|control| control & SE_SACL_PRESENT != 0)
}

/// Whether the object's SACL asks for an audit of this access: `access` is what was granted, or
/// what was asked for when the access failed.
pub fn sacl_audits_access(
    descriptor: &SecurityDescriptor,
    token: &AccessToken,
    access: AccessMask,
    success: bool,
) -> bool {
    let sids = token.allow_sids();
    descriptor.sacl.iter().flat_map(|sacl| &sacl.aces).any(|ace| {
        let AceType::SystemAudit { successes, failures } = ace.ace_type else { return false };
        !ace.inherit_only
            && if success { successes } else { failures }
            && ace.mask & access != 0
            && sids.contains(&&ace.sid)
    })
}

#[cfg(test)]
#[path = "object_audit_tests.rs"]
mod tests;
