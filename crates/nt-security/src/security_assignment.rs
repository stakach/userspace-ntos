//! Kernel centralized-security assignment, using authenticated captured token references.
//!
//! This is the kernel `SeAssignSecurity[Ex]` authority surface, not the user-mode RTL authority
//! policy. No token lookup, pool publication, audit delivery, or object mutation occurs here.
//! Server/untrusted DACL conversion and resource-manager descriptors are explicitly unsupported.

use crate::{
    AccessToken, GenericMapping, ObjectTypeGuid, ProcessorMode, SecurityImpersonationLevel,
    TokenType, SE_RESTORE, SE_SECURITY, STATUS_BAD_IMPERSONATION_LEVEL, STATUS_BAD_TOKEN_TYPE,
    STATUS_INVALID_OWNER, STATUS_PRIVILEGE_NOT_HELD,
};
use alloc::vec::Vec;

#[path = "security_assignment_acl.rs"]
mod acl;
#[path = "security_assignment_rules.rs"]
mod rules;
pub use rules::{
    assign_descriptor, descriptor_names_server, AssignmentChecks, AssignmentDefaults, DescriptorAssignment,
};

pub const SEF_DACL_AUTO_INHERIT: u32 = 0x01;
pub const SEF_SACL_AUTO_INHERIT: u32 = 0x02;
pub const SEF_DEFAULT_DESCRIPTOR_FOR_OBJECT: u32 = 0x04;
pub const SEF_AVOID_PRIVILEGE_CHECK: u32 = 0x08;
pub const SEF_AVOID_OWNER_CHECK: u32 = 0x10;
pub const SEF_DEFAULT_OWNER_FROM_PARENT: u32 = 0x20;
pub const SEF_DEFAULT_GROUP_FROM_PARENT: u32 = 0x40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityAssignmentInheritance {
    /// SeAssignSecurity derives auto-inheritance separately for each absent creator ACL.
    Legacy,
    /// SeAssignSecurityEx uses the supplied SEF_* policy bits. Bypass flags are trusted kernel
    /// policy, not flags that object-creation syscalls may accept unchecked from userspace.
    Extended { flags: u32 },
}

#[derive(Clone, Copy)]
pub struct SecurityAssignmentClient<'a> {
    pub token: &'a AccessToken,
    /// The captured subject's effective level, which may be lower than the token's own level.
    pub level: SecurityImpersonationLevel,
}

pub struct ObjectSecurityAssignment<'a> {
    pub primary: &'a AccessToken,
    pub client: Option<SecurityAssignmentClient<'a>>,
    pub creator: Option<&'a [u8]>,
    pub parent: Option<&'a [u8]>,
    pub mapping: &'a GenericMapping,
    pub is_container: bool,
    pub mode: ProcessorMode,
    pub object_type: Option<&'a ObjectTypeGuid>,
    pub inheritance: SecurityAssignmentInheritance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityAssignmentPrivilegeOutcome {
    Granted,
    Denied,
}

/// Actual privilege decisions, including denied attempts. `None` means the check was not reached
/// or was bypassed; ordinary owner membership does not count as using restore privilege.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityAssignmentAudit {
    pub security: Option<SecurityAssignmentPrivilegeOutcome>,
    pub restore: Option<SecurityAssignmentPrivilegeOutcome>,
}

/// Pure construction convenience that discards audit decisions; it must not authorize native
/// object publication. Native callers must use `assign_object_security_with_audit` instead.
pub fn assign_object_security(request: &ObjectSecurityAssignment<'_>) -> Result<Vec<u8>, u32> {
    assign_object_security_with_audit(request, &mut SecurityAssignmentAudit::default())
}

/// Build an owned descriptor and record actual privilege decisions without replaying policy.
/// The trace is reset before validation and remains available on failure. Native callers must
/// deliver required audit records for successful and denied attempts, then publish only a
/// successful descriptor. Input token references must come from the authenticated captured subject.
pub fn assign_object_security_with_audit(
    request: &ObjectSecurityAssignment<'_>,
    audit: &mut SecurityAssignmentAudit,
) -> Result<Vec<u8>, u32> {
    *audit = SecurityAssignmentAudit::default();
    if request.primary.token_type != TokenType::Primary {
        return Err(STATUS_BAD_TOKEN_TYPE);
    }
    let effective = if let Some(client) = request.client {
        if client.token.token_type != TokenType::Impersonation {
            return Err(STATUS_BAD_TOKEN_TYPE);
        }
        // Kernel default selection permits anonymous contexts; owner/privilege authorization
        // below enforces its own stronger level. The RTL user-mode minimum is a separate policy.
        if client.level > client.token.impersonation_level {
            return Err(STATUS_BAD_IMPERSONATION_LEVEL);
        }
        client.token
    } else {
        request.primary
    };
    let request_descriptor = DescriptorAssignment {
        creator: request.creator,
        parent: request.parent,
        defaults: Some(AssignmentDefaults {
            owner: &effective.owner,
            group: &effective.primary_group,
            dacl: effective.default_dacl.as_ref(),
            // Compound creator-server substitutions always use the authenticated primary defaults.
            server_owner: &request.primary.owner,
            server_group: &request.primary.primary_group,
        }),
        mapping: request.mapping,
        is_container: request.is_container,
        object_types: request.object_type.map_or(&[], core::slice::from_ref),
        inheritance: request.inheritance,
    };
    assign_descriptor(&request_descriptor, |checks| {
        if request.mode != ProcessorMode::UserMode {
            return Ok(());
        }
        let subject_can_act = request
            .client
            .is_none_or(|client| client.level >= SecurityImpersonationLevel::Impersonation);
        if checks.sets_auditing {
            let granted = subject_can_act && effective.has_privilege(SE_SECURITY);
            audit.security = Some(if granted {
                SecurityAssignmentPrivilegeOutcome::Granted
            } else {
                SecurityAssignmentPrivilegeOutcome::Denied
            });
            if !granted {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
        }
        if let Some(owner) = checks.owner {
            let assignable = effective.user == *owner
                || effective
                    .groups
                    .iter()
                    .any(|group| group.is_owner() && group.sid == *owner);
            if !subject_can_act {
                return Err(STATUS_INVALID_OWNER);
            }
            if !assignable {
                let granted = effective.has_privilege(SE_RESTORE);
                audit.restore = Some(if granted {
                    SecurityAssignmentPrivilegeOutcome::Granted
                } else {
                    SecurityAssignmentPrivilegeOutcome::Denied
                });
                if !granted {
                    return Err(STATUS_INVALID_OWNER);
                }
            }
        }
        Ok(())
    })
}

#[cfg(test)]
#[path = "security_assignment_tests.rs"]
mod tests;
