//! The tokens of a CREATE's subject for the driver that serves the CREATE. Root keeps the
//! subject; the driver gets a projection of each token, which ends with the CREATE.

use super::driver_hosted_token_projection::{self as projections, SubjectTokenRole};
use super::*;

/// The token's address in the driver, or 0 for a client that the subject does not have, and the
/// audited process id or the client's level.
pub(super) fn project(
    provider: DriverInstance,
    subject_context: u64,
    role: SubjectTokenRole,
) -> Result<(u64, u64), i32> {
    let identity = unsafe {
        hosted_source_create_security::lookup_subject_context(provider, subject_context)
    }
    .ok_or(nt_process::STATUS_INVALID_HANDLE as i32)?;
    let (client, process_id) = unsafe {
        crate::with_provider_security_managers(|_, tokens| {
            let subject = hosted_source_create_security::resolve(provider, identity, tokens)?;
            Ok((subject.client.map(|client| client.level), subject.process_audit_id))
        })
    }
    .map_err(|status| status as i32)?;
    let detail = match (role, client) {
        (SubjectTokenRole::Primary, _) => process_id,
        (SubjectTokenRole::Client, Some(level)) => level as u64,
        (SubjectTokenRole::Client, None) => return Ok((0, 0)),
    };
    if let Some(address) =
        projections::bound_for_create(provider, identity.ticket, identity.key, role)
    {
        return Ok((address, detail));
    }
    hosted_primary_token::reserve_and_bind(provider, |reserved, _, tokens| unsafe {
        hosted_source_create_security::bind_projection(provider, identity, reserved, role, tokens)
            .map(|token| token.address)
    })
    .map(|address| (address, detail))
}
