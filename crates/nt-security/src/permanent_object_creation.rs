//! Privilege admission for creating a permanent Object Manager object.

use crate::{
    CapturedSubjectTokens, Luid, PrivilegeAdjustment, ProcessorMode,
    STATUS_PRIVILEGE_NOT_HELD,
};

/// Check the create attributes before an unnamed allocation or an `OBJ_OPENIF` lookup.
/// Opening an existing object through `NtOpen*` does not use this admission.
/// The result reports whether the privilege was used for the caller's audit.
pub fn authorize_permanent_object_creation(
    permanent: bool,
    subject: &CapturedSubjectTokens<'_>,
    mode: ProcessorMode,
) -> Result<bool, u32> {
    if !permanent {
        return Ok(false);
    }
    let mut required = [PrivilegeAdjustment {
        luid: Luid::new(16), // SeCreatePermanentPrivilege
        attributes: 0,
    }];
    if !subject.check_privileges(&mut required, true, mode) {
        return Err(STATUS_PRIVILEGE_NOT_HELD);
    }
    Ok(required[0].attributes & crate::SE_PRIVILEGE_USED_FOR_ACCESS != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AccessToken, CapturedSubjectContext, SecurityImpersonationLevel,
        SubjectClientIdentity, TokenStore, TokenType,
    };

    #[test]
    fn user_creation_requires_an_enabled_effective_privilege() {
        let mut store = TokenStore::new();
        let user = store.insert(AccessToken::user(42));
        let mut user_subject = CapturedSubjectContext::capture(&mut store, user, None, 42).unwrap();
        assert_eq!(authorize_permanent_object_creation(true,
            &user_subject.resolve(&store).unwrap(), ProcessorMode::UserMode),
            Err(STATUS_PRIVILEGE_NOT_HELD));
        assert_eq!(authorize_permanent_object_creation(false,
            &user_subject.resolve(&store).unwrap(), ProcessorMode::UserMode), Ok(false));
        user_subject.release(&mut store).unwrap();

        let mut system = AccessToken::system();
        system.privileges.iter_mut().find(|p| p.luid == Luid::new(16)).unwrap().enabled = false;
        let system_id = store.insert(system);
        let mut system_subject = CapturedSubjectContext::capture(&mut store, system_id, None, 43).unwrap();
        assert_eq!(authorize_permanent_object_creation(true,
            &system_subject.resolve(&store).unwrap(), ProcessorMode::UserMode),
            Err(STATUS_PRIVILEGE_NOT_HELD));
        system_subject.release(&mut store).unwrap();

        let system_id = store.insert(AccessToken::system());
        let mut system_subject = CapturedSubjectContext::capture(&mut store, system_id, None, 44).unwrap();
        assert_eq!(authorize_permanent_object_creation(true,
            &system_subject.resolve(&store).unwrap(), ProcessorMode::UserMode), Ok(true));
        system_subject.release(&mut store).unwrap();
    }

    #[test]
    fn captured_client_and_mode_govern_creation() {
        let mut store = TokenStore::new();
        let primary = store.insert(AccessToken::system());
        let mut client = AccessToken::user(42);
        client.token_type = TokenType::Impersonation;
        client.impersonation_level = SecurityImpersonationLevel::Impersonation;
        let client_id = store.insert(client);
        let mut subject = CapturedSubjectContext::capture(&mut store, primary,
            Some(SubjectClientIdentity {
                token: client_id,
                level: SecurityImpersonationLevel::Impersonation,
            }), 45).unwrap();
        assert_eq!(authorize_permanent_object_creation(true,
            &subject.resolve(&store).unwrap(), ProcessorMode::UserMode),
            Err(STATUS_PRIVILEGE_NOT_HELD));
        assert_eq!(authorize_permanent_object_creation(true,
            &subject.resolve(&store).unwrap(), ProcessorMode::KernelMode), Ok(false));
        subject.release(&mut store).unwrap();

        let mut low_client = AccessToken::system();
        low_client.token_type = TokenType::Impersonation;
        low_client.impersonation_level = SecurityImpersonationLevel::Identification;
        let low_id = store.insert(low_client);
        let mut subject = CapturedSubjectContext::capture(&mut store, primary,
            Some(SubjectClientIdentity {
                token: low_id,
                level: SecurityImpersonationLevel::Identification,
            }), 46).unwrap();
        assert_eq!(authorize_permanent_object_creation(true,
            &subject.resolve(&store).unwrap(), ProcessorMode::KernelMode),
            Err(STATUS_PRIVILEGE_NOT_HELD));
        subject.release(&mut store).unwrap();
    }
}
