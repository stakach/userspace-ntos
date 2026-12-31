//! Whether a caller is inside the boundary of a private namespace.

use crate::{
    AccessToken, CapturedSubjectTokens, SecurityImpersonationLevel, Sid, STATUS_INVALID_SID,
};
use alloc::vec::Vec;

const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;

fn native(sid: &Sid) -> Result<Vec<u8>, u32> {
    let mut bytes = Vec::new();
    let length = sid.native_len().ok_or(STATUS_INVALID_SID)?;
    bytes.try_reserve_exact(length).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    bytes.resize(length, 0);
    sid.write_native(&mut bytes).ok_or(STATUS_INVALID_SID)?;
    Ok(bytes)
}

impl AccessToken {
    /// The token can use `sid` to be granted access: it is enabled, not deny-only, and among the
    /// restricting SIDs of a restricted token. A package token also holds its package.
    fn is_member_of(&self, sid: &Sid) -> bool {
        let held = |sids: Vec<&Sid>| sids.contains(&sid);
        self.low_box.as_ref().is_some_and(|low_box| low_box.package == *sid)
            || held(self.allow_sids())
                && (!self.is_restricted() || held(self.restricted_allow_sids()))
    }
}

impl CapturedSubjectTokens<'_> {
    /// Whether the effective token holds every one of `sids` and reaches `integrity_level`.
    pub fn is_inside_boundary<'a>(
        &self,
        sids: impl Iterator<Item = &'a [u8]>,
        integrity_level: Option<u32>,
    ) -> Result<bool, u32> {
        let (token, level) = self.effective_token();
        if level.is_some_and(|level| level < SecurityImpersonationLevel::Impersonation)
            || integrity_level.is_some_and(|required| token.mandatory_level() < required)
        {
            return Ok(false);
        }
        for sid in sids {
            if !token.is_member_of(&Sid::from_native_bytes(sid)?) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The package of a caller in an AppContainer, as a native SID.
    pub fn package_sid(&self) -> Result<Option<Vec<u8>>, u32> {
        let (token, _) = self.effective_token();
        token
            .low_box
            .as_ref()
            .map(|low_box| native(&low_box.package))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CapturedClientToken, TokenGroup};

    fn subject(primary: &AccessToken) -> CapturedSubjectTokens<'_> {
        CapturedSubjectTokens { primary, client: None, process_audit_id: 0 }
    }

    fn inside(token: &AccessToken, sids: &[Sid], level: Option<u32>) -> bool {
        let bytes: Vec<_> =
            sids.iter().map(|sid| native(sid).unwrap()).collect();
        subject(token).is_inside_boundary(bytes.iter().map(|sid| &sid[..]), level).unwrap()
    }

    #[test]
    fn every_sid_must_be_held_and_usable() {
        let mut token = AccessToken::admin(7);
        let user = token.user.clone();
        assert!(inside(&token, &[Sid::administrators(), user.clone()], None));
        assert!(!inside(&token, &[Sid::administrators(), Sid::local_service()], None));
        assert!(inside(&token, &[], None));
        for group in &mut token.groups {
            group.make_deny_only();
        }
        assert!(!inside(&token, &[Sid::administrators()], None));
        assert!(inside(&token, &[user], None));
    }

    #[test]
    fn a_restricted_token_needs_the_sid_twice() {
        let mut token = AccessToken::admin(7);
        token.restricted_sids.push(TokenGroup::enabled(Sid::everyone()));
        assert!(!inside(&token, &[Sid::administrators()], None));
        token.restricted_sids.push(TokenGroup::enabled(Sid::administrators()));
        assert!(inside(&token, &[Sid::administrators()], None));
    }

    #[test]
    fn the_label_is_a_lower_bound() {
        let mut token = AccessToken::admin(7);
        token.integrity_level = Some(0x2000);
        assert!(inside(&token, &[], Some(0x2000)));
        assert!(!inside(&token, &[], Some(0x3000)));
        token.integrity_level = None;
        assert!(!inside(&token, &[], Some(0x1000)));
    }

    #[test]
    fn a_client_counts_only_when_it_may_act() {
        let primary = AccessToken::admin(7);
        let client = AccessToken::user(8);
        let admins = native(&Sid::administrators()).unwrap();
        for (level, sid_held) in [
            (SecurityImpersonationLevel::Identification, false),
            (SecurityImpersonationLevel::Impersonation, false),
        ] {
            let subject = CapturedSubjectTokens {
                primary: &primary,
                client: Some(CapturedClientToken { token: &client, level }),
                process_audit_id: 0,
            };
            assert_eq!(subject.is_inside_boundary([&admins[..]].into_iter(), None), Ok(sid_held));
            let user = native(&client.user).unwrap();
            assert_eq!(
                subject.is_inside_boundary([&user[..]].into_iter(), None),
                Ok(level == SecurityImpersonationLevel::Impersonation)
            );
        }
        assert_eq!(subject(&primary).package_sid(), Ok(None));
    }
}
