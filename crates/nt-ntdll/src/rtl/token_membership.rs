//! `RtlCheckTokenMembershipEx`: whether a SID counts in a token's allow decisions.
//!
//! LiberNT `dll/ntdll/rtl/libsupp.c` reads the token's user, groups and restricting SIDs. It
//! ignores the two flags; the SDK gives them the meaning implemented here: an AppContainer token
//! is a member of nothing unless the caller includes AppContainers.

use super::caller_token::with_token;
use super::token_information::{query_ulong, TokenInformation, TokenQuery};

/// `CTMF_INCLUDE_APPCONTAINER | CTMF_INCLUDE_LPAC`. Every AppContainer token passes a check that
/// includes either: it holds both "all application packages" SIDs.
const INCLUDE_APP_CONTAINERS: u32 = 3;

const TOKEN_USER: u32 = 1;
const TOKEN_GROUPS: u32 = 2;
const TOKEN_TYPE: u32 = 8;
const TOKEN_RESTRICTED_SIDS: u32 = 11;
const TOKEN_IS_APP_CONTAINER: u32 = 29;
const IMPERSONATION_TYPE: u32 = 2;

const SE_GROUP_ENABLED: u32 = 0x4;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;

const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_NO_IMPERSONATION_TOKEN: u32 = 0xc000_005c;

/// `token` is `None` for the caller's effective token; a given token must be an impersonation
/// token. `sid` is a native SID of exactly its own length.
pub fn check_token_membership(
    tokens: &mut impl TokenQuery,
    token: Option<u64>,
    sid: &[u8],
    flags: u32,
) -> Result<bool, u32> {
    if flags & !INCLUDE_APP_CONTAINERS != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if let Some(token) = token {
        if query_ulong(tokens, token, TOKEN_TYPE)? != IMPERSONATION_TYPE {
            return Err(STATUS_NO_IMPERSONATION_TOKEN);
        }
    }
    with_token(tokens, token, |tokens, token| {
        if flags == 0 && query_ulong(tokens, token, TOKEN_IS_APP_CONTAINER)? != 0 {
            return Ok(false);
        }
        let user = TokenInformation::query(tokens, token, TOKEN_USER)?;
        let is_user =
            user.sid_at(0)? == sid && user.attributes(0)? & SE_GROUP_USE_FOR_DENY_ONLY == 0;
        if !is_user && !TokenInformation::query(tokens, token, TOKEN_GROUPS)?.has_group(sid, counts)? {
            return Ok(false);
        }
        let restricting = TokenInformation::query(tokens, token, TOKEN_RESTRICTED_SIDS)?;
        Ok(restricting.group_count()? == 0 || restricting.has_group(sid, counts)?)
    })
}

/// Whether a group with these attributes counts in allow decisions.
fn counts(attributes: u32) -> bool {
    attributes & (SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY) == SE_GROUP_ENABLED
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtl::caller_token::CallerToken;
    use crate::rtl::token_information::{ENTRY_SIZE, GROUPS_OFFSET};
    use alloc::vec::Vec;
    const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;

    const THREAD: u64 = 0x20;
    const PROCESS: u64 = 0x10;
    const GIVEN: u64 = 0x30;
    const STATUS_NO_TOKEN: u32 = 0xc000_007c;

    fn sid(last: u8) -> Vec<u8> {
        alloc::vec![1, 1, 0, 0, 0, 0, 0, 5, last, 0, 0, 0]
    }

    #[derive(Default)]
    struct Tokens {
        impersonating: bool,
        primary: bool,
        app_container: bool,
        user_attributes: u32,
        groups: Vec<(u8, u32)>,
        restricting: Vec<(u8, u32)>,
        open: Vec<u64>,
        asked: Vec<u64>,
    }

    impl CallerToken for Tokens {
        fn open_thread_token(&mut self) -> Result<u64, u32> {
            if !self.impersonating {
                return Err(STATUS_NO_TOKEN);
            }
            self.open.push(THREAD);
            Ok(THREAD)
        }
        fn open_process_token(&mut self) -> Result<u64, u32> {
            self.open.push(PROCESS);
            Ok(PROCESS)
        }
        fn close(&mut self, handle: u64) {
            self.open.retain(|open| *open != handle);
        }
    }

    fn encode(offset: usize, entries: &[(u8, u32)], base: u64) -> Vec<u8> {
        let mut out = alloc::vec![0; offset + ENTRY_SIZE * entries.len()];
        for (index, (last, attributes)) in entries.iter().enumerate() {
            let (entry, at) = (offset + ENTRY_SIZE * index, out.len() as u64);
            out[entry..entry + 8].copy_from_slice(&(base + at).to_le_bytes());
            out[entry + 8..entry + 12].copy_from_slice(&attributes.to_le_bytes());
            out.extend(sid(*last));
        }
        if offset != 0 {
            out[..4].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        }
        out
    }

    impl TokenQuery for Tokens {
        fn query(&mut self, token: u64, class: u32, buffer: &mut [u8]) -> (u32, u32) {
            self.asked.push(token);
            let base = buffer.as_ptr() as u64;
            let answer = match class {
                TOKEN_USER => encode(0, &[(1, self.user_attributes)], base),
                TOKEN_GROUPS => encode(GROUPS_OFFSET, &self.groups, base),
                TOKEN_RESTRICTED_SIDS => encode(GROUPS_OFFSET, &self.restricting, base),
                TOKEN_TYPE => (if self.primary { 1u32 } else { 2 }).to_le_bytes().to_vec(),
                TOKEN_IS_APP_CONTAINER => u32::from(self.app_container).to_le_bytes().to_vec(),
                _ => return (0xc000_0003, 0),
            };
            let needed = answer.len() as u32;
            if buffer.len() < answer.len() {
                return (STATUS_BUFFER_TOO_SMALL, needed);
            }
            buffer[..answer.len()].copy_from_slice(&answer);
            (0, needed)
        }
    }

    fn check(tokens: &mut Tokens, last: u8) -> Result<bool, u32> {
        check_token_membership(tokens, None, &sid(last), 0)
    }

    #[test]
    fn user_and_enabled_groups_count_and_deny_only_ones_do_not() {
        let mut tokens = Tokens {
            groups: alloc::vec![(2, 4), (3, 0), (4, 4 | 0x10)],
            ..Default::default()
        };
        let answers = [1, 2, 3, 4, 5].map(|last| check(&mut tokens, last));
        assert_eq!(
            answers,
            [Ok(true), Ok(true), Ok(false), Ok(false), Ok(false)]
        );
        tokens.user_attributes = 0x10;
        assert_eq!(check(&mut tokens, 1), Ok(false));
        assert!(tokens.open.is_empty(), "opened tokens are closed again");
    }

    #[test]
    fn a_restricted_token_needs_the_sid_in_both_lists() {
        let mut tokens = Tokens {
            groups: alloc::vec![(2, 4), (3, 4)],
            restricting: alloc::vec![(3, 4), (5, 4)],
            ..Default::default()
        };
        let answers = [1, 2, 3, 5].map(|last| check(&mut tokens, last));
        assert_eq!(answers, [Ok(false), Ok(false), Ok(true), Ok(false)]);
    }

    #[test]
    fn an_app_container_is_a_member_only_when_included() {
        let mut tokens = Tokens {
            app_container: true,
            ..Default::default()
        };
        let answers =
            [0, 1, 2, 3].map(|flags| check_token_membership(&mut tokens, None, &sid(1), flags));
        assert_eq!(answers, [Ok(false), Ok(true), Ok(true), Ok(true)]);
        assert_eq!(
            check_token_membership(&mut tokens, None, &sid(1), 4),
            Err(STATUS_INVALID_PARAMETER)
        );
    }

    #[test]
    fn the_token_is_the_given_one_or_the_threads_or_the_processs() {
        let mut tokens = Tokens::default();
        assert_eq!(check(&mut tokens, 1), Ok(true));
        assert!(tokens.asked.drain(..).all(|token| token == PROCESS));

        tokens.impersonating = true;
        assert_eq!(check(&mut tokens, 1), Ok(true));
        assert!(tokens.asked.drain(..).all(|token| token == THREAD));

        assert_eq!(
            check_token_membership(&mut tokens, Some(GIVEN), &sid(1), 0),
            Ok(true)
        );
        assert!(tokens.asked.drain(..).all(|token| token == GIVEN));

        tokens.primary = true;
        assert_eq!(
            check_token_membership(&mut tokens, Some(GIVEN), &sid(1), 0),
            Err(STATUS_NO_IMPERSONATION_TOKEN)
        );
    }
}
