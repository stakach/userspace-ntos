//! `RtlRemovePrivileges`: take from a token every privilege but the ones named.
//! ReactOS `sdk/lib/rtl/priv.c`.

use alloc::vec::Vec;

use super::token_information::{TokenInformation, TokenQuery};

const TOKEN_PRIVILEGES: u32 = 3;
const SE_MAX_WELL_KNOWN_PRIVILEGE: u32 = 36;
const SE_PRIVILEGE_REMOVED: u32 = 0x4;

/// Offset of `TOKEN_PRIVILEGES.Privileges`, and `sizeof(LUID_AND_ATTRIBUTES)`.
const ENTRIES: usize = 4;
const ENTRY_SIZE: usize = 12;

const STATUS_NOT_ALL_ASSIGNED: u32 = 0x0000_0106;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;

/// The `TOKEN_PRIVILEGES` to adjust the token with. Kept privileges stay as they are. When the
/// token lacks one that is to be kept, nothing is to be removed.
pub fn privileges_without(
    tokens: &mut impl TokenQuery,
    token: u64,
    keep: &[u32],
) -> Result<Vec<u8>, u32> {
    if keep.iter().any(|privilege| *privilege > SE_MAX_WELL_KNOWN_PRIVILEGE) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let information = TokenInformation::query(tokens, token, TOKEN_PRIVILEGES)?;
    let length = ENTRIES + ENTRY_SIZE * information.group_count()?;
    information.bytes(0, length)?;
    let mut request = information.into_bytes();
    request.truncate(length);
    let mut missing = keep.iter().fold(0u64, |missing, privilege| missing | 1 << privilege);
    for entry in request[ENTRIES..].chunks_exact_mut(ENTRY_SIZE) {
        let (luid, attributes) = entry.split_at_mut(8);
        let privilege = u64::from_le_bytes([
            luid[0], luid[1], luid[2], luid[3], luid[4], luid[5], luid[6], luid[7],
        ]);
        if keep.iter().any(|kept| u64::from(*kept) == privilege) {
            missing &= !(1 << privilege);
        } else {
            attributes.copy_from_slice(&SE_PRIVILEGE_REMOVED.to_le_bytes());
        }
    }
    if missing == 0 { Ok(request) } else { Err(STATUS_NOT_ALL_ASSIGNED) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtl::caller_token::CallerToken;

    /// Privileges and their attributes.
    struct Token(Vec<(u32, u32)>);

    impl CallerToken for Token {
        fn open_thread_token(&mut self) -> Result<u64, u32> {
            unreachable!()
        }
        fn open_process_token(&mut self) -> Result<u64, u32> {
            unreachable!()
        }
        fn close(&mut self, _handle: u64) {}
    }

    fn encode(entries: &[(u32, u32)]) -> Vec<u8> {
        let mut bytes = (entries.len() as u32).to_le_bytes().to_vec();
        for (privilege, attributes) in entries {
            bytes.extend(u64::from(*privilege).to_le_bytes());
            bytes.extend(attributes.to_le_bytes());
        }
        bytes
    }

    impl TokenQuery for Token {
        fn query(&mut self, _token: u64, class: u32, buffer: &mut [u8]) -> (u32, u32) {
            assert_eq!(class, TOKEN_PRIVILEGES);
            let bytes = encode(&self.0);
            if buffer.len() < bytes.len() {
                return (0xc000_0023, bytes.len() as u32);
            }
            buffer[..bytes.len()].copy_from_slice(&bytes);
            (0, bytes.len() as u32)
        }
    }

    #[test]
    fn all_but_the_named_privileges_are_removed() {
        let mut token = Token(alloc::vec![(8, 0), (23, 3), (36, 2)]);
        let mut request = |keep: &[u32]| privileges_without(&mut token, 1, keep);
        assert_eq!(request(&[23]), Ok(encode(&[(8, 4), (23, 3), (36, 4)])));
        assert_eq!(request(&[36, 8, 8]), Ok(encode(&[(8, 0), (23, 4), (36, 2)])));
        assert_eq!(request(&[]), Ok(encode(&[(8, 4), (23, 4), (36, 4)])));
    }

    #[test]
    fn a_missing_or_unknown_privilege_removes_nothing() {
        let mut token = Token(alloc::vec![(8, 0)]);
        assert_eq!(privileges_without(&mut token, 1, &[8, 23]), Err(STATUS_NOT_ALL_ASSIGNED));
        assert_eq!(privileges_without(&mut token, 1, &[37]), Err(STATUS_INVALID_PARAMETER));
    }
}
