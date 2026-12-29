//! `RtlDefaultNpAcl`: who may use a pipe whose creator gave it no security of its own.
//!
//! ReactOS `sdk/lib/rtl/security.c`: LocalSystem, the Administrators and the creator have full
//! access, everybody else and anonymous callers may read. The creator is the owner in the
//! caller's effective token.

use alloc::vec::Vec;

use super::acl_builder::AclBuilder;
use super::caller_token::with_token;
use super::token_information::{TokenInformation, TokenQuery};

const TOKEN_OWNER: u32 = 4;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_READ: u32 = 0x8000_0000;

const LOCAL_SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
const ANONYMOUS: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0];
const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

pub fn default_pipe_acl(tokens: &mut impl TokenQuery) -> Result<Vec<u8>, u32> {
    let owner =
        with_token(tokens, None, |tokens, token| TokenInformation::query(tokens, token, TOKEN_OWNER))?;
    let mut acl = AclBuilder::default();
    for (sid, mask) in [
        (&LOCAL_SYSTEM[..], GENERIC_ALL),
        (&ADMINISTRATORS, GENERIC_ALL),
        (owner.sid_at(0)?, GENERIC_ALL),
        (&ANONYMOUS, GENERIC_READ),
        (&EVERYONE, GENERIC_READ),
    ] {
        acl.push(0, 0, mask, sid)?;
    }
    Ok(acl.finish().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtl::caller_token::CallerToken;
    use alloc::vec;

    const THREAD: u64 = 0x20;
    const PROCESS: u64 = 0x10;

    struct Tokens {
        impersonating: bool,
        open: Vec<u64>,
    }

    impl CallerToken for Tokens {
        fn open_thread_token(&mut self) -> Result<u64, u32> {
            if !self.impersonating {
                return Err(0xc000_007c);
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

    impl TokenQuery for Tokens {
        fn query(&mut self, token: u64, class: u32, buffer: &mut [u8]) -> (u32, u32) {
            assert_eq!(class, TOKEN_OWNER);
            if buffer.len() < 20 {
                return (0xc000_0023, 20);
            }
            let sid = buffer.as_ptr() as u64 + 8;
            buffer[..8].copy_from_slice(&sid.to_le_bytes());
            buffer[8..].copy_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, token as u8, 0, 0, 0]);
            (0, 20)
        }
    }

    #[test]
    fn the_creator_has_full_access_whoever_it_is() {
        for (impersonating, creator) in [(false, PROCESS), (true, THREAD)] {
            let mut tokens = Tokens { impersonating, open: vec![] };
            let acl = default_pipe_acl(&mut tokens).unwrap();
            assert!(tokens.open.is_empty());
            assert_eq!(acl[..8], [2, 0, acl.len() as u8, 0, 5, 0, 0, 0]);
            let mut entries = vec![];
            let mut offset = 8;
            while offset < acl.len() {
                let ace = &acl[offset..offset + usize::from(acl[offset + 2])];
                offset += ace.len();
                entries.push((ace[7], ace[15], ace[16]));
            }
            // The mask's top byte, the SID's authority and its first sub-authority.
            assert_eq!(
                entries,
                [(0x10, 5, 18), (0x10, 5, 32), (0x10, 5, creator as u8), (0x80, 5, 7), (0x80, 1, 0)]
            );
        }
    }
}
