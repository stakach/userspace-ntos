//! `SeQueryInformationToken`: root writes what it knows of a token into the driver's pool.

use super::hosted_driver_client_security::{ask, TOKEN_INFORMATION};
use super::{pool_alloc, s_ex_free_pool, STATUS_INSUFFICIENT_RESOURCES, STATUS_SUCCESS};

const TOKEN_SESSION_ID: u32 = 12;
/// Enough for the user, the owner or the primary group.
const FIRST_LENGTH: u32 = 0x60;

/// The caller frees the answer; a session id is stored in place of the pointer.
pub(super) unsafe fn query(token: u64, class: u32, information: *mut u64) -> i32 {
    let mut length = FIRST_LENGTH;
    loop {
        let block = pool_alloc(u64::from(length));
        if block == 0 {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        (block as *mut [u32; 2]).write_unaligned([class, length]);
        let (status, needed, written) = ask(TOKEN_INFORMATION, token, block);
        if status == STATUS_SUCCESS && written != 0 && class != TOKEN_SESSION_ID {
            information.write_unaligned(block);
            return STATUS_SUCCESS;
        }
        let value = (block as *const u32).read_unaligned();
        s_ex_free_pool(block);
        if status != STATUS_SUCCESS {
            return status;
        }
        if written != 0 {
            information.cast::<u32>().write_unaligned(value);
            return STATUS_SUCCESS;
        }
        // Another thread may change the token meanwhile, so the next answer can be longer again.
        length = needed as u32;
    }
}
