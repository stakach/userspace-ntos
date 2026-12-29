//! A file system's answer that an open belongs to whatever volume is on the device now.
//!
//! After a verify request a file system completes such an open with `STATUS_REPARSE` and
//! `IO_REMOUNT`. NT then looks the name up again and sends the open to the volume it finds; the
//! caller sees only the last result.

use nt_status::NtStatus;

/// `IO_REMOUNT` in `IoStatus.Information`.
pub const IO_REMOUNT: u64 = 1;
/// How often one open is sent again before NT gives up with `STATUS_UNSUCCESSFUL`.
pub const MAX_OPEN_ATTEMPTS: u8 = 32;
/// The executive's own result for an open that has to be made again. It is an error with the
/// customer bit set, so no output is written for it and no driver returns it.
pub const OPEN_AGAIN: u32 = 0xe052_4d4e;

/// Whether a completed create asks for the open to be made again.
pub fn asks_for_remount(status: u32, information: u64) -> bool {
    status == NtStatus::REPARSE.raw() as u32 && information == IO_REMOUNT
}

/// The result of an open that cannot be made again.
pub fn given_up(status: u32) -> u32 {
    if status == OPEN_AGAIN { NtStatus::UNSUCCESSFUL.raw() as u32 } else { status }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_reparse_with_the_remount_tag_asks_for_another_open() {
        assert!(asks_for_remount(0x104, 1));
        assert!(!asks_for_remount(0x104, 0));
        assert!(!asks_for_remount(0x104, 0xa000_0003));
        assert!(!asks_for_remount(0, 1));
    }

    #[test]
    fn a_caller_never_sees_the_executives_own_result() {
        assert_eq!(given_up(OPEN_AGAIN), 0xc000_0001);
        assert_eq!(given_up(0), 0);
        assert_eq!(given_up(0xc000_0034), 0xc000_0034);
    }
}
