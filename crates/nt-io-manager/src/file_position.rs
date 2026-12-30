//! `FilePositionInformation` on a synchronous File: the I/O manager answers and sets it in the
//! FILE_OBJECT, without a request to the driver.

use nt_status::NtStatus;

/// `FILE_OBJECT.CurrentByteOffset`.
pub const FILE_OBJECT_CURRENT_BYTE_OFFSET: usize = 0x68;
/// `DEVICE_OBJECT.SectorSize`.
pub const DEVICE_OBJECT_SECTOR_SIZE: usize = 0x130;
/// `FILE_OBJECT.Flags`: transfers go past the cache and must be whole sectors.
pub const FO_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;

/// Whether `position` can be set on a File with these flags, whose device has sectors of
/// `sector_size` bytes. A device that names no sector size asks for no alignment.
pub fn validate_file_position(
    position: i64,
    file_flags: u32,
    sector_size: u16,
) -> Result<(), NtStatus> {
    let unbuffered = file_flags & FO_NO_INTERMEDIATE_BUFFERING != 0;
    let misaligned = position as u64 & u64::from(sector_size.saturating_sub(1)) != 0;
    if position < 0 || unbuffered && misaligned {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFUSED: Result<(), NtStatus> = Err(NtStatus::INVALID_PARAMETER);

    #[test]
    fn a_position_is_never_negative() {
        assert_eq!(validate_file_position(-1, 0, 512), REFUSED);
        assert_eq!(validate_file_position(i64::MIN, 0, 0), REFUSED);
        assert_eq!(validate_file_position(0, 0, 512), Ok(()));
        assert_eq!(validate_file_position(i64::MAX, 0, 512), Ok(()));
    }

    #[test]
    fn only_an_unbuffered_file_needs_whole_sectors() {
        let unbuffered = FO_NO_INTERMEDIATE_BUFFERING;
        assert_eq!(validate_file_position(513, 0, 512), Ok(()));
        assert_eq!(validate_file_position(513, unbuffered, 512), REFUSED);
        assert_eq!(validate_file_position(1024, unbuffered, 512), Ok(()));
        assert_eq!(validate_file_position(1024, unbuffered, 2048), REFUSED);
        assert_eq!(validate_file_position(513, unbuffered, 0), Ok(()));
    }
}
