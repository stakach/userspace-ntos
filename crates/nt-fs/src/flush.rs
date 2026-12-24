//! I/O-manager access admission for file-buffer flushing.

/// Generic grants remain accepted until the handle table normalizes generic access at creation.
pub fn file_flush_access_allowed(granted: u32, named_pipe: bool) -> bool {
    const FILE_WRITE_DATA: u32 = 0x0000_0002;
    const FILE_APPEND_DATA: u32 = 0x0000_0004;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    // APPEND_DATA aliases CREATE_PIPE_INSTANCE, which does not authorize pipe flushing.
    let append = if named_pipe { 0 } else { FILE_APPEND_DATA };
    granted & (FILE_WRITE_DATA | append | GENERIC_WRITE | GENERIC_ALL) != 0
}

/// Judge `NtFlushBuffersFileEx(FileHandle, Flags, Parameters, ParametersSize, IoStatusBlock)`.
/// Returns the handle and IOSB. Each flag asks for part of what a complete flush does, so a
/// complete flush serves them all. No parameters are defined.
pub fn extended_flush(arguments: &[u64]) -> Result<(u64, u64), u32> {
    const DATA_ONLY: u32 = 1;
    const NO_SYNC: u32 = 2;
    const DATA_SYNC_ONLY: u32 = 4;
    let &[handle, flags, parameters, size, iosb, ..] = arguments else {
        return Err(crate::STATUS_INVALID_PARAMETER);
    };
    if flags as u32 & !(DATA_ONLY | NO_SYNC | DATA_SYNC_ONLY) != 0
        || parameters != 0
        || size as u32 != 0
    {
        return Err(crate::STATUS_INVALID_PARAMETER);
    }
    Ok((handle, iosb))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_extended_flush_accepts_weaker_flushes_and_no_parameters() {
        for flags in [0, 1, 2, 4] {
            assert_eq!(extended_flush(&[0x40, flags, 0, 0, 0x1000]), Ok((0x40, 0x1000)));
        }
        for arguments in [[0x40, 8, 0, 0, 0x1000], [0x40, 0, 8, 0, 0x1000], [0x40, 0, 0, 8, 0x1000]] {
            assert_eq!(extended_flush(&arguments), Err(crate::STATUS_INVALID_PARAMETER));
        }
    }

    #[test]
    fn regular_file_accepts_write_or_append_grants() {
        for access in [2, 4, 6, 0x4000_0000, 0x1000_0000] {
            assert!(file_flush_access_allowed(access, false));
        }
    }

    #[test]
    fn pipe_instance_creation_does_not_authorize_flush() {
        assert!(!file_flush_access_allowed(4, true));
        for access in [2, 6, 0x4000_0000, 0x1000_0000] {
            assert!(file_flush_access_allowed(access, true));
        }
    }

    #[test]
    fn read_metadata_and_synchronize_grants_do_not_authorize_flush() {
        for access in [0, 1, 0x8000_0000, 0x0010_0189] {
            assert!(!file_flush_access_allowed(access, false));
            assert!(!file_flush_access_allowed(access, true));
        }
    }
}
