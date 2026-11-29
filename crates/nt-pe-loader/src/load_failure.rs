//! Stable failure classification for checked system-image admission.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadFailure {
    FileMissing,
    InvalidImage,
    MissingExport,
    InsufficientResources,
    NativeFailure,
    /// Root pool lock was busy before any image map effect; retain and retry the same attempt.
    BusyNoEffect,
    /// The requested reader does not own the installed volume (STATUS_DEVICE_NOT_READY).
    DeviceNotReady,
}

impl LoadFailure {
    pub const fn ntstatus(self) -> i32 {
        (match self {
            Self::FileMissing => 0xc000_0135u32,
            Self::InvalidImage => 0xc000_007b,
            Self::MissingExport => 0xc000_007a,
            Self::InsufficientResources => 0xc000_009a,
            Self::NativeFailure => 0xc000_0001,
            Self::BusyNoEffect => 0x8000_0011,
            Self::DeviceNotReady => 0xc000_00a3,
        }) as i32
    }
    /// seL4 error 10 is NotEnoughMemory; other acknowledged native failures are not file absence.
    pub const fn from_native_error(error: u64) -> Self {
        if error == 10 {
            Self::InsufficientResources
        } else {
            Self::NativeFailure
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn load_failures_preserve_distinct_ntstatus() {
        assert_eq!(LoadFailure::FileMissing.ntstatus() as u32, 0xc000_0135);
        assert_eq!(LoadFailure::InvalidImage.ntstatus() as u32, 0xc000_007b);
        assert_eq!(LoadFailure::MissingExport.ntstatus() as u32, 0xc000_007a);
        assert_eq!(
            LoadFailure::InsufficientResources.ntstatus() as u32,
            0xc000_009a
        );
        assert_eq!(LoadFailure::NativeFailure.ntstatus() as u32, 0xc000_0001);
        assert_eq!(LoadFailure::DeviceNotReady.ntstatus() as u32, 0xc000_00a3);
        assert_eq!(
            LoadFailure::from_native_error(10),
            LoadFailure::InsufficientResources
        );
        assert_eq!(
            LoadFailure::from_native_error(4),
            LoadFailure::NativeFailure
        );
    }
}
