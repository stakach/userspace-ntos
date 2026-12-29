//! Minor function codes of `IRP_MJ_FILE_SYSTEM_CONTROL` (`ntddk.h`).

pub const IRP_MN_USER_FS_REQUEST: u8 = 0x00;
pub const IRP_MN_MOUNT_VOLUME: u8 = 0x01;
pub const IRP_MN_VERIFY_VOLUME: u8 = 0x02;
pub const IRP_MN_LOAD_FILE_SYSTEM: u8 = 0x03;
/// `IRP_MN_TRACK_LINK` has the same code.
pub const IRP_MN_KERNEL_CALL: u8 = 0x04;

#[cfg(test)]
mod tests {
    use super::*;

    /// Loading a file system is not the last code: 4 is a kernel caller's request.
    #[test]
    fn codes_are_those_of_the_driver_kit() {
        assert_eq!(
            [
                IRP_MN_USER_FS_REQUEST,
                IRP_MN_MOUNT_VOLUME,
                IRP_MN_VERIFY_VOLUME,
                IRP_MN_LOAD_FILE_SYSTEM,
                IRP_MN_KERNEL_CALL,
            ],
            [0, 1, 2, 3, 4]
        );
    }
}
