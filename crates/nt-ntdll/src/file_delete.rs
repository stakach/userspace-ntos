//! `NtDeleteFile`: open a file to delete it, then close it.
//!
//! ReactOS (`IopParseDevice` with `DeleteOnly`) and Wine both open the name for `DELETE` with
//! `FILE_DELETE_ON_CLOSE` and full sharing, so the file system marks the file when that open
//! closes. The two native services carry the whole effect, so the executive needs no second copy
//! of its open routes.

const DELETE: u32 = 0x0001_0000;
const FILE_SHARE_ALL: u32 = 0x7;
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;

/// The native services `NtDeleteFile` is made of.
pub trait FileDeleteOps {
    /// `NtOpenFile`; answers its status and the handle it stored.
    fn open(&mut self, attributes: u64, access: u32, sharing: u32, options: u32) -> (u32, u64);
    /// `NtClose`.
    fn close(&mut self, handle: u64);
}

/// The result is the open's: a delete that the file system refuses when the file closes, such as
/// one of a directory that is not empty, has no caller left to tell.
pub fn delete_file(ops: &mut impl FileDeleteOps, attributes: u64) -> u32 {
    let (status, handle) = ops.open(attributes, DELETE, FILE_SHARE_ALL, FILE_DELETE_ON_CLOSE);
    if status as i32 >= 0 {
        ops.close(handle);
    }
    status
}

#[cfg(target_arch = "x86_64")]
struct NativeOps;

#[cfg(target_arch = "x86_64")]
impl FileDeleteOps for NativeOps {
    fn open(&mut self, attributes: u64, access: u32, sharing: u32, options: u32) -> (u32, u64) {
        let mut handle = 0u64;
        let mut io_status = [0u64; 2];
        // SAFETY: both outputs live across the call; the service captures `attributes` itself.
        let status = unsafe {
            crate::trap_stubs::nt_open_file(
                core::ptr::addr_of_mut!(handle) as u64,
                u64::from(access),
                attributes,
                core::ptr::addr_of_mut!(io_status) as u64,
                u64::from(sharing),
                u64::from(options),
            )
        };
        (status as u32, handle)
    }

    fn close(&mut self, handle: u64) {
        // SAFETY: the handle came from this caller's own open.
        let _ = unsafe { crate::trap_stubs::nt_close(handle) };
    }
}

/// # Safety
/// `attributes` follows the `NtDeleteFile` contract; the kernel captures and checks it.
#[cfg(target_arch = "x86_64")]
pub unsafe fn delete_native(attributes: u64) -> u64 {
    u64::from(delete_file(&mut NativeOps, attributes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    struct Services {
        status: u32,
        opened: Vec<(u64, u32, u32, u32)>,
        closed: Vec<u64>,
    }

    impl FileDeleteOps for Services {
        fn open(&mut self, attributes: u64, access: u32, sharing: u32, options: u32) -> (u32, u64) {
            self.opened.push((attributes, access, sharing, options));
            (self.status, 0x44)
        }

        fn close(&mut self, handle: u64) {
            self.closed.push(handle);
        }
    }

    fn delete(status: u32) -> (u32, Services) {
        let mut services = Services { status, opened: Vec::new(), closed: Vec::new() };
        (delete_file(&mut services, 0x1000), services)
    }

    #[test]
    fn a_file_is_opened_to_be_deleted_and_closed() {
        let (status, services) = delete(0);
        assert_eq!(status, 0);
        assert_eq!(services.opened, [(0x1000, 0x1_0000, 7, 0x1000)]);
        assert_eq!(services.closed, [0x44]);
    }

    #[test]
    fn a_refused_open_is_the_answer_and_nothing_is_closed() {
        let (status, services) = delete(0xc000_0043);
        assert_eq!(status, 0xc000_0043);
        assert!(services.closed.is_empty());
    }
}
