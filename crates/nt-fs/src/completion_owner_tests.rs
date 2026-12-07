use super::*;

const SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

fn open(fs: &mut FileSystem, path: &str, disposition: u32) -> u64 {
    let created = fs.zw_create_file(
        path,
        FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
        0,
        SHARE,
        disposition,
        FILE_NON_DIRECTORY_FILE,
    );
    assert_eq!(created.status, STATUS_SUCCESS);
    created.handle
}

#[test]
fn a_bound_file_object_retires_after_its_last_reference_and_keeps_its_number_until_taken() {
    let mut fs = FileSystem::new(MemFs::new());
    let handle = open(&mut fs, r"\??\C:\port.txt", FILE_CREATE);
    assert_eq!(fs.zw_bind_completion_owner(handle), Ok(()));
    // An in-flight operation keeps the object, and its binding, past the last handle.
    fs.zw_begin_file_io(handle).unwrap();
    assert_eq!(fs.zw_close(handle), STATUS_SUCCESS);
    assert!(fs.take_retired_completion_bindings().is_empty());
    fs.zw_release_io_reference(handle).unwrap();
    // Until the executive takes the notice, a new open cannot reuse the number.
    let other = open(&mut fs, r"\??\C:\port.txt", FILE_OPEN);
    assert_ne!(other, handle);
    assert_eq!(fs.take_retired_completion_bindings(), alloc::vec![handle]);
    assert!(fs.take_retired_completion_bindings().is_empty());
    assert_eq!(fs.zw_close(other), STATUS_SUCCESS);
    assert_eq!(open(&mut fs, r"\??\C:\port.txt", FILE_OPEN), handle);
}

#[test]
fn unbound_and_unknown_file_objects_leave_no_notice() {
    let mut fs = FileSystem::new(MemFs::new());
    let handle = open(&mut fs, r"\??\C:\plain.txt", FILE_CREATE);
    assert_eq!(fs.zw_close(handle), STATUS_SUCCESS);
    assert!(fs.take_retired_completion_bindings().is_empty());
    assert_eq!(
        fs.zw_bind_completion_owner(handle),
        Err(STATUS_INVALID_HANDLE)
    );
}
