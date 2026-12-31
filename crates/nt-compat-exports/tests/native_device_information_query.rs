//! `FileFsDeviceInformation` does not wait for a File that is busy (#1480).
//!
//! A window program started from a command prompt inherits the console input of `cmd.exe`, which
//! has a read pending on it. On start the program asks for the device type of its standard
//! handles, to drop those of a console. The I/O manager answers that from the device object.

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

#[test]
fn the_device_of_a_busy_file_is_answered_at_once() {
    let (_, tail) = HANDLER.split_once("unsafe fn service_hosted_query_device_information(").unwrap();
    let (query, _) = tail.split_once("\n    }\n").unwrap();
    assert!(query.contains("driver_launch::device_information(device, mounted)"));
    for wait in ["prepare_hosted_file_io", "STATUS_PENDING", "release_file_reference"] {
        assert!(!query.contains(wait), "{wait}");
    }
}
