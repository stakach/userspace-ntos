use super::*;
use crate::{AccessToken, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, MAXIMUM_ALLOWED};

const USER: ProcessorMode = ProcessorMode::UserMode;
const DENIED: Result<u32, u32> = Err(crate::STATUS_ACCESS_DENIED);
const FILE_ALL: u32 = FILE_GENERIC_MAPPING.generic_all;
const FILE_READ: u32 = FILE_GENERIC_MAPPING.generic_read;
const OTHER_TYPE: u32 = 0x22; // FILE_DEVICE_UNKNOWN

fn subject(token: &AccessToken) -> CapturedSubjectTokens<'_> {
    CapturedSubjectTokens { primary: token, client: None, process_audit_id: 4 }
}

fn assigned(creator: &[u8]) -> Vec<u8> {
    let system = AccessToken::system();
    assign_device_security(&subject(&system), creator, &mut Default::default()).unwrap()
}

fn default_for(device_type: u32, characteristics: u32, named: bool) -> Vec<u8> {
    assigned(&default_device_security_descriptor(device_type, characteristics, named).unwrap())
}

fn device(device_type: u32) -> DeviceOpenTarget {
    DeviceOpenTarget { device_type, characteristics: 0, device_itself: true }
}

fn open(token: &AccessToken, descriptor: &[u8], at: DeviceOpenTarget, access: u32) -> Result<u32, u32> {
    authorize_device_open(&subject(token), descriptor, at, access, USER)
}

/// An ordinary user without the right to bypass traverse checks.
fn untrusted() -> AccessToken {
    let mut token = AccessToken::user(1001);
    token.privileges.clear();
    token
}

#[test]
fn an_ordinary_device_is_open_to_everyone() {
    let descriptor = default_for(OTHER_TYPE, 0, true);
    let user = AccessToken::user(1001);
    assert_eq!(open(&user, &descriptor, device(OTHER_TYPE), GENERIC_ALL), Ok(FILE_ALL));
    assert_eq!(open(&user, &descriptor, device(OTHER_TYPE), MAXIMUM_ALLOWED), Ok(FILE_ALL));
}

#[test]
fn storage_network_and_file_system_devices_are_not() {
    let user = AccessToken::user(1001);
    let system = AccessToken::system();
    for kind in [
        VIRTUAL_DISK, MASS_STORAGE, DISK, DFS_FILE_SYSTEM, NETWORK, NETWORK_FILE_SYSTEM,
        TAPE_FILE_SYSTEM, CD_ROM_FILE_SYSTEM, DISK_FILE_SYSTEM, FILE_SYSTEM,
    ] {
        let descriptor = default_for(kind, 0, true);
        assert_eq!(open(&user, &descriptor, device(kind), GENERIC_READ), DENIED, "{kind:#x}");
        assert_eq!(open(&system, &descriptor, device(kind), GENERIC_ALL), Ok(FILE_ALL));
    }
}

#[test]
fn everyone_may_read_a_cd_and_write_a_named_floppy() {
    let user = AccessToken::user(1001);
    let cd = default_for(CD_ROM, 0, true);
    assert_eq!(open(&user, &cd, device(CD_ROM), GENERIC_READ), Ok(FILE_READ));
    assert_eq!(open(&user, &cd, device(CD_ROM), GENERIC_WRITE), DENIED);
    let floppy = default_for(DISK, FILE_FLOPPY_DISKETTE, true);
    assert_eq!(open(&user, &floppy, device(DISK), GENERIC_ALL), Ok(FILE_ALL));
    let unnamed = default_for(DISK, FILE_FLOPPY_DISKETTE, false);
    assert_eq!(open(&user, &unnamed, device(DISK), GENERIC_READ), DENIED);
}

#[test]
fn a_name_below_the_device_needs_only_traverse_access() {
    let closed = assigned(&crate::device_security_descriptor_from_sddl(
        &"D:P(A;;GA;;;SY)".encode_utf16().collect::<Vec<_>>(),
    ).unwrap());
    let below = DeviceOpenTarget { device_itself: false, ..device(OTHER_TYPE) };
    let user = AccessToken::user(1001);
    assert!(user.has_privilege(crate::token::SE_CHANGE_NOTIFY));
    // The driver decides about its own names, so the request reaches it unchanged.
    assert_eq!(open(&user, &closed, below, GENERIC_WRITE), Ok(GENERIC_WRITE));
    assert_eq!(open(&untrusted(), &closed, below, GENERIC_WRITE), DENIED);
    let public = default_for(OTHER_TYPE, 0, true);
    assert_eq!(open(&untrusted(), &public, below, GENERIC_WRITE), Ok(GENERIC_WRITE));
    // The privilege does not reach a raw disk or CD-ROM.
    for kind in [DISK, CD_ROM] {
        let below = DeviceOpenTarget { device_itself: false, ..device(kind) };
        assert_eq!(open(&user, &closed, below, GENERIC_READ), DENIED);
    }
}

#[test]
fn a_secure_open_device_checks_the_names_below_it_too() {
    let closed = assigned(&crate::device_security_descriptor_from_sddl(
        &"D:P(A;;GA;;;SY)(A;;GR;;;WD)".encode_utf16().collect::<Vec<_>>(),
    ).unwrap());
    let below = DeviceOpenTarget {
        device_type: NETWORK,
        characteristics: FILE_DEVICE_SECURE_OPEN,
        device_itself: false,
    };
    let user = AccessToken::user(1001);
    assert_eq!(open(&user, &closed, below, GENERIC_READ), Ok(FILE_READ));
    assert_eq!(open(&user, &closed, below, GENERIC_WRITE), DENIED);
}

#[test]
fn a_kernel_open_is_not_checked() {
    let nobody = assigned(&crate::device_security_descriptor_from_sddl(
        &"D:P".encode_utf16().collect::<Vec<_>>(),
    ).unwrap());
    let user = untrusted();
    assert_eq!(open(&user, &nobody, device(DISK), GENERIC_READ), DENIED);
    assert_eq!(
        authorize_device_open(
            &subject(&user), &nobody, device(DISK), GENERIC_READ, ProcessorMode::KernelMode,
        ),
        Ok(GENERIC_READ)
    );
}

#[test]
fn the_system_volume_folder_is_open_to_the_system_only() {
    let descriptor = &SYSTEM_VOLUME_FOLDER_DESCRIPTOR;
    assert_eq!(crate::validate_security_descriptor_bytes(descriptor), Ok(()));
    let descriptor = assigned(descriptor);
    let system = AccessToken::system();
    assert_eq!(open(&system, &descriptor, device(OTHER_TYPE), GENERIC_ALL), Ok(FILE_ALL));
    let user = AccessToken::user(1001);
    assert_eq!(open(&user, &descriptor, device(OTHER_TYPE), GENERIC_READ), DENIED);
}

#[test]
fn a_kernel_mode_file_handle_gets_every_right_it_asks_for() {
    assert_eq!(kernel_file_access(GENERIC_READ), FILE_READ);
    assert_eq!(kernel_file_access(MAXIMUM_ALLOWED), FILE_ALL);
    assert_eq!(kernel_file_access(0), 0);
}
