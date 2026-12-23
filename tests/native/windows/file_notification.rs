//! Windows-only observation of FileIoCompletionNotificationInformation.
//! Run with rustc --edition=2021 on a native x64 Windows host.
//!
//! Observed on Server 2022 Datacenter 10.0.20348, ntdll 10.0.20348.6016
//! (GitHub Actions run 51233149658). Both synchronous modes rejected every
//! SET, including zero, with STATUS_INVALID_PARAMETER and untouched IOSB.
//! Async SET returned success with Information 0 and accumulated bits 0..2.
//! QUERY always returned success with Information 4, including an initial 0.
//! These are unassociated disk Files. The probe does not exercise port delivery.
use std::ffi::c_void;
use std::fs::File;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::ptr::null_mut;

#[repr(C)]
struct UnicodeString {
    length: u16,
    capacity: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct Attributes {
    length: u32,
    root: RawHandle,
    name: *mut UnicodeString,
    flags: u32,
    security: *mut c_void,
    qos: *mut c_void,
}

#[repr(C)]
struct IoStatus {
    status_or_pointer: usize,
    information: usize,
}

const POISON: IoStatus = IoStatus {
    status_or_pointer: 0xcccc_cccc,
    information: usize::MAX,
};
const MODE: u32 = 16;
const NOTIFICATION: u32 = 41;
const SYNCHRONOUS_ALERT: u32 = 0x10;
const SYNCHRONOUS_NONALERT: u32 = 0x20;

#[link(name = "ntdll")]
extern "system" {
    fn NtOpenFile(
        file: *mut RawHandle,
        access: u32,
        attrs: *mut Attributes,
        iosb: *mut IoStatus,
        share: u32,
        options: u32,
    ) -> u32;
    fn NtSetInformationFile(
        file: RawHandle,
        iosb: *mut IoStatus,
        value: *mut u32,
        length: u32,
        class: u32,
    ) -> u32;
    fn NtQueryInformationFile(
        file: RawHandle,
        iosb: *mut IoStatus,
        value: *mut u32,
        length: u32,
        class: u32,
    ) -> u32;
}

fn open(name: &mut UnicodeString, mode: u32) -> File {
    let mut attrs = Attributes {
        length: size_of::<Attributes>() as u32,
        root: null_mut(),
        name,
        flags: 0x40, // OBJ_CASE_INSENSITIVE
        security: null_mut(),
        qos: null_mut(),
    };
    let mut handle = null_mut();
    let mut iosb = POISON;
    // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, all sharing, FILE_NON_DIRECTORY_FILE.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            0xc010_0000,
            &mut attrs,
            &mut iosb,
            7,
            0x40 | mode,
        )
    };
    assert_eq!(status, 0, "NtOpenFile {status:08x}");
    assert!(!handle.is_null());
    unsafe { File::from_raw_handle(handle) }
}

fn observe(file: &File, class: u32, input: Option<u32>) -> (u32, u32, u32, usize) {
    let mut iosb = POISON;
    let mut value = input.unwrap_or(0xcccc_cccc);
    let call = if input.is_some() {
        NtSetInformationFile
    } else {
        NtQueryInformationFile
    };
    let status = unsafe { call(file.as_raw_handle(), &mut iosb, &mut value, 4, class) };
    if status == 0x103 {
        // Never drop a buffer while an unexpected asynchronous operation owns it.
        eprintln!("Unexpected STATUS_PENDING for class {class}");
        std::process::abort();
    }
    print!(
        " status={status:08x} iosb={:08x}/{:x} value={value:08x}",
        iosb.status_or_pointer as u32, iosb.information
    );
    (
        status,
        value,
        iosb.status_or_pointer as u32,
        iosb.information,
    )
}

fn main() {
    assert_eq!(
        (
            size_of::<RawHandle>(),
            size_of::<IoStatus>(),
            size_of::<Attributes>()
        ),
        (8, 16, 48)
    );
    let path = std::env::temp_dir().join(format!("ntos-notify-{}.tmp", std::process::id()));
    drop(File::create_new(&path).unwrap());
    let mut wide: Vec<u16> = path
        .canonicalize()
        .unwrap()
        .as_os_str()
        .encode_wide()
        .collect();
    // Convert the canonical Windows verbatim prefix into the native DOS device path.
    assert_eq!(&wide[..4], &[92, 92, 63, 92]);
    wide[1] = 63;
    let length = u16::try_from(wide.len() * 2).unwrap();
    let mut name = UnicodeString {
        length,
        capacity: length,
        buffer: wide.as_mut_ptr(),
    };
    for mode in [0, SYNCHRONOUS_ALERT, SYNCHRONOUS_NONALERT] {
        for sequence in [
            &[0, 0x100, 0x8000_0000, 0xffff_fff8][..],
            &[1, 2, 4, 0, 0x100],
            &[2, 1, 0xdead_beef, 0],
            &[0xdead_beef],
            &[4],
            &[0x101],
        ] {
            let file = open(&mut name, mode);
            print!("OPEN mode={mode:02x} class=16");
            let (status, actual, _, _) = observe(&file, MODE, None);
            println!();
            assert_eq!(status, 0);
            assert_eq!(actual & (SYNCHRONOUS_ALERT | SYNCHRONOUS_NONALERT), mode);
            print!("BASE mode={mode:02x} class=41");
            let base = observe(&file, NOTIFICATION, None);
            println!();
            assert_eq!(base, (0, 0, 0, 4));
            let mut expected = 0;
            for &flags in sequence {
                print!("CASE mode={mode:02x} flags={flags:08x} set");
                let set = observe(&file, NOTIFICATION, Some(flags));
                print!(" query");
                let query = observe(&file, NOTIFICATION, None);
                println!();
                if mode == 0 {
                    assert_eq!(set, (0, flags, 0, 0));
                    expected |= flags & 7;
                } else {
                    assert_eq!(
                        set,
                        (
                            0xc000_000d,
                            flags,
                            POISON.status_or_pointer as u32,
                            POISON.information
                        )
                    );
                }
                assert_eq!(query, (0, expected, 0, 4));
            }
        }
    }
    std::fs::remove_file(path).unwrap();
}
