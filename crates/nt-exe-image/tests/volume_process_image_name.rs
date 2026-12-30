//! A program can live anywhere: below the installed root, elsewhere on that volume, or on
//! another volume. Only the first kind has a `\SystemRoot` name.

use nt_exe_image::image_name::{dos_drive_path, process_image_name};
use nt_exe_image::{HostedImageRoot, MAX_NT_IMAGE_PATH};

const DISK: &[u8] = br"\Device\HarddiskVolume1";
const DATA: &[u8] = br"\Device\HarddiskVolume2";

fn name(root: Option<&[u8]>, device: &[u8], path: &[u8]) -> Option<(Vec<u8>, HostedImageRoot)> {
    let mut out = [0; MAX_NT_IMAGE_PATH];
    let (len, root) = process_image_name(root, device, path, &mut out)?;
    Some((out[..len].to_vec(), root))
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

#[test]
fn an_installed_image_keeps_its_system_root_name() {
    assert_eq!(
        name(Some(b"windows"), DISK, br"\Windows\System32\calc.exe"),
        Some((br"\SystemRoot\System32\calc.exe".to_vec(), HostedImageRoot::System32)),
    );
}

#[test]
fn an_image_elsewhere_on_the_installed_volume_is_named_by_its_volume() {
    for path in [br"\Program Files\Tool\tool.exe" as &[u8], br"\Windows\System32\wbem\wmic.exe"] {
        assert_eq!(
            name(Some(b"windows"), DISK, path),
            Some(([DISK, path].concat(), HostedImageRoot::Volume)),
        );
    }
}

#[test]
fn another_volume_never_supplies_a_system_root_image() {
    let path = br"\Windows\System32\calc.exe";
    assert_eq!(name(None, DATA, path), Some(([DATA, path].concat(), HostedImageRoot::Volume)));
    assert_eq!(
        name(None, DATA, br"\hostname.exe"),
        Some((br"\Device\HarddiskVolume2\hostname.exe".to_vec(), HostedImageRoot::Volume)),
    );
}

#[test]
fn a_name_needs_a_program_and_room() {
    assert_eq!(name(None, DATA, br"\readme.txt"), None);
    assert_eq!(name(None, b"", br"\hostname.exe"), None);
    assert_eq!(name(None, DATA, b"hostname.exe"), None);
    let long = [br"\".as_slice(), &[b'd'; MAX_NT_IMAGE_PATH], br"\a.exe"].concat();
    assert_eq!(name(None, DATA, &long), None);
}

#[test]
fn a_drive_letter_is_the_link_to_the_volume() {
    let links: [(&[u8], &[u8]); 5] = [
        (b"PhysicalDrive0", DATA), (b"C:", DISK), (b"Volume{1}", DATA),
        (b"E:", DATA), (b"D:", br"\device\harddiskvolume2"),
    ];
    let path = |device: &str| dos_drive_path(links.into_iter(), &units(device), &units(r"\a b\x.exe"));
    assert_eq!(path(r"\Device\HarddiskVolume2"), Some(units(r"D:\a b\x.exe")));
    assert_eq!(path(r"\Device\HarddiskVolume1"), Some(units(r"C:\a b\x.exe")));
    assert_eq!(path(r"\Device\HarddiskVolume12"), None);
}
