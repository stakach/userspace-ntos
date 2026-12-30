//! A program can live anywhere: below the installed root, elsewhere on that volume, or on
//! another volume. Only the first kind has a `\SystemRoot` name.

use nt_exe_image::image_name::{dos_drive_path, process_image_name};
use nt_exe_image::{HostedImageRoot, HostedProcessRole, OwnedHostedImageCatalog, MAX_NT_IMAGE_PATH};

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
    for bad in [br"\" as &[u8], br"\a\", br"\a:b.exe", br"\a*.exe", b"\\a\x01.exe", "\\\u{e9}.exe".as_bytes()] {
        assert_eq!(name(None, DATA, bad), None, "{bad:?}");
    }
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

#[test]
fn any_file_name_is_good_for_a_program() {
    for leaf in ["more.com", "logon.scr", "My Tool.exe", "notepad++.exe", "setup", "a.local.exe"] {
        let path = format!(r"\Windows\System32\{leaf}");
        assert_eq!(
            name(Some(b"windows"), DISK, path.as_bytes()),
            Some((format!(r"\SystemRoot\System32\{leaf}").into_bytes(), HostedImageRoot::System32)),
        );
        let path = format!(r"\Tools\{leaf}");
        assert_eq!(
            name(Some(b"windows"), DISK, path.as_bytes()),
            Some(([DISK, path.as_bytes()].concat(), HostedImageRoot::Volume)),
        );
    }
}

#[test]
fn the_image_catalog_takes_any_program_name() {
    let mut catalog = OwnedHostedImageCatalog::<64>::new();
    let pi = catalog
        .admit_dynamic_executable(b"My Tool.scr", HostedProcessRole::Application,
            br"\SystemRoot\My Tool.scr", b"My Tool.scr", HostedImageRoot::SystemRoot, 64)
        .unwrap();
    assert_eq!(catalog.get_by_pi(pi).unwrap().leaf, b"My Tool.scr");
}
